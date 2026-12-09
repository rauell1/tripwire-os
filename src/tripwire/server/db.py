"""SQLite storage, authentication, device registry, events, and remote commands for TripWire Fleet Server."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime | None = None) -> str:
    return (dt or _utc_now()).isoformat().replace("+00:00", "Z")


def hash_password(password: str) -> str:
    """Hash a password using scrypt with a random 16-byte salt."""
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters.")
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt$16384$8$1${salt.hex()}${derived.hex()}"


def verify_password(password: str, stored: str) -> bool:
    """Verify a password against a stored scrypt hash in constant time."""
    try:
        scheme, n_str, r_str, p_str, salt_hex, hash_hex = stored.split("$", 5)
        if scheme != "scrypt":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_str),
            r=int(r_str),
            p=int(p_str),
            dklen=len(expected),
        )
        return hmac.compare_digest(derived, expected)
    except (ValueError, TypeError):
        return False


def hash_token(token: str) -> str:
    """SHA-256 hex digest of a high-entropy bearer/session token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class FleetDatabase:
    """Thread-safe SQLite database for the self-hosted TripWire Fleet Server."""

    def __init__(self, data_dir: str | Path) -> None:
        self.data_dir = Path(data_dir).expanduser().resolve()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.uploads_dir = self.data_dir / "uploads"
        self.uploads_dir.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            try:
                self.data_dir.chmod(0o700)
                self.uploads_dir.chmod(0o700)
            except OSError:
                pass
        self.db_path = self.data_dir / "fleet.db"
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                PRAGMA journal_mode=WAL;
                PRAGMA foreign_keys=ON;

                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'admin',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS devices (
                    device_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    hostname TEXT,
                    os_info TEXT,
                    username TEXT,
                    token_hash TEXT NOT NULL,
                    allow_remote_lock INTEGER NOT NULL DEFAULT 0,
                    agent_version TEXT,
                    last_seen_at TEXT,
                    last_ip TEXT,
                    status_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    username TEXT,
                    source TEXT,
                    risk_flags_json TEXT NOT NULL DEFAULT '[]',
                    camera_status TEXT,
                    image_filename TEXT,
                    details_json TEXT NOT NULL DEFAULT '{}',
                    received_at TEXT NOT NULL,
                    UNIQUE (device_id, event_id),
                    FOREIGN KEY (device_id) REFERENCES devices(device_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_events_device_time ON events(device_id, timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_events_time ON events(timestamp DESC);

                CREATE TABLE IF NOT EXISTS commands (
                    command_id TEXT PRIMARY KEY,
                    device_id TEXT NOT NULL,
                    command_type TEXT NOT NULL,
                    issued_by TEXT NOT NULL,
                    reason TEXT,
                    status TEXT NOT NULL DEFAULT 'pending',
                    result_message TEXT,
                    created_at TEXT NOT NULL,
                    completed_at TEXT,
                    FOREIGN KEY (device_id) REFERENCES devices(device_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_commands_device_status ON commands(device_id, status);
                """
            )
            self._conn.commit()

    # ---- Users & Sessions ----

    def has_users(self) -> bool:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
            return bool(row and row["cnt"] > 0)

    def create_user(self, username: str, password: str, role: str = "admin") -> dict[str, Any]:
        clean = username.strip()
        if not clean or len(clean) > 64:
            raise ValueError("Username must be between 1 and 64 characters.")
        pw_hash = hash_password(password)
        user_id = str(uuid.uuid4())
        now = _iso()
        with self._lock:
            try:
                self._conn.execute(
                    "INSERT INTO users (id, username, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)",
                    (user_id, clean, pw_hash, role, now),
                )
                self._conn.commit()
            except sqlite3.IntegrityError as exc:
                raise ValueError("A user with that username already exists.") from exc
        return {"id": user_id, "username": clean, "role": role, "created_at": now}

    def authenticate_user(self, username: str, password: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT id, username, password_hash, role, created_at FROM users WHERE username = ?",
                (username.strip(),),
            ).fetchone()
        if not row or not verify_password(password, row["password_hash"]):
            return None
        return {"id": row["id"], "username": row["username"], "role": row["role"], "created_at": row["created_at"]}

    def verify_user_password(self, user_id: str, password: str) -> bool:
        with self._lock:
            row = self._conn.execute("SELECT password_hash FROM users WHERE id = ?", (user_id,)).fetchone()
        return bool(row and verify_password(password, row["password_hash"]))

    def create_session(self, user_id: str, ttl_hours: int = 24) -> str:
        raw_token = secrets.token_urlsafe(32)
        now = _utc_now()
        expires = now + timedelta(hours=ttl_hours)
        with self._lock:
            self._conn.execute(
                "INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
                (hash_token(raw_token), user_id, _iso(expires), _iso(now)),
            )
            self._conn.commit()
        return raw_token

    def get_session_user(self, raw_token: str | None) -> dict[str, Any] | None:
        if not raw_token:
            return None
        now = _iso()
        t_hash = hash_token(raw_token)
        with self._lock:
            row = self._conn.execute(
                """
                SELECT u.id, u.username, u.role, s.expires_at
                FROM sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.token_hash = ?
                """,
                (t_hash,),
            ).fetchone()
            if not row:
                return None
            if row["expires_at"] < now:
                self._conn.execute("DELETE FROM sessions WHERE token_hash = ?", (t_hash,))
                self._conn.commit()
                return None
            return {"id": row["id"], "username": row["username"], "role": row["role"]}

    def delete_session(self, raw_token: str | None) -> None:
        if not raw_token:
            return
        with self._lock:
            self._conn.execute("DELETE FROM sessions WHERE token_hash = ?", (hash_token(raw_token),))
            self._conn.commit()

    # ---- Devices ----

    def enroll_device(self, name: str) -> dict[str, Any]:
        clean = name.strip()
        if not clean or len(clean) > 80:
            raise ValueError("Device name must be between 1 and 80 characters.")
        device_id = f"dev-{secrets.token_hex(6)}"
        device_token = f"tw_{secrets.token_urlsafe(32)}"
        now = _iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO devices (device_id, name, token_hash, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (device_id, clean, hash_token(device_token), now),
            )
            self._conn.commit()
        return {
            "device_id": device_id,
            "name": clean,
            "device_token": device_token,
            "created_at": now,
        }

    def authenticate_device(self, device_id: str | None, raw_token: str | None) -> dict[str, Any] | None:
        if not raw_token:
            return None
        t_hash = hash_token(raw_token)
        with self._lock:
            if device_id:
                row = self._conn.execute("SELECT * FROM devices WHERE device_id = ?", (device_id,)).fetchone()
            else:
                row = self._conn.execute("SELECT * FROM devices WHERE token_hash = ?", (t_hash,)).fetchone()
        if not row or not hmac.compare_digest(row["token_hash"], t_hash):
            return None
        return self._device_row_to_dict(row)

    def update_device_heartbeat(
        self,
        device_id: str,
        *,
        hostname: str | None = None,
        os_info: str | None = None,
        username: str | None = None,
        agent_version: str | None = None,
        allow_remote_lock: bool = False,
        last_ip: str | None = None,
        status: dict[str, Any] | None = None,
    ) -> None:
        now = _iso()
        with self._lock:
            self._conn.execute(
                """
                UPDATE devices
                SET hostname = COALESCE(?, hostname),
                    os_info = COALESCE(?, os_info),
                    username = COALESCE(?, username),
                    agent_version = COALESCE(?, agent_version),
                    allow_remote_lock = ?,
                    last_seen_at = ?,
                    last_ip = COALESCE(?, last_ip),
                    status_json = ?
                WHERE device_id = ?
                """,
                (
                    hostname,
                    os_info,
                    username,
                    agent_version,
                    1 if allow_remote_lock else 0,
                    now,
                    last_ip,
                    json.dumps(status or {}, ensure_ascii=False, default=str),
                    device_id,
                ),
            )
            self._conn.commit()

    def list_devices(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT d.*,
                       (SELECT COUNT(*) FROM events e WHERE e.device_id = d.device_id) AS event_count,
                       (SELECT COUNT(*) FROM events e WHERE e.device_id = d.device_id AND e.image_filename IS NOT NULL) AS image_count
                FROM devices d
                ORDER BY COALESCE(d.last_seen_at, d.created_at) DESC
                """
            ).fetchall()
        return [self._device_row_to_dict(row) for row in rows]

    def get_device(self, device_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM devices WHERE device_id = ?", (device_id,)).fetchone()
        return self._device_row_to_dict(row) if row else None

    def delete_device(self, device_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM devices WHERE device_id = ?", (device_id,))
            self._conn.commit()
            return cur.rowcount > 0

    @staticmethod
    def _device_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        last_seen = row["last_seen_at"]
        online = False
        if last_seen:
            try:
                dt = datetime.fromisoformat(last_seen.replace("Z", "+00:00"))
                online = (_utc_now() - dt) <= timedelta(seconds=90)
            except ValueError:
                online = False
        try:
            status_obj = json.loads(row["status_json"] or "{}")
        except json.JSONDecodeError:
            status_obj = {}
        data: dict[str, Any] = {
            "device_id": row["device_id"],
            "name": row["name"],
            "hostname": row["hostname"],
            "os_info": row["os_info"],
            "username": row["username"],
            "allow_remote_lock": bool(row["allow_remote_lock"]),
            "agent_version": row["agent_version"],
            "last_seen_at": last_seen,
            "last_ip": row["last_ip"],
            "online": online,
            "status": status_obj,
            "created_at": row["created_at"],
        }
        keys = row.keys()
        if "event_count" in keys:
            data["event_count"] = row["event_count"]
        if "image_count" in keys:
            data["image_count"] = row["image_count"]
        return data

    # ---- Events & Images ----

    def save_image(self, device_id: str, filename: str, payload: bytes) -> str:
        safe_device = "".join(ch for ch in device_id if ch.isalnum() or ch in "-_")
        if not safe_device:
            raise ValueError("Invalid device_id.")
        safe_name = Path(filename).name
        if not safe_name or safe_name in {".", ".."} or "/" in safe_name or "\\" in safe_name:
            raise ValueError("Invalid image filename.")
        if not safe_name.lower().endswith((".jpg", ".jpeg", ".png")):
            safe_name = f"{safe_name}.jpg"
        device_dir = self.uploads_dir / safe_device
        device_dir.mkdir(parents=True, exist_ok=True)
        target = (device_dir / safe_name).resolve()
        if device_dir.resolve() not in target.parents:
            raise ValueError("Unsafe image path.")
        target.write_bytes(payload)
        return safe_name

    def resolve_image(self, device_id: str, filename: str) -> Path | None:
        safe_device = "".join(ch for ch in device_id if ch.isalnum() or ch in "-_")
        safe_name = Path(filename).name
        if not safe_device or not safe_name or safe_name != filename:
            return None
        device_dir = (self.uploads_dir / safe_device).resolve()
        candidate = (device_dir / safe_name).resolve()
        if device_dir not in candidate.parents or not candidate.is_file():
            return None
        return candidate

    def ingest_event(
        self,
        device_id: str,
        record: dict[str, Any],
        *,
        image_filename: str | None = None,
    ) -> bool:
        event_id = str(record.get("event_id") or uuid.uuid4())
        timestamp = str(record.get("timestamp") or _iso())
        event_type = str(record.get("event_type") or "UNKNOWN").upper()
        username = record.get("username")
        source = str(record.get("source") or "agent")
        risk_flags = record.get("risk_flags") or []
        camera_status = str(record.get("camera_status") or "")
        details = record.get("details") or {}
        now = _iso()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT OR IGNORE INTO events (
                    device_id, event_id, timestamp, event_type, username, source,
                    risk_flags_json, camera_status, image_filename, details_json, received_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    device_id,
                    event_id,
                    timestamp,
                    event_type,
                    username,
                    source,
                    json.dumps(risk_flags, ensure_ascii=False),
                    camera_status,
                    image_filename,
                    json.dumps(details, ensure_ascii=False, default=str),
                    now,
                ),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def list_events(
        self,
        *,
        device_id: str | None = None,
        event_type: str | None = None,
        risky_only: bool = False,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if device_id:
            clauses.append("e.device_id = ?")
            params.append(device_id)
        if event_type:
            clauses.append("e.event_type = ?")
            params.append(event_type.upper())
        if risky_only:
            clauses.append("(e.risk_flags_json != '[]' OR e.event_type IN ('LOGIN_FAILED', 'USB_STORAGE_CONNECTED', 'REMOTE_LOCK_EXECUTED'))")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        safe_limit = max(1, min(int(limit), 1000))
        params.append(safe_limit)
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT e.*, d.name AS device_name, d.hostname AS device_hostname
                FROM events e
                JOIN devices d ON d.device_id = e.device_id
                {where}
                ORDER BY e.timestamp DESC, e.id DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            try:
                risk_flags = json.loads(row["risk_flags_json"] or "[]")
            except json.JSONDecodeError:
                risk_flags = []
            try:
                details = json.loads(row["details_json"] or "{}")
            except json.JSONDecodeError:
                details = {}
            img = row["image_filename"]
            results.append(
                {
                    "id": row["id"],
                    "device_id": row["device_id"],
                    "device_name": row["device_name"],
                    "device_hostname": row["device_hostname"],
                    "event_id": row["event_id"],
                    "timestamp": row["timestamp"],
                    "event_type": row["event_type"],
                    "username": row["username"],
                    "source": row["source"],
                    "risk_flags": risk_flags,
                    "camera_status": row["camera_status"],
                    "image_url": f"/api/images/{row['device_id']}/{img}" if img else None,
                    "details": details,
                    "received_at": row["received_at"],
                }
            )
        return results

    # ---- Remote Commands ----

    def queue_command(
        self,
        device_id: str,
        command_type: str,
        *,
        issued_by: str,
        reason: str | None = None,
    ) -> dict[str, Any]:
        command_id = f"cmd-{secrets.token_hex(8)}"
        now = _iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO commands (command_id, device_id, command_type, issued_by, reason, status, created_at)
                VALUES (?, ?, ?, ?, ?, 'pending', ?)
                """,
                (command_id, device_id, command_type.upper(), issued_by, (reason or "").strip() or None, now),
            )
            self._conn.commit()
        return {
            "command_id": command_id,
            "device_id": device_id,
            "command_type": command_type.upper(),
            "issued_by": issued_by,
            "reason": (reason or "").strip() or None,
            "status": "pending",
            "created_at": now,
        }

    # A lock command that was not collected within this time is not sent any
    # more: a laptop that comes back online days later should not lock itself
    # for an old reason.
    COMMAND_EXPIRY = timedelta(hours=1)

    def pending_commands(self, device_id: str) -> list[dict[str, Any]]:
        cutoff = _iso(_utc_now() - self.COMMAND_EXPIRY)
        with self._lock:
            self._conn.execute(
                "UPDATE commands SET status = 'expired', result_message = 'Not collected within 1 hour.' "
                "WHERE device_id = ? AND status = 'pending' AND created_at < ?",
                (device_id, cutoff),
            )
            self._conn.commit()
            rows = self._conn.execute(
                """
                SELECT command_id, command_type, issued_by, reason, created_at
                FROM commands
                WHERE device_id = ? AND status = 'pending'
                ORDER BY created_at ASC
                """,
                (device_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def acknowledge_command(
        self,
        device_id: str,
        command_id: str,
        *,
        status: str,
        result_message: str | None = None,
    ) -> bool:
        clean_status = status.lower().strip()
        if clean_status not in {"completed", "failed", "denied"}:
            clean_status = "failed"
        now = _iso()
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE commands
                SET status = ?, result_message = ?, completed_at = ?
                WHERE command_id = ? AND device_id = ?
                """,
                (clean_status, (result_message or "")[:500], now, command_id, device_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def list_commands(self, *, device_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        params: list[Any] = []
        where = ""
        if device_id:
            where = "WHERE c.device_id = ?"
            params.append(device_id)
        params.append(max(1, min(int(limit), 500)))
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT c.*, d.name AS device_name
                FROM commands c
                JOIN devices d ON d.device_id = c.device_id
                {where}
                ORDER BY c.created_at DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
        return [dict(row) for row in rows]
