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

                CREATE TABLE IF NOT EXISTS pairing_codes (
                    code_hash TEXT PRIMARY KEY,
                    device_id TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    FOREIGN KEY (device_id) REFERENCES devices(device_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS device_locations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT NOT NULL,
                    recorded_at TEXT NOT NULL,
                    latitude REAL,
                    longitude REAL,
                    accuracy_m REAL,
                    source TEXT,
                    place TEXT,
                    network_json TEXT NOT NULL DEFAULT '{}',
                    seen_from_ip TEXT,
                    FOREIGN KEY (device_id) REFERENCES devices(device_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_locations_device_time ON device_locations(device_id, recorded_at DESC);

                CREATE TABLE IF NOT EXISTS push_subscriptions (
                    endpoint TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    p256dh TEXT NOT NULL,
                    auth TEXT NOT NULL,
                    label TEXT,
                    created_at TEXT NOT NULL,
                    last_sent_at TEXT,
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS policies (
                    group_name TEXT PRIMARY KEY COLLATE NOCASE,
                    version INTEGER NOT NULL DEFAULT 1,
                    policy_json TEXT NOT NULL DEFAULT '{}',
                    updated_by TEXT,
                    updated_at TEXT NOT NULL
                );
                """
            )
            # Columns added after v1.7; older databases get them here.
            self._add_column("users", "totp_secret", "TEXT")
            self._add_column("users", "totp_pending_secret", "TEXT")
            self._add_column("users", "totp_last_step", "INTEGER NOT NULL DEFAULT 0")
            self._add_column("users", "recovery_json", "TEXT NOT NULL DEFAULT '[]'")
            self._add_column("devices", "allow_remote_alarm", "INTEGER NOT NULL DEFAULT 0")
            self._add_column("devices", "allow_location", "INTEGER NOT NULL DEFAULT 0")
            self._add_column("commands", "payload_json", "TEXT NOT NULL DEFAULT '{}'")
            self._add_column("users", "notify_prefs_json", "TEXT NOT NULL DEFAULT '{}'")
            self._add_column("devices", "offline_notified", "INTEGER NOT NULL DEFAULT 0")
            self._add_column("devices", "group_name", "TEXT NOT NULL DEFAULT 'Default'")
            self._add_column("devices", "policy_version", "INTEGER NOT NULL DEFAULT 0")
            self._add_column("devices", "allow_lost_mode", "INTEGER NOT NULL DEFAULT 0")
            self._add_column("devices", "lost_mode_active", "INTEGER NOT NULL DEFAULT 0")
            self._conn.commit()

    def _add_column(self, table: str, column: str, declaration: str) -> None:
        existing = {row["name"] for row in self._conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in existing:
            self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {declaration}")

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
        allow_remote_alarm: bool = False,
        allow_location: bool = False,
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
                    allow_remote_alarm = ?,
                    allow_location = ?,
                    last_seen_at = ?,
                    last_ip = COALESCE(?, last_ip),
                    status_json = ?,
                    offline_notified = 0
                WHERE device_id = ?
                """,
                (
                    hostname,
                    os_info,
                    username,
                    agent_version,
                    1 if allow_remote_lock else 0,
                    1 if allow_remote_alarm else 0,
                    1 if allow_location else 0,
                    now,
                    last_ip,
                    json.dumps(status or {}, ensure_ascii=False, default=str),
                    device_id,
                ),
            )
            self._conn.commit()

    # ---- Push notifications ----

    def add_push_subscription(self, user_id: int, endpoint: str, p256dh: str, auth: str, label: str | None) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO push_subscriptions (endpoint, user_id, p256dh, auth, label, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(endpoint) DO UPDATE SET user_id = excluded.user_id, p256dh = excluded.p256dh,
                    auth = excluded.auth, label = excluded.label
                """,
                (endpoint, user_id, p256dh, auth, (label or "")[:80] or None, _iso()),
            )
            self._conn.commit()

    def delete_push_subscription(self, endpoint: str, user_id: int | None = None) -> bool:
        with self._lock:
            if user_id is None:
                cur = self._conn.execute("DELETE FROM push_subscriptions WHERE endpoint = ?", (endpoint,))
            else:
                cur = self._conn.execute("DELETE FROM push_subscriptions WHERE endpoint = ? AND user_id = ?",
                                         (endpoint, user_id))
            self._conn.commit()
            return cur.rowcount > 0

    def touch_push_subscription(self, endpoint: str) -> None:
        with self._lock:
            self._conn.execute("UPDATE push_subscriptions SET last_sent_at = ? WHERE endpoint = ?", (_iso(), endpoint))
            self._conn.commit()

    def push_subscriptions(self, user_id: int) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT endpoint, p256dh, auth, label, created_at, last_sent_at FROM push_subscriptions WHERE user_id = ?",
                (user_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_notify_prefs(self, user_id: int) -> dict[str, bool]:
        with self._lock:
            row = self._conn.execute("SELECT notify_prefs_json FROM users WHERE id = ?", (user_id,)).fetchone()
        try:
            data = json.loads(row["notify_prefs_json"]) if row else {}
        except (TypeError, ValueError):
            data = {}
        return {str(k): bool(v) for k, v in data.items()} if isinstance(data, dict) else {}

    def set_notify_prefs(self, user_id: int, prefs: dict[str, bool]) -> None:
        with self._lock:
            self._conn.execute("UPDATE users SET notify_prefs_json = ? WHERE id = ?", (json.dumps(prefs), user_id))
            self._conn.commit()

    def push_users(self) -> list[tuple[int, dict[str, bool]]]:
        """Admins with at least one phone signed up, and what they want to hear about."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT DISTINCT u.id, u.notify_prefs_json FROM users u JOIN push_subscriptions p ON p.user_id = u.id"
            ).fetchall()
        result = []
        for row in rows:
            try:
                prefs = json.loads(row["notify_prefs_json"] or "{}")
            except ValueError:
                prefs = {}
            result.append((row["id"], prefs if isinstance(prefs, dict) else {}))
        return result

    def devices_gone_quiet(self, minutes: int) -> list[dict[str, Any]]:
        cutoff = _iso(datetime.now(timezone.utc) - timedelta(minutes=minutes))
        with self._lock:
            rows = self._conn.execute(
                "SELECT device_id, name, last_seen_at FROM devices "
                "WHERE last_seen_at IS NOT NULL AND last_seen_at < ? AND offline_notified = 0",
                (cutoff,),
            ).fetchall()
        return [dict(row) for row in rows]

    def set_offline_notified(self, device_id: str, value: bool) -> None:
        with self._lock:
            self._conn.execute("UPDATE devices SET offline_notified = ? WHERE device_id = ?", (1 if value else 0, device_id))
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
            "allow_remote_alarm": bool(row["allow_remote_alarm"]) if "allow_remote_alarm" in row.keys() else False,
            "allow_lost_mode": bool(row["allow_lost_mode"]) if "allow_lost_mode" in row.keys() else False,
            "lost_mode_active": bool(row["lost_mode_active"]) if "lost_mode_active" in row.keys() else False,
            "allow_location": bool(row["allow_location"]) if "allow_location" in row.keys() else False,
            "group_name": row["group_name"] if "group_name" in row.keys() and row["group_name"] else "Default",
            "policy_version": int(row["policy_version"]) if "policy_version" in row.keys() and row["policy_version"] is not None else 0,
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

    # ---- Pairing (enroll a laptop with a short code instead of a long token) ----

    PAIRING_LIFETIME = timedelta(minutes=15)
    _PAIRING_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O or 1/I

    @staticmethod
    def normalize_pairing_code(code: str) -> str:
        return "".join(ch for ch in str(code).upper() if ch.isalnum())

    def create_pairing_code(self, device_id: str) -> dict[str, Any]:
        raw = "".join(secrets.choice(self._PAIRING_ALPHABET) for _ in range(8))
        expires = _utc_now() + self.PAIRING_LIFETIME
        with self._lock:
            self._conn.execute("DELETE FROM pairing_codes WHERE device_id = ? OR expires_at < ?", (device_id, _iso()))
            self._conn.execute("INSERT INTO pairing_codes (code_hash, device_id, expires_at) VALUES (?, ?, ?)",
                               (hash_token(raw), device_id, _iso(expires)))
            self._conn.commit()
        return {"pairing_code": f"{raw[:4]}-{raw[4:]}", "pairing_expires_at": _iso(expires)}

    def redeem_pairing_code(self, code: str) -> dict[str, Any] | None:
        """Swap a pairing code (once, before it expires) for the device ID and a fresh token."""
        clean = self.normalize_pairing_code(code)
        if len(clean) != 8:
            return None
        with self._lock:
            row = self._conn.execute("SELECT device_id, expires_at FROM pairing_codes WHERE code_hash = ?",
                                     (hash_token(clean),)).fetchone()
            if not row:
                return None
            self._conn.execute("DELETE FROM pairing_codes WHERE code_hash = ?", (hash_token(clean),))
            if row["expires_at"] < _iso():
                self._conn.commit()
                return None
            device_token = f"tw_{secrets.token_urlsafe(32)}"
            cur = self._conn.execute("UPDATE devices SET token_hash = ? WHERE device_id = ?",
                                     (hash_token(device_token), row["device_id"]))
            self._conn.commit()
            if cur.rowcount == 0:
                return None
            name = self._conn.execute("SELECT name FROM devices WHERE device_id = ?", (row["device_id"],)).fetchone()
        return {"device_id": row["device_id"], "device_token": device_token, "name": name["name"] if name else ""}

    # ---- Locations ----

    MAX_LOCATIONS_PER_DEVICE = 50

    def record_location(self, device_id: str, report: dict[str, Any], *, seen_from_ip: str | None) -> None:
        def number(value: Any, low: float, high: float) -> float | None:
            try:
                result = float(value)
            except (TypeError, ValueError):
                return None
            return result if low <= result <= high else None

        network = report.get("network") if isinstance(report.get("network"), dict) else {}
        clean_network = {str(k)[:40]: str(v)[:120] for k, v in list(network.items())[:12] if v not in (None, "")}
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO device_locations (device_id, recorded_at, latitude, longitude, accuracy_m, source, place,
                                              network_json, seen_from_ip)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    device_id,
                    _iso(),
                    number(report.get("latitude"), -90, 90),
                    number(report.get("longitude"), -180, 180),
                    number(report.get("accuracy_m"), 0, 5_000_000),
                    str(report.get("source") or "")[:40] or None,
                    str(report.get("place") or "")[:120] or None,
                    json.dumps(clean_network, ensure_ascii=False),
                    seen_from_ip,
                ),
            )
            self._conn.execute(
                """
                DELETE FROM device_locations WHERE device_id = ? AND id NOT IN (
                    SELECT id FROM device_locations WHERE device_id = ? ORDER BY recorded_at DESC, id DESC LIMIT ?)
                """,
                (device_id, device_id, self.MAX_LOCATIONS_PER_DEVICE),
            )
            self._conn.commit()

    def list_locations(self, device_id: str, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM device_locations WHERE device_id = ? ORDER BY recorded_at DESC, id DESC LIMIT ?",
                (device_id, max(1, min(int(limit), self.MAX_LOCATIONS_PER_DEVICE))),
            ).fetchall()
        results = []
        for row in rows:
            try:
                network = json.loads(row["network_json"] or "{}")
            except json.JSONDecodeError:
                network = {}
            results.append({
                "recorded_at": row["recorded_at"], "latitude": row["latitude"], "longitude": row["longitude"],
                "accuracy_m": row["accuracy_m"], "source": row["source"], "place": row["place"],
                "network": network, "seen_from_ip": row["seen_from_ip"],
            })
        return results

    def latest_locations(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            ids = [row["device_id"] for row in self._conn.execute("SELECT DISTINCT device_id FROM device_locations")]
        return {device_id: items[0] for device_id in ids if (items := self.list_locations(device_id, 1))}

    # ---- Two-step sign-in ----

    def totp_state(self, user_id: str) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute("SELECT totp_secret, totp_pending_secret, totp_last_step, recovery_json "
                                     "FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            return {}
        try:
            recovery = json.loads(row["recovery_json"] or "[]")
        except json.JSONDecodeError:
            recovery = []
        return {"secret": row["totp_secret"], "pending": row["totp_pending_secret"],
                "last_step": int(row["totp_last_step"] or 0), "recovery": recovery}

    def user_by_name(self, username: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT id, username, role, created_at FROM users WHERE username = ?",
                                     (username.strip(),)).fetchone()
        return dict(row) if row else None

    def set_totp_pending(self, user_id: str, secret: str | None) -> None:
        with self._lock:
            self._conn.execute("UPDATE users SET totp_pending_secret = ? WHERE id = ?", (secret, user_id))
            self._conn.commit()

    def enable_totp(self, user_id: str, secret: str, step: int, recovery_hashes: list[str]) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE users SET totp_secret = ?, totp_pending_secret = NULL, totp_last_step = ?, recovery_json = ? "
                "WHERE id = ?", (secret, step, json.dumps(recovery_hashes), user_id))
            self._conn.commit()

    def disable_totp(self, user_id: str) -> None:
        with self._lock:
            self._conn.execute("UPDATE users SET totp_secret = NULL, totp_pending_secret = NULL, totp_last_step = 0, "
                               "recovery_json = '[]' WHERE id = ?", (user_id,))
            self._conn.commit()

    def set_totp_last_step(self, user_id: str, step: int) -> None:
        with self._lock:
            self._conn.execute("UPDATE users SET totp_last_step = ? WHERE id = ?", (step, user_id))
            self._conn.commit()

    def use_recovery_code(self, user_id: str, code: str) -> bool:
        clean = "".join(ch for ch in code.upper() if ch.isalnum())
        state = self.totp_state(user_id)
        hashes = list(state.get("recovery") or [])
        wanted = hash_token(clean)
        for stored in hashes:
            if hmac.compare_digest(stored, wanted):
                hashes.remove(stored)
                with self._lock:
                    self._conn.execute("UPDATE users SET recovery_json = ? WHERE id = ?", (json.dumps(hashes), user_id))
                    self._conn.commit()
                return True
        return False

    def delete_sessions_for(self, user_id: str, keep_token: str | None = None) -> None:
        with self._lock:
            if keep_token:
                self._conn.execute("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?",
                                   (user_id, hash_token(keep_token)))
            else:
                self._conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
            self._conn.commit()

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
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        command_id = f"cmd-{secrets.token_hex(8)}"
        now = _iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO commands (command_id, device_id, command_type, issued_by, reason, status, created_at,
                                      payload_json)
                VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)
                """,
                (command_id, device_id, command_type.upper(), issued_by, (reason or "").strip() or None, now,
                 json.dumps(payload or {}, ensure_ascii=False)),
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
            "payload": payload or {},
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
                SELECT command_id, command_type, issued_by, reason, created_at, payload_json
                FROM commands
                WHERE device_id = ? AND status = 'pending'
                ORDER BY created_at ASC
                """,
                (device_id,),
            ).fetchall()
        commands = []
        for row in rows:
            item = dict(row)
            try:
                item["payload"] = json.loads(item.pop("payload_json") or "{}")
            except json.JSONDecodeError:
                item["payload"] = {}
            commands.append(item)
        return commands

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

    # ---- Team Roles, Device Groups & Fleet Policies (v2.0) ----

    def list_users(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, username, role, created_at FROM users ORDER BY created_at ASC"
            ).fetchall()
        return [dict(row) for row in rows]

    def update_user_role(self, user_id: str, role: str) -> bool:
        clean_role = role.strip().lower()
        if clean_role not in {"admin", "viewer"}:
            raise ValueError("Role must be 'admin' or 'viewer'.")
        with self._lock:
            if clean_role != "admin":
                admins = self._conn.execute(
                    "SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin' AND id != ?",
                    (user_id,),
                ).fetchone()
                if not admins or admins["cnt"] < 1:
                    raise ValueError("Cannot demote the last admin account.")
            cur = self._conn.execute("UPDATE users SET role = ? WHERE id = ?", (clean_role, user_id))
            self._conn.commit()
            return cur.rowcount > 0

    def delete_user(self, user_id: str) -> bool:
        with self._lock:
            row = self._conn.execute("SELECT role FROM users WHERE id = ?", (user_id,)).fetchone()
            if not row:
                return False
            if row["role"] == "admin":
                admins = self._conn.execute(
                    "SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin' AND id != ?",
                    (user_id,),
                ).fetchone()
                if not admins or admins["cnt"] < 1:
                    raise ValueError("Cannot delete the last admin account.")
            cur = self._conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
            self._conn.commit()
            return cur.rowcount > 0

    def set_device_group(self, device_id: str, group_name: str) -> bool:
        clean = group_name.strip() or "Default"
        if len(clean) > 64:
            raise ValueError("Group name must be 64 characters or fewer.")
        with self._lock:
            cur = self._conn.execute(
                "UPDATE devices SET group_name = ? WHERE device_id = ?",
                (clean, device_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def update_device_policy_version(self, device_id: str, policy_version: int) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE devices SET policy_version = ? WHERE device_id = ?",
                (max(0, int(policy_version)), device_id),
            )
            self._conn.commit()

    def update_device_lost_mode(self, device_id: str, *, active: bool, allow_lost_mode: bool | None = None) -> None:
        with self._lock:
            if allow_lost_mode is None:
                self._conn.execute(
                    "UPDATE devices SET lost_mode_active = ? WHERE device_id = ?",
                    (1 if active else 0, device_id),
                )
            else:
                self._conn.execute(
                    "UPDATE devices SET lost_mode_active = ?, allow_lost_mode = ? WHERE device_id = ?",
                    (1 if active else 0, 1 if allow_lost_mode else 0, device_id),
                )
            self._conn.commit()

    def list_policies(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT group_name, version, policy_json, updated_by, updated_at FROM policies ORDER BY group_name ASC"
            ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            try:
                settings = json.loads(row["policy_json"] or "{}")
            except json.JSONDecodeError:
                settings = {}
            results.append({
                "group_name": row["group_name"],
                "version": row["version"],
                "settings": settings,
                "updated_by": row["updated_by"],
                "updated_at": row["updated_at"],
            })
        return results

    def upsert_policy(self, group_name: str, settings: dict[str, Any], *, updated_by: str) -> dict[str, Any]:
        clean = group_name.strip() or "Default"
        if len(clean) > 64:
            raise ValueError("Group name must be 64 characters or fewer.")
        if not isinstance(settings, dict):
            raise ValueError("Policy settings must be a JSON object.")
        now = _iso()
        payload = json.dumps(settings, ensure_ascii=False, default=str)
        with self._lock:
            existing = self._conn.execute(
                "SELECT version FROM policies WHERE group_name = ?", (clean,)
            ).fetchone()
            next_version = (int(existing["version"]) + 1) if existing else 1
            if existing:
                self._conn.execute(
                    "UPDATE policies SET version = ?, policy_json = ?, updated_by = ?, updated_at = ? WHERE group_name = ?",
                    (next_version, payload, updated_by, now, clean),
                )
            else:
                self._conn.execute(
                    "INSERT INTO policies (group_name, version, policy_json, updated_by, updated_at) VALUES (?, ?, ?, ?, ?)",
                    (clean, next_version, payload, updated_by, now),
                )
            self._conn.commit()
        return {
            "group_name": clean,
            "version": next_version,
            "settings": settings,
            "updated_by": updated_by,
            "updated_at": now,
        }

    def pending_policy_for_device(self, device_id: str, current_version: int = 0) -> dict[str, Any] | None:
        with self._lock:
            dev = self._conn.execute(
                "SELECT group_name FROM devices WHERE device_id = ?", (device_id,)
            ).fetchone()
            if not dev:
                return None
            group = dev["group_name"] or "Default"
            row = self._conn.execute(
                "SELECT group_name, version, policy_json, updated_at FROM policies WHERE group_name = ?",
                (group,),
            ).fetchone()
            if not row and group.casefold() != "default":
                row = self._conn.execute(
                    "SELECT group_name, version, policy_json, updated_at FROM policies WHERE group_name = 'Default'"
                ).fetchone()
        if not row or int(row["version"]) <= int(current_version):
            return None
        try:
            settings = json.loads(row["policy_json"] or "{}")
        except json.JSONDecodeError:
            return None
        return {
            "group_name": row["group_name"],
            "version": int(row["version"]),
            "settings": settings,
            "updated_at": row["updated_at"],
        }
