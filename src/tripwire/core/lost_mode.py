"""Persistent Lost Mode state, scrypt Owner Unlock PIN verification, and UI watchdog."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

LOST_MODE_FILE = "lost-mode.json"
LOST_MODE_PID_FILE = "lost-mode-ui.pid"
LAST_SYNC_FILE = "last-server-sync.txt"
# The window touches its file every second; an older file is from before a restart.
UI_FRESH_SECONDS = 30


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def hash_unlock_pin(pin: str) -> str:
    """Hash an owner offline unlock PIN/passphrase with scrypt and a 16-byte salt."""
    cleaned = str(pin).strip()
    if len(cleaned) < 4:
        raise ValueError("Owner unlock PIN must be at least 4 characters.")
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(cleaned.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt$16384$8$1${salt.hex()}${derived.hex()}"


def verify_unlock_pin(pin: str, stored_hash: str | None) -> bool:
    """Constant-time verification of an owner unlock PIN against a stored scrypt hash."""
    if not stored_hash or not pin:
        return False
    try:
        scheme, n_str, r_str, p_str, salt_hex, hash_hex = stored_hash.split("$", 5)
        if scheme != "scrypt":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
        derived = hashlib.scrypt(
            str(pin).strip().encode("utf-8"),
            salt=salt,
            n=int(n_str),
            r=int(r_str),
            p=int(p_str),
            dklen=len(expected),
        )
        return hmac.compare_digest(derived, expected)
    except (ValueError, TypeError):
        return False


@dataclass(slots=True)
class LostModeState:
    active: bool = True
    message: str = "This laptop has been reported lost or stolen. Please return it to its owner."
    sound: bool = True
    triggered_by: str = "remote"
    triggered_at: str = ""
    unlock_pin_hash: str | None = None
    lock_workstation: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "LostModeState":
        return cls(
            active=bool(data.get("active", True)),
            message=str(data.get("message") or cls.message),
            sound=bool(data.get("sound", True)),
            triggered_by=str(data.get("triggered_by") or "remote"),
            triggered_at=str(data.get("triggered_at") or ""),
            unlock_pin_hash=data.get("unlock_pin_hash") if isinstance(data.get("unlock_pin_hash"), str) else None,
            lock_workstation=bool(data.get("lock_workstation", True)),
        )


def lost_mode_path(state_dir: str | Path) -> Path:
    return Path(state_dir).expanduser() / LOST_MODE_FILE


def lost_mode_pid_path(state_dir: str | Path) -> Path:
    return Path(state_dir).expanduser() / LOST_MODE_PID_FILE


def load_lost_mode(state_dir: str | Path) -> LostModeState | None:
    path = lost_mode_path(state_dir)
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or not data.get("active", False):
        return None
    return LostModeState.from_dict(data)


def is_lost_mode_active(state_dir: str | Path) -> bool:
    return load_lost_mode(state_dir) is not None


def activate_lost_mode(
    state_dir: str | Path,
    *,
    message: str = "",
    sound: bool = True,
    triggered_by: str = "remote",
    unlock_pin_hash: str | None = None,
    lock_workstation: bool = True,
    update_lockscreen: bool = False,
) -> LostModeState:
    """Persist Lost Mode state atomically so it survives hard reboots."""
    directory = Path(state_dir).expanduser()
    directory.mkdir(parents=True, exist_ok=True)
    state = LostModeState(
        active=True,
        message=(message or "").strip() or LostModeState.message,
        sound=bool(sound),
        triggered_by=triggered_by,
        triggered_at=_utc_now_iso(),
        unlock_pin_hash=unlock_pin_hash,
        lock_workstation=bool(lock_workstation),
    )
    target = lost_mode_path(directory)
    temp = target.with_suffix(".json.tmp")
    temp.write_text(json.dumps(state.to_dict(), indent=2) + "\n", encoding="utf-8")
    if os.name != "nt":
        try:
            temp.chmod(0o600)
        except OSError:
            pass
    os.replace(temp, target)
    if update_lockscreen:
        try:
            from .lockscreen import apply_lost_mode_lockscreen
            apply_lost_mode_lockscreen(directory, state.message)
        except Exception:
            pass
    return state


def clear_lost_mode(state_dir: str | Path, *, update_lockscreen: bool = False) -> bool:
    """Turn Lost Mode off. The window checks the state every second and closes itself.

    A process is never killed by number: after a restart it could be another program's.
    """
    path = lost_mode_path(state_dir)
    existed = path.exists()
    path.unlink(missing_ok=True)
    lost_mode_pid_path(state_dir).unlink(missing_ok=True)
    if existed and (Path(state_dir).expanduser() / LAST_SYNC_FILE).is_file():
        # Start the offline countdown again, or it would switch Lost Mode straight back on.
        record_last_server_sync(state_dir)
    if update_lockscreen:
        try:
            from .lockscreen import restore_lockscreen, restore_pending
            if restore_pending(state_dir):
                restore_lockscreen(state_dir)
        except Exception:
            pass
    return existed


def verify_and_clear_lost_mode(
    state_dir: str | Path,
    pin: str,
    *,
    fallback_pin_hash: str | None = None,
    update_lockscreen: bool = False,
) -> bool:
    """Verify the owner's offline unlock PIN (per-incident OR permanent fallback) and clear Lost Mode if valid."""
    state = load_lost_mode(state_dir)
    if state is None:
        return True
    matched = (
        verify_unlock_pin(pin, state.unlock_pin_hash)
        or verify_unlock_pin(pin, fallback_pin_hash)
    )
    if not matched:
        return False
    clear_lost_mode(state_dir, update_lockscreen=update_lockscreen)
    return True


def write_ui_pid(state_dir: str | Path, pid: int | None = None) -> None:
    path = lost_mode_pid_path(state_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(str(pid if pid is not None else os.getpid()), encoding="utf-8")


def clear_ui_pid(state_dir: str | Path) -> None:
    lost_mode_pid_path(state_dir).unlink(missing_ok=True)


def is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        try:
            code = wintypes.DWORD()
            if kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return code.value == 259  # STILL_ACTIVE
            return False
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def is_lost_mode_ui_running(state_dir: str | Path) -> bool:
    path = lost_mode_pid_path(state_dir)
    if not path.is_file():
        return False
    try:
        if time.time() - path.stat().st_mtime > UI_FRESH_SECONDS:
            return False
        pid = int(path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return False
    return is_pid_alive(pid)


def record_last_server_sync(state_dir: str | Path) -> None:
    path = Path(state_dir).expanduser() / LAST_SYNC_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_utc_now_iso(), encoding="utf-8")


def offline_days_since_sync(state_dir: str | Path) -> float | None:
    path = Path(state_dir).expanduser() / LAST_SYNC_FILE
    if not path.is_file():
        return None
    try:
        raw = path.read_text(encoding="utf-8").strip().replace("Z", "+00:00")
        last = datetime.fromisoformat(raw)
        if last.tzinfo is None:
            last = last.replace(tzinfo=timezone.utc)
        delta = datetime.now(timezone.utc) - last
        return max(0.0, delta.total_seconds() / 86400.0)
    except (OSError, ValueError):
        return None
