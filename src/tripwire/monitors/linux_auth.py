"""Best-effort Linux auth-log tailer for common SSH and PAM login records."""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

from ..models import TripWireEvent
from .base import BaseMonitor


_FAILURES = [
    re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)", re.IGNORECASE),
    re.compile(r"authentication failure;.*?\buser=(?P<user>\S+)", re.IGNORECASE),
    re.compile(r"FAILED LOGIN\s*\((?P<user>[^)]+)\)", re.IGNORECASE),
]
_SUCCESSES = [
    re.compile(r"Accepted (?:password|publickey|keyboard-interactive(?:/pam)?) for (?P<user>\S+) from (?P<ip>\S+)", re.IGNORECASE),
    re.compile(r"LOGIN ON \S+ BY (?P<user>\S+)", re.IGNORECASE),
]
_SYSLOG_TIME = re.compile(r"^(?P<stamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")


class LinuxAuthLogMonitor(BaseMonitor):
    """Tail `/var/log/auth.log` or `/var/log/secure`; permissions vary by distro.

    New files start at EOF to avoid replaying a large historical log on install.
    A small offset state file survives restarts and handles log rotation.
    """

    name = "linux-auth-log"

    def __init__(self, state_dir: str | Path, log_paths: list[str | Path] | None = None) -> None:
        self.cursor_path = Path(state_dir) / "linux-auth-cursor.json"
        self.log_paths = [Path(path) for path in (log_paths or ["/var/log/auth.log", "/var/log/secure"])]
        self._cursors: dict[str, dict[str, int]] = {}
        self._load()

    def _load(self) -> None:
        try:
            raw = json.loads(self.cursor_path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                raise ValueError("cursor root is not an object")
            self._cursors = {str(key): {"inode": int(value.get("inode", 0)), "offset": int(value.get("offset", 0))}
                             for key, value in raw.items() if isinstance(value, dict)}
        except (OSError, ValueError, TypeError, AttributeError, json.JSONDecodeError):
            self._cursors = {}

    def _save(self) -> None:
        self.cursor_path.parent.mkdir(parents=True, exist_ok=True)
        temp = self.cursor_path.with_suffix(".tmp")
        temp.write_text(json.dumps(self._cursors), encoding="utf-8")
        if os.name != "nt":
            try:
                os.chmod(temp, 0o600)
            except OSError:
                pass
        os.replace(temp, self.cursor_path)

    def poll(self) -> list[TripWireEvent]:
        events: list[TripWireEvent] = []
        changed = False
        existing = 0
        readable = 0
        errors: list[str] = []
        for path in self.log_paths:
            try:
                stat = path.stat()
                existing += 1
                key = str(path)
                cursor = self._cursors.get(key)
                with path.open("r", encoding="utf-8", errors="replace") as handle:
                    if cursor is None:
                        # Avoid issuing alerts for pre-install history, but still
                        # open the file to expose missing read permissions clearly.
                        handle.seek(0, os.SEEK_END)
                        self._cursors[key] = {"inode": int(stat.st_ino), "offset": int(handle.tell())}
                        changed = True
                        readable += 1
                        continue
                    offset = cursor["offset"] if cursor["inode"] == int(stat.st_ino) and cursor["offset"] <= stat.st_size else 0
                    handle.seek(offset)
                    for line in handle:
                        event = self._parse_line(line.rstrip("\n"), str(path))
                        if event:
                            events.append(event)
                    new_offset = handle.tell()
                self._cursors[key] = {"inode": int(stat.st_ino), "offset": int(new_offset)}
                changed = True
                readable += 1
            except FileNotFoundError:
                continue
            except (OSError, UnicodeError) as exc:
                errors.append(f"{path}: {exc}")
        if changed:
            self._save()
        if existing and not readable and errors:
            raise RuntimeError("Could not read any configured Linux auth log: " + "; ".join(errors))
        return events

    @staticmethod
    def _parse_line(line: str, source: str) -> TripWireEvent | None:
        for pattern in _FAILURES:
            match = pattern.search(line)
            if match:
                user = match.groupdict().get("user")
                details = {"log_line": line[:1000]}
                if match.groupdict().get("ip"):
                    details["source_ip"] = match.group("ip")
                return TripWireEvent("LOGIN_FAILED", timestamp=LinuxAuthLogMonitor._timestamp(line),
                                     username=user, source=f"{source} auth failure", details=details)
        for pattern in _SUCCESSES:
            match = pattern.search(line)
            if match:
                details = {"log_line": line[:1000]}
                if match.groupdict().get("ip"):
                    details["source_ip"] = match.group("ip")
                return TripWireEvent("LOGIN_SUCCEEDED", timestamp=LinuxAuthLogMonitor._timestamp(line),
                                     username=match.group("user"), source=f"{source} auth success", details=details)
        return None

    @staticmethod
    def _timestamp(line: str) -> datetime:
        match = _SYSLOG_TIME.match(line)
        if not match:
            return datetime.now(timezone.utc)
        now = datetime.now().astimezone()
        try:
            parsed = datetime.strptime(f"{now.year} {match.group('stamp')}", "%Y %b %d %H:%M:%S").replace(tzinfo=now.tzinfo)
            # December/January log rollover: future-looking month belongs to last year.
            if parsed > now.replace(microsecond=0) and (parsed - now).days > 1:
                parsed = parsed.replace(year=now.year - 1)
            return parsed.astimezone(timezone.utc)
        except ValueError:
            return datetime.now(timezone.utc)
