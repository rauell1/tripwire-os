"""Windows Security event-log adapter (4625/4624/4800/4801)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from ..core.process import hidden_subprocess_kwargs
from ..models import TripWireEvent
from .base import BaseMonitor, utc_now


_QUERY = r'''
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$start = ([datetime]::Parse($env:TW_START_TIME)).ToLocalTime()
try {
  $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = @(4625,4624,4800,4801); StartTime = $start } -MaxEvents 1000 -ErrorAction Stop)
} catch {
  if ($_.FullyQualifiedErrorId -like '*NoMatchingEventsFound*') { $events = @() }
  else { [Console]::Error.WriteLine($_.Exception.Message); exit 3 }
}
$rows = @()
foreach ($event in $events) {
  $rows += [pscustomobject]@{ EventId = $event.Id; RecordId = $event.RecordId; TimeCreated = $event.TimeCreated.ToUniversalTime().ToString('o'); Xml = $event.ToXml() }
}
ConvertTo-Json -InputObject @($rows) -Depth 4 -Compress
'''


class WindowsSecurityMonitor(BaseMonitor):
    """Poll interactive authentication and workstation lock/unlock events.

    A time-and-record cursor is kept in the user's TripWire state directory so
    restarting the agent does not replay the same batch from the Security log.
    """

    name = "windows-security"

    def __init__(self, state_dir: str | Path, lookback_seconds: int = 60) -> None:
        self.cursor_path = Path(state_dir) / "windows-security-cursor.json"
        self.lookback_seconds = lookback_seconds
        self._cursor_time: datetime | None = None
        self._cursor_record_id = -1
        self._load_cursor()

    def _load_cursor(self) -> None:
        try:
            data = json.loads(self.cursor_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("cursor root is not an object")
            raw = str(data.get("time", ""))
            if raw:
                self._cursor_time = datetime.fromisoformat(raw.replace("Z", "+00:00")).astimezone(timezone.utc)
            self._cursor_record_id = int(data.get("record_id", -1))
        except (OSError, ValueError, TypeError, AttributeError, json.JSONDecodeError):
            self._cursor_time = None
            self._cursor_record_id = -1

    def _save_cursor(self) -> None:
        self.cursor_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "time": self._cursor_time.isoformat().replace("+00:00", "Z") if self._cursor_time else None,
            "record_id": self._cursor_record_id,
        }
        temp = self.cursor_path.with_suffix(".tmp")
        temp.write_text(json.dumps(payload), encoding="utf-8")
        if os.name != "nt":
            try:
                os.chmod(temp, 0o600)
            except OSError:
                pass
        os.replace(temp, self.cursor_path)

    @staticmethod
    def _powershell_executable() -> str:
        for candidate in ("powershell.exe", "pwsh.exe", "powershell", "pwsh"):
            found = shutil.which(candidate)
            if found:
                return found
        raise RuntimeError("PowerShell was not found; Windows Security monitoring is unavailable.")

    def poll(self) -> list[TripWireEvent]:
        now = utc_now()
        if self._cursor_time:
            start = max(self._cursor_time - timedelta(seconds=2), now - timedelta(days=1))
        else:
            start = now - timedelta(seconds=self.lookback_seconds)
        env = os.environ.copy()
        env["TW_START_TIME"] = start.isoformat()
        executable = self._powershell_executable()
        result = subprocess.run(
            [executable, "-NoLogo", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", _QUERY],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20, env=env, check=False,
            **hidden_subprocess_kwargs(),
        )
        if result.returncode != 0:
            message = (result.stderr or result.stdout or "PowerShell query failed").strip()
            raise RuntimeError(f"Cannot read Windows Security events (check Event Log Readers/admin rights): {message}")
        try:
            rows = json.loads(result.stdout.strip() or "[]")
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Could not parse Windows event query output: {exc}") from exc
        if isinstance(rows, dict):
            rows = [rows]
        if not isinstance(rows, list):
            raise RuntimeError("Windows event query returned an unexpected payload.")

        parsed: list[tuple[datetime, int, int, dict[str, str]]] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            try:
                record_id = int(row.get("RecordId", -1))
                event_id = int(row.get("EventId", -1))
                timestamp = datetime.fromisoformat(str(row.get("TimeCreated", "")).replace("Z", "+00:00"))
                timestamp = timestamp.astimezone(timezone.utc)
                data = self._event_data(str(row.get("Xml", "")))
            except (TypeError, ValueError, ET.ParseError):
                continue
            if self._cursor_time and (timestamp < self._cursor_time or (timestamp == self._cursor_time and record_id <= self._cursor_record_id)):
                continue
            parsed.append((timestamp, record_id, event_id, data))
        parsed.sort(key=lambda item: (item[0], item[1]))
        events: list[TripWireEvent] = []
        for timestamp, record_id, event_id, data in parsed:
            event = self._normalize(timestamp, record_id, event_id, data)
            if event:
                events.append(event)
            self._cursor_time = timestamp
            self._cursor_record_id = record_id
        if parsed:
            self._save_cursor()
        return events

    @staticmethod
    def _event_data(xml_text: str) -> dict[str, str]:
        if not xml_text:
            return {}
        root = ET.fromstring(xml_text)
        values: dict[str, str] = {}
        for node in root.iter():
            if node.tag.rsplit("}", 1)[-1] == "Data":
                name = node.attrib.get("Name")
                if name:
                    values[name] = node.text or ""
        return values

    @staticmethod
    def _normalize(timestamp: datetime, record_id: int, event_id: int, data: dict[str, str]) -> TripWireEvent | None:
        username = (data.get("TargetUserName") or data.get("SubjectUserName") or "").strip()
        domain = (data.get("TargetDomainName") or "").strip()
        logon_type = (data.get("LogonType") or "").strip()
        source_ip = (data.get("IpAddress") or "").strip()
        if source_ip in ("-", "::1", "127.0.0.1"):
            source_ip = "" if source_ip == "-" else source_ip
        details: dict[str, Any] = {"windows_event_id": event_id, "record_id": record_id}
        if domain and domain != "-":
            details["domain"] = domain
        if logon_type:
            details["logon_type"] = logon_type
        if source_ip:
            details["source_ip"] = source_ip
        for key in ("WorkstationName", "ProcessName", "FailureReason", "SubStatus", "Status", "AuthenticationPackageName"):
            if data.get(key) and data[key] != "-":
                details[key[0].lower() + key[1:]] = data[key]

        if event_id == 4625:
            return TripWireEvent("LOGIN_FAILED", timestamp=timestamp, username=username or None, source="Windows Security 4625", details=details)
        if event_id == 4624:
            if logon_type and logon_type not in {"2", "7", "10", "11", "12"}:
                return None  # Avoid service, batch, and network logons as user-presence signals.
            if not username or username.casefold() in {"system", "local service", "network service", "anonymous logon"} or username.endswith("$"):
                return None
            kind = "SESSION_UNLOCKED" if logon_type == "7" else "LOGIN_SUCCEEDED"
            return TripWireEvent(kind, timestamp=timestamp, username=username, source="Windows Security 4624", details=details)
        if event_id in (4800, 4801):
            kind = "SESSION_LOCKED" if event_id == 4800 else "SESSION_UNLOCKED"
            if username.endswith("$"):
                return None
            return TripWireEvent(kind, timestamp=timestamp, username=username or None, source=f"Windows Security {event_id}", details=details)
        return None
