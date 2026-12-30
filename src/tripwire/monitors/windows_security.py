"""Windows Security event-log adapter (4625/4624/4800/4801)."""

from __future__ import annotations

import json
import os
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from ..logon import APP_PASSWORD_CHECK, is_app_password_check
from ..models import TripWireEvent
from .base import BaseMonitor, utc_now
from .powershell import PowerShellSession, shared_session


# Interactive logon types only (2 console, 7 unlock, 10 remote, 11 cached, 12
# cached remote). Filtering in the query keeps frequent service/network 4624
# records from filling the batch and pushing real failures out of it.
_INTERACTIVE_TYPES = ("2", "7", "10", "11", "12")
_LOGON_TYPE_XPATH = " or ".join(f"Data[@Name='LogonType']='{item}'" for item in _INTERACTIVE_TYPES)
MAX_EVENTS_PER_POLL = 500

# Runs inside the persistent PowerShell session; $arg is the UTC start time.
# -Oldest plus the cursor means a backlog larger than one batch is drained
# over the following polls instead of silently skipping the older records.
SECURITY_QUERY = r'''
$start = [datetime]::Parse($arg, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)
$stamp = $start.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture)
$xpath = "*[System[(EventID=4624 or EventID=4625 or EventID=4800 or EventID=4801) and TimeCreated[@SystemTime>='$stamp']] and (System[EventID=4625 or EventID=4800 or EventID=4801] or EventData[__LOGON_TYPES__])]"
$events = @()
try {
  $events = @(Get-WinEvent -LogName Security -FilterXPath $xpath -Oldest -MaxEvents __MAX__ -ErrorAction Stop)
} catch {
  if ($_.FullyQualifiedErrorId -like '*NoMatchingEventsFound*') { $events = @() }
  elseif ($_.FullyQualifiedErrorId -like '*UnauthorizedAccess*' -or $_.Exception -is [UnauthorizedAccessException]) { throw }
  else {
    try {
      $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = @(4625,4624,4800,4801); StartTime = $start.ToLocalTime() } -Oldest -MaxEvents __MAX__ -ErrorAction Stop)
    } catch {
      if ($_.FullyQualifiedErrorId -like '*NoMatchingEventsFound*') { $events = @() } else { throw }
    }
  }
}
$rows = @()
foreach ($event in $events) {
  $rows += [pscustomobject]@{ EventId = $event.Id; RecordId = $event.RecordId; TimeCreated = $event.TimeCreated.ToUniversalTime().ToString('o'); Xml = $event.ToXml() }
}
ConvertTo-Json -InputObject @($rows) -Depth 4 -Compress
'''.replace("__LOGON_TYPES__", _LOGON_TYPE_XPATH).replace("__MAX__", str(MAX_EVENTS_PER_POLL))

# How far back a restarted agent catches up. Batches are drained oldest-first.
MAX_CATCH_UP = timedelta(days=7)
# 4624 (logon type 7) and 4801 both describe one unlock; keep the first.
UNLOCK_DEDUPE_WINDOW = timedelta(seconds=15)
# A browser can check a password many times an hour; one record per program is enough.
APP_CHECK_WINDOW = timedelta(hours=1)
# Accounts Windows makes for its own desktop and font processes, not people.
_INTERNAL_ACCOUNT = re.compile(r"(DWM|UMFD)-\d+", re.IGNORECASE)


class WindowsSecurityMonitor(BaseMonitor):
    """Poll interactive authentication and workstation lock/unlock events.

    A time-and-record cursor is kept in the user's TripWire state directory so
    restarting the agent does not replay the same batch from the Security log.
    """

    name = "windows-security"

    def __init__(self, state_dir: str | Path, lookback_seconds: int = 60, session: PowerShellSession | None = None) -> None:
        self.cursor_path = Path(state_dir) / "windows-security-cursor.json"
        self.lookback_seconds = lookback_seconds
        self._cursor_time: datetime | None = None
        self._cursor_record_id = -1
        self._recent_unlocks: dict[str, datetime] = {}
        self._app_checks: dict[str, tuple[datetime, int]] = {}  # program: (last logged, repeats since)
        self._session = session or shared_session()
        self._session.register("security", SECURITY_QUERY)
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

    def poll(self) -> list[TripWireEvent]:
        now = utc_now()
        if self._cursor_time:
            start = max(self._cursor_time - timedelta(seconds=2), now - MAX_CATCH_UP)
        else:
            start = now - timedelta(seconds=self.lookback_seconds)
        try:
            output = self._session.query("security", start.isoformat())
        except RuntimeError as exc:
            if "timed out" in str(exc):  # a busy computer, not a missing permission
                raise RuntimeError(f"Windows was too busy to read the Security log; trying again. {exc}") from exc
            raise RuntimeError(
                "Cannot read Windows Security events. Add this account to the 'Event Log Readers' group "
                f"(the 'Auto-start at sign-in' setup offers this) or run elevated: {exc}"
            ) from exc
        try:
            rows = json.loads(output.strip() or "[]")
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
            if event and not self._is_duplicate_unlock(event) and not self._is_repeated_app_check(event):
                events.append(event)
            self._cursor_time = timestamp
            self._cursor_record_id = record_id
        if parsed:
            self._save_cursor()
        return events

    def _is_duplicate_unlock(self, event: TripWireEvent) -> bool:
        """Windows logs one unlock as 4624 type 7 and, with extra auditing, 4801."""
        if event.event_type != "SESSION_UNLOCKED":
            return False
        key = (event.username or "").casefold()
        cutoff = event.timestamp - UNLOCK_DEDUPE_WINDOW
        self._recent_unlocks = {user: stamp for user, stamp in self._recent_unlocks.items() if stamp >= cutoff}
        previous = self._recent_unlocks.get(key)
        self._recent_unlocks[key] = event.timestamp
        return previous is not None and abs(event.timestamp - previous) <= UNLOCK_DEDUPE_WINDOW

    def _is_repeated_app_check(self, event: TripWireEvent) -> bool:
        """Keep one record per program and hour, with a count of the ones left out."""
        if event.event_type != APP_PASSWORD_CHECK:
            return False
        key = str(event.details.get("processName") or "").casefold()
        logged, repeats = self._app_checks.get(key, (None, 0))
        if logged is not None and event.timestamp - logged < APP_CHECK_WINDOW:
            self._app_checks[key] = (logged, repeats + 1)
            return True
        if repeats:
            event.details["repeats_not_logged"] = repeats
        self._app_checks[key] = (event.timestamp, 0)
        return False

    def close(self) -> None:
        self._session.close()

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
        if username == "-":  # how Windows writes "unknown"
            username = ""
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
            if is_app_password_check(details):
                return TripWireEvent(APP_PASSWORD_CHECK, timestamp=timestamp, username=username or None,
                                     source="Windows Security 4625", details=details)
            return TripWireEvent("LOGIN_FAILED", timestamp=timestamp, username=username or None, source="Windows Security 4625", details=details)
        if event_id == 4624:
            if logon_type and logon_type not in {"2", "7", "10", "11", "12"}:
                return None  # Avoid service, batch, and network logons as user-presence signals.
            if not username or username.casefold() in {"system", "local service", "network service", "anonymous logon"} or username.endswith("$") or _INTERNAL_ACCOUNT.fullmatch(username):
                return None
            kind = "SESSION_UNLOCKED" if logon_type == "7" else "LOGIN_SUCCEEDED"
            return TripWireEvent(kind, timestamp=timestamp, username=username, source="Windows Security 4624", details=details)
        if event_id in (4800, 4801):
            kind = "SESSION_LOCKED" if event_id == 4800 else "SESSION_UNLOCKED"
            if username.endswith("$"):
                return None
            return TripWireEvent(kind, timestamp=timestamp, username=username or None, source=f"Windows Security {event_id}", details=details)
        return None
