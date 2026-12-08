"""Shared event model used by detector plugins and evidence storage."""

from __future__ import annotations

import platform
import socket
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass(slots=True)
class TripWireEvent:
    """A normalized local security event with detector-specific details."""

    event_type: str
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    username: str | None = None
    source: str = "unknown"
    details: dict[str, Any] = field(default_factory=dict)
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    hostname: str = field(default_factory=socket.gethostname)
    os_info: str = field(default_factory=platform.platform)
    risk_flags: list[str] = field(default_factory=list)
    camera_status: str = "not_requested"
    file_path: str | None = None

    def __post_init__(self) -> None:
        if self.timestamp.tzinfo is None:
            self.timestamp = self.timestamp.replace(tzinfo=timezone.utc)
        else:
            self.timestamp = self.timestamp.astimezone(timezone.utc)
        self.event_type = str(self.event_type).upper()
        self.risk_flags = list(dict.fromkeys(self.risk_flags))

    @property
    def network_info(self) -> str | None:
        """Expose source/network data in a stable top-level audit field."""
        value = self.details.get("source_ip") or self.details.get("network_info")
        return str(value) if value is not None else None

    def to_record(self) -> dict[str, Any]:
        """Return the common JSON/CSV audit fields plus detector details."""
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp.isoformat().replace("+00:00", "Z"),
            "event_type": self.event_type,
            "hostname": self.hostname,
            "username": self.username,
            "os_info": self.os_info,
            "ip_network_info": self.network_info,
            "camera_status": self.camera_status,
            "file_path": self.file_path,
            "source": self.source,
            "risk_flags": list(self.risk_flags),
            "details": self.details,
        }

    @classmethod
    def from_record(cls, record: dict[str, Any]) -> "TripWireEvent":
        """Rehydrate an event record for evidence browsing and pending flush."""
        raw_timestamp = str(record.get("timestamp", ""))
        if raw_timestamp.endswith("Z"):
            raw_timestamp = raw_timestamp[:-1] + "+00:00"
        try:
            timestamp = datetime.fromisoformat(raw_timestamp)
        except ValueError:
            timestamp = datetime.now(timezone.utc)
        details = record.get("details", {})
        if not isinstance(details, dict):
            details = {"raw_details": details}
        return cls(
            event_type=str(record.get("event_type", "UNKNOWN")),
            timestamp=timestamp,
            username=record.get("username"),
            source=str(record.get("source", "unknown")),
            details=details,
            event_id=str(record.get("event_id") or uuid.uuid4()),
            hostname=str(record.get("hostname") or socket.gethostname()),
            os_info=str(record.get("os_info") or platform.platform()),
            risk_flags=list(record.get("risk_flags") or []),
            camera_status=str(record.get("camera_status", "not_requested")),
            file_path=record.get("file_path"),
        )
