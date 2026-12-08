"""Detector interface and normalization helpers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Iterable

from ..models import TripWireEvent


class BaseMonitor(ABC):
    """A poll-based detector plugin that never owns evidence persistence."""

    name = "monitor"

    @abstractmethod
    def poll(self) -> list[TripWireEvent]:
        """Return newly observed events since the previous call."""

    def close(self) -> None:
        """Release any monitor resources. Optional for lightweight detectors."""
        return None


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)
