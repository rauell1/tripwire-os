"""In-process per-key cooldowns used to keep event-triggered work bounded."""

from __future__ import annotations

import time
from collections.abc import Callable


class CooldownGate:
    """Allow the first operation and reject repeats inside a configured interval."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._last: dict[str, float] = {}

    def allow(self, key: str, cooldown_seconds: int) -> bool:
        now = self._clock()
        previous = self._last.get(key)
        if previous is not None and now - previous < max(0, cooldown_seconds):
            return False
        self._last[key] = now
        return True
