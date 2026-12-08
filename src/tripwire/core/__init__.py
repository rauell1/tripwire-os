"""Agent core, event processing, and GitHub release updates.

Exports are resolved lazily so that low-level helpers such as
``tripwire.core.process`` can be imported by storage and monitor modules
without importing the engine (which itself imports storage) first.
"""

from __future__ import annotations

from typing import Any

__all__ = ["TripWireEngine", "UpdateCheckResult", "UpdateError", "check_for_updates"]


def __getattr__(name: str) -> Any:
    if name == "TripWireEngine":
        from .engine import TripWireEngine

        return TripWireEngine
    if name in {"UpdateCheckResult", "UpdateError", "check_for_updates"}:
        from . import updater

        return getattr(updater, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
