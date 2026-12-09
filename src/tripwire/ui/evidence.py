"""Pure helpers for the Evidence page and Overview chart (no Tk imports)."""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from typing import Any, Callable, Iterable

RISKY_EVENT_TYPES = frozenset({
    "LOGIN_FAILED",
    "EVENT_BURST_SUMMARY",
    "REMOTE_LOCK_EXECUTED",
    "REMOTE_LOCK_DENIED",
    "REMOTE_LOCK_FAILED",
})


def local_date(timestamp: Any) -> date | None:
    """The local calendar date of an ISO 8601 timestamp, or None if unreadable."""
    text = str(timestamp or "").strip()
    if not text:
        return None
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone().date()


def parse_day(text: str) -> date | None:
    """Parse YYYY-MM-DD; empty text gives None, bad text raises ValueError."""
    value = (text or "").strip()
    if not value:
        return None
    return datetime.strptime(value, "%Y-%m-%d").date()


def is_risky(record: dict[str, Any]) -> bool:
    """True for records the user should look at: risk flags or failed logins."""
    return bool(record.get("risk_flags")) or str(record.get("event_type", "")).upper() in RISKY_EVENT_TYPES


def record_search_text(record: dict[str, Any], label: Callable[[str], str] | None = None) -> str:
    """Lower-case text a search box query is matched against."""
    event_type = str(record.get("event_type") or "")
    parts: list[str] = [event_type, str(record.get("username") or ""), str(record.get("source") or ""),
                        str(record.get("camera_status") or "")]
    if label:
        parts.append(label(event_type))
    flags = record.get("risk_flags") or []
    if isinstance(flags, (list, tuple)):
        parts.extend(str(flag) for flag in flags)
        parts.extend(str(flag).replace("_", " ") for flag in flags)
    details = record.get("details")
    if isinstance(details, dict):
        for key, value in details.items():
            parts.append(f"{key} {value}")
    elif details:
        parts.append(str(details))
    return " ".join(parts).casefold()


def record_matches(record: dict[str, Any], query: str, label: Callable[[str], str] | None = None) -> bool:
    """Every word of ``query`` must appear somewhere in the record (case ignored)."""
    words = (query or "").casefold().split()
    if not words:
        return True
    haystack = record_search_text(record, label)
    return all(word in haystack for word in words)


def in_date_range(record: dict[str, Any], start: date | None, end: date | None) -> bool:
    """True when the record's local date is within [start, end]; open ends allowed."""
    if start is None and end is None:
        return True
    day = local_date(record.get("timestamp"))
    if day is None:
        return False
    if start is not None and day < start:
        return False
    return not (end is not None and day > end)


def daily_counts(records: Iterable[dict[str, Any]], days: int = 14,
                 today: date | None = None) -> list[tuple[date, int, int]]:
    """(day, risky, other) for each of the last ``days`` days, oldest first."""
    end = today or datetime.now().astimezone().date()
    start = end - timedelta(days=days - 1)
    buckets: dict[date, list[int]] = {start + timedelta(days=offset): [0, 0] for offset in range(days)}
    for record in records:
        day = local_date(record.get("timestamp"))
        if day is None or day not in buckets:
            continue
        buckets[day][0 if is_risky(record) else 1] += 1
    return [(day, counts[0], counts[1]) for day, counts in sorted(buckets.items())]
