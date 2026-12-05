"""Shared helpers for vendor normalizers: canonical ANY handling, group member
resolution, and schedule expiry evaluation. Keeping these vendor-independent is what
makes the downstream checks vendor-neutral.
"""

from __future__ import annotations

from datetime import datetime

from fwaudit.models import (
    AddressObject,
    AddressType,
    Schedule,
    ScheduleType,
    ServiceObject,
    ServiceProtocol,
)

ANY = "any"

_ANY_ALIASES = {"all", "any", "Any", "ALL", "ANY"}


def canon_name(name: str) -> str:
    """Map a vendor's "match everything" sentinel (FortiGate "all"/"ALL", Check
    Point "Any") to the single canonical name "any" used throughout the normalised
    schema. Any other name passes through unchanged."""
    return ANY if name in _ANY_ALIASES else name


def synthetic_any_address() -> AddressObject:
    return AddressObject(name=ANY, type=AddressType.ANY)


def synthetic_any_service() -> ServiceObject:
    return ServiceObject(name=ANY, protocol=ServiceProtocol.ANY)


def resolve_group_members(
    name: str, by_name: dict[str, AddressObject], *, _seen: frozenset[str] = frozenset()
) -> list[str]:
    """Flatten an address group to the list of concrete (non-group) address names it
    ultimately contains, protecting against reference cycles."""
    if name in _seen:
        return []
    obj = by_name.get(name)
    if obj is None or obj.type is not AddressType.GROUP:
        return [name]
    seen = _seen | {name}
    flattened: list[str] = []
    for member in obj.members:
        flattened.extend(resolve_group_members(member, by_name, _seen=seen))
    return flattened


def resolve_service_group_members(
    name: str, by_name: dict[str, ServiceObject], *, _seen: frozenset[str] = frozenset()
) -> list[str]:
    if name in _seen:
        return []
    obj = by_name.get(name)
    if obj is None or obj.protocol is not ServiceProtocol.GROUP:
        return [name]
    seen = _seen | {name}
    flattened: list[str] = []
    for member in obj.members:
        flattened.extend(resolve_service_group_members(member, by_name, _seen=seen))
    return flattened


def schedule_is_expired(schedule: Schedule, *, now: datetime) -> bool:
    """A 'once' schedule is expired if its end is in the past. Recurring schedules
    are never considered expired by this check (EXPIRED-SCHEDULE targets one-time
    windows; see NEVER-EXPIRING-TEMP-SCHEDULE for long-lived "temporary" ones)."""
    if schedule.type is not ScheduleType.ONCE or not schedule.end:
        return False
    try:
        end = datetime.fromisoformat(schedule.end)
    except ValueError:
        return False
    if end.tzinfo is not None and now.tzinfo is None:
        now = now.replace(tzinfo=end.tzinfo)
    elif end.tzinfo is None and now.tzinfo is not None:
        now = now.replace(tzinfo=None)
    return end < now


def schedule_is_never_expiring_temp(schedule: Schedule, *, max_days: int = 365) -> bool:
    """A 'once' schedule spanning more than `max_days` looks like a "temporary"
    access window that was never actually bounded."""
    if schedule.type is not ScheduleType.ONCE or not schedule.start or not schedule.end:
        return False
    try:
        start = datetime.fromisoformat(schedule.start)
        end = datetime.fromisoformat(schedule.end)
    except ValueError:
        return False
    return (end - start).days > max_days
