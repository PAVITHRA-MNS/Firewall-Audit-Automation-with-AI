"""Shared helpers for the MCP servers: a structured error boundary so a tool
exception (whatever the cause) always returns a safe, serializable error object —
never a raised exception, a stack trace, or a secret — and a snapshot store so large
normalised datasets never have to pass through the LLM's context.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from typing import Any, TypeVar

from fwaudit.clients.base import FirewallApiError, ReadOnlyViolation
from fwaudit.config import TargetConfig
from fwaudit.models import Firewall

T = TypeVar("T")


def tool_error(exc: Exception) -> dict[str, Any]:
    """Convert any exception raised inside a tool into a safe, structured payload."""
    if isinstance(exc, ReadOnlyViolation):
        return {"error": True, "error_type": "ReadOnlyViolation", "message": str(exc)}
    if isinstance(exc, FirewallApiError):
        return {
            "error": True,
            "error_type": "FirewallApiError",
            "status_code": exc.status_code,
            "message": f"the firewall API returned an error (status {exc.status_code})",
        }
    if isinstance(exc, KeyError | ValueError | LookupError):
        return {"error": True, "error_type": type(exc).__name__, "message": str(exc)}
    return {
        "error": True,
        "error_type": "InternalError",
        "message": "an unexpected error occurred while executing this tool",
    }


async def guarded(fn: Callable[[], Awaitable[T]]) -> T | dict[str, Any]:
    """Run `fn`, converting any exception into a `tool_error()` payload."""
    try:
        return await fn()
    except Exception as exc:  # noqa: BLE001 - this is the error boundary itself
        return tool_error(exc)


def resolve_target(target_name: str, targets: dict[str, TargetConfig]) -> TargetConfig:
    target = targets.get(target_name)
    if target is None:
        raise KeyError(f"unknown target {target_name!r}; available: {sorted(targets)}")
    return target


class SnapshotStore:
    """Server-side cache of normalised Firewall snapshots, keyed by an opaque id
    never derived from (and containing no) secret material. Tools return this id
    plus a compact summary; the full snapshot is only ever fetched by reference."""

    def __init__(self) -> None:
        self._snapshots: dict[str, Firewall] = {}

    def put(self, firewall: Firewall) -> str:
        snapshot_id = uuid.uuid4().hex
        self._snapshots[snapshot_id] = firewall
        return snapshot_id

    def get(self, snapshot_id: str) -> Firewall:
        try:
            return self._snapshots[snapshot_id]
        except KeyError:
            raise KeyError(
                f"unknown snapshot_id {snapshot_id!r}; it may have expired or never existed"
            ) from None

    def summary(self, snapshot_id: str) -> dict[str, Any]:
        firewall = self.get(snapshot_id)
        return {
            "snapshot_id": snapshot_id,
            "firewall_id": firewall.id,
            "vendor": firewall.vendor.value,
            "hostname": firewall.hostname,
            "collected_at": firewall.collected_at.isoformat(),
            "rule_count": len(firewall.rules),
            "address_count": len(firewall.addresses),
            "service_count": len(firewall.services),
        }
