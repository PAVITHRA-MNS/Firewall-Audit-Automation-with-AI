"""Discovery node: resolves target names (from intake) into vendor-tagged plan
entries, validating against known mock fixtures and configured targets. Unknown
targets are recorded as errors but never abort the whole run — the remaining
valid targets still proceed (partial-failure isolation)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fwaudit.agent.state import AuditState, TargetPlan
from fwaudit.config import TargetConfig, get_settings


def _fixture_vendor(name: str) -> str | None:
    if name.startswith("fortigate"):
        return "fortigate"
    if name.startswith("checkpoint"):
        return "checkpoint"
    return None


def _default_configured_targets() -> dict[str, str]:
    try:
        return {t.name: t.vendor.value for t in get_settings().load_targets()}
    except FileNotFoundError:
        return {}


def make_discovery_node(
    configured_targets: list[TargetConfig] | None = None,
) -> Callable[[AuditState], dict[str, Any]]:
    """`configured_targets` lets tests/callers inject the exact same target set the
    audit_server was built with, instead of always re-reading targets.yaml from
    disk — matching the dependency-injection convention used for the MCP servers."""
    resolved = (
        {t.name: t.vendor.value for t in configured_targets}
        if configured_targets is not None
        else _default_configured_targets()
    )

    def discovery_node(state: AuditState) -> dict[str, Any]:
        from mock_servers.fixtures import list_fixtures

        fixtures = set(list_fixtures())
        plan: list[TargetPlan] = []
        unknown: list[str] = []
        for name in state.get("target_names", []):
            if name in fixtures:
                plan.append(
                    TargetPlan(
                        name=name, vendor=_fixture_vendor(name) or "fortigate", is_fixture=True
                    )
                )
            elif name in resolved:
                plan.append(TargetPlan(name=name, vendor=resolved[name], is_fixture=False))
            else:
                unknown.append(name)

        result: dict[str, Any] = {"plan": plan}
        if unknown:
            result["unknown_targets"] = unknown
            result["errors"] = [f"unknown target {name!r}; skipping" for name in unknown]
        return result

    return discovery_node
