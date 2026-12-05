"""Collector nodes and the Send-based fan-out that dispatches to them.

`fortigate_collector` and `checkpoint_collector` are registered as two distinct
graph nodes (matching the architecture), but share this one implementation: vendor
dispatch already happened in `route_to_collectors` below, so by the time either
runs there is nothing vendor-specific left to do except call
`collect_and_normalize` for its one target and report success/failure — a
collection failure here is recorded as an error for that target only and never
aborts the other branches running in parallel.
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any

from langgraph.types import Send
from mcp.server.mcpserver import MCPServer

from fwaudit.agent.state import AuditState


def make_collector_node(
    audit_server: MCPServer,
) -> Callable[[AuditState], Awaitable[dict[str, Any]]]:
    async def collector_node(state: AuditState) -> dict[str, Any]:
        target_entry = state.get("collector_target")
        if not target_entry:
            return {}
        target_name = target_entry["name"]
        result = await audit_server.call_tool("collect_and_normalize", {"target": target_name})
        payload = json.loads(result.content[0].text) if result.content else {}  # type: ignore[union-attr]

        if payload.get("error"):
            message = payload.get("message", "unknown error")
            return {
                "errors": [f"collection failed for {target_name!r}: {message}"],
                "collection_results": [{"target": target_name, "error": message}],
            }
        snapshot_id = payload["snapshot_id"]
        return {
            "snapshots": {target_name: snapshot_id},
            "collection_results": [
                {"target": target_name, "snapshot_id": snapshot_id, "summary": payload}
            ],
        }

    return collector_node


_COLLECTOR_NODE_FOR_VENDOR = {
    "fortigate": "fortigate_collector",
    "checkpoint": "checkpoint_collector",
}


def route_to_collectors(state: AuditState) -> list[Send] | str:
    """Conditional edge from discovery_node: fan out one Send per planned target to
    the collector node matching its vendor, or go straight to the report if
    discovery found nothing valid to audit."""
    plan = state.get("plan", [])
    if not plan:
        return "report_node"
    return [
        Send(_COLLECTOR_NODE_FOR_VENDOR.get(target["vendor"], "fortigate_collector"), {
            "collector_target": target
        })
        for target in plan
    ]
