"""compliance_node: maps every snapshot's findings to each requested compliance
framework via the audit_server, merging per-control results across targets (a
control fails overall if it fails for any target)."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any

from mcp.server.mcpserver import MCPServer

from fwaudit.agent.state import AuditState


def make_compliance_node(
    audit_server: MCPServer,
) -> Callable[[AuditState], Awaitable[dict[str, Any]]]:
    async def compliance_node(state: AuditState) -> dict[str, Any]:
        frameworks = state.get("frameworks") or ["CIS Firewall"]
        results: dict[str, list[dict[str, Any]]] = {}

        for framework in frameworks:
            merged: dict[str, dict[str, Any]] = {}
            for snapshot_id in state.get("snapshots", {}).values():
                call = await audit_server.call_tool(
                    "map_to_compliance", {"snapshot_id": snapshot_id, "framework": framework}
                )
                payload = json.loads(call.content[0].text) if call.content else {}  # type: ignore[union-attr]
                if payload.get("error"):
                    continue
                for control in payload["controls"]:
                    key = control["control_id"]
                    if key not in merged:
                        merged[key] = control
                        continue
                    if control["status"] == "fail":
                        merged[key]["status"] = "fail"
                    merged[key]["related_finding_ids"] = sorted(
                        set(merged[key]["related_finding_ids"] + control["related_finding_ids"])
                    )
            results[framework] = list(merged.values())

        return {"compliance_results": results}

    return compliance_node
