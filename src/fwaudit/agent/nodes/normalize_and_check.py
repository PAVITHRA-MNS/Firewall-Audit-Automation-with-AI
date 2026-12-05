"""normalize_and_check_node: runs every deterministic check against each collected
snapshot via the audit_server's run_all_checks tool. Collection already normalised
the data (collect_and_normalize); this node is purely about producing findings."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any

from mcp.server.mcpserver import MCPServer

from fwaudit.agent.state import AuditState


def make_normalize_and_check_node(
    audit_server: MCPServer,
) -> Callable[[AuditState], Awaitable[dict[str, Any]]]:
    async def normalize_and_check_node(state: AuditState) -> dict[str, Any]:
        findings: list[dict[str, Any]] = []
        errors: list[str] = []
        for target_name, snapshot_id in state.get("snapshots", {}).items():
            result = await audit_server.call_tool(
                "run_all_checks", {"snapshot_id": snapshot_id}
            )
            payload = json.loads(result.content[0].text) if result.content else {}  # type: ignore[union-attr]
            if payload.get("error"):
                errors.append(
                    f"checks failed for {target_name!r}: {payload.get('message')}"
                )
                continue
            findings.extend(payload["findings"])
        return {"findings": findings, "errors": errors}

    return normalize_and_check_node
