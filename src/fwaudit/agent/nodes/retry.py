"""retry_collection_node: re-attempts collection for only the targets that failed
last time, bounded by max_iterations. The conditional edge `should_retry_collection`
decides whether to loop back here (from triage_node) or proceed to cross-vendor
analysis."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any, Literal

from mcp.server.mcpserver import MCPServer

from fwaudit.agent.state import AuditState


def _still_failing_targets(state: AuditState) -> list[str]:
    """Targets planned for audit that don't (yet) have a snapshot — i.e. every
    collection attempt so far has failed for them. Checked against `snapshots`
    rather than scanning `collection_results` (which only ever grows) so a target
    that succeeds on retry is correctly recognised as no longer failing."""
    plan_targets = [t["name"] for t in state.get("plan", [])]
    succeeded = set(state.get("snapshots", {}))
    return [name for name in plan_targets if name not in succeeded]


def should_retry_collection(state: AuditState) -> Literal["retry", "continue"]:
    if _still_failing_targets(state) and state.get("iteration", 0) < state.get(
        "max_iterations", 2
    ):
        return "retry"
    return "continue"


def make_retry_collection_node(
    audit_server: MCPServer,
) -> Callable[[AuditState], Awaitable[dict[str, Any]]]:
    async def retry_collection_node(state: AuditState) -> dict[str, Any]:
        failed_targets = _still_failing_targets(state)
        new_snapshots: dict[str, str] = {}
        new_results: list[dict[str, Any]] = []
        errors: list[str] = []
        for target_name in failed_targets:
            result = await audit_server.call_tool(
                "collect_and_normalize", {"target": target_name}
            )
            payload = json.loads(result.content[0].text) if result.content else {}  # type: ignore[union-attr]
            if payload.get("error"):
                message = payload.get("message", "unknown error")
                errors.append(f"retry failed for {target_name!r}: {message}")
                new_results.append({"target": target_name, "error": message})
            else:
                new_snapshots[target_name] = payload["snapshot_id"]
                new_results.append(
                    {
                        "target": target_name,
                        "snapshot_id": payload["snapshot_id"],
                        "summary": payload,
                    }
                )
        return {
            "snapshots": new_snapshots,
            "collection_results": new_results,
            "errors": errors,
            "iteration": state.get("iteration", 0) + 1,
        }

    return retry_collection_node
