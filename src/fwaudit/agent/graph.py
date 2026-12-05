"""Assembles the audit StateGraph.

    START -> intake -> discovery -> [route_to_collectors]
             (Send fan-out, one branch per target, parallel)
               -> fortigate_collector / checkpoint_collector
             -> normalize_and_check -> triage -> [should_retry_collection]
               -> retry_collection -> normalize_and_check (loop)
               -> cross_vendor_analysis -> compliance -> report -> END

A collection failure for one target never aborts the others: `route_to_collectors`
fans out independently per target, and `discovery_node`/`collector_node` both
record failures as `errors` rather than raising. Pass `review=True` in the initial
state to pause for human approval before `report_node` runs (resume via the same
`thread_id` once a checkpointer is configured)."""

from __future__ import annotations

import contextlib
from typing import Any

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.runnables import RunnableConfig
from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph
from mcp.server.mcpserver import MCPServer

from fwaudit.agent.llm import build_chat_model
from fwaudit.agent.nodes.collect import make_collector_node, route_to_collectors
from fwaudit.agent.nodes.compliance import make_compliance_node
from fwaudit.agent.nodes.cross_vendor import cross_vendor_analysis_node
from fwaudit.agent.nodes.discovery import make_discovery_node
from fwaudit.agent.nodes.intake import make_intake_node
from fwaudit.agent.nodes.normalize_and_check import make_normalize_and_check_node
from fwaudit.agent.nodes.report import report_node
from fwaudit.agent.nodes.retry import make_retry_collection_node, should_retry_collection
from fwaudit.agent.nodes.triage import make_triage_node
from fwaudit.agent.state import AuditState
from fwaudit.config import TargetConfig
from fwaudit.mcp_servers.audit_server import create_audit_mcp_server


def _add_node(graph: StateGraph[Any, Any, Any, Any], name: str, func: Any) -> None:
    """Thin wrapper around StateGraph.add_node(). mypy's overload resolution in
    this installed langgraph version doesn't match our TypedDict-based AuditState
    against its Node protocol, even though every node here is a plain, correctly
    typed `AuditState -> dict[str, Any]` partial-update function (verified correct
    at runtime by the agent test suite) — and the mismatch cascades into different
    error codes depending on call order. Isolating the ignore here keeps it in one
    place instead of scattered per call site."""
    graph.add_node(name, func)


def _default_available_targets() -> list[str]:
    from mock_servers.fixtures import list_fixtures

    from fwaudit.config import get_settings

    names = list(list_fixtures())
    with contextlib.suppress(FileNotFoundError):
        names.extend(t.name for t in get_settings().load_targets())
    return names


def build_audit_graph(
    *,
    llm: BaseChatModel | None = None,
    audit_server: MCPServer | None = None,
    targets: list[TargetConfig] | None = None,
    available_targets: list[str] | None = None,
    checkpointer: Any = None,
    review: bool = False,
) -> CompiledStateGraph[AuditState, None, AuditState, AuditState]:
    """Build and compile the audit graph.

    `llm`/`audit_server` are injectable so tests can pass a fake chat model and a
    server wired to mock transports; production callers can leave both as None.
    `targets` (configured, non-fixture firewalls) feeds both the default
    audit_server and discovery_node's validation, so injecting it once keeps both
    in sync for tests — `audit_server`, if also given explicitly, is used as-is.
    """
    llm = llm or build_chat_model()
    audit_server = audit_server or create_audit_mcp_server(targets=targets)
    available = available_targets if available_targets is not None else _default_available_targets()

    graph = StateGraph(AuditState)

    _add_node(graph, "intake", make_intake_node(llm, available))
    _add_node(graph, "discovery", make_discovery_node(targets))

    collector_node = make_collector_node(audit_server)
    _add_node(graph, "fortigate_collector", collector_node)
    _add_node(graph, "checkpoint_collector", collector_node)

    _add_node(graph, "normalize_and_check", make_normalize_and_check_node(audit_server))
    _add_node(graph, "triage", make_triage_node(llm, audit_server))
    _add_node(graph, "retry_collection", make_retry_collection_node(audit_server))
    _add_node(graph, "cross_vendor_analysis", cross_vendor_analysis_node)
    _add_node(graph, "compliance", make_compliance_node(audit_server))
    _add_node(graph, "report_node", report_node)

    graph.add_edge(START, "intake")
    graph.add_edge("intake", "discovery")
    graph.add_conditional_edges(
        "discovery",
        route_to_collectors,
        ["fortigate_collector", "checkpoint_collector", "report_node"],
    )
    graph.add_edge("fortigate_collector", "normalize_and_check")
    graph.add_edge("checkpoint_collector", "normalize_and_check")
    graph.add_edge("normalize_and_check", "triage")
    graph.add_conditional_edges(
        "triage",
        should_retry_collection,
        {"retry": "retry_collection", "continue": "cross_vendor_analysis"},
    )
    graph.add_edge("retry_collection", "normalize_and_check")
    graph.add_edge("cross_vendor_analysis", "compliance")
    graph.add_edge("compliance", "report_node")
    graph.add_edge("report_node", END)

    interrupt_before: list[str] | None = ["report_node"] if review else None
    return graph.compile(checkpointer=checkpointer, interrupt_before=interrupt_before)


async def run_audit(
    audit_request: str,
    *,
    frameworks: list[str] | None = None,
    max_iterations: int = 2,
    max_tool_calls: int = 20,
    timeout_seconds: float = 300.0,
    graph: CompiledStateGraph[AuditState, None, AuditState, AuditState] | None = None,
    config: RunnableConfig | None = None,
    **graph_kwargs: Any,
) -> AuditState:
    """Run a full audit end to end. `timeout_seconds` bounds the whole run; a
    timeout surfaces as asyncio.TimeoutError rather than hanging forever."""
    import asyncio

    compiled = graph or build_audit_graph(**graph_kwargs)
    initial_state: AuditState = {
        "audit_request": audit_request,
        "frameworks": frameworks or [],
        "iteration": 0,
        "max_iterations": max_iterations,
        "tool_calls_made": 0,
        "max_tool_calls": max_tool_calls,
    }
    # mypy sees ainvoke()'s result as less precise than AuditState here, even
    # though it is one (same StateGraph/TypedDict typing friction as _add_node).
    return await asyncio.wait_for(
        compiled.ainvoke(initial_state, config=config),  # type: ignore[arg-type]
        timeout=timeout_seconds,
    )
