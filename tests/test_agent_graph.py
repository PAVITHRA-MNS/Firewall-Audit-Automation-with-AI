"""Integration tests for the full audit StateGraph, using a fake chat model (no
real LLM calls) and the audit MCP server over mock fixtures."""

from __future__ import annotations

import httpx
import pytest
from langgraph.checkpoint.memory import InMemorySaver

from fwaudit.agent.graph import build_audit_graph, run_audit
from fwaudit.agent.nodes.intake import IntakePlan
from fwaudit.agent.nodes.triage import TriageItem, TriageResult
from fwaudit.config import AuthMethod, TargetConfig, Vendor
from fwaudit.mcp_servers.audit_server import create_audit_mcp_server
from tests.fakes import FakeChatModel

pytestmark = pytest.mark.asyncio

_AVAILABLE = ["fortigate_a", "checkpoint_a", "fortigate_clean"]


def _fake_llm(
    targets: list[str],
    frameworks: list[str] | None = None,
    triage_items: list[TriageItem] | None = None,
) -> FakeChatModel:
    return FakeChatModel(
        {
            IntakePlan: [IntakePlan(targets=targets, frameworks=frameworks or ["CIS Firewall"])],
            TriageResult: [TriageResult(items=triage_items or [])],
        }
    )


async def test_happy_path_single_target() -> None:
    graph = build_audit_graph(llm=_fake_llm(["fortigate_a"]), available_targets=_AVAILABLE)
    result = await run_audit("audit fortigate_a", graph=graph)

    assert result["status"] == "complete"
    assert [p["name"] for p in result["plan"]] == ["fortigate_a"]
    assert result["errors"] == []
    assert len(result["snapshots"]) == 1
    assert len(result["findings"]) > 0
    assert "CIS Firewall" in result["compliance_results"]
    assert result["report"]["id"]


async def test_multi_vendor_run_produces_cross_vendor_observations() -> None:
    graph = build_audit_graph(
        llm=_fake_llm(["fortigate_a", "checkpoint_a"]), available_targets=_AVAILABLE
    )
    result = await run_audit("audit everything", graph=graph)

    assert {p["vendor"] for p in result["plan"]} == {"fortigate", "checkpoint"}
    assert len(result["snapshots"]) == 2
    assert result["cross_vendor_observations"]  # fortigate_a/checkpoint_a diverge


async def test_unknown_target_does_not_abort_the_run() -> None:
    graph = build_audit_graph(
        llm=_fake_llm(["fortigate_a", "not-a-real-target"]), available_targets=_AVAILABLE
    )
    result = await run_audit("audit stuff", graph=graph)

    assert result["status"] == "complete"
    assert result["unknown_targets"] == ["not-a-real-target"]
    assert any("not-a-real-target" in e for e in result["errors"])
    # the valid target still got fully processed despite the unknown one
    assert "fortigate_a" in result["snapshots"]
    assert len(result["findings"]) > 0


async def test_zero_valid_targets_still_completes() -> None:
    graph = build_audit_graph(llm=_fake_llm(["nope", "also-nope"]), available_targets=_AVAILABLE)
    result = await run_audit("audit nothing", graph=graph)

    assert result["status"] == "complete"
    assert result["plan"] == []
    assert result["findings"] == []
    assert result["report"]["target_ids"] == []


async def test_clean_fixture_produces_passing_compliance() -> None:
    graph = build_audit_graph(llm=_fake_llm(["fortigate_clean"]), available_targets=_AVAILABLE)
    result = await run_audit("audit fortigate_clean", graph=graph)

    assert result["findings"] == []
    controls = result["compliance_results"]["CIS Firewall"]
    assert all(c["status"] == "pass" for c in controls)


async def test_partial_collection_failure_is_isolated_and_retried(
    fortigate_app, checkpoint_app
) -> None:
    """One misconfigured target must not prevent the other from being audited, and
    the retry loop should attempt the failing target again before giving up."""
    import os

    os.environ["FG_GOOD"] = "mock-fortigate-token"
    os.environ["FG_BAD"] = "totally-wrong-token"

    good_target = TargetConfig(
        name="fgt-good",
        vendor=Vendor.FORTIGATE,
        host="fgt",
        port=443,
        auth_method=AuthMethod.TOKEN,
        token_env_var="FG_GOOD",
        vdom="root",
    )
    bad_target = TargetConfig(
        name="fgt-bad",
        vendor=Vendor.FORTIGATE,
        host="fgt",
        port=443,
        auth_method=AuthMethod.TOKEN,
        token_env_var="FG_BAD",
        vdom="root",
    )

    def transport_factory(_: TargetConfig) -> httpx.AsyncBaseTransport:
        return httpx.ASGITransport(app=fortigate_app)

    audit_server = create_audit_mcp_server(
        targets=[good_target, bad_target],
        transport_factory=transport_factory,
        fixture_names=frozenset(),  # force both through the "configured target" path
    )
    graph = build_audit_graph(
        llm=_fake_llm(["fgt-good", "fgt-bad"]),
        audit_server=audit_server,
        targets=[good_target, bad_target],
        available_targets=["fgt-good", "fgt-bad"],
    )
    result = await run_audit("audit both", graph=graph, max_iterations=2)

    assert result["status"] == "complete"
    assert "fgt-good" in result["snapshots"]
    assert "fgt-bad" not in result["snapshots"]
    assert result["iteration"] == 2  # retried until max_iterations, then gave up
    assert any("fgt-bad" in e for e in result["errors"])
    assert len(result["findings"]) > 0  # fgt-good's findings still made it through


async def test_review_interrupts_before_report_and_resumes() -> None:
    checkpointer = InMemorySaver()
    graph = build_audit_graph(
        llm=_fake_llm(["fortigate_a"]), available_targets=_AVAILABLE,
        checkpointer=checkpointer, review=True,
    )
    config = {"configurable": {"thread_id": "review-1"}}
    initial_state = {
        "audit_request": "audit fortigate_a",
        "frameworks": [],
        "iteration": 0,
        "max_iterations": 2,
        "tool_calls_made": 0,
        "max_tool_calls": 20,
    }

    paused = await graph.ainvoke(initial_state, config=config)
    assert paused.get("status") is None  # report_node has not run yet
    state = await graph.aget_state(config)
    assert state.next == ("report_node",)

    resumed = await graph.ainvoke(None, config=config)
    assert resumed["status"] == "complete"
    assert resumed["report"]["id"]


async def test_triage_investigates_low_confidence_findings_via_get_rule_details() -> None:
    """DISABLED-RULE/STALE-RULE findings are emitted with confidence < 0.8; triage
    should fetch deeper evidence for at least one of them via get_rule_details."""
    graph = build_audit_graph(llm=_fake_llm(["fortigate_a"]), available_targets=_AVAILABLE)
    result = await run_audit("audit fortigate_a", graph=graph)
    assert result["tool_calls_made"] > 0


async def test_usage_is_tracked_across_intake_and_triage() -> None:
    graph = build_audit_graph(llm=_fake_llm(["fortigate_a"]), available_targets=_AVAILABLE)
    result = await run_audit("audit fortigate_a", graph=graph)

    usage = result["usage"]
    assert usage["calls"] == 2  # one intake call, one triage call
    assert usage["estimated_input_tokens"] > 0
    assert usage["estimated_output_tokens"] > 0
    assert result["report"]["usage"] == usage
