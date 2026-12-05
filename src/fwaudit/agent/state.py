"""Typed state threaded through the LangGraph audit graph."""

from __future__ import annotations

import operator
from typing import Annotated, Any

from langgraph.graph.message import add_messages
from typing_extensions import TypedDict


class TargetPlan(TypedDict):
    """One target to audit, as resolved by intake/discovery."""

    name: str
    vendor: str  # "fortigate" | "checkpoint"
    is_fixture: bool


class CollectionResult(TypedDict, total=False):
    """One collector node's outcome for a single target."""

    target: str
    snapshot_id: str
    summary: dict[str, Any]
    error: str


def _merge_dict(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    merged = dict(left)
    merged.update(right)
    return merged


def _sum_usage(left: dict[str, int], right: dict[str, int]) -> dict[str, int]:
    merged = dict(left)
    for key, value in right.items():
        merged[key] = merged.get(key, 0) + value
    return merged


class AuditState(TypedDict, total=False):
    # Intake
    audit_request: str
    frameworks: list[str]
    target_names: list[str]  # raw names from intake, not yet vendor-resolved

    # Discovery / planning
    plan: list[TargetPlan]
    unknown_targets: Annotated[list[str], operator.add]
    collector_target: TargetPlan  # per-branch input set by Send() fan-out

    # Collection (fan-out via Send; each branch appends its own result)
    collection_results: Annotated[list[CollectionResult], operator.add]
    snapshots: Annotated[dict[str, str], _merge_dict]  # target name -> snapshot_id

    # Analysis
    findings: Annotated[list[dict[str, Any]], operator.add]
    triage: dict[str, Any]
    cross_vendor_observations: Annotated[list[str], operator.add]
    compliance_results: dict[str, list[dict[str, Any]]]  # framework -> control results

    # Control flow / guardrails
    errors: Annotated[list[str], operator.add]
    iteration: int
    max_iterations: int
    tool_calls_made: int
    max_tool_calls: int

    # Observability: estimated token usage, summed across every LLM-using node
    # (see fwaudit.agent.llm.estimate_tokens — a provider-agnostic approximation,
    # not an exact provider-reported count).
    usage: Annotated[dict[str, int], _sum_usage]

    # Output
    report: dict[str, Any]
    status: str
    review: bool  # if true, interrupt before report finalisation

    # Conversation trace (LLM nodes append here)
    messages: Annotated[list[Any], add_messages]
