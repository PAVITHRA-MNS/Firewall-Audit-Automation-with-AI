"""triage_node: the LLM prioritises findings, groups them by root cause, and flags
possible false positives. For low-confidence findings it first fetches deeper
evidence via get_rule_details (bounded by max_tool_calls) — this is the graph's
ReAct-style tool-calling step: the decision of *whether* to look deeper is made
deterministically from each finding's confidence score, but the retrieved evidence
feeds directly into the LLM's judgement call."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any, Literal

from langchain_core.language_models.chat_models import BaseChatModel
from mcp.server.mcpserver import MCPServer
from pydantic import BaseModel, Field

from fwaudit.agent.llm import estimate_tokens
from fwaudit.agent.prompts import load_prompt
from fwaudit.agent.security import wrap_untrusted
from fwaudit.agent.state import AuditState

_DEFAULT_CONFIDENCE_THRESHOLD = 0.8
_MAX_EVIDENCE_FINDINGS = 10  # cap on how many low-confidence findings we investigate


class TriageItem(BaseModel):
    finding_id: str
    priority: Literal["immediate", "high", "medium", "low"]
    false_positive_suspected: bool = False
    root_cause_group: str = Field(description="short label grouping related findings")


class TriageResult(BaseModel):
    items: list[TriageItem]


def make_triage_node(
    llm: BaseChatModel,
    audit_server: MCPServer,
    *,
    confidence_threshold: float = _DEFAULT_CONFIDENCE_THRESHOLD,
) -> Callable[[AuditState], Awaitable[dict[str, Any]]]:
    structured_llm = llm.with_structured_output(TriageResult)

    async def triage_node(state: AuditState) -> dict[str, Any]:
        findings = state.get("findings", [])
        if not findings:
            return {"triage": {"items": []}}

        snapshots = state.get("snapshots", {})
        tool_calls_made = state.get("tool_calls_made", 0)
        max_tool_calls = state.get("max_tool_calls", 20)
        low_confidence = [
            f for f in findings if f.get("confidence", 1.0) < confidence_threshold
        ][:_MAX_EVIDENCE_FINDINGS]

        extra_evidence: dict[str, object] = {}
        for finding in low_confidence:
            if tool_calls_made >= max_tool_calls:
                break
            snapshot_id = snapshots.get(finding["firewall"])
            rule_ids = finding.get("rule_ids") or []
            if not snapshot_id or not rule_ids:
                continue
            result = await audit_server.call_tool(
                "get_rule_details", {"snapshot_id": snapshot_id, "rule_id": rule_ids[0]}
            )
            tool_calls_made += 1
            payload = json.loads(result.content[0].text) if result.content else {}  # type: ignore[union-attr]
            extra_evidence[finding["id"]] = payload

        prompt = load_prompt("triage_v1").format(
            findings_json=wrap_untrusted(json.dumps(findings, indent=2)[:8000]),
            extra_evidence_json=wrap_untrusted(json.dumps(extra_evidence, indent=2)[:4000]),
        )
        triage_result = await structured_llm.ainvoke(prompt)
        if not isinstance(triage_result, TriageResult):
            triage_result = TriageResult.model_validate(triage_result)
        usage = {
            "calls": 1,
            "estimated_input_tokens": estimate_tokens(prompt),
            "estimated_output_tokens": estimate_tokens(triage_result.model_dump_json()),
        }
        return {
            "triage": {"items": [i.model_dump() for i in triage_result.items]},
            "tool_calls_made": tool_calls_made,
            "usage": usage,
        }

    return triage_node
