"""Intake node: parses the (possibly natural-language) audit request into a plan
of target names and compliance frameworks. Vendor resolution/validation happens in
discovery_node, not here."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from langchain_core.language_models.chat_models import BaseChatModel
from pydantic import BaseModel, Field

from fwaudit.agent.llm import estimate_tokens
from fwaudit.agent.prompts import load_prompt
from fwaudit.agent.security import wrap_untrusted
from fwaudit.agent.state import AuditState


class IntakePlan(BaseModel):
    """Structured output schema the LLM fills in during intake."""

    targets: list[str] = Field(description="Target/fixture names to audit")
    frameworks: list[str] = Field(
        default_factory=lambda: ["CIS Firewall"],
        description="Compliance frameworks to map findings to",
    )


def make_intake_node(
    llm: BaseChatModel, available_targets: list[str]
) -> Callable[[AuditState], Awaitable[dict[str, Any]]]:
    """`llm` is injected so tests can pass a fake/deterministic chat model instead
    of a real provider."""
    structured_llm = llm.with_structured_output(IntakePlan)

    async def intake_node(state: AuditState) -> dict[str, Any]:
        prompt = load_prompt("intake_v1").format(
            available_targets=", ".join(available_targets) or "(none configured)",
            audit_request=wrap_untrusted(state.get("audit_request", "")),
        )
        plan = await structured_llm.ainvoke(prompt)
        if not isinstance(plan, IntakePlan):
            plan = IntakePlan.model_validate(plan)
        # Pass every requested name through as-is; discovery_node is the single
        # place that validates names and reports unknown ones, so a hallucinated
        # or mistyped target is surfaced as an error rather than silently dropped.
        targets = plan.targets or list(available_targets)
        frameworks = plan.frameworks or ["CIS Firewall"]
        usage = {
            "calls": 1,
            "estimated_input_tokens": estimate_tokens(prompt),
            "estimated_output_tokens": estimate_tokens(plan.model_dump_json()),
        }
        return {"target_names": targets, "frameworks": frameworks, "usage": usage}

    return intake_node
