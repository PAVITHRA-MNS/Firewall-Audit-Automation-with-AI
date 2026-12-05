"""Builds an AuditReport pydantic model from the agent graph's final state dict, or
from an offline (`audit-offline`) run — the single place that turns either into the
persisted, schema-versioned report shape."""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from fwaudit.config import get_settings
from fwaudit.models import AuditReport, ComplianceControlResult, Finding


def build_report_from_agent_state(state: Mapping[str, Any]) -> AuditReport:
    settings = get_settings()
    compliance_results: list[ComplianceControlResult] = []
    for controls in state.get("compliance_results", {}).values():
        compliance_results.extend(ComplianceControlResult.model_validate(c) for c in controls)

    report_dict = state.get("report") or {}
    return AuditReport(
        id=report_dict.get("id") or uuid.uuid4().hex,
        generated_at=report_dict.get("generated_at") or datetime.now(UTC),
        target_ids=[t["name"] for t in state.get("plan", [])],
        frameworks=state.get("frameworks", []),
        findings=[Finding.model_validate(f) for f in state.get("findings", [])],
        compliance_results=compliance_results,
        cross_vendor_observations=state.get("cross_vendor_observations", []),
        errors=state.get("errors", []),
        llm_provider=settings.llm_provider.value,
        llm_model=settings.llm_model,
        usage=dict(state.get("usage", {})),
    )


def build_report_from_offline_audit(
    firewall_id: str,
    findings: list[Finding],
    compliance_results: list[ComplianceControlResult],
    *,
    framework: str | None = None,
) -> AuditReport:
    return AuditReport(
        id=uuid.uuid4().hex,
        generated_at=datetime.now(UTC),
        target_ids=[firewall_id],
        frameworks=[framework] if framework else [],
        findings=findings,
        compliance_results=compliance_results,
    )
