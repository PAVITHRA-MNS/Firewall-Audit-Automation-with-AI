"""Audit report and compliance result models."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from fwaudit.models.enums import ComplianceStatus
from fwaudit.models.finding import Finding


class ComplianceControlResult(BaseModel):
    """The computed pass/fail/not-assessed outcome for one compliance control."""

    control_id: str
    framework: str  # e.g. "CIS Firewall", "PCI-DSS 4.0", "NIST 800-53"
    title: str
    status: ComplianceStatus
    evidence: dict[str, Any] = Field(default_factory=dict)
    related_finding_ids: list[str] = Field(default_factory=list)


class AuditReport(BaseModel):
    """A consolidated audit report across one or more firewall targets."""

    schema_version: int = 1
    id: str
    generated_at: datetime
    target_ids: list[str] = Field(default_factory=list)
    frameworks: list[str] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    compliance_results: list[ComplianceControlResult] = Field(default_factory=list)
    cross_vendor_observations: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    llm_provider: str | None = None
    llm_model: str | None = None
    usage: dict[str, int] = Field(default_factory=dict)
