"""The normalised Finding model produced by deterministic checks."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from fwaudit.models.enums import Severity


class Finding(BaseModel):
    """A single audit finding produced by a deterministic check.

    `evidence` must contain enough structured detail (e.g. the offending rule
    fields) that an LLM consuming this finding never needs to invent facts.
    `confidence` (0.0-1.0) lets triage logic flag borderline findings for deeper
    investigation rather than reporting them outright.
    """

    id: str
    check_id: str
    title: str
    severity: Severity
    firewall: str  # Firewall.id this finding applies to
    rule_ids: list[str] = Field(default_factory=list)
    evidence: dict[str, Any] = Field(default_factory=dict)
    description: str
    remediation: str
    compliance_refs: list[str] = Field(default_factory=list)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
