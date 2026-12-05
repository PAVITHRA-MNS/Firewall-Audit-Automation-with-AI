"""Loads compliance framework mappings (YAML, check_id -> control references) and
computes per-control pass/fail/not-assessed outcomes from a set of Findings."""

from __future__ import annotations

from functools import cache
from pathlib import Path

import yaml
from pydantic import BaseModel, Field

from fwaudit.models import ComplianceControlResult, ComplianceStatus, Finding

_MAPPINGS_DIR = Path(__file__).parent / "mappings"

_FRAMEWORK_FILES = {
    "CIS Firewall": "cis_firewall.yaml",
    "PCI-DSS 4.0": "pci_dss_4.yaml",
    "NIST 800-53": "nist_800_53.yaml",
}


class ControlMapping(BaseModel):
    control_id: str
    title: str
    check_ids: list[str] = Field(default_factory=list)


class FrameworkMapping(BaseModel):
    framework: str
    controls: list[ControlMapping]


def list_frameworks() -> list[str]:
    return sorted(_FRAMEWORK_FILES)


@cache
def load_framework(framework: str) -> FrameworkMapping:
    filename = _FRAMEWORK_FILES.get(framework)
    if filename is None:
        raise KeyError(f"unknown framework {framework!r}; available: {list_frameworks()}")
    raw = yaml.safe_load((_MAPPINGS_DIR / filename).read_text(encoding="utf-8"))
    return FrameworkMapping.model_validate(raw)


def compute_compliance_results(
    findings: list[Finding], framework: str
) -> list[ComplianceControlResult]:
    """Compute PASS/FAIL/NOT_ASSESSED for every control in `framework` from `findings`.

    A control FAILs if any finding's check_id is among its mapped check_ids; PASSes
    if none do (every relevant check ran clean); NOT_ASSESSED if it maps to no check
    ids at all.
    """
    mapping = load_framework(framework)
    findings_by_check: dict[str, list[Finding]] = {}
    for finding in findings:
        findings_by_check.setdefault(finding.check_id, []).append(finding)

    results = []
    for control in mapping.controls:
        if not control.check_ids:
            results.append(
                ComplianceControlResult(
                    control_id=control.control_id,
                    framework=framework,
                    title=control.title,
                    status=ComplianceStatus.NOT_ASSESSED,
                )
            )
            continue
        related = [
            f for check_id in control.check_ids for f in findings_by_check.get(check_id, [])
        ]
        status = ComplianceStatus.FAIL if related else ComplianceStatus.PASS
        results.append(
            ComplianceControlResult(
                control_id=control.control_id,
                framework=framework,
                title=control.title,
                status=status,
                evidence={"check_ids": control.check_ids},
                related_finding_ids=[f.id for f in related],
            )
        )
    return results


def compliance_refs_for_check(check_id: str, framework: str) -> list[str]:
    """Which control ids in `framework` cite `check_id`?"""
    mapping = load_framework(framework)
    return [c.control_id for c in mapping.controls if check_id in c.check_ids]


def enrich_findings_with_compliance_refs(findings: list[Finding], frameworks: list[str]) -> None:
    """Populate each finding's `compliance_refs` in place from one or more frameworks."""
    for finding in findings:
        refs: list[str] = []
        for framework in frameworks:
            refs.extend(compliance_refs_for_check(finding.check_id, framework))
        finding.compliance_refs = refs
