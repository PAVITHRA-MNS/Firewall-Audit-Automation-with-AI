"""Tests for the compliance framework loader and pass/fail computation."""

from __future__ import annotations

from fwaudit.compliance import (
    compliance_refs_for_check,
    compute_compliance_results,
    enrich_findings_with_compliance_refs,
    list_frameworks,
    load_framework,
)
from fwaudit.models import ComplianceStatus, Finding, Severity


def _finding(check_id: str) -> Finding:
    return Finding(
        id=f"{check_id}:1",
        check_id=check_id,
        title="t",
        severity=Severity.HIGH,
        firewall="fw-1",
        description="d",
        remediation="r",
    )


def test_list_frameworks() -> None:
    assert list_frameworks() == ["CIS Firewall", "NIST 800-53", "PCI-DSS 4.0"]


def test_load_framework_all_controls_have_check_ids_or_are_intentionally_empty() -> None:
    for framework in list_frameworks():
        mapping = load_framework(framework)
        assert mapping.controls
        for control in mapping.controls:
            assert control.control_id
            assert control.title


def test_compute_compliance_results_fail_when_finding_present() -> None:
    results = compute_compliance_results([_finding("ANY-ANY-ALLOW")], "CIS Firewall")
    by_id = {r.control_id: r for r in results}
    assert by_id["CIS-FW-2.1"].status is ComplianceStatus.FAIL
    assert by_id["CIS-FW-2.1"].related_finding_ids == ["ANY-ANY-ALLOW:1"]


def test_compute_compliance_results_pass_when_no_findings() -> None:
    results = compute_compliance_results([], "CIS Firewall")
    assert all(r.status is ComplianceStatus.PASS for r in results)


def test_compliance_refs_for_check() -> None:
    refs = compliance_refs_for_check("ANY-ANY-ALLOW", "PCI-DSS 4.0")
    assert refs == ["PCI-DSS-1.2.1"]

    refs_none = compliance_refs_for_check("NOT-A-CHECK", "PCI-DSS 4.0")
    assert refs_none == []


def test_enrich_findings_with_compliance_refs_mutates_in_place() -> None:
    findings = [_finding("NO-LOGGING")]
    enrich_findings_with_compliance_refs(findings, ["CIS Firewall", "NIST 800-53"])
    assert findings[0].compliance_refs == ["CIS-FW-3.1", "AU-2"]


def test_unknown_framework_raises() -> None:
    import pytest

    with pytest.raises(KeyError):
        load_framework("Not A Real Framework")
