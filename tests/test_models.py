"""Tests for the normalised schema in fwaudit.models."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from fwaudit.models import (
    AddressObject,
    AddressType,
    AuditReport,
    ComplianceControlResult,
    ComplianceStatus,
    Finding,
    Firewall,
    LoggingLevel,
    PortRange,
    Rule,
    RuleAction,
    ServiceObject,
    ServiceProtocol,
    Severity,
    Vendor,
)


def test_address_object_host_requires_ip() -> None:
    with pytest.raises(ValidationError, match="requires ip"):
        AddressObject(name="h1", type=AddressType.HOST)


def test_address_object_host_valid() -> None:
    addr = AddressObject(name="h1", type=AddressType.HOST, ip="10.0.0.5")
    assert addr.ip == "10.0.0.5"


def test_address_object_group_requires_members() -> None:
    with pytest.raises(ValidationError, match="requires members"):
        AddressObject(name="g1", type=AddressType.GROUP)


def test_port_range_rejects_inverted_range() -> None:
    with pytest.raises(ValidationError, match="end"):
        PortRange(start=100, end=50)


def test_port_range_str() -> None:
    assert str(PortRange(start=80, end=80)) == "80"
    assert str(PortRange(start=1000, end=2000)) == "1000-2000"


def test_service_object_group_requires_members() -> None:
    with pytest.raises(ValidationError, match="requires members"):
        ServiceObject(name="svc-grp", protocol=ServiceProtocol.GROUP)


def test_rule_minimal_valid() -> None:
    rule = Rule(
        id="r1",
        vendor_rule_id="10",
        position=1,
        action=RuleAction.ALLOW,
        src_addrs=["any"],
        dst_addrs=["any"],
        services=["ALL"],
        logging=LoggingLevel.ALL,
    )
    assert rule.enabled is True
    assert rule.security_profiles.any_enabled is False


def test_firewall_round_trip() -> None:
    fw = Firewall(
        id="fw-1",
        vendor=Vendor.FORTIGATE,
        hostname="fgt-lab",
        collected_at=datetime.now(UTC),
    )
    data = fw.model_dump_json()
    restored = Firewall.model_validate_json(data)
    assert restored.id == fw.id
    assert restored.vendor is Vendor.FORTIGATE


def test_finding_confidence_bounds() -> None:
    with pytest.raises(ValidationError):
        Finding(
            id="f1",
            check_id="ANY-ANY-ALLOW",
            title="x",
            severity=Severity.CRITICAL,
            firewall="fw-1",
            description="d",
            remediation="r",
            confidence=1.5,
        )


def test_audit_report_round_trip() -> None:
    finding = Finding(
        id="f1",
        check_id="ANY-ANY-ALLOW",
        title="Any-any allow rule",
        severity=Severity.CRITICAL,
        firewall="fw-1",
        rule_ids=["r1"],
        description="Rule r1 allows any source, any destination, any service.",
        remediation="Restrict source/destination/service.",
        compliance_refs=["PCI-DSS-1.2.1"],
    )
    control = ComplianceControlResult(
        control_id="PCI-DSS-1.2.1",
        framework="PCI-DSS 4.0",
        title="Restrict inbound/outbound traffic",
        status=ComplianceStatus.FAIL,
        related_finding_ids=["f1"],
    )
    report = AuditReport(
        id="audit-1",
        generated_at=datetime.now(UTC),
        target_ids=["fw-1"],
        frameworks=["PCI-DSS 4.0"],
        findings=[finding],
        compliance_results=[control],
    )
    data = report.model_dump_json()
    restored = AuditReport.model_validate_json(data)
    assert restored.findings[0].id == "f1"
    assert restored.compliance_results[0].status is ComplianceStatus.FAIL
