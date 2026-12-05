"""Runs the deterministic checks against a mock fixture dataset, with no live
firewall or LLM involved. Used by `fwaudit audit-offline` and directly in tests."""

from __future__ import annotations

from datetime import UTC, datetime

from mock_servers.fixtures import get_fixture, list_fixtures

from fwaudit.checks import run_all_checks
from fwaudit.compliance import compute_compliance_results, enrich_findings_with_compliance_refs
from fwaudit.config import AuthMethod, TargetConfig, Vendor
from fwaudit.models import ComplianceControlResult, Finding, Firewall
from fwaudit.normalizers import normalize_checkpoint, normalize_fortigate

_OFFLINE_SECRET_ENV_VAR = "FWAUDIT_OFFLINE_DUMMY_SECRET"


def _offline_target(fixture: str) -> TargetConfig:
    import os

    os.environ.setdefault(_OFFLINE_SECRET_ENV_VAR, "offline")
    if fixture.startswith("fortigate"):
        return TargetConfig(
            name=fixture,
            vendor=Vendor.FORTIGATE,
            host="offline",
            port=443,
            auth_method=AuthMethod.TOKEN,
            token_env_var=_OFFLINE_SECRET_ENV_VAR,
            vdom="root",
        )
    if fixture.startswith("checkpoint"):
        return TargetConfig(
            name=fixture,
            vendor=Vendor.CHECKPOINT,
            host="offline",
            port=443,
            auth_method=AuthMethod.API_KEY,
            api_key_env_var=_OFFLINE_SECRET_ENV_VAR,
        )
    raise ValueError(f"unknown fixture {fixture!r}; available: {list_fixtures()}")


def normalize_fixture(fixture: str) -> Firewall:
    """Build a normalised Firewall directly from a named mock fixture (no network)."""
    target = _offline_target(fixture)
    raw = get_fixture(fixture)
    if target.vendor is Vendor.FORTIGATE:
        return normalize_fortigate(target, raw, collected_at=datetime.now(UTC))
    return normalize_checkpoint(target, raw, collected_at=datetime.now(UTC))


def run_offline_audit(
    fixture: str, framework: str | None = None
) -> tuple[Firewall, list[Finding], list[ComplianceControlResult]]:
    """Normalise `fixture` and run every registered check against it, optionally
    mapping findings to a compliance framework."""
    firewall = normalize_fixture(fixture)
    findings = run_all_checks(firewall)
    compliance_results: list[ComplianceControlResult] = []
    if framework:
        enrich_findings_with_compliance_refs(findings, [framework])
        compliance_results = compute_compliance_results(findings, framework)
    return firewall, findings, compliance_results
