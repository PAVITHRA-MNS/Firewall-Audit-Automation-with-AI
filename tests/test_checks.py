"""Tests for the deterministic checks engine: targeted unit tests per check, plus
recall against the planted_issues_a.json ground truth and zero-false-positives on
the dedicated clean fixture."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from fwaudit.checks import get_check, list_checks, run_all_checks, run_check
from fwaudit.config import AuthMethod, TargetConfig, Vendor
from fwaudit.models import (
    AddressObject,
    AddressType,
    Firewall,
    FirewallHardening,
    LoggingLevel,
    Rule,
    RuleAction,
    Schedule,
    ScheduleType,
    SecurityProfiles,
)
from fwaudit.normalizers import normalize_checkpoint, normalize_fortigate
from fwaudit.normalizers.common import synthetic_any_address, synthetic_any_service

_RECALL_THRESHOLD = 0.95


def _bare_firewall(**overrides: object) -> Firewall:
    defaults: dict[str, object] = {
        "id": "test-fw",
        "vendor": Vendor.FORTIGATE,
        "hostname": "test-fw",
        "collected_at": datetime.now(UTC),
        "addresses": [synthetic_any_address()],
        "services": [synthetic_any_service()],
    }
    defaults.update(overrides)
    return Firewall(**defaults)  # type: ignore[arg-type]


def _rule(**overrides: object) -> Rule:
    defaults: dict[str, object] = {
        "id": "r1",
        "vendor_rule_id": "1",
        "name": "test-rule",
        "position": 1,
        "enabled": True,
        "action": RuleAction.ALLOW,
        "src_addrs": ["any"],
        "dst_addrs": ["any"],
        "services": ["any"],
        "logging": LoggingLevel.ALL,
        "security_profiles": SecurityProfiles(ips="default"),
        "comments": "a comment",
    }
    defaults.update(overrides)
    return Rule(**defaults)  # type: ignore[arg-type]


# --- registry sanity ------------------------------------------------------------------


def test_registry_lists_all_sixteen_checks() -> None:
    assert len(list_checks()) == 16


def test_get_unknown_check_raises() -> None:
    with pytest.raises(KeyError):
        get_check("NOT-A-REAL-CHECK")


# --- targeted unit tests ----------------------------------------------------------


def test_any_any_allow_fires_only_for_fully_open_allow_rule() -> None:
    fw = _bare_firewall(rules=[_rule()])
    findings = run_check("ANY-ANY-ALLOW", fw)
    assert len(findings) == 1
    assert findings[0].rule_ids == ["r1"]


def test_any_any_allow_does_not_fire_on_deny() -> None:
    fw = _bare_firewall(rules=[_rule(action=RuleAction.DENY)])
    assert run_check("ANY-ANY-ALLOW", fw) == []


def test_overly_permissive_src_excludes_fully_open_rule() -> None:
    fw = _bare_firewall(rules=[_rule()])  # fully open -> only ANY-ANY-ALLOW, not SRC too
    assert run_check("OVERLY-PERMISSIVE-SRC", fw) == []


def test_overly_permissive_dst_fires_when_only_dst_is_any() -> None:
    fw = _bare_firewall(
        addresses=[
            synthetic_any_address(),
            AddressObject(name="web1", type=AddressType.HOST, ip="10.0.0.5"),
        ],
        rules=[_rule(src_addrs=["web1"], dst_addrs=["any"], services=["HTTPS"])],
    )
    findings = run_check("OVERLY-PERMISSIVE-DST", fw)
    assert len(findings) == 1


def test_shadowed_rule_detects_subset_coverage() -> None:
    addresses = [
        synthetic_any_address(),
        AddressObject(name="dmz", type=AddressType.SUBNET, subnet="10.20.0.0/24"),
        AddressObject(name="web1", type=AddressType.HOST, ip="10.20.0.10"),
    ]
    broad = _rule(id="broad", position=1, dst_addrs=["dmz"], services=["any"])
    narrow = _rule(id="narrow", position=2, dst_addrs=["web1"], services=["any"])
    fw = _bare_firewall(addresses=addresses, rules=[broad, narrow])
    findings = run_check("SHADOWED-RULE", fw)
    assert len(findings) == 1
    assert "narrow" in findings[0].rule_ids


def test_shadowed_rule_not_flagged_when_dst_is_disjoint() -> None:
    addresses = [
        synthetic_any_address(),
        AddressObject(name="dmz", type=AddressType.SUBNET, subnet="10.20.0.0/24"),
        AddressObject(name="mgmt-host", type=AddressType.HOST, ip="10.30.0.5"),
    ]
    first = _rule(id="r1", position=1, dst_addrs=["dmz"], services=["any"])
    second = _rule(id="r2", position=2, dst_addrs=["mgmt-host"], services=["any"])
    fw = _bare_firewall(addresses=addresses, rules=[first, second])
    assert run_check("SHADOWED-RULE", fw) == []


def test_duplicate_rule_detects_identical_rules() -> None:
    r1 = _rule(id="r1", position=1, dst_addrs=["any"], services=["HTTP"])
    r2 = _rule(id="r2", position=2, dst_addrs=["any"], services=["HTTP"])
    fw = _bare_firewall(rules=[r1, r2])
    findings = run_check("DUPLICATE-RULE", fw)
    assert len(findings) == 1
    assert set(findings[0].rule_ids) == {"r1", "r2"}


def test_duplicate_rule_not_flagged_for_different_action() -> None:
    r1 = _rule(id="r1", position=1, action=RuleAction.ALLOW)
    r2 = _rule(id="r2", position=2, action=RuleAction.DENY)
    fw = _bare_firewall(rules=[r1, r2])
    assert run_check("DUPLICATE-RULE", fw) == []


def test_disabled_rule_check() -> None:
    fw = _bare_firewall(rules=[_rule(enabled=False)])
    assert len(run_check("DISABLED-RULE", fw)) == 1


def test_no_logging_fires_for_allow_and_deny() -> None:
    allow_rule = _rule(id="a", logging=LoggingLevel.NONE)
    deny_rule = _rule(id="d", action=RuleAction.DENY, logging=LoggingLevel.NONE)
    fw = _bare_firewall(rules=[allow_rule, deny_rule])
    findings = run_check("NO-LOGGING", fw)
    assert {f.rule_ids[0] for f in findings} == {"a", "d"}


def test_missing_security_profiles_requires_untrusted_destination() -> None:
    trusted = _rule(
        id="trusted", dst_addrs=["internal"], security_profiles=SecurityProfiles()
    )
    fw = _bare_firewall(
        addresses=[
            synthetic_any_address(),
            AddressObject(name="internal", type=AddressType.SUBNET, subnet="10.0.0.0/24"),
        ],
        rules=[trusted],
    )
    assert run_check("MISSING-SECURITY-PROFILES", fw) == []

    untrusted = _rule(id="untrusted", dst_addrs=["any"], security_profiles=SecurityProfiles())
    fw2 = _bare_firewall(rules=[untrusted])
    findings = run_check("MISSING-SECURITY-PROFILES", fw2)
    assert len(findings) == 1


def test_insecure_service_always_insecure_regardless_of_source() -> None:
    fw = _bare_firewall(
        rules=[_rule(src_addrs=["internal"], services=["TELNET"])],
        addresses=[
            synthetic_any_address(),
            AddressObject(name="internal", type=AddressType.SUBNET, subnet="10.0.0.0/24"),
        ],
    )
    assert len(run_check("INSECURE-SERVICE", fw)) == 1


def test_insecure_service_ssh_only_flagged_from_any() -> None:
    fw_restricted = _bare_firewall(
        addresses=[
            synthetic_any_address(),
            AddressObject(name="internal", type=AddressType.SUBNET, subnet="10.0.0.0/24"),
        ],
        rules=[_rule(src_addrs=["internal"], services=["SSH"])],
    )
    assert run_check("INSECURE-SERVICE", fw_restricted) == []

    fw_open = _bare_firewall(rules=[_rule(src_addrs=["any"], services=["SSH"])])
    assert len(run_check("INSECURE-SERVICE", fw_open)) == 1


def test_missing_cleanup_rule_fires_when_last_rule_is_not_logged_deny_all() -> None:
    fw = _bare_firewall(rules=[_rule(position=1, action=RuleAction.ALLOW)])
    assert len(run_check("MISSING-CLEANUP-RULE", fw)) == 1


def test_missing_cleanup_rule_passes_with_logged_deny_all_last() -> None:
    cleanup = _rule(
        id="cleanup", position=2, action=RuleAction.DENY, logging=LoggingLevel.ALL
    )
    fw = _bare_firewall(rules=[_rule(position=1), cleanup])
    assert run_check("MISSING-CLEANUP-RULE", fw) == []


def test_stale_rule_fires_only_on_zero_hits() -> None:
    fw = _bare_firewall(
        rules=[_rule(id="stale", hit_count=0), _rule(id="active", hit_count=50)]
    )
    findings = run_check("STALE-RULE", fw)
    assert [f.rule_ids[0] for f in findings] == ["stale"]


def test_stale_rule_does_not_fire_when_hit_count_unknown() -> None:
    fw = _bare_firewall(rules=[_rule(hit_count=None)])
    assert run_check("STALE-RULE", fw) == []


def test_expired_schedule() -> None:
    schedule = Schedule(
        name="promo", type=ScheduleType.ONCE, start="2020-01-01T00:00:00", end="2020-02-01T00:00:00"
    )
    fw = _bare_firewall(schedules=[schedule], rules=[_rule(schedule="promo")])
    assert len(run_check("EXPIRED-SCHEDULE", fw)) == 1


def test_never_expiring_temp_schedule() -> None:
    schedule = Schedule(
        name="temp", type=ScheduleType.ONCE, start="2020-01-01T00:00:00", end="2030-01-01T00:00:00"
    )
    fw = _bare_firewall(schedules=[schedule], rules=[_rule(schedule="temp")])
    assert len(run_check("NEVER-EXPIRING-TEMP-SCHEDULE", fw)) == 1
    assert run_check("EXPIRED-SCHEDULE", fw) == []


def test_missing_comments_naming_detects_default_name_and_no_comment() -> None:
    fw = _bare_firewall(rules=[_rule(name="policy42", comments=None)])
    assert len(run_check("MISSING-COMMENTS-NAMING", fw)) == 1


def test_missing_comments_naming_passes_with_real_name_and_comment() -> None:
    fw = _bare_firewall(rules=[_rule(name="Allow-LAN-DNS", comments="internal DNS")])
    assert run_check("MISSING-COMMENTS-NAMING", fw) == []


def test_admin_hardening_skips_when_no_data() -> None:
    fw = _bare_firewall(hardening=None)
    assert run_check("ADMIN-HARDENING", fw) == []


def test_admin_hardening_fires_for_weak_posture() -> None:
    fw = _bare_firewall(
        hardening=FirewallHardening(
            https_admin_only=False,
            default_admin_account_present=True,
            unrestricted_admin_trusted_hosts=True,
            admin_idle_timeout_minutes=480,
            lockout_threshold=0,
            mfa_enabled=False,
        )
    )
    findings = run_check("ADMIN-HARDENING", fw)
    assert len(findings) == 1
    assert len(findings[0].evidence["issues"]) == 6


def test_admin_hardening_clean_posture_passes() -> None:
    fw = _bare_firewall(
        hardening=FirewallHardening(
            https_admin_only=True,
            default_admin_account_present=False,
            unrestricted_admin_trusted_hosts=False,
            admin_idle_timeout_minutes=10,
            lockout_threshold=3,
            mfa_enabled=True,
        )
    )
    assert run_check("ADMIN-HARDENING", fw) == []


# --- recall against planted_issues_a.json, and zero-FP on the clean fixture ---------


def _target_for(vendor_prefix: str) -> TargetConfig:
    import os

    if vendor_prefix == "fortigate":
        os.environ["FG_TOK"] = "x"
        return TargetConfig(
            name="fgt-lab",
            vendor=Vendor.FORTIGATE,
            host="h",
            port=443,
            auth_method=AuthMethod.TOKEN,
            token_env_var="FG_TOK",
            vdom="root",
        )
    os.environ["CP_KEY"] = "y"
    return TargetConfig(
        name="cp-lab",
        vendor=Vendor.CHECKPOINT,
        host="h",
        port=443,
        auth_method=AuthMethod.API_KEY,
        api_key_env_var="CP_KEY",
    )


def _recall(vendor_prefix: str, normalize_fn: object) -> float:
    from mock_servers.fixtures import get_fixture, get_planted_issues

    raw = get_fixture(f"{vendor_prefix}_a")
    target = _target_for(vendor_prefix)
    firewall = normalize_fn(target, raw, collected_at=datetime.now(UTC))  # type: ignore[operator]
    findings = run_all_checks(firewall)
    by_rule_id: dict[str, set[str]] = {}
    for finding in findings:
        for rid in finding.rule_ids:
            by_rule_id.setdefault(rid, set()).add(finding.check_id)

    ground_truth = get_planted_issues(f"{vendor_prefix}_a")
    expected = 0
    found = 0
    for entry in ground_truth["rules"]:
        rule_id = f"fw-{entry['position']}"
        for issue in entry["issues"]:
            # STALE-RULE is intentionally FortiGate-only: our Check Point mock
            # doesn't expose hit counts, so there is nothing to detect it from.
            if vendor_prefix == "checkpoint" and issue == "STALE-RULE":
                continue
            expected += 1
            if issue in by_rule_id.get(rule_id, set()):
                found += 1
    return found / expected


def test_fortigate_a_recall_meets_threshold() -> None:
    assert _recall("fortigate", normalize_fortigate) >= _RECALL_THRESHOLD


def test_checkpoint_a_recall_meets_threshold() -> None:
    assert _recall("checkpoint", normalize_checkpoint) >= _RECALL_THRESHOLD


def test_fortigate_clean_has_zero_findings() -> None:
    from mock_servers.fixtures import get_fixture

    target = _target_for("fortigate")
    raw = get_fixture("fortigate_clean")
    firewall = normalize_fortigate(target, raw, collected_at=datetime.now(UTC))
    assert run_all_checks(firewall) == []
