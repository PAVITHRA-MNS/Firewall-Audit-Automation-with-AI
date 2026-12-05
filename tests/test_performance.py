"""Performance/scale test: a synthetic 5,000-rule FortiGate policy must normalise
and run checks in a reasonable time, and — the point that actually matters for the
agent's context budget — the MCP summary handed back to the LLM must stay small
regardless of ruleset size, since the full ruleset itself never goes into context.
"""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime
from typing import Any

import pytest

from fwaudit.checks import run_all_checks
from fwaudit.config import AuthMethod, TargetConfig, Vendor
from fwaudit.normalizers import normalize_fortigate

_RULE_COUNT = 5000


def _estimate_tokens(obj: Any) -> int:
    """A deliberately simple, provider-agnostic heuristic (~4 chars/token)."""
    return len(json.dumps(obj)) // 4


def _synthetic_fortigate_raw(rule_count: int) -> dict[str, Any]:
    policies = []
    for i in range(1, rule_count + 1):
        policies.append(
            {
                "policyid": i,
                "name": f"Allow-Synthetic-{i}",
                "srcintf": [{"name": "lan"}],
                "dstintf": [{"name": "wan1"}],
                "srcaddr": [{"name": "internal-net"}],
                "dstaddr": [{"name": "internal-net"}],
                "action": "accept",
                "status": "enable",
                "schedule": "always",
                "service": [{"name": "HTTPS"}],
                "logtraffic": "all",
                "comments": f"synthetic rule {i}",
                "utm-status": "enable",
                "av-profile": "default",
                "webfilter-profile": "default",
                "ips-sensor": "default",
                "application-list": "default",
                "ssl-ssh-profile": "certificate-inspection",
                "nat": "disable",
            }
        )
    policy_hits = [
        {"policyid": i, "hit_count": 1, "last_used": None} for i in range(1, rule_count + 1)
    ]
    return {
        "system_status": {"version": "v7.4.3", "serial": "FGVM-SYN", "hostname": "fgt-synthetic"},
        "interfaces": [],
        "policies": policies,
        "policy_hits": policy_hits,
        "addresses": [
            {"name": "internal-net", "type": "ipmask", "subnet": "10.10.0.0 255.255.0.0"}
        ],
        "addrgrps": [],
        "services": [{"name": "HTTPS", "protocol": "TCP", "tcp-portrange": "443"}],
        "service_groups": [],
        "schedules_onetime": [],
        "schedules_recurring": [],
        "system_global": {
            "admin-https-redirect": "enable",
            "admintimeout": 10,
            "admin-lockout-threshold": 3,
        },
        "admins": [
            {
                "name": "netadmin",
                "trusted-hosts1": "10.30.0.0 255.255.255.0",
                "two-factor": "enable",
            }
        ],
    }


@pytest.fixture(scope="module")
def synthetic_target() -> TargetConfig:
    import os

    os.environ["FG_SYN_TOK"] = "x"
    return TargetConfig(
        name="fgt-synthetic",
        vendor=Vendor.FORTIGATE,
        host="h",
        port=443,
        auth_method=AuthMethod.TOKEN,
        token_env_var="FG_SYN_TOK",
        vdom="root",
    )


def test_normalize_and_check_5000_rules_completes_quickly(synthetic_target: TargetConfig) -> None:
    raw = _synthetic_fortigate_raw(_RULE_COUNT)

    start = time.monotonic()
    firewall = normalize_fortigate(synthetic_target, raw, collected_at=datetime.now(UTC))
    findings = run_all_checks(firewall)
    elapsed = time.monotonic() - start

    assert len(firewall.rules) == _RULE_COUNT
    assert elapsed < 15.0, f"normalize + checks took {elapsed:.1f}s for {_RULE_COUNT} rules"
    # All 5,000 synthetic rules are identical: that's simultaneously a real
    # DUPLICATE-RULE finding and (every later copy being fully shadowed by the
    # first) a real SHADOWED-RULE finding per pair, plus the ruleset has no
    # explicit logged deny-all cleanup rule (MISSING-CLEANUP-RULE) — no other
    # check should fire on an otherwise clean, fully-logged, fully-profiled policy.
    assert {f.check_id for f in findings} == {
        "DUPLICATE-RULE",
        "SHADOWED-RULE",
        "MISSING-CLEANUP-RULE",
    }


def test_mcp_snapshot_summary_stays_compact_regardless_of_rule_count(
    synthetic_target: TargetConfig,
) -> None:
    """`collect_and_normalize` returns exactly this summary shape (see
    SnapshotStore.summary) — the full ruleset stays server-side, keyed by
    snapshot_id, and is only ever fetched one rule at a time via get_rule_details."""
    from fwaudit.mcp_servers.common import SnapshotStore

    raw = _synthetic_fortigate_raw(_RULE_COUNT)
    firewall = normalize_fortigate(synthetic_target, raw, collected_at=datetime.now(UTC))
    store = SnapshotStore()
    snapshot_id = store.put(firewall)
    summary = store.summary(snapshot_id)

    assert _estimate_tokens(summary) < 200
    assert summary["rule_count"] == _RULE_COUNT
    assert "rules" not in summary

    # A single finding's evidence must also stay small and bounded, independent of
    # how many other rules exist in the policy.
    findings = run_all_checks(firewall)
    for finding in findings[:5]:
        # Bounded (capped evidence/rule_ids), not unbounded — independent of
        # whether the duplicate group has 2 rules or 5,000.
        assert _estimate_tokens(finding.model_dump(mode="json")) < 2000
