"""Guards against the planted_issues_a.json ground truth drifting from scenarios.py,
and sanity-checks the clean fixture really is clean.

If this test starts failing after an edit to scenarios.py, that edit changed the
planted-issue ground truth and planted_issues_a.json must be updated deliberately to
match — it must never update itself silently.
"""

from __future__ import annotations

from mock_servers.fixtures import get_fixture, get_planted_issues
from mock_servers.fixtures.scenarios import SCENARIOS, scenario_defaults


def test_planted_issues_json_matches_scenarios_exactly() -> None:
    ground_truth = get_planted_issues("fortigate_a")
    rules = ground_truth["rules"]
    assert len(rules) == len(SCENARIOS)
    for position, (entry, raw_scenario) in enumerate(
        zip(rules, SCENARIOS, strict=True), start=1
    ):
        scenario = scenario_defaults(raw_scenario)
        assert entry["position"] == position
        assert entry["scenario_id"] == scenario["id"]
        assert entry["name"] == (scenario.get("name") or f"policy{position}")
        assert entry["issues"] == scenario["issues"]


def test_checkpoint_a_shares_ground_truth_with_fortigate_a() -> None:
    assert get_planted_issues("checkpoint_a") == get_planted_issues("fortigate_a")


def test_fortigate_a_rule_count_matches_scenarios() -> None:
    dataset = get_fixture("fortigate_a")
    assert len(dataset["policies"]) == len(SCENARIOS)


def test_checkpoint_a_rule_count_matches_scenarios() -> None:
    dataset = get_fixture("checkpoint_a")
    assert len(dataset["rules"]) == len(SCENARIOS)


def test_fortigate_a_has_no_explicit_cleanup_rule() -> None:
    dataset = get_fixture("fortigate_a")
    last_rule = dataset["policies"][-1]
    assert not (
        last_rule["action"] == "deny" and last_rule["srcaddr"] == [{"name": "all"}]
    )


def test_fortigate_clean_ends_with_logged_deny_all_cleanup_rule() -> None:
    dataset = get_fixture("fortigate_clean")
    last_rule = dataset["policies"][-1]
    assert last_rule["action"] == "deny"
    assert last_rule["srcaddr"] == [{"name": "all"}]
    assert last_rule["dstaddr"] == [{"name": "all"}]
    assert last_rule["logtraffic"] == "all"


def test_fortigate_clean_admin_settings_are_hardened() -> None:
    dataset = get_fixture("fortigate_clean")
    assert dataset["system_global"]["admin-https-redirect"] == "enable"
    assert dataset["admins"][0]["name"] != "admin"
    assert dataset["admins"][0]["trusted-hosts1"] != "0.0.0.0 0.0.0.0"


def test_fortigate_clean_has_no_planted_issues_entries() -> None:
    ground_truth = get_planted_issues("fortigate_clean")
    assert ground_truth["rules"] == []
