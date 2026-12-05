"""Tests for the Check Point normalizer, against the checkpoint_a mock dataset."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from fwaudit.config import AuthMethod, TargetConfig, Vendor
from fwaudit.models import (
    AddressType,
    Firewall,
    LoggingLevel,
    RuleAction,
    ScheduleType,
    ServiceProtocol,
)
from fwaudit.normalizers import normalize_checkpoint


@pytest.fixture
def target(monkeypatch: pytest.MonkeyPatch) -> TargetConfig:
    monkeypatch.setenv("CP_KEY", "x")
    return TargetConfig(
        name="cp-lab",
        vendor=Vendor.CHECKPOINT,
        host="h",
        port=443,
        auth_method=AuthMethod.API_KEY,
        api_key_env_var="CP_KEY",
    )


@pytest.fixture
def firewall(target: TargetConfig) -> Firewall:
    from mock_servers.fixtures import get_fixture

    raw = get_fixture("checkpoint_a")
    return normalize_checkpoint(target, raw, collected_at=datetime.now(UTC))


def test_basic_metadata(firewall: Firewall) -> None:
    assert firewall.vendor is Vendor.CHECKPOINT
    assert firewall.hostname == "h"


def test_rule_count_and_ordering(firewall: Firewall) -> None:
    assert len(firewall.rules) == 41
    assert [r.position for r in firewall.rules] == list(range(1, 42))


def test_any_any_allow_rule_canonicalised(firewall: Firewall) -> None:
    rule = next(r for r in firewall.rules if r.position == 1)
    assert rule.src_addrs == ["any"]
    assert rule.dst_addrs == ["any"]
    assert rule.services == ["any"]
    assert rule.action is RuleAction.ALLOW


def test_action_mapping(firewall: Firewall) -> None:
    deny_rule = next(r for r in firewall.rules if r.position == 12)
    assert deny_rule.action is RuleAction.DENY


def test_host_vs_subnet_classification(firewall: Firewall) -> None:
    host = next(a for a in firewall.addresses if a.name == "web-server-1")
    assert host.type is AddressType.HOST
    assert host.ip == "10.20.0.10"

    subnet = next(a for a in firewall.addresses if a.name == "internal-net")
    assert subnet.type is AddressType.SUBNET
    assert subnet.subnet == "10.10.0.0/16"


def test_address_group_resolves_members(firewall: Firewall) -> None:
    group = next(a for a in firewall.addresses if a.name == "web-servers")
    assert group.type is AddressType.GROUP
    assert set(group.resolved_members or []) == {"web-server-1", "web-server-2"}


def test_service_parsed_with_port(firewall: Firewall) -> None:
    svc = next(s for s in firewall.services if s.name == "HTTPS")
    assert svc.protocol is ServiceProtocol.TCP
    assert svc.ports[0].start == 443
    assert svc.ports[0].end == 443


def test_logging_mapping(firewall: Firewall) -> None:
    logged_rule = next(r for r in firewall.rules if r.position == 1)
    assert logged_rule.logging is LoggingLevel.ALL
    unlogged_rule = next(r for r in firewall.rules if r.position == 11)
    assert unlogged_rule.logging is LoggingLevel.NONE


def test_disabled_rule(firewall: Firewall) -> None:
    rule = next(r for r in firewall.rules if r.position == 10)
    assert rule.enabled is False


def test_schedules_normalized_including_recurrence(firewall: Firewall) -> None:
    onetime = next(s for s in firewall.schedules if s.name == "expired-promo")
    assert onetime.type is ScheduleType.ONCE
    assert onetime.start == "2023-01-01T00:00:00"

    recurring = next(s for s in firewall.schedules if s.name == "weekend-maintenance")
    assert recurring.type is ScheduleType.RECURRING
    assert recurring.days == ["sat", "sun"]
    assert recurring.time_start == "01:00"


def test_rule_schedule_reference(firewall: Firewall) -> None:
    scheduled_rule = next(r for r in firewall.rules if r.position == 23)
    assert scheduled_rule.schedule == "expired-promo"


def test_hit_counts_not_available_for_checkpoint(firewall: Firewall) -> None:
    assert all(r.hit_count is None for r in firewall.rules)


def test_hardening_not_populated_for_checkpoint(firewall: Firewall) -> None:
    assert firewall.hardening is None
