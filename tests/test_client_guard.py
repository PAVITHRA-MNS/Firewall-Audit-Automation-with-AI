"""Unit tests for the read-only allowlist guard in both vendor clients.

These must pass without any network/mock server involved: `guard()` raises before a
request is ever sent, so a client misconfiguration or a programming mistake can never
reach a real firewall.
"""

from __future__ import annotations

import pytest

from fwaudit.clients.base import ReadOnlyViolation
from fwaudit.clients.checkpoint import CheckPointClient
from fwaudit.clients.fortigate import FortiGateClient
from fwaudit.config import AuthMethod, TargetConfig, Vendor


@pytest.fixture
def fortigate_target(monkeypatch: pytest.MonkeyPatch) -> TargetConfig:
    monkeypatch.setenv("FG_TOKEN", "test-token")
    return TargetConfig(
        name="fg1",
        vendor=Vendor.FORTIGATE,
        host="fgt.example",
        port=443,
        auth_method=AuthMethod.TOKEN,
        token_env_var="FG_TOKEN",
        vdom="root",
    )


@pytest.fixture
def checkpoint_target(monkeypatch: pytest.MonkeyPatch) -> TargetConfig:
    monkeypatch.setenv("CP_KEY", "test-key")
    return TargetConfig(
        name="cp1",
        vendor=Vendor.CHECKPOINT,
        host="cp.example",
        port=443,
        auth_method=AuthMethod.API_KEY,
        api_key_env_var="CP_KEY",
    )


@pytest.mark.parametrize("method", ["GET"])
def test_fortigate_guard_allows_get(method: str, fortigate_target: TargetConfig) -> None:
    client = FortiGateClient(fortigate_target)
    client.guard(method, "/api/v2/cmdb/firewall/policy", None)  # must not raise


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH"])
def test_fortigate_guard_blocks_writes(method: str, fortigate_target: TargetConfig) -> None:
    client = FortiGateClient(fortigate_target)
    with pytest.raises(ReadOnlyViolation):
        client.guard(method, "/api/v2/cmdb/firewall/policy", {"name": "evil"})


@pytest.mark.parametrize(
    "path",
    [
        "/web_api/login",
        "/web_api/logout",
        "/web_api/show-access-rulebase",
        "/web_api/show-hosts",
        "/web_api/show-packages",
    ],
)
def test_checkpoint_guard_allows_login_logout_and_show(
    path: str, checkpoint_target: TargetConfig
) -> None:
    client = CheckPointClient(checkpoint_target)
    client.guard("POST", path, {})  # must not raise


@pytest.mark.parametrize(
    "path",
    [
        "/web_api/set-access-rule",
        "/web_api/add-host",
        "/web_api/delete-host",
        "/web_api/publish",
        "/web_api/install-policy",
        "/web_api/set-global-properties",
    ],
)
def test_checkpoint_guard_blocks_mutating_commands(
    path: str, checkpoint_target: TargetConfig
) -> None:
    client = CheckPointClient(checkpoint_target)
    with pytest.raises(ReadOnlyViolation):
        client.guard("POST", path, {})


def test_fortigate_client_rejects_non_fortigate_target(
    checkpoint_target: TargetConfig,
) -> None:
    with pytest.raises(ValueError, match="not a fortigate target"):
        FortiGateClient(checkpoint_target)


def test_checkpoint_client_rejects_non_checkpoint_target(
    fortigate_target: TargetConfig,
) -> None:
    with pytest.raises(ValueError, match="not a checkpoint target"):
        CheckPointClient(fortigate_target)
