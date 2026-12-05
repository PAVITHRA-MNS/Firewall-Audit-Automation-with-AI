"""Integration tests: FortiGateClient pulling the full fortigate_a dataset from the
mock server over an in-process ASGI transport (no real sockets)."""

from __future__ import annotations

import httpx
import pytest
from fastapi import FastAPI

from fwaudit.clients.base import FirewallApiError
from fwaudit.clients.fortigate import FortiGateClient
from fwaudit.config import AuthMethod, TargetConfig, Vendor

pytestmark = pytest.mark.asyncio


@pytest.fixture
def target(monkeypatch: pytest.MonkeyPatch) -> TargetConfig:
    monkeypatch.setenv("FG_TOKEN", "mock-fortigate-token")
    return TargetConfig(
        name="fgt-lab",
        vendor=Vendor.FORTIGATE,
        host="fgt.example",
        port=443,
        auth_method=AuthMethod.TOKEN,
        token_env_var="FG_TOKEN",
        vdom="root",
    )


@pytest.fixture
def client(fortigate_app: FastAPI, target: TargetConfig) -> FortiGateClient:
    transport = httpx.ASGITransport(app=fortigate_app)
    return FortiGateClient(target, transport=transport)


async def test_pulls_full_dataset(client: FortiGateClient) -> None:
    status = await client.get_system_status()
    assert status["hostname"] == "fgt-lab"

    interfaces = await client.get_interfaces()
    assert len(interfaces) == 4

    policies = await client.get_policies()
    assert len(policies) == 41

    addresses = await client.get_addresses()
    assert len(addresses) == 16

    groups = await client.get_address_groups()
    assert len(groups) == 2

    services = await client.get_services()
    assert len(services) == 13

    service_groups = await client.get_service_groups()
    assert len(service_groups) == 2

    schedules = await client.get_schedules()
    assert len(schedules["onetime"]) == 2
    assert len(schedules["recurring"]) == 1

    system_global = await client.get_system_global()
    assert "admin-https-redirect" in system_global

    admins = await client.get_admin_settings()
    assert admins[0]["name"] == "admin"

    hits = await client.get_policy_hits()
    assert len(hits) == 41

    await client.aclose()


async def test_filters_disabled_policies(client: FortiGateClient) -> None:
    disabled = await client.get_policies(enabled=False)
    assert len(disabled) == 1
    assert disabled[0]["name"] == "Allow-OldPartner-VPN-Access"
    await client.aclose()


async def test_pagination(client: FortiGateClient) -> None:
    page = await client.get_policies(start=0, count=5)
    assert [p["policyid"] for p in page] == [1, 2, 3, 4, 5]
    await client.aclose()


async def test_bad_token_raises_api_error(
    fortigate_app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FG_TOKEN", "wrong-token")
    target = TargetConfig(
        name="fgt-lab",
        vendor=Vendor.FORTIGATE,
        host="fgt.example",
        port=443,
        auth_method=AuthMethod.TOKEN,
        token_env_var="FG_TOKEN",
        vdom="root",
    )
    transport = httpx.ASGITransport(app=fortigate_app)
    client = FortiGateClient(target, transport=transport)
    with pytest.raises(FirewallApiError) as exc_info:
        await client.get_system_status()
    assert exc_info.value.status_code == 401
    await client.aclose()


async def test_client_never_sends_a_write_request(client: FortiGateClient) -> None:
    """The guard must block before anything reaches the (mock) device."""
    from fwaudit.clients.base import ReadOnlyViolation

    with pytest.raises(ReadOnlyViolation):
        await client.request("POST", "/api/v2/cmdb/firewall/policy", json={"name": "evil"})
    await client.aclose()
