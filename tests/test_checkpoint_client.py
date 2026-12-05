"""Integration tests: CheckPointClient pulling the full checkpoint_a dataset from the
mock server over an in-process ASGI transport, including automatic session handling."""

from __future__ import annotations

import httpx
import pytest
from fastapi import FastAPI

from fwaudit.clients.checkpoint import CheckPointClient
from fwaudit.config import AuthMethod, TargetConfig, Vendor

pytestmark = pytest.mark.asyncio


@pytest.fixture
def target(monkeypatch: pytest.MonkeyPatch) -> TargetConfig:
    monkeypatch.setenv("CP_KEY", "mock-checkpoint-key")
    return TargetConfig(
        name="cp-lab",
        vendor=Vendor.CHECKPOINT,
        host="cp.example",
        port=443,
        auth_method=AuthMethod.API_KEY,
        api_key_env_var="CP_KEY",
    )


def _client(checkpoint_app: FastAPI, target: TargetConfig) -> CheckPointClient:
    transport = httpx.ASGITransport(app=checkpoint_app)
    return CheckPointClient(target, transport=transport)


async def test_context_manager_logs_in_and_out(
    checkpoint_app: FastAPI, target: TargetConfig
) -> None:
    async with _client(checkpoint_app, target) as client:
        assert client._sid is not None
        sid = client._sid
        assert sid in checkpoint_app.state.sessions
    assert client._sid is None
    assert sid not in checkpoint_app.state.sessions


async def test_logs_out_even_if_an_error_is_raised_inside_the_block(
    checkpoint_app: FastAPI, target: TargetConfig
) -> None:
    client = _client(checkpoint_app, target)
    with pytest.raises(RuntimeError, match="boom"):
        async with client:
            sid = client._sid
            raise RuntimeError("boom")
    assert sid is not None
    assert sid not in checkpoint_app.state.sessions


async def test_pulls_full_rulebase_with_pagination_and_object_dictionary(
    checkpoint_app: FastAPI, target: TargetConfig
) -> None:
    async with _client(checkpoint_app, target) as client:
        layers = await client.get_access_layers()
        assert layers[0]["name"] == "Network"

        rulebase = await client.get_rulebase("Network", page_size=7)
        assert len(rulebase["rules"]) == 41
        assert [r["rule-number"] for r in rulebase["rules"]] == list(range(1, 42))
        assert len(rulebase["objects_by_uid"]) > 0

        hosts = await client.get_objects("hosts")
        assert len(hosts) == 6

        networks = await client.get_objects("networks")
        assert len(networks) == 10

        gateways = await client.get_gateways()
        assert gateways[0]["name"] == "cp-gw-lab"


async def test_bad_credentials_rejected(
    checkpoint_app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fwaudit.clients.base import FirewallApiError

    monkeypatch.setenv("CP_KEY", "wrong-key")
    bad_target = TargetConfig(
        name="cp-lab",
        vendor=Vendor.CHECKPOINT,
        host="cp.example",
        port=443,
        auth_method=AuthMethod.API_KEY,
        api_key_env_var="CP_KEY",
    )
    client = _client(checkpoint_app, bad_target)
    with pytest.raises(FirewallApiError) as exc_info:
        await client.login()
    assert exc_info.value.status_code == 400
    await client.aclose()


async def test_client_never_sends_a_write_command(
    checkpoint_app: FastAPI, target: TargetConfig
) -> None:
    from fwaudit.clients.base import ReadOnlyViolation

    async with _client(checkpoint_app, target) as client:
        with pytest.raises(ReadOnlyViolation):
            await client.request("POST", "/web_api/set-access-rule", json={"name": "evil"})
