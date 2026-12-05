"""respx-based unit tests for the retry/error-handling behaviour in clients/base.py,
independent of the mock FastAPI servers."""

from __future__ import annotations

import httpx
import pytest
import respx

from fwaudit.clients.base import FirewallApiError
from fwaudit.clients.fortigate import FortiGateClient
from fwaudit.config import AuthMethod, TargetConfig, Vendor

pytestmark = pytest.mark.asyncio


@pytest.fixture
def target(monkeypatch: pytest.MonkeyPatch) -> TargetConfig:
    monkeypatch.setenv("FG_TOKEN", "tok")
    return TargetConfig(
        name="fg",
        vendor=Vendor.FORTIGATE,
        host="fgt.example",
        port=443,
        auth_method=AuthMethod.TOKEN,
        token_env_var="FG_TOKEN",
        vdom="root",
    )


@respx.mock
async def test_retries_transient_server_errors_then_succeeds(target: TargetConfig) -> None:
    route = respx.get("https://fgt.example:443/api/v2/monitor/system/status").mock(
        side_effect=[
            httpx.Response(500),
            httpx.Response(502),
            httpx.Response(
                200, json={"results": {"hostname": "fgt-lab"}, "status": "success"}
            ),
        ]
    )
    client = FortiGateClient(target)
    status = await client.get_system_status()
    assert status["hostname"] == "fgt-lab"
    assert route.call_count == 3
    await client.aclose()


@respx.mock
async def test_gives_up_after_max_retries_on_persistent_server_error(
    target: TargetConfig,
) -> None:
    route = respx.get("https://fgt.example:443/api/v2/monitor/system/status").mock(
        return_value=httpx.Response(503)
    )
    client = FortiGateClient(target)
    with pytest.raises(httpx.TransportError):
        await client.get_system_status()
    assert route.call_count == 3  # default max_retries
    await client.aclose()


@respx.mock
async def test_client_error_is_not_retried(target: TargetConfig) -> None:
    route = respx.get("https://fgt.example:443/api/v2/cmdb/firewall/policy").mock(
        return_value=httpx.Response(404, json={"status": "error", "http_status": 404})
    )
    client = FortiGateClient(target)
    with pytest.raises(FirewallApiError) as exc_info:
        await client.get_policies()
    assert exc_info.value.status_code == 404
    assert route.call_count == 1
    await client.aclose()
