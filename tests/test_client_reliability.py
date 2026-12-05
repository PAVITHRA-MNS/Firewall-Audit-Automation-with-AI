"""Tests for the reliability guardrails in clients/base.py: per-client concurrency
limiting, the circuit breaker, and the loud TLS-verification-disabled warning."""

from __future__ import annotations

import asyncio

import httpx
import pytest
import respx

from fwaudit.clients.base import (
    _CIRCUIT_BREAKER_FAILURE_THRESHOLD,
    _MAX_CONCURRENT_REQUESTS,
    CircuitOpenError,
)
from fwaudit.clients.fortigate import FortiGateClient
from fwaudit.config import AuthMethod, TargetConfig, Vendor

pytestmark = pytest.mark.asyncio


@pytest.fixture
def target(monkeypatch: pytest.MonkeyPatch) -> TargetConfig:
    monkeypatch.setenv("FG_TOK", "tok")
    return TargetConfig(
        name="fg",
        vendor=Vendor.FORTIGATE,
        host="fgt.example",
        port=443,
        auth_method=AuthMethod.TOKEN,
        token_env_var="FG_TOK",
        vdom="root",
    )


@respx.mock
async def test_concurrency_is_bounded_per_client(target: TargetConfig) -> None:
    in_flight = 0
    max_in_flight = 0

    async def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal in_flight, max_in_flight
        in_flight += 1
        max_in_flight = max(max_in_flight, in_flight)
        await asyncio.sleep(0.02)
        in_flight -= 1
        return httpx.Response(200, json={"results": {}, "status": "success"})

    respx.get("https://fgt.example:443/api/v2/monitor/system/status").mock(
        side_effect=_handler
    )
    client = FortiGateClient(target)
    await asyncio.gather(*(client.get_system_status() for _ in range(_MAX_CONCURRENT_REQUESTS * 3)))
    assert max_in_flight <= _MAX_CONCURRENT_REQUESTS
    await client.aclose()


@respx.mock
async def test_circuit_breaker_opens_after_consecutive_failures(target: TargetConfig) -> None:
    respx.get("https://fgt.example:443/api/v2/monitor/system/status").mock(
        return_value=httpx.Response(503)
    )
    client = FortiGateClient(target)

    # Each call exhausts its own retries (3 attempts) and fails; after enough
    # separate calls fail consecutively, the breaker should open.
    for _ in range(_CIRCUIT_BREAKER_FAILURE_THRESHOLD):
        with pytest.raises(httpx.TransportError):
            await client.get_system_status()

    with pytest.raises(CircuitOpenError):
        await client.get_system_status()
    await client.aclose()


@respx.mock
async def test_circuit_breaker_closes_after_a_success(target: TargetConfig) -> None:
    route = respx.get("https://fgt.example:443/api/v2/monitor/system/status")
    client = FortiGateClient(target)

    route.mock(return_value=httpx.Response(503))
    for _ in range(_CIRCUIT_BREAKER_FAILURE_THRESHOLD - 1):
        with pytest.raises(httpx.TransportError):
            await client.get_system_status()

    route.mock(return_value=httpx.Response(200, json={"results": {}, "status": "success"}))
    await client.get_system_status()  # succeeds, resets the failure count

    route.mock(return_value=httpx.Response(503))
    with pytest.raises(httpx.TransportError):
        await client.get_system_status()  # one failure after a reset: breaker stays closed
    await client.aclose()


async def test_disabling_tls_verification_logs_a_warning(
    target: TargetConfig, capsys: pytest.CaptureFixture[str]
) -> None:
    from fwaudit.logging_config import configure_logging

    configure_logging("DEBUG")
    insecure_target = target.model_copy(update={"verify_tls": False})
    client = FortiGateClient(insecure_target)
    captured = capsys.readouterr()
    assert "tls_verification_disabled" in captured.out
    await client.aclose()
