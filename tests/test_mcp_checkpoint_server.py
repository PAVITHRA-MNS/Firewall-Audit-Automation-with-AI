"""Tests for the Check Point MCP server: tool behaviour, sid handling (never
exposed), and the error boundary."""

from __future__ import annotations

import httpx
import pytest
from fastapi import FastAPI
from mcp.server.mcpserver import MCPServer

from fwaudit.config import AuthMethod, TargetConfig, Vendor
from fwaudit.mcp_servers.checkpoint_server import create_checkpoint_mcp_server
from tests.conftest_mcp import tool_json

pytestmark = pytest.mark.asyncio


@pytest.fixture
def target(monkeypatch: pytest.MonkeyPatch) -> TargetConfig:
    monkeypatch.setenv("CP_KEY", "mock-checkpoint-key")
    return TargetConfig(
        name="cp-lab",
        vendor=Vendor.CHECKPOINT,
        host="cp",
        port=443,
        auth_method=AuthMethod.API_KEY,
        api_key_env_var="CP_KEY",
    )


@pytest.fixture
def server(checkpoint_app: FastAPI, target: TargetConfig) -> MCPServer:
    def transport_factory(_: TargetConfig) -> httpx.AsyncBaseTransport:
        return httpx.ASGITransport(app=checkpoint_app)

    return create_checkpoint_mcp_server(targets=[target], transport_factory=transport_factory)


async def test_list_targets_never_includes_secret(server: MCPServer) -> None:
    result = await server.call_tool("list_checkpoint_targets", {})
    data = tool_json(result)
    assert data["targets"] == [{"name": "cp-lab", "host": "cp", "port": 443, "domain": None}]
    assert "mock-checkpoint-key" not in result.content[0].text  # type: ignore[union-attr]


async def test_list_policy_packages(server: MCPServer) -> None:
    result = await server.call_tool("list_policy_packages", {"target": "cp-lab"})
    data = tool_json(result)
    assert data["result"][0]["name"] == "Standard"


async def test_get_access_layers(server: MCPServer) -> None:
    result = await server.call_tool("get_checkpoint_access_layers", {"target": "cp-lab"})
    data = tool_json(result)
    assert data["result"][0]["name"] == "Network"


async def test_get_rulebase_pages_and_flattens_sections(server: MCPServer) -> None:
    result = await server.call_tool(
        "get_checkpoint_rulebase", {"target": "cp-lab", "layer": "Network", "page_size": 10}
    )
    data = tool_json(result)
    assert len(data["result"]["rules"]) == 41
    assert len(data["result"]["objects_by_uid"]) > 0
    # no sid, no nested section wrappers in the response given back to the LLM
    assert "sid" not in result.content[0].text  # type: ignore[union-attr]


async def test_get_objects_hosts(server: MCPServer) -> None:
    result = await server.call_tool(
        "get_checkpoint_objects", {"target": "cp-lab", "object_type": "hosts"}
    )
    data = tool_json(result)
    assert len(data["result"]) == 6


async def test_get_objects_rejects_unknown_object_type(server: MCPServer) -> None:
    result = await server.call_tool(
        "get_checkpoint_objects", {"target": "cp-lab", "object_type": "bogus"}
    )
    data = tool_json(result)
    assert data["error"] is True
    assert data["error_type"] == "ValueError"


async def test_get_gateways(server: MCPServer) -> None:
    result = await server.call_tool("get_checkpoint_gateways", {"target": "cp-lab"})
    data = tool_json(result)
    assert data["result"][0]["name"] == "cp-gw-lab"


async def test_unknown_target_returns_structured_error(server: MCPServer) -> None:
    result = await server.call_tool("list_policy_packages", {"target": "nope"})
    data = tool_json(result)
    assert data["error"] is True
    assert data["error_type"] == "KeyError"


async def test_bad_credentials_returns_structured_error_without_leaking_key(
    checkpoint_app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CP_KEY", "wrong-key")
    bad_target = TargetConfig(
        name="cp-lab",
        vendor=Vendor.CHECKPOINT,
        host="cp",
        port=443,
        auth_method=AuthMethod.API_KEY,
        api_key_env_var="CP_KEY",
    )

    def transport_factory(_: TargetConfig) -> httpx.AsyncBaseTransport:
        return httpx.ASGITransport(app=checkpoint_app)

    server = create_checkpoint_mcp_server(targets=[bad_target], transport_factory=transport_factory)
    result = await server.call_tool("list_policy_packages", {"target": "cp-lab"})
    data = tool_json(result)
    assert data["error"] is True
    assert data["error_type"] == "FirewallApiError"
    assert "wrong-key" not in result.content[0].text  # type: ignore[union-attr]


async def test_session_is_not_left_open_after_a_tool_call(
    checkpoint_app: FastAPI, server: MCPServer
) -> None:
    await server.call_tool("list_policy_packages", {"target": "cp-lab"})
    assert checkpoint_app.state.sessions == set()
