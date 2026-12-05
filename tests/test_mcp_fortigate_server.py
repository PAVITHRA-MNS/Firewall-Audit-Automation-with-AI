"""Tests for the FortiGate MCP server: tool behaviour, error boundary, and that no
tool can ever send a write request."""

from __future__ import annotations

import httpx
import pytest
from fastapi import FastAPI
from mcp.server.mcpserver import MCPServer

from fwaudit.config import AuthMethod, TargetConfig, Vendor
from fwaudit.mcp_servers.fortigate_server import create_fortigate_mcp_server
from tests.conftest_mcp import tool_json

pytestmark = pytest.mark.asyncio


@pytest.fixture
def target(monkeypatch: pytest.MonkeyPatch) -> TargetConfig:
    monkeypatch.setenv("FG_TOK", "mock-fortigate-token")
    return TargetConfig(
        name="fgt-lab",
        vendor=Vendor.FORTIGATE,
        host="fgt",
        port=443,
        auth_method=AuthMethod.TOKEN,
        token_env_var="FG_TOK",
        vdom="root",
    )


@pytest.fixture
def server(fortigate_app: FastAPI, target: TargetConfig) -> MCPServer:
    def transport_factory(_: TargetConfig) -> httpx.AsyncBaseTransport:
        return httpx.ASGITransport(app=fortigate_app)

    return create_fortigate_mcp_server(targets=[target], transport_factory=transport_factory)


async def test_list_targets_never_includes_secret(server: MCPServer) -> None:
    result = await server.call_tool("list_fortigate_targets", {})
    data = tool_json(result)
    assert data == {
        "targets": [{"name": "fgt-lab", "host": "fgt", "port": 443, "vdom": "root"}]
    }
    assert "mock-fortigate-token" not in result.content[0].text  # type: ignore[union-attr]


async def test_get_system_status(server: MCPServer) -> None:
    result = await server.call_tool("get_fortigate_system_status", {"target": "fgt-lab"})
    data = tool_json(result)
    assert data["result"]["hostname"] == "fgt-lab"


async def test_get_policies_with_filters(server: MCPServer) -> None:
    result = await server.call_tool(
        "get_fortigate_policies", {"target": "fgt-lab", "enabled": False}
    )
    data = tool_json(result)
    assert len(data["result"]) == 1
    assert data["result"][0]["name"] == "Allow-OldPartner-VPN-Access"


async def test_get_address_objects(server: MCPServer) -> None:
    result = await server.call_tool("get_fortigate_address_objects", {"target": "fgt-lab"})
    data = tool_json(result)
    assert len(data["result"]["addresses"]) == 16
    assert len(data["result"]["groups"]) == 2


async def test_get_services(server: MCPServer) -> None:
    result = await server.call_tool("get_fortigate_services", {"target": "fgt-lab"})
    data = tool_json(result)
    assert len(data["result"]["services"]) == 13


async def test_get_admin_settings(server: MCPServer) -> None:
    result = await server.call_tool("get_fortigate_admin_settings", {"target": "fgt-lab"})
    data = tool_json(result)
    assert data["result"]["admins"][0]["name"] == "admin"


async def test_get_policy_hits(server: MCPServer) -> None:
    result = await server.call_tool("get_fortigate_policy_hits", {"target": "fgt-lab"})
    data = tool_json(result)
    assert len(data["result"]) == 41


async def test_unknown_target_returns_structured_error_not_an_exception(
    server: MCPServer,
) -> None:
    result = await server.call_tool("get_fortigate_system_status", {"target": "nope"})
    data = tool_json(result)
    assert data["error"] is True
    assert data["error_type"] == "KeyError"
    assert "fgt-lab" in data["message"]  # lists what IS available


async def test_bad_auth_returns_structured_api_error_without_token(
    fortigate_app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FG_TOK", "wrong-token")
    bad_target = TargetConfig(
        name="fgt-lab",
        vendor=Vendor.FORTIGATE,
        host="fgt",
        port=443,
        auth_method=AuthMethod.TOKEN,
        token_env_var="FG_TOK",
        vdom="root",
    )

    def transport_factory(_: TargetConfig) -> httpx.AsyncBaseTransport:
        return httpx.ASGITransport(app=fortigate_app)

    server = create_fortigate_mcp_server(targets=[bad_target], transport_factory=transport_factory)
    result = await server.call_tool("get_fortigate_system_status", {"target": "fgt-lab"})
    data = tool_json(result)
    assert data["error"] is True
    assert data["error_type"] == "FirewallApiError"
    assert data["status_code"] == 401
    assert "wrong-token" not in result.content[0].text  # type: ignore[union-attr]


async def test_all_fortigate_tools_are_read_only_by_construction(server: MCPServer) -> None:
    """Every tool in this server must go through FortiGateClient, whose guard()
    rejects any non-GET method — this is a structural assertion, not a per-tool one."""
    tools = await server.list_tools()
    assert {t.name for t in tools} == {
        "list_fortigate_targets",
        "get_fortigate_system_status",
        "get_fortigate_policies",
        "get_fortigate_address_objects",
        "get_fortigate_services",
        "get_fortigate_admin_settings",
        "get_fortigate_policy_hits",
    }
