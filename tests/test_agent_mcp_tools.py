"""Tests for the MCP-to-LangChain tool bridge (no langchain-mcp-adapters dependency)."""

from __future__ import annotations

import json

import pytest

from fwaudit.agent.mcp_tools import load_mcp_tools
from fwaudit.mcp_servers.audit_server import create_audit_mcp_server

pytestmark = pytest.mark.asyncio


async def test_bridges_every_tool() -> None:
    server = create_audit_mcp_server()
    tools = await load_mcp_tools(server)
    assert {t.name for t in tools} == {
        "collect_and_normalize",
        "list_available_checks",
        "run_check",
        "run_all_checks",
        "map_to_compliance",
        "get_rule_details",
        "compare_snapshots",
    }


async def test_bridged_tool_executes_through_the_real_mcp_server() -> None:
    server = create_audit_mcp_server()
    tools = await load_mcp_tools(server)
    collect_tool = next(t for t in tools if t.name == "collect_and_normalize")

    result = await collect_tool.ainvoke({"target": "fortigate_a"})
    data = json.loads(result)
    assert data["vendor"] == "fortigate"
    assert "snapshot_id" in data


async def test_bridged_tool_surfaces_structured_errors_not_exceptions() -> None:
    server = create_audit_mcp_server()
    tools = await load_mcp_tools(server)
    collect_tool = next(t for t in tools if t.name == "collect_and_normalize")

    result = await collect_tool.ainvoke({"target": "does-not-exist"})
    data = json.loads(result)
    assert data["error"] is True
