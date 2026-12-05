"""Tests for the audit-analysis MCP server: snapshot caching, checks/compliance
tools, rule detail lookup, snapshot diffing, resources, and prompts."""

from __future__ import annotations

import pytest
from mcp.server.mcpserver import MCPServer

from fwaudit.mcp_servers.audit_server import create_audit_mcp_server
from tests.conftest_mcp import tool_json

pytestmark = pytest.mark.asyncio


@pytest.fixture
def server() -> MCPServer:
    return create_audit_mcp_server()


async def test_collect_and_normalize_returns_compact_summary_not_full_data(
    server: MCPServer,
) -> None:
    result = await server.call_tool("collect_and_normalize", {"target": "fortigate_a"})
    data = tool_json(result)
    assert data["vendor"] == "fortigate"
    assert data["rule_count"] == 41
    assert "snapshot_id" in data
    # The full ruleset must never be inlined in the tool response.
    assert "rules" not in data
    assert "srcaddr" not in result.content[0].text  # type: ignore[union-attr]


async def test_unknown_target_or_fixture_returns_structured_error(server: MCPServer) -> None:
    result = await server.call_tool("collect_and_normalize", {"target": "not-a-real-thing"})
    data = tool_json(result)
    assert data["error"] is True
    assert data["error_type"] == "KeyError"


async def test_list_available_checks(server: MCPServer) -> None:
    result = await server.call_tool("list_available_checks", {})
    data = tool_json(result)
    assert len(data["checks"]) == 16
    assert {"id", "title", "severity"}.issubset(data["checks"][0].keys())


async def test_run_check_against_snapshot(server: MCPServer) -> None:
    summary = tool_json(await server.call_tool("collect_and_normalize", {"target": "fortigate_a"}))
    result = await server.call_tool(
        "run_check", {"snapshot_id": summary["snapshot_id"], "check_id": "ANY-ANY-ALLOW"}
    )
    data = tool_json(result)
    assert len(data["findings"]) == 1
    assert data["findings"][0]["check_id"] == "ANY-ANY-ALLOW"


async def test_run_check_unknown_check_id_is_a_structured_error(server: MCPServer) -> None:
    summary = tool_json(await server.call_tool("collect_and_normalize", {"target": "fortigate_a"}))
    result = await server.call_tool(
        "run_check", {"snapshot_id": summary["snapshot_id"], "check_id": "NOT-A-CHECK"}
    )
    data = tool_json(result)
    assert data["error"] is True
    assert data["error_type"] == "KeyError"


async def test_run_all_checks_against_snapshot(server: MCPServer) -> None:
    summary = tool_json(await server.call_tool("collect_and_normalize", {"target": "fortigate_a"}))
    result = await server.call_tool("run_all_checks", {"snapshot_id": summary["snapshot_id"]})
    data = tool_json(result)
    assert len(data["findings"]) > 40


async def test_run_all_checks_unknown_snapshot_is_structured_error(server: MCPServer) -> None:
    result = await server.call_tool("run_all_checks", {"snapshot_id": "does-not-exist"})
    data = tool_json(result)
    assert data["error"] is True
    assert data["error_type"] == "KeyError"


async def test_map_to_compliance(server: MCPServer) -> None:
    summary = tool_json(await server.call_tool("collect_and_normalize", {"target": "fortigate_a"}))
    result = await server.call_tool(
        "map_to_compliance",
        {"snapshot_id": summary["snapshot_id"], "framework": "PCI-DSS 4.0"},
    )
    data = tool_json(result)
    assert data["framework"] == "PCI-DSS 4.0"
    assert len(data["controls"]) == 6


async def test_map_to_compliance_unknown_framework(server: MCPServer) -> None:
    summary = tool_json(await server.call_tool("collect_and_normalize", {"target": "fortigate_a"}))
    result = await server.call_tool(
        "map_to_compliance", {"snapshot_id": summary["snapshot_id"], "framework": "bogus"}
    )
    data = tool_json(result)
    assert data["error"] is True
    assert data["error_type"] == "ValueError"


async def test_get_rule_details_resolves_objects(server: MCPServer) -> None:
    summary = tool_json(await server.call_tool("collect_and_normalize", {"target": "fortigate_a"}))
    result = await server.call_tool(
        "get_rule_details", {"snapshot_id": summary["snapshot_id"], "rule_id": "fw-7"}
    )
    data = tool_json(result)
    assert data["rule"]["vendor_rule_id"] == "7"
    assert any(o["name"] == "web-server-1" for o in data["dst_addr_objects"])
    assert any(o["name"] == "HTTP" for o in data["service_objects"])


async def test_get_rule_details_unknown_rule_id(server: MCPServer) -> None:
    summary = tool_json(await server.call_tool("collect_and_normalize", {"target": "fortigate_a"}))
    result = await server.call_tool(
        "get_rule_details", {"snapshot_id": summary["snapshot_id"], "rule_id": "fw-9999"}
    )
    data = tool_json(result)
    assert data["error"] is True
    assert data["error_type"] == "KeyError"


async def test_compare_snapshots(server: MCPServer) -> None:
    summary_a = tool_json(
        await server.call_tool("collect_and_normalize", {"target": "fortigate_a"})
    )
    summary_b = tool_json(
        await server.call_tool("collect_and_normalize", {"target": "fortigate_clean"})
    )
    result = await server.call_tool(
        "compare_snapshots",
        {"snapshot_id_a": summary_a["snapshot_id"], "snapshot_id_b": summary_b["snapshot_id"]},
    )
    data = tool_json(result)
    assert data["removed"]  # fortigate_a has many rules fortigate_clean doesn't
    assert set(data["added"]) == set()  # fortigate_clean's rule-numbers are a subset
    assert "1" in data["changed"]  # rule 1 differs in content between datasets


async def test_check_catalogue_resource(server: MCPServer) -> None:
    import json

    contents = await server.read_resource("checks://catalogue")
    assert contents
    catalogue = json.loads(contents[0].content)
    assert len(catalogue) == 16


async def test_compliance_frameworks_resource(server: MCPServer) -> None:
    import json

    contents = await server.read_resource("compliance://frameworks")
    frameworks = json.loads(contents[0].content)
    assert set(frameworks) == {"CIS Firewall", "PCI-DSS 4.0", "NIST 800-53"}


async def test_full_audit_prompt(server: MCPServer) -> None:
    result = await server.get_prompt("full_audit", {"target": "fortigate_a"})
    text = result.messages[0].content.text  # type: ignore[union-attr]
    assert "fortigate_a" in text
    assert "collect_and_normalize" in text


async def test_single_rule_review_prompt(server: MCPServer) -> None:
    result = await server.get_prompt(
        "single_rule_review", {"snapshot_id": "abc123", "rule_id": "fw-7"}
    )
    text = result.messages[0].content.text  # type: ignore[union-attr]
    assert "fw-7" in text
    assert "get_rule_details" in text
