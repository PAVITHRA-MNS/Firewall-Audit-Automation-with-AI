"""Bridges our in-process MCP servers' tools into LangChain `StructuredTool`
objects, using the `mcp` client SDK's own types directly rather than adding the
optional `langchain-mcp-adapters` dependency (not in the approved tech stack)."""

from __future__ import annotations

from typing import Any

from langchain_core.tools import StructuredTool
from mcp.server.mcpserver import MCPServer
from mcp.types import CallToolResult


def _make_coroutine(server: MCPServer, tool_name: str) -> Any:
    async def _call(**kwargs: Any) -> str:
        result = await server.call_tool(tool_name, kwargs)
        if isinstance(result, CallToolResult) and result.content:
            block = result.content[0]
            text = getattr(block, "text", None)
            if isinstance(text, str):
                return text
        return "{}"

    return _call


def mcp_server_as_langchain_tools(server: MCPServer, tool_names: list[Any]) -> list[StructuredTool]:
    """Wrap every tool in `tool_names` (from `await server.list_tools()`) as a
    LangChain StructuredTool whose execution calls back into `server.call_tool()`,
    so the full read-only guard / error-boundary chain still applies."""
    tools = []
    for mcp_tool in tool_names:
        tools.append(
            StructuredTool.from_function(
                coroutine=_make_coroutine(server, mcp_tool.name),
                name=mcp_tool.name,
                description=mcp_tool.description or mcp_tool.name,
                args_schema=dict(mcp_tool.input_schema),
            )
        )
    return tools


async def load_mcp_tools(server: MCPServer) -> list[StructuredTool]:
    """Convenience: list every tool on `server` and bridge them all at once."""
    mcp_tools = await server.list_tools()
    return mcp_server_as_langchain_tools(server, mcp_tools)
