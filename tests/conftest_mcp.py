"""Shared helpers for MCP server tests."""

from __future__ import annotations

import json
from typing import Any

from mcp.types import CallToolResult


def tool_json(result: CallToolResult) -> Any:
    """Parse an MCP tool call's text content as JSON."""
    assert result.content, "tool call returned no content"
    return json.loads(result.content[0].text)  # type: ignore[union-attr]
