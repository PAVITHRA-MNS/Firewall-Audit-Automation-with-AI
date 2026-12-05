"""MCP servers exposing read-only firewall tools and analysis tools over
normalised data. Each module exposes a `create_*_mcp_server()` factory (for testing
with injected targets/transports) and a module-level `app` built from it."""

from fwaudit.mcp_servers.audit_server import create_audit_mcp_server
from fwaudit.mcp_servers.checkpoint_server import create_checkpoint_mcp_server
from fwaudit.mcp_servers.fortigate_server import create_fortigate_mcp_server

__all__ = [
    "create_audit_mcp_server",
    "create_checkpoint_mcp_server",
    "create_fortigate_mcp_server",
]
