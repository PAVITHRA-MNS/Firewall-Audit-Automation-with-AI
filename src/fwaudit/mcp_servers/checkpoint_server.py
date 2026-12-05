"""MCP server exposing read-only Check Point tools.

Session login/logout is handled entirely inside each tool call via
`CheckPointClient`'s async context manager — the sid is never returned to a caller,
let alone to the LLM.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

import httpx
from mcp.server.mcpserver import MCPServer

from fwaudit.clients.checkpoint import CheckPointClient
from fwaudit.config import TargetConfig, Vendor, get_settings
from fwaudit.mcp_servers.common import guarded, resolve_target

TransportFactory = Callable[[TargetConfig], httpx.AsyncBaseTransport | None]

_OBJECT_TYPES = (
    "hosts",
    "networks",
    "groups",
    "services-tcp",
    "services-udp",
    "service-groups",
    "gateways-and-servers",
)


def _load_checkpoint_targets() -> list[TargetConfig]:
    try:
        targets = get_settings().load_targets()
    except FileNotFoundError:
        return []
    return [t for t in targets if t.vendor is Vendor.CHECKPOINT]


async def _call(
    target_name: str,
    targets: dict[str, TargetConfig],
    transport_factory: TransportFactory | None,
    fn: Callable[[CheckPointClient], Awaitable[Any]],
) -> dict[str, Any]:
    async def _run() -> dict[str, Any]:
        target = resolve_target(target_name, targets)
        transport = transport_factory(target) if transport_factory else None
        async with CheckPointClient(target, transport=transport) as client:
            result = await fn(client)
        return {"target": target_name, "result": result}

    return await guarded(_run)


def create_checkpoint_mcp_server(
    *,
    targets: list[TargetConfig] | None = None,
    transport_factory: TransportFactory | None = None,
) -> MCPServer:
    """Build the Check Point MCP server. See `create_fortigate_mcp_server` for the
    `targets`/`transport_factory` testing-injection convention."""
    server = MCPServer(
        "fwaudit-checkpoint",
        instructions=(
            "Read-only tools for Check Point firewalls. Every tool only ever calls "
            "login, show-*, and logout; there is no way to change device "
            "configuration through this server."
        ),
    )
    resolved = {
        t.name: t for t in (targets if targets is not None else _load_checkpoint_targets())
    }

    @server.tool()
    async def list_checkpoint_targets() -> dict[str, Any]:
        """List the configured Check Point targets available to the other tools in
        this server (name, host, port, domain). Never returns credentials."""
        return {
            "targets": [
                {"name": t.name, "host": t.host, "port": t.port, "domain": t.domain}
                for t in resolved.values()
            ]
        }

    @server.tool()
    async def list_policy_packages(target: str) -> dict[str, Any]:
        """List policy packages configured on `target`."""
        return await _call(
            target, resolved, transport_factory, lambda c: c.list_policy_packages()
        )

    @server.tool()
    async def get_checkpoint_access_layers(target: str) -> dict[str, Any]:
        """List access layers (rulebases) configured on `target`."""
        return await _call(
            target, resolved, transport_factory, lambda c: c.get_access_layers()
        )

    @server.tool()
    async def get_checkpoint_rulebase(
        target: str, layer: str, page_size: int = 50
    ) -> dict[str, Any]:
        """Get the full access rulebase for `layer` on `target`, paging through
        `show-access-rulebase` as needed and flattening Check Point's section
        hierarchy. Returns `{"rules": [...], "objects_by_uid": {...}}`: rule entries
        reference addresses/services/schedules by uid, resolved in `objects_by_uid`
        so names/CIDRs/ports don't have to be looked up separately."""
        return await _call(
            target,
            resolved,
            transport_factory,
            lambda c: c.get_rulebase(layer, page_size=page_size),
        )

    @server.tool()
    async def get_checkpoint_objects(target: str, object_type: str) -> dict[str, Any]:
        """List Check Point objects of `object_type` on `target`.

        `object_type` must be one of: hosts, networks, groups, services-tcp,
        services-udp, service-groups, gateways-and-servers.
        """
        if object_type not in _OBJECT_TYPES:
            return {
                "error": True,
                "error_type": "ValueError",
                "message": f"object_type must be one of {_OBJECT_TYPES}, got {object_type!r}",
            }
        return await _call(
            target, resolved, transport_factory, lambda c: c.get_objects(object_type)
        )

    @server.tool()
    async def get_checkpoint_gateways(target: str) -> dict[str, Any]:
        """List gateways and servers managed on `target`."""
        return await _call(target, resolved, transport_factory, lambda c: c.get_gateways())

    return server


app = create_checkpoint_mcp_server()
