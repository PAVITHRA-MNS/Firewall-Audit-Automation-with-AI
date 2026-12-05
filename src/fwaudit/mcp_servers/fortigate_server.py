"""MCP server exposing read-only FortiGate tools.

Every tool is a thin wrapper around `fwaudit.clients.fortigate.FortiGateClient`
(itself GET-only by construction). Tool docstrings are written for the LLM reading
them, not just for humans. All large/raw data stays here; tools return compact
dicts, never the device's full raw response unmodified.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

import httpx
from mcp.server.mcpserver import MCPServer

from fwaudit.clients.fortigate import FortiGateClient
from fwaudit.config import TargetConfig, Vendor, get_settings
from fwaudit.mcp_servers.common import guarded, resolve_target

TransportFactory = Callable[[TargetConfig], httpx.AsyncBaseTransport | None]


def _load_fortigate_targets() -> list[TargetConfig]:
    try:
        targets = get_settings().load_targets()
    except FileNotFoundError:
        return []
    return [t for t in targets if t.vendor is Vendor.FORTIGATE]


async def _call(
    target_name: str,
    targets: dict[str, TargetConfig],
    transport_factory: TransportFactory | None,
    fn: Callable[[FortiGateClient], Awaitable[Any]],
) -> dict[str, Any]:
    async def _run() -> dict[str, Any]:
        target = resolve_target(target_name, targets)
        transport = transport_factory(target) if transport_factory else None
        async with FortiGateClient(target, transport=transport) as client:
            result = await fn(client)
        return {"target": target_name, "result": result}

    outcome = await guarded(_run)
    return outcome


def create_fortigate_mcp_server(
    *,
    targets: list[TargetConfig] | None = None,
    transport_factory: TransportFactory | None = None,
) -> MCPServer:
    """Build the FortiGate MCP server.

    `targets`/`transport_factory` let tests inject fixed targets and route clients
    at an in-process mock app instead of the real network; production code leaves
    both as None (targets load from targets.yaml; clients use the real network).
    """
    server = MCPServer(
        "fwaudit-fortigate",
        instructions=(
            "Read-only tools for FortiGate firewalls. Every tool issues GET requests "
            "only; there is no way to change device configuration through this server."
        ),
    )
    resolved = {t.name: t for t in (targets if targets is not None else _load_fortigate_targets())}

    @server.tool()
    async def list_fortigate_targets() -> dict[str, Any]:
        """List the configured FortiGate targets available to the other tools in
        this server (name, host, port, vdom). Never returns credentials."""
        return {
            "targets": [
                {"name": t.name, "host": t.host, "port": t.port, "vdom": t.vdom}
                for t in resolved.values()
            ]
        }

    @server.tool()
    async def get_fortigate_system_status(target: str) -> dict[str, Any]:
        """Get system status (version, hostname, serial number) for `target`."""
        return await _call(target, resolved, transport_factory, lambda c: c.get_system_status())

    @server.tool()
    async def get_fortigate_policies(
        target: str,
        enabled: bool | None = None,
        limit: int | None = None,
        offset: int | None = None,
    ) -> dict[str, Any]:
        """List firewall policy (rule) objects for `target`.

        `enabled`: filter to only-enabled (true) or only-disabled (false) rules.
        `limit`/`offset`: page through a large ruleset instead of fetching it all at
        once. Returns raw vendor rule dicts (policyid, name, action, src/dst
        addresses, services, logging, security profiles, ...).
        """
        return await _call(
            target,
            resolved,
            transport_factory,
            lambda c: c.get_policies(enabled=enabled, start=offset, count=limit),
        )

    @server.tool()
    async def get_fortigate_address_objects(target: str) -> dict[str, Any]:
        """List firewall address objects and address groups for `target`."""

        async def fn(client: FortiGateClient) -> dict[str, Any]:
            return {
                "addresses": await client.get_addresses(),
                "groups": await client.get_address_groups(),
            }

        return await _call(target, resolved, transport_factory, fn)

    @server.tool()
    async def get_fortigate_services(target: str) -> dict[str, Any]:
        """List custom service objects and service groups for `target`."""

        async def fn(client: FortiGateClient) -> dict[str, Any]:
            return {
                "services": await client.get_services(),
                "groups": await client.get_service_groups(),
            }

        return await _call(target, resolved, transport_factory, fn)

    @server.tool()
    async def get_fortigate_admin_settings(target: str) -> dict[str, Any]:
        """Get management-plane hardening settings for `target`: system-global admin
        options (HTTPS redirect, idle timeout, lockout threshold) and configured
        admin accounts (name, trusted hosts, MFA status). Used for admin-hardening
        auditing, not for changing any setting."""

        async def fn(client: FortiGateClient) -> dict[str, Any]:
            return {
                "system_global": await client.get_system_global(),
                "admins": await client.get_admin_settings(),
            }

        return await _call(target, resolved, transport_factory, fn)

    @server.tool()
    async def get_fortigate_policy_hits(target: str) -> dict[str, Any]:
        """Get per-policy hit counters (hit_count, last_used) for `target`, used to
        identify stale/zero-hit rules."""
        return await _call(target, resolved, transport_factory, lambda c: c.get_policy_hits())

    return server


app = create_fortigate_mcp_server()
