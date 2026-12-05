"""Read-only async client for the FortiGate REST API.

Every method issues a GET request; `guard()` rejects anything else outright, so a
programming mistake that tries to call a write endpoint fails locally instead of
reaching the device.
"""

from __future__ import annotations

from typing import Any

import httpx

from fwaudit.clients.base import AsyncApiClientBase, ReadOnlyViolation, unwrap_json
from fwaudit.config import TargetConfig, Vendor


class FortiGateClient(AsyncApiClientBase):
    def __init__(
        self,
        target: TargetConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if target.vendor is not Vendor.FORTIGATE:
            raise ValueError(f"target {target.name!r} is not a fortigate target")
        base_url = f"https://{target.host}:{target.port}"
        super().__init__(
            base_url,
            verify_tls=target.verify_tls,
            ca_bundle=target.ca_bundle,
            timeout=target.timeout,
            transport=transport,
        )
        self.vdom = target.vdom or "root"
        self._client.headers["Authorization"] = f"Bearer {target.resolve_secret()}"

    def guard(self, method: str, path: str, json_body: Any) -> None:
        if method.upper() != "GET":
            raise ReadOnlyViolation(
                f"FortiGate client is read-only: refusing {method.upper()} {path}"
            )

    async def get_system_status(self) -> dict[str, Any]:
        resp = await self.request(
            "GET", "/api/v2/monitor/system/status", params={"vdom": self.vdom}
        )
        return unwrap_json(resp)["results"]  # type: ignore[no-any-return]

    async def get_interfaces(self) -> list[dict[str, Any]]:
        resp = await self.request(
            "GET", "/api/v2/cmdb/system/interface", params={"vdom": self.vdom}
        )
        return unwrap_json(resp)["results"]  # type: ignore[no-any-return]

    async def get_policies(
        self,
        *,
        enabled: bool | None = None,
        start: int | None = None,
        count: int | None = None,
    ) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"vdom": self.vdom}
        if enabled is not None:
            params["enabled"] = enabled
        if start is not None:
            params["start"] = start
        if count is not None:
            params["count"] = count
        resp = await self.request("GET", "/api/v2/cmdb/firewall/policy", params=params)
        return unwrap_json(resp)["results"]  # type: ignore[no-any-return]

    async def get_addresses(self) -> list[dict[str, Any]]:
        resp = await self.request(
            "GET", "/api/v2/cmdb/firewall/address", params={"vdom": self.vdom}
        )
        return unwrap_json(resp)["results"]  # type: ignore[no-any-return]

    async def get_address_groups(self) -> list[dict[str, Any]]:
        resp = await self.request(
            "GET", "/api/v2/cmdb/firewall/addrgrp", params={"vdom": self.vdom}
        )
        return unwrap_json(resp)["results"]  # type: ignore[no-any-return]

    async def get_services(self) -> list[dict[str, Any]]:
        resp = await self.request(
            "GET", "/api/v2/cmdb/firewall.service/custom", params={"vdom": self.vdom}
        )
        return unwrap_json(resp)["results"]  # type: ignore[no-any-return]

    async def get_service_groups(self) -> list[dict[str, Any]]:
        resp = await self.request(
            "GET", "/api/v2/cmdb/firewall.service/group", params={"vdom": self.vdom}
        )
        return unwrap_json(resp)["results"]  # type: ignore[no-any-return]

    async def get_schedules(self) -> dict[str, list[dict[str, Any]]]:
        onetime_resp = await self.request(
            "GET", "/api/v2/cmdb/firewall/schedule/onetime", params={"vdom": self.vdom}
        )
        recurring_resp = await self.request(
            "GET", "/api/v2/cmdb/firewall/schedule/recurring", params={"vdom": self.vdom}
        )
        return {
            "onetime": unwrap_json(onetime_resp)["results"],
            "recurring": unwrap_json(recurring_resp)["results"],
        }

    async def get_system_global(self) -> dict[str, Any]:
        resp = await self.request("GET", "/api/v2/cmdb/system/global")
        return unwrap_json(resp)["results"]  # type: ignore[no-any-return]

    async def get_admin_settings(self) -> list[dict[str, Any]]:
        resp = await self.request("GET", "/api/v2/cmdb/system/admin")
        return unwrap_json(resp)["results"]  # type: ignore[no-any-return]

    async def get_policy_hits(self) -> list[dict[str, Any]]:
        resp = await self.request(
            "GET", "/api/v2/monitor/firewall/policy", params={"vdom": self.vdom}
        )
        return unwrap_json(resp)["results"]  # type: ignore[no-any-return]
