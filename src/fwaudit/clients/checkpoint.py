"""Read-only async client for the Check Point Management API.

Session handling (login/sid/logout) happens entirely inside this client — the sid is
never exposed to callers, let alone to the LLM. `guard()` only allows `login`,
`logout`, and any `show-*` command, matching the hard read-only constraint.
Use as an async context manager so `logout()` always runs, even on error::

    async with CheckPointClient(target) as client:
        rulebase = await client.get_rulebase("Network")
"""

from __future__ import annotations

from types import TracebackType
from typing import Any, Self

import httpx

from fwaudit.clients.base import AsyncApiClientBase, ReadOnlyViolation, unwrap_json
from fwaudit.config import AuthMethod, TargetConfig, Vendor

_ALLOWED_EXACT = {"login", "logout"}
_ALLOWED_PREFIX = "show-"


def _flatten_rulebase_entry(entry: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten Check Point's nested access-section/rulebase hierarchy into a flat
    list of access-rule entries, in order."""
    if entry.get("type") == "access-section":
        flattened: list[dict[str, Any]] = []
        for child in entry.get("rulebase", []):
            flattened.extend(_flatten_rulebase_entry(child))
        return flattened
    return [entry]


class CheckPointClient(AsyncApiClientBase):
    def __init__(
        self,
        target: TargetConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if target.vendor is not Vendor.CHECKPOINT:
            raise ValueError(f"target {target.name!r} is not a checkpoint target")
        base_url = f"https://{target.host}:{target.port}"
        super().__init__(
            base_url,
            verify_tls=target.verify_tls,
            ca_bundle=target.ca_bundle,
            timeout=target.timeout,
            transport=transport,
        )
        self._target = target
        self._sid: str | None = None

    def guard(self, method: str, path: str, json_body: Any) -> None:
        command = path.rsplit("/", 1)[-1]
        if command in _ALLOWED_EXACT or command.startswith(_ALLOWED_PREFIX):
            return
        raise ReadOnlyViolation(
            f"Check Point client is read-only: refusing command {command!r}"
        )

    async def login(self) -> None:
        creds: dict[str, Any] = {}
        if self._target.auth_method is AuthMethod.API_KEY:
            creds["api-key"] = self._target.resolve_secret()
        else:
            creds["user"] = self._target.username
            creds["password"] = self._target.resolve_secret()
        if self._target.domain:
            creds["domain"] = self._target.domain
        resp = await self.request("POST", "/web_api/login", json=creds)
        body = unwrap_json(resp)
        self._sid = body["sid"]
        self._client.headers["X-chkp-sid"] = self._sid

    async def logout(self) -> None:
        if self._sid is None:
            return
        try:
            await self.request("POST", "/web_api/logout")
        finally:
            self._sid = None
            self._client.headers.pop("X-chkp-sid", None)

    async def __aenter__(self) -> Self:
        await self.login()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        try:
            await self.logout()
        finally:
            await self.aclose()

    async def list_policy_packages(self) -> list[dict[str, Any]]:
        resp = await self.request("POST", "/web_api/show-packages", json={})
        return unwrap_json(resp)["packages"]  # type: ignore[no-any-return]

    async def get_access_layers(self) -> list[dict[str, Any]]:
        resp = await self.request("POST", "/web_api/show-access-layers", json={})
        return unwrap_json(resp)["access-layers"]  # type: ignore[no-any-return]

    async def get_rulebase(
        self, layer_name: str, *, page_size: int = 50
    ) -> dict[str, Any]:
        """Page through show-access-rulebase until all rules are retrieved, flattening
        section wrappers and merging each page's resolved object dictionary.

        Returns `{"rules": [...], "objects_by_uid": {...}}`.
        """
        offset = 0
        flat_rules: list[dict[str, Any]] = []
        objects_by_uid: dict[str, Any] = {}
        total: int | None = None
        while total is None or offset < total:
            resp = await self.request(
                "POST",
                "/web_api/show-access-rulebase",
                json={
                    "name": layer_name,
                    "offset": offset,
                    "limit": page_size,
                    "use-object-dictionary-for-objects": True,
                    "details-level": "full",
                },
            )
            body = unwrap_json(resp)
            total = body["total"]
            for entry in body["rulebase"]:
                flat_rules.extend(_flatten_rulebase_entry(entry))
            for obj in body.get("objects-dictionary", []):
                objects_by_uid[obj["uid"]] = obj
            if not body["rulebase"]:
                break
            offset += page_size
        return {"rules": flat_rules, "objects_by_uid": objects_by_uid}

    async def get_objects(
        self, object_type: str, *, page_size: int = 100
    ) -> list[dict[str, Any]]:
        """`object_type` is one of: hosts, networks, groups, services-tcp,
        services-udp, service-groups, gateways-and-servers."""
        command = f"show-{object_type}"
        offset = 0
        items: list[dict[str, Any]] = []
        total: int | None = None
        while total is None or offset < total:
            resp = await self.request(
                "POST", f"/web_api/{command}", json={"offset": offset, "limit": page_size}
            )
            body = unwrap_json(resp)
            total = body["total"]
            items.extend(body["objects"])
            if not body["objects"]:
                break
            offset += page_size
        return items

    async def get_gateways(self) -> list[dict[str, Any]]:
        return await self.get_objects("gateways-and-servers")
