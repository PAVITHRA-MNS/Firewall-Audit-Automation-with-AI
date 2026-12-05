"""Mock FortiGate REST API: replays fixture data over the subset of endpoints this
project's read-only client uses. Auth: Bearer token header or `access_token` query
param, matching real FortiGate behaviour.
"""

from __future__ import annotations

import os
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse

from mock_servers.fixtures import get_fixture

DEFAULT_DATASET = os.environ.get("MOCK_FORTIGATE_DATASET", "fortigate_a")
DEFAULT_TOKEN = os.environ.get("MOCK_FORTIGATE_TOKEN", "mock-fortigate-token")
DEFAULT_VDOM = "root"


def create_app(dataset_name: str = DEFAULT_DATASET, token: str = DEFAULT_TOKEN) -> FastAPI:
    app = FastAPI(title="Mock FortiGate API")
    app.state.dataset_name = dataset_name
    app.state.token = token

    @app.exception_handler(HTTPException)
    async def flatten_http_exception(request: Request, exc: HTTPException) -> JSONResponse:
        # Real FortiGate error bodies are flat, not wrapped in FastAPI's default
        # {"detail": ...} envelope.
        return JSONResponse(status_code=exc.status_code, content=exc.detail)

    def dataset() -> dict[str, Any]:
        return get_fixture(app.state.dataset_name)

    def check_auth(request: Request, access_token: str | None) -> None:
        auth_header = request.headers.get("authorization", "")
        bearer = auth_header[7:] if auth_header.lower().startswith("bearer ") else None
        supplied = bearer or access_token
        if supplied != app.state.token:
            raise HTTPException(
                status_code=401,
                detail={
                    "http_method": request.method,
                    "status": "error",
                    "error": "ACCESS_DENIED",
                },
            )

    def check_vdom(vdom: str) -> None:
        if vdom != DEFAULT_VDOM:
            raise HTTPException(
                status_code=404,
                detail={"status": "error", "error": "UNKNOWN_VDOM", "vdom": vdom},
            )

    def envelope(request: Request, vdom: str, results: Any) -> dict[str, Any]:
        return {
            "http_method": request.method,
            "results": results,
            "vdom": vdom,
            "status": "success",
        }

    def paginate(items: list[Any], start: int | None, count: int | None) -> tuple[list[Any], int]:
        total = len(items)
        if start is None and count is None:
            return items, total
        offset = start or 0
        window = items[offset : offset + count] if count is not None else items[offset:]
        return window, total

    def list_response(
        request: Request,
        vdom: str,
        items: list[Any],
        start: int | None,
        count: int | None,
    ) -> dict[str, Any]:
        window, total = paginate(items, start, count)
        resp = envelope(request, vdom, window)
        resp["size"] = len(window)
        resp["matched_count"] = total
        return resp

    @app.get("/api/v2/monitor/system/status")
    def system_status(
        request: Request,
        vdom: str = Query(DEFAULT_VDOM),
        access_token: str | None = Query(None),
    ) -> dict[str, Any]:
        check_auth(request, access_token)
        check_vdom(vdom)
        return envelope(request, vdom, dataset()["system_status"])

    @app.get("/api/v2/cmdb/system/interface")
    def interfaces(
        request: Request,
        vdom: str = Query(DEFAULT_VDOM),
        access_token: str | None = Query(None),
    ) -> dict[str, Any]:
        check_auth(request, access_token)
        check_vdom(vdom)
        return envelope(request, vdom, dataset()["interfaces"])

    @app.get("/api/v2/cmdb/firewall/policy")
    def policies(
        request: Request,
        vdom: str = Query(DEFAULT_VDOM),
        access_token: str | None = Query(None),
        enabled: bool | None = Query(None),
        start: int | None = Query(None),
        count: int | None = Query(None),
    ) -> dict[str, Any]:
        check_auth(request, access_token)
        check_vdom(vdom)
        items = dataset()["policies"]
        if enabled is not None:
            wanted_status = "enable" if enabled else "disable"
            items = [p for p in items if p["status"] == wanted_status]
        return list_response(request, vdom, items, start, count)

    @app.get("/api/v2/cmdb/firewall/address")
    def addresses(
        request: Request,
        vdom: str = Query(DEFAULT_VDOM),
        access_token: str | None = Query(None),
        start: int | None = Query(None),
        count: int | None = Query(None),
    ) -> dict[str, Any]:
        check_auth(request, access_token)
        check_vdom(vdom)
        return list_response(request, vdom, dataset()["addresses"], start, count)

    @app.get("/api/v2/cmdb/firewall/addrgrp")
    def address_groups(
        request: Request,
        vdom: str = Query(DEFAULT_VDOM),
        access_token: str | None = Query(None),
    ) -> dict[str, Any]:
        check_auth(request, access_token)
        check_vdom(vdom)
        return envelope(request, vdom, dataset()["addrgrps"])

    @app.get("/api/v2/cmdb/firewall.service/custom")
    def services(
        request: Request,
        vdom: str = Query(DEFAULT_VDOM),
        access_token: str | None = Query(None),
    ) -> dict[str, Any]:
        check_auth(request, access_token)
        check_vdom(vdom)
        return envelope(request, vdom, dataset()["services"])

    @app.get("/api/v2/cmdb/firewall.service/group")
    def service_groups(
        request: Request,
        vdom: str = Query(DEFAULT_VDOM),
        access_token: str | None = Query(None),
    ) -> dict[str, Any]:
        check_auth(request, access_token)
        check_vdom(vdom)
        return envelope(request, vdom, dataset()["service_groups"])

    @app.get("/api/v2/cmdb/firewall/schedule/onetime")
    def schedules_onetime(
        request: Request,
        vdom: str = Query(DEFAULT_VDOM),
        access_token: str | None = Query(None),
    ) -> dict[str, Any]:
        check_auth(request, access_token)
        check_vdom(vdom)
        return envelope(request, vdom, dataset()["schedules_onetime"])

    @app.get("/api/v2/cmdb/firewall/schedule/recurring")
    def schedules_recurring(
        request: Request,
        vdom: str = Query(DEFAULT_VDOM),
        access_token: str | None = Query(None),
    ) -> dict[str, Any]:
        check_auth(request, access_token)
        check_vdom(vdom)
        return envelope(request, vdom, dataset()["schedules_recurring"])

    @app.get("/api/v2/cmdb/system/global")
    def system_global(
        request: Request,
        access_token: str | None = Query(None),
    ) -> dict[str, Any]:
        check_auth(request, access_token)
        return envelope(request, "global", dataset()["system_global"])

    @app.get("/api/v2/cmdb/system/admin")
    def admins(
        request: Request,
        access_token: str | None = Query(None),
    ) -> dict[str, Any]:
        check_auth(request, access_token)
        return envelope(request, "global", dataset()["admins"])

    @app.get("/api/v2/cmdb/firewall/profile-protocol-options")
    def profile_protocol_options(
        request: Request,
        vdom: str = Query(DEFAULT_VDOM),
        access_token: str | None = Query(None),
    ) -> dict[str, Any]:
        check_auth(request, access_token)
        check_vdom(vdom)
        return envelope(request, vdom, [])

    @app.get("/api/v2/monitor/firewall/policy")
    def policy_hits(
        request: Request,
        vdom: str = Query(DEFAULT_VDOM),
        access_token: str | None = Query(None),
    ) -> dict[str, Any]:
        check_auth(request, access_token)
        check_vdom(vdom)
        return envelope(request, vdom, dataset()["policy_hits"])

    return app


app = create_app()
