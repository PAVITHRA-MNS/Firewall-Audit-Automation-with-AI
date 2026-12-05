"""Mock Check Point Management API: replays fixture data over login/show-*/logout, the
only commands this project's read-only client ever sends. Session IDs (sid) are
short-lived, in-memory, and must be presented via the `X-chkp-sid` header on every
call after login.
"""

from __future__ import annotations

import os
import uuid
from typing import Any

from fastapi import Body, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse

from mock_servers.fixtures import get_fixture

DEFAULT_DATASET = os.environ.get("MOCK_CHECKPOINT_DATASET", "checkpoint_a")
DEFAULT_API_KEY = os.environ.get("MOCK_CHECKPOINT_API_KEY", "mock-checkpoint-key")
DEFAULT_USERNAME = os.environ.get("MOCK_CHECKPOINT_USERNAME", "admin")
DEFAULT_PASSWORD = os.environ.get("MOCK_CHECKPOINT_PASSWORD", "mock-checkpoint-password")

_INVALID_SESSION_ERROR = {
    "code": "generic_err_invalid_session",
    "message": "Invalid session id, or session expired.",
}


def _uid(name: str) -> str:
    return f"uid-{name.lower().replace('_', '-')}"


def _object_dictionary(ds: dict[str, Any], rule_window: list[dict[str, Any]]) -> list[Any]:
    frontier: list[str] = []
    for rule in rule_window:
        for key in ("source", "destination", "service", "time"):
            frontier.extend(ref["uid"] for ref in rule.get(key, []))

    resolved: dict[str, Any] = {}
    while frontier:
        uid = frontier.pop()
        if uid in resolved:
            continue
        obj = ds["objects_by_uid"].get(uid)
        if obj is None:
            continue
        resolved[uid] = obj
        if obj.get("type") in ("group", "service-group"):
            frontier.extend(member["uid"] for member in obj.get("members", []))
    return list(resolved.values())


def _group_into_sections(window: list[dict[str, Any]]) -> list[dict[str, Any]]:
    sections: list[dict[str, Any]] = []
    current_name: str | None = None
    current_section: dict[str, Any] | None = None
    for rule in window:
        section_name = rule["section"]
        if section_name != current_name:
            current_section = {
                "type": "access-section",
                "uid": _uid(section_name),
                "name": section_name,
                "rulebase": [],
            }
            sections.append(current_section)
            current_name = section_name
        assert current_section is not None
        current_section["rulebase"].append({k: v for k, v in rule.items() if k != "section"})
    return sections


def create_app(
    dataset_name: str = DEFAULT_DATASET,
    api_key: str = DEFAULT_API_KEY,
    username: str = DEFAULT_USERNAME,
    password: str = DEFAULT_PASSWORD,
) -> FastAPI:
    app = FastAPI(title="Mock Check Point Management API")
    app.state.dataset_name = dataset_name
    app.state.api_key = api_key
    app.state.username = username
    app.state.password = password
    app.state.sessions: set[str] = set()

    @app.exception_handler(HTTPException)
    async def flatten_http_exception(request: Request, exc: HTTPException) -> JSONResponse:
        # Real Check Point error bodies are flat (e.g. {"code": ..., "message": ...}),
        # not wrapped in FastAPI's default {"detail": ...} envelope.
        return JSONResponse(status_code=exc.status_code, content=exc.detail)

    def dataset() -> dict[str, Any]:
        return get_fixture(app.state.dataset_name)

    def require_sid(x_chkp_sid: str | None) -> None:
        if x_chkp_sid is None or x_chkp_sid not in app.state.sessions:
            raise HTTPException(status_code=400, detail=_INVALID_SESSION_ERROR)

    @app.post("/web_api/login")
    def login(payload: dict[str, Any] = Body(default_factory=dict)) -> dict[str, Any]:
        supplied_key = payload.get("api-key")
        supplied_user = payload.get("user")
        supplied_password = payload.get("password")
        authenticated = (supplied_key is not None and supplied_key == app.state.api_key) or (
            supplied_user == app.state.username and supplied_password == app.state.password
        )
        if not authenticated:
            raise HTTPException(
                status_code=400,
                detail={
                    "code": "err_login_failed",
                    "message": "Authentication to server failed. Wrong username or password.",
                },
            )
        sid = uuid.uuid4().hex
        app.state.sessions.add(sid)
        return {
            "sid": sid,
            "session-timeout": 600,
            "url": "https://mock-checkpoint/web_api/",
            "uid": _uid(f"session-{sid[:8]}"),
        }

    @app.post("/web_api/logout")
    def logout(x_chkp_sid: str | None = Header(default=None)) -> dict[str, Any]:
        require_sid(x_chkp_sid)
        app.state.sessions.discard(x_chkp_sid)
        return {"message": "OK"}

    @app.post("/web_api/show-session")
    def show_session(x_chkp_sid: str | None = Header(default=None)) -> dict[str, Any]:
        require_sid(x_chkp_sid)
        return {"uid": _uid(f"session-{x_chkp_sid[:8]}"), "application": "WEB_API"}  # type: ignore[index]

    @app.post("/web_api/show-packages")
    def show_packages(x_chkp_sid: str | None = Header(default=None)) -> dict[str, Any]:
        require_sid(x_chkp_sid)
        return {"packages": dataset()["packages"]}

    @app.post("/web_api/show-access-layers")
    def show_access_layers(x_chkp_sid: str | None = Header(default=None)) -> dict[str, Any]:
        require_sid(x_chkp_sid)
        return {"access-layers": dataset()["access_layers"]}

    @app.post("/web_api/show-access-rulebase")
    def show_access_rulebase(
        payload: dict[str, Any] = Body(default_factory=dict),
        x_chkp_sid: str | None = Header(default=None),
    ) -> dict[str, Any]:
        require_sid(x_chkp_sid)
        ds = dataset()
        offset = int(payload.get("offset", 0))
        limit = int(payload.get("limit", 50))
        use_dictionary = payload.get("use-object-dictionary-for-objects", True)

        all_rules = ds["rules"]
        window = all_rules[offset : offset + limit]
        response: dict[str, Any] = {
            "uid": ds["access_layers"][0]["uid"],
            "name": payload.get("name", ds["access_layers"][0]["name"]),
            "total": len(all_rules),
            "from": offset + 1 if window else 0,
            "to": offset + len(window),
            "rulebase": _group_into_sections(window),
        }
        if use_dictionary:
            response["objects-dictionary"] = _object_dictionary(ds, window)
        return response

    def _show_objects(key: str, payload: dict[str, Any]) -> dict[str, Any]:
        items = dataset()[key]
        offset = int(payload.get("offset", 0))
        limit = int(payload.get("limit", len(items) or 1))
        window = items[offset : offset + limit]
        return {
            "objects": window,
            "total": len(items),
            "from": offset + 1 if window else 0,
            "to": offset + len(window),
        }

    @app.post("/web_api/show-hosts")
    def show_hosts(
        payload: dict[str, Any] = Body(default_factory=dict),
        x_chkp_sid: str | None = Header(default=None),
    ) -> dict[str, Any]:
        require_sid(x_chkp_sid)
        return _show_objects("hosts", payload)

    @app.post("/web_api/show-networks")
    def show_networks(
        payload: dict[str, Any] = Body(default_factory=dict),
        x_chkp_sid: str | None = Header(default=None),
    ) -> dict[str, Any]:
        require_sid(x_chkp_sid)
        return _show_objects("networks", payload)

    @app.post("/web_api/show-groups")
    def show_groups(
        payload: dict[str, Any] = Body(default_factory=dict),
        x_chkp_sid: str | None = Header(default=None),
    ) -> dict[str, Any]:
        require_sid(x_chkp_sid)
        return _show_objects("groups", payload)

    @app.post("/web_api/show-services-tcp")
    def show_services_tcp(
        payload: dict[str, Any] = Body(default_factory=dict),
        x_chkp_sid: str | None = Header(default=None),
    ) -> dict[str, Any]:
        require_sid(x_chkp_sid)
        return _show_objects("services_tcp", payload)

    @app.post("/web_api/show-services-udp")
    def show_services_udp(
        payload: dict[str, Any] = Body(default_factory=dict),
        x_chkp_sid: str | None = Header(default=None),
    ) -> dict[str, Any]:
        require_sid(x_chkp_sid)
        return _show_objects("services_udp", payload)

    @app.post("/web_api/show-service-groups")
    def show_service_groups(
        payload: dict[str, Any] = Body(default_factory=dict),
        x_chkp_sid: str | None = Header(default=None),
    ) -> dict[str, Any]:
        require_sid(x_chkp_sid)
        return _show_objects("service_groups", payload)

    @app.post("/web_api/show-gateways-and-servers")
    def show_gateways_and_servers(
        payload: dict[str, Any] = Body(default_factory=dict),
        x_chkp_sid: str | None = Header(default=None),
    ) -> dict[str, Any]:
        require_sid(x_chkp_sid)
        return _show_objects("gateways", payload)

    return app


app = create_app()
