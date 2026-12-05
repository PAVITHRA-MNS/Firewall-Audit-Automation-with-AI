"""Tests for the mock FortiGate FastAPI app itself: auth, vdom handling, pagination."""

from __future__ import annotations

import httpx
import pytest

pytestmark = pytest.mark.asyncio

_TOKEN = "mock-fortigate-token"
_AUTH = {"Authorization": f"Bearer {_TOKEN}"}


async def test_rejects_missing_auth(fortigate_http: httpx.AsyncClient) -> None:
    resp = await fortigate_http.get(
        "/api/v2/monitor/system/status", params={"vdom": "root"}
    )
    assert resp.status_code == 401
    assert _TOKEN not in resp.text


async def test_rejects_wrong_bearer_token(fortigate_http: httpx.AsyncClient) -> None:
    resp = await fortigate_http.get(
        "/api/v2/monitor/system/status",
        params={"vdom": "root"},
        headers={"Authorization": "Bearer wrong-token"},
    )
    assert resp.status_code == 401


async def test_accepts_bearer_token(fortigate_http: httpx.AsyncClient) -> None:
    resp = await fortigate_http.get(
        "/api/v2/monitor/system/status", params={"vdom": "root"}, headers=_AUTH
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "success"
    assert body["results"]["hostname"] == "fgt-lab"


async def test_accepts_access_token_query_param(fortigate_http: httpx.AsyncClient) -> None:
    resp = await fortigate_http.get(
        "/api/v2/monitor/system/status",
        params={"vdom": "root", "access_token": _TOKEN},
    )
    assert resp.status_code == 200


async def test_unknown_vdom_rejected(fortigate_http: httpx.AsyncClient) -> None:
    resp = await fortigate_http.get(
        "/api/v2/cmdb/firewall/policy", params={"vdom": "nonexistent"}, headers=_AUTH
    )
    assert resp.status_code == 404


async def test_policy_list_full_count(fortigate_http: httpx.AsyncClient) -> None:
    resp = await fortigate_http.get(
        "/api/v2/cmdb/firewall/policy", params={"vdom": "root"}, headers=_AUTH
    )
    assert resp.status_code == 200
    body = resp.json()
    assert len(body["results"]) == 41
    assert body["matched_count"] == 41


async def test_policy_list_pagination(fortigate_http: httpx.AsyncClient) -> None:
    resp = await fortigate_http.get(
        "/api/v2/cmdb/firewall/policy",
        params={"vdom": "root", "start": 10, "count": 5},
        headers=_AUTH,
    )
    body = resp.json()
    assert len(body["results"]) == 5
    assert body["matched_count"] == 41
    assert body["results"][0]["policyid"] == 11


async def test_policy_filter_by_enabled(fortigate_http: httpx.AsyncClient) -> None:
    resp = await fortigate_http.get(
        "/api/v2/cmdb/firewall/policy",
        params={"vdom": "root", "enabled": False},
        headers=_AUTH,
    )
    body = resp.json()
    assert all(p["status"] == "disable" for p in body["results"])
    assert len(body["results"]) >= 1


async def test_address_and_service_endpoints(fortigate_http: httpx.AsyncClient) -> None:
    addr_resp = await fortigate_http.get(
        "/api/v2/cmdb/firewall/address", params={"vdom": "root"}, headers=_AUTH
    )
    assert addr_resp.status_code == 200
    assert len(addr_resp.json()["results"]) == 16

    svc_resp = await fortigate_http.get(
        "/api/v2/cmdb/firewall.service/custom", params={"vdom": "root"}, headers=_AUTH
    )
    assert svc_resp.status_code == 200
    assert len(svc_resp.json()["results"]) == 13


async def test_system_global_and_admin_no_vdom_required(
    fortigate_http: httpx.AsyncClient,
) -> None:
    global_resp = await fortigate_http.get("/api/v2/cmdb/system/global", headers=_AUTH)
    assert global_resp.status_code == 200
    assert global_resp.json()["results"]["admin-https-redirect"] == "disable"

    admin_resp = await fortigate_http.get("/api/v2/cmdb/system/admin", headers=_AUTH)
    assert admin_resp.status_code == 200
    assert admin_resp.json()["results"][0]["name"] == "admin"


async def test_policy_hits_endpoint(fortigate_http: httpx.AsyncClient) -> None:
    resp = await fortigate_http.get(
        "/api/v2/monitor/firewall/policy", params={"vdom": "root"}, headers=_AUTH
    )
    assert resp.status_code == 200
    hits = resp.json()["results"]
    assert len(hits) == 41
    assert {"policyid", "hit_count"}.issubset(hits[0].keys())
