"""Tests for the mock Check Point FastAPI app itself: login/sid handling, paging,
sections, and object dictionary resolution."""

from __future__ import annotations

import httpx
import pytest

pytestmark = pytest.mark.asyncio

_API_KEY = "mock-checkpoint-key"


async def _login(client: httpx.AsyncClient) -> str:
    resp = await client.post("/web_api/login", json={"api-key": _API_KEY})
    assert resp.status_code == 200
    sid: str = resp.json()["sid"]
    return sid


async def test_login_with_wrong_api_key_rejected(checkpoint_http: httpx.AsyncClient) -> None:
    resp = await checkpoint_http.post("/web_api/login", json={"api-key": "wrong-key"})
    assert resp.status_code == 400
    assert _API_KEY not in resp.text


async def test_login_with_api_key_succeeds(checkpoint_http: httpx.AsyncClient) -> None:
    sid = await _login(checkpoint_http)
    assert sid
    assert _API_KEY not in sid


async def test_show_command_without_sid_rejected(checkpoint_http: httpx.AsyncClient) -> None:
    resp = await checkpoint_http.post("/web_api/show-packages")
    assert resp.status_code == 400
    assert resp.json()["code"] == "generic_err_invalid_session"


async def test_show_command_with_expired_sid_rejected(
    checkpoint_http: httpx.AsyncClient,
) -> None:
    sid = await _login(checkpoint_http)
    await checkpoint_http.post("/web_api/logout", headers={"X-chkp-sid": sid})
    resp = await checkpoint_http.post(
        "/web_api/show-packages", headers={"X-chkp-sid": sid}
    )
    assert resp.status_code == 400
    assert resp.json()["code"] == "generic_err_invalid_session"


async def test_show_packages_and_layers(checkpoint_http: httpx.AsyncClient) -> None:
    sid = await _login(checkpoint_http)
    headers = {"X-chkp-sid": sid}
    packages = await checkpoint_http.post("/web_api/show-packages", headers=headers)
    assert packages.json()["packages"][0]["name"] == "Standard"
    layers = await checkpoint_http.post("/web_api/show-access-layers", headers=headers)
    assert layers.json()["access-layers"][0]["name"] == "Network"


async def test_rulebase_full_count_and_sections(checkpoint_http: httpx.AsyncClient) -> None:
    sid = await _login(checkpoint_http)
    resp = await checkpoint_http.post(
        "/web_api/show-access-rulebase",
        json={"name": "Network", "offset": 0, "limit": 100},
        headers={"X-chkp-sid": sid},
    )
    body = resp.json()
    assert body["total"] == 41
    assert body["rulebase"][0]["type"] == "access-section"
    assert body["rulebase"][0]["name"] == "Core Policy"
    flat = [r for section in body["rulebase"] for r in section["rulebase"]]
    assert len(flat) == 41
    assert flat[0]["rule-number"] == 1


async def test_rulebase_pagination_across_section_boundary(
    checkpoint_http: httpx.AsyncClient,
) -> None:
    sid = await _login(checkpoint_http)
    resp = await checkpoint_http.post(
        "/web_api/show-access-rulebase",
        json={"name": "Network", "offset": 20, "limit": 10},
        headers={"X-chkp-sid": sid},
    )
    body = resp.json()
    section_names = [s["name"] for s in body["rulebase"]]
    # positions 21-30 span both "Core Policy" (<=25) and "Business Rules" (>25)
    assert section_names == ["Core Policy", "Business Rules"]
    flat = [r for section in body["rulebase"] for r in section["rulebase"]]
    assert [r["rule-number"] for r in flat] == list(range(21, 31))


async def test_rulebase_object_dictionary_resolves_group_members(
    checkpoint_http: httpx.AsyncClient,
) -> None:
    sid = await _login(checkpoint_http)
    resp = await checkpoint_http.post(
        "/web_api/show-access-rulebase",
        json={
            "name": "Network",
            "offset": 1,
            "limit": 1,
            "use-object-dictionary-for-objects": True,
        },
        headers={"X-chkp-sid": sid},
    )
    body = resp.json()
    # position 2 (offset=1) is "Allow-Any-Source-To-WebServers": dst is the
    # "web-servers" group, whose members must also be resolved into the dictionary.
    dictionary = {obj["uid"]: obj for obj in body["objects-dictionary"]}
    group = next(obj for obj in dictionary.values() if obj.get("name") == "web-servers")
    assert group["type"] == "group"
    member_names = {m["name"] for m in group["members"]}
    assert member_names == {"web-server-1", "web-server-2"}
    names_in_dictionary = {obj.get("name") for obj in dictionary.values()}
    assert {"web-server-1", "web-server-2"}.issubset(names_in_dictionary)


async def test_show_hosts_paging(checkpoint_http: httpx.AsyncClient) -> None:
    sid = await _login(checkpoint_http)
    resp = await checkpoint_http.post(
        "/web_api/show-hosts",
        json={"offset": 0, "limit": 2},
        headers={"X-chkp-sid": sid},
    )
    body = resp.json()
    assert body["total"] == 6
    assert len(body["objects"]) == 2
