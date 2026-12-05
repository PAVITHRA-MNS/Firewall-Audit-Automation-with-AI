"""Shared FortiGate CMDB-shape rendering helpers, used by both the 'fortigate_a' and
'fortigate_clean' fixtures."""

from __future__ import annotations

from typing import Any

from mock_servers.fixtures.netutil import cidr_to_fortinet
from mock_servers.fixtures.scenarios import Scenario, scenario_defaults

LOGTRAFFIC = {"all": "all", "session": "utm", "none": "disable"}


def to_fortitime(iso: str) -> str:
    date_part, time_part = iso.split("T")
    hh_mm = time_part[:5]
    y, m, d = date_part.split("-")
    return f"{hh_mm} {y}/{m}/{d}"


def render_address(name: str, spec: dict[str, str]) -> dict[str, str]:
    if spec["type"] == "host":
        return {"name": name, "type": "ipmask", "subnet": f"{spec['ip']} 255.255.255.255"}
    return {"name": name, "type": "ipmask", "subnet": cidr_to_fortinet(spec["cidr"])}


def render_group(name: str, members: list[str]) -> dict[str, Any]:
    return {"name": name, "member": [{"name": m} for m in members]}


def render_service(name: str, spec: dict[str, Any]) -> dict[str, Any]:
    entry: dict[str, Any] = {"name": name, "protocol": spec["protocol"].upper()}
    ports = spec.get("ports")
    if ports:
        range_str = ",".join(str(a) if a == b else f"{a}-{b}" for a, b in ports)
        if spec["protocol"] == "tcp":
            entry["tcp-portrange"] = range_str
        elif spec["protocol"] == "udp":
            entry["udp-portrange"] = range_str
    return entry


def render_service_group(name: str, members: list[str]) -> dict[str, Any]:
    return {"name": name, "member": [{"name": m} for m in members]}


def render_schedule(name: str, spec: dict[str, Any]) -> dict[str, Any]:
    if spec["type"] == "once":
        return {
            "name": name,
            "start": to_fortitime(spec["start"]),
            "end": to_fortitime(spec["end"]),
        }
    return {
        "name": name,
        "day": " ".join(spec["days"]),
        "start": spec["time_start"],
        "end": spec["time_end"],
    }


def addr_refs(names: list[str]) -> list[dict[str, str]]:
    return [{"name": "all" if n == "any" else n} for n in names]


def svc_refs(names: list[str]) -> list[dict[str, str]]:
    return [{"name": "ALL" if n == "any" else n} for n in names]


def render_policy(position: int, scenario: Scenario) -> dict[str, Any]:
    s = scenario_defaults(scenario)
    profiles = s["profiles"]
    return {
        "policyid": position,
        "name": s.get("name") or f"policy{position}",
        "srcintf": [{"name": s["src_zone"]}],
        "dstintf": [{"name": s["dst_zone"]}],
        "srcaddr": addr_refs(s["src"]),
        "dstaddr": addr_refs(s["dst"]),
        "action": "accept" if s["action"] == "allow" else "deny",
        "status": "enable" if s["enabled"] else "disable",
        "schedule": s["schedule"] or "always",
        "service": svc_refs(s["svc"]),
        "logtraffic": LOGTRAFFIC[s["logging"]],
        "comments": s["comment"],
        "utm-status": "enable" if profiles else "disable",
        "av-profile": profiles.get("av", ""),
        "webfilter-profile": profiles.get("web_filter", ""),
        "ips-sensor": profiles.get("ips", ""),
        "application-list": profiles.get("app_control", ""),
        "ssl-ssh-profile": profiles.get("ssl_inspection", ""),
        "nat": "disable",
    }
