"""Check Point-shaped mock dataset rendered from the shared scenario list.

Encodes the same planted issues as fortigate_a.py (see planted_issues_a.json), grouped
into two rulebase sections ("Core Policy", "Business Rules") to exercise section/rule
hierarchy handling, and missing an explicit logged "Drop all" cleanup rule
(MISSING-CLEANUP-RULE).
"""

from __future__ import annotations

from typing import Any

from mock_servers.fixtures.netutil import cidr_parts
from mock_servers.fixtures.scenarios import (
    ADDRESSES,
    GROUPS,
    SCENARIOS,
    SCHEDULES,
    SERVICE_GROUPS,
    SERVICES,
    Scenario,
    scenario_defaults,
)

_CORE_POLICY_RULE_COUNT = 25  # the 25 "notable" scenarios; the rest are "Business Rules"


def _uid(name: str) -> str:
    return f"uid-{name.lower().replace('_', '-')}"


def _ref(name: str) -> dict[str, str]:
    resolved = "Any" if name == "any" else name
    return {"name": resolved, "uid": _uid(resolved)}


def _host_obj(name: str, spec: dict[str, str]) -> dict[str, Any]:
    return {"uid": _uid(name), "name": name, "type": "host", "ipv4-address": spec["ip"]}


def _network_obj(name: str, spec: dict[str, str]) -> dict[str, Any]:
    subnet, prefix = cidr_parts(spec["cidr"])
    return {
        "uid": _uid(name),
        "name": name,
        "type": "network",
        "subnet4": subnet,
        "mask-length4": prefix,
    }


def _group_obj(name: str, members: list[str]) -> dict[str, Any]:
    return {
        "uid": _uid(name),
        "name": name,
        "type": "group",
        "members": [_ref(m) for m in members],
    }


def _port_str(ports: list[tuple[int, int]]) -> str:
    start, end = ports[0]
    return str(start) if start == end else f"{start}-{end}"


def _service_obj(name: str, spec: dict[str, Any]) -> dict[str, Any]:
    kind = "service-tcp" if spec["protocol"] == "tcp" else "service-udp"
    return {"uid": _uid(name), "name": name, "type": kind, "port": _port_str(spec["ports"])}


def _time_obj(name: str, spec: dict[str, Any]) -> dict[str, Any]:
    if spec["type"] == "once":
        return {
            "uid": _uid(name),
            "name": name,
            "type": "time",
            "start-now": False,
            "end-now": False,
            "start": spec["start"],
            "end": spec["end"],
        }
    return {
        "uid": _uid(name),
        "name": name,
        "type": "time",
        "recurrence": {"pattern": "Weekly", "weekdays": [d.capitalize() for d in spec["days"]]},
        "hours-ranges": [{"from": spec["time_start"], "to": spec["time_end"]}],
    }


def _service_group_obj(name: str, members: list[str]) -> dict[str, Any]:
    return {
        "uid": _uid(name),
        "name": name,
        "type": "service-group",
        "members": [_ref(m) for m in members],
    }


def _rule(position: int, scenario: Scenario) -> dict[str, Any]:
    s = scenario_defaults(scenario)
    time_name = s["schedule"] or "any"
    return {
        "type": "access-rule",
        "uid": _uid(f"rule-{position}"),
        "rule-number": position,
        "name": s.get("name"),
        "enabled": bool(s["enabled"]),
        "action": {"name": "Accept" if s["action"] == "allow" else "Drop"},
        "source": [_ref(n) for n in s["src"]],
        "destination": [_ref(n) for n in s["dst"]],
        "service": [_ref(n) for n in s["svc"]],
        "track": {"type": {"name": "None" if s["logging"] == "none" else "Log"}},
        "time": [_ref(time_name)],
        "comments": s["comment"] or "",
        "section": "Core Policy" if position <= _CORE_POLICY_RULE_COUNT else "Business Rules",
    }


def build_dataset() -> dict[str, Any]:
    """Build the full Check Point management-API dataset for the 'checkpoint_a' fixture."""
    rules = [
        _rule(position, raw_scenario)
        for position, raw_scenario in enumerate(SCENARIOS, start=1)
    ]

    hosts = [
        _host_obj(n, spec) for n, spec in ADDRESSES.items() if spec["type"] == "host"
    ]
    networks = [
        _network_obj(n, spec) for n, spec in ADDRESSES.items() if spec["type"] == "subnet"
    ]
    groups = [_group_obj(n, members) for n, members in GROUPS.items()]
    services_tcp = [
        _service_obj(n, spec) for n, spec in SERVICES.items() if spec["protocol"] == "tcp"
    ]
    services_udp = [
        _service_obj(n, spec) for n, spec in SERVICES.items() if spec["protocol"] == "udp"
    ]
    service_groups = [
        _service_group_obj(n, members) for n, members in SERVICE_GROUPS.items()
    ]

    any_obj = {"uid": _uid("Any"), "name": "Any", "type": "CpmiAnyObject"}
    objects_by_uid: dict[str, Any] = {any_obj["uid"]: any_obj}
    for obj in [*hosts, *networks, *groups, *services_tcp, *services_udp, *service_groups]:
        objects_by_uid[obj["uid"]] = obj
    for schedule_name, schedule_spec in SCHEDULES.items():
        time_obj = _time_obj(schedule_name, schedule_spec)
        objects_by_uid[time_obj["uid"]] = time_obj

    return {
        "packages": [{"uid": _uid("Standard"), "name": "Standard"}],
        "access_layers": [{"uid": _uid("Network"), "name": "Network"}],
        "rules": rules,
        "objects_by_uid": objects_by_uid,
        "hosts": hosts,
        "networks": networks,
        "groups": groups,
        "services_tcp": services_tcp,
        "services_udp": services_udp,
        "service_groups": service_groups,
        "gateways": [
            {
                "uid": _uid("cp-gw-lab"),
                "name": "cp-gw-lab",
                "type": "simple-gateway",
                "version": "R81.20",
                "ipv4-address": "198.51.100.2",
            }
        ],
    }
