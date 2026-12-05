"""Normalises raw Check Point Management API responses into the vendor-neutral schema.

Input is the raw dict bundle assembled by `fwaudit.collectors.collect_checkpoint`:
`{"rules": [flat access-rule dicts], "objects_by_uid": {uid: object}}`. The object
catalog mixes every object type (host/network/group/service-tcp/service-udp/
service-group/time/CpmiAnyObject) referenced across the rulebase and the
explicitly-fetched object lists; this module dispatches on each object's `type`.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fwaudit.config import TargetConfig
from fwaudit.models import (
    AddressObject,
    AddressType,
    Firewall,
    LoggingLevel,
    NatInfo,
    PortRange,
    Rule,
    RuleAction,
    Schedule,
    ScheduleType,
    SecurityProfiles,
    ServiceObject,
    ServiceProtocol,
    Vendor,
)
from fwaudit.normalizers.common import (
    canon_name,
    resolve_group_members,
    resolve_service_group_members,
    synthetic_any_address,
    synthetic_any_service,
)

_ACTION_MAP = {
    "Accept": RuleAction.ALLOW,
    "Drop": RuleAction.DENY,
    "Reject": RuleAction.REJECT,
}


def _port_range(port_spec: str) -> list[PortRange]:
    if "-" in port_spec:
        start, end = port_spec.split("-")
        return [PortRange(start=int(start), end=int(end))]
    return [PortRange(start=int(port_spec), end=int(port_spec))]


def _build_object_catalog(
    objects_by_uid: dict[str, Any],
) -> tuple[list[AddressObject], list[ServiceObject], list[Schedule]]:
    addresses: list[AddressObject] = [synthetic_any_address()]
    services: list[ServiceObject] = [synthetic_any_service()]
    schedules: list[Schedule] = []

    # First pass: concrete (non-group) objects, so group member resolution below has
    # something to resolve against.
    group_specs: list[dict[str, Any]] = []
    service_group_specs: list[dict[str, Any]] = []
    for obj in objects_by_uid.values():
        obj_type = obj.get("type")
        if obj_type == "host":
            addresses.append(
                AddressObject(name=obj["name"], type=AddressType.HOST, ip=obj["ipv4-address"])
            )
        elif obj_type == "network":
            addresses.append(
                AddressObject(
                    name=obj["name"],
                    type=AddressType.SUBNET,
                    subnet=f"{obj['subnet4']}/{obj['mask-length4']}",
                )
            )
        elif obj_type == "group":
            group_specs.append(obj)
        elif obj_type in ("service-tcp", "service-udp"):
            protocol = ServiceProtocol.TCP if obj_type == "service-tcp" else ServiceProtocol.UDP
            services.append(
                ServiceObject(name=obj["name"], protocol=protocol, ports=_port_range(obj["port"]))
            )
        elif obj_type == "service-group":
            service_group_specs.append(obj)
        elif obj_type == "time":
            schedules.append(_normalize_time_object(obj))
        # "CpmiAnyObject" (Check Point's "Any") is intentionally skipped: the
        # synthetic "any" address/service above already covers it.

    addr_by_name = {a.name: a for a in addresses}
    for grp in group_specs:
        members = [canon_name(m["name"]) for m in grp.get("members", [])]
        group_obj = AddressObject(name=grp["name"], type=AddressType.GROUP, members=members)
        addresses.append(group_obj)
        addr_by_name[group_obj.name] = group_obj
    for addr in addresses:
        if addr.type is AddressType.GROUP:
            addr.resolved_members = resolve_group_members(addr.name, addr_by_name)

    svc_by_name = {s.name: s for s in services}
    for grp in service_group_specs:
        members = [canon_name(m["name"]) for m in grp.get("members", [])]
        svc_group_obj = ServiceObject(
            name=grp["name"], protocol=ServiceProtocol.GROUP, members=members
        )
        services.append(svc_group_obj)
        svc_by_name[svc_group_obj.name] = svc_group_obj
    for svc in services:
        if svc.protocol is ServiceProtocol.GROUP:
            svc.resolved_members = resolve_service_group_members(svc.name, svc_by_name)

    return addresses, services, schedules


def _normalize_time_object(obj: dict[str, Any]) -> Schedule:
    if "recurrence" in obj:
        hours = obj.get("hours-ranges", [{}])[0]
        return Schedule(
            name=obj["name"],
            type=ScheduleType.RECURRING,
            days=[d.lower() for d in obj["recurrence"].get("weekdays", [])],
            time_start=hours.get("from"),
            time_end=hours.get("to"),
            raw_ref=f"time:{obj['name']}",
        )
    return Schedule(
        name=obj["name"],
        type=ScheduleType.ONCE,
        start=obj.get("start"),
        end=obj.get("end"),
        raw_ref=f"time:{obj['name']}",
    )


def _normalize_rule(rule: dict[str, Any]) -> Rule:
    profiles = SecurityProfiles()  # Check Point's core access-rule has no UTM blades
    schedule_ref = rule.get("time", [])
    schedule_name = schedule_ref[0]["name"] if schedule_ref else None

    return Rule(
        id=f"fw-{rule['rule-number']}",
        vendor_rule_id=str(rule["rule-number"]),
        name=rule.get("name"),
        position=rule["rule-number"],
        enabled=bool(rule.get("enabled", True)),
        action=_ACTION_MAP.get(rule["action"]["name"], RuleAction.DENY),
        src_addrs=[canon_name(s["name"]) for s in rule.get("source", [])],
        dst_addrs=[canon_name(d["name"]) for d in rule.get("destination", [])],
        services=[canon_name(s["name"]) for s in rule.get("service", [])],
        schedule=None if schedule_name in (None, "Any") else schedule_name,
        logging=LoggingLevel.NONE
        if rule.get("track", {}).get("type", {}).get("name") == "None"
        else LoggingLevel.ALL,
        security_profiles=profiles,
        nat=NatInfo(),
        comments=rule.get("comments") or None,
        raw_ref=f"rule:{rule['rule-number']}",
    )


def normalize_checkpoint(
    target: TargetConfig, raw: dict[str, Any], *, collected_at: datetime
) -> Firewall:
    """Build a normalised Firewall from a raw Check Point data bundle."""
    addresses, services, schedules = _build_object_catalog(raw.get("objects_by_uid", {}))
    rules = [_normalize_rule(r) for r in raw["rules"]]

    return Firewall(
        id=target.name,
        vendor=Vendor.CHECKPOINT,
        hostname=target.host,
        vdom=target.domain,
        collected_at=collected_at,
        addresses=addresses,
        services=services,
        schedules=schedules,
        rules=rules,
    )
