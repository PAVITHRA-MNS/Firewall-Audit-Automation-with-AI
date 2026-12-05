"""Normalises raw FortiGate CMDB/monitor API responses into the vendor-neutral schema.

Input is the raw dict bundle assembled by `fwaudit.collectors.collect_fortigate`
(shaped exactly like the mock server's fixtures / the real FortiGate API). Every
produced model keeps a `raw_ref` pointing back at its source for traceability.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime
from typing import Any

from fwaudit.config import TargetConfig
from fwaudit.models import (
    AddressObject,
    AddressType,
    Firewall,
    FirewallHardening,
    Interface,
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
    Zone,
)
from fwaudit.normalizers.common import (
    canon_name,
    resolve_group_members,
    resolve_service_group_members,
    synthetic_any_address,
    synthetic_any_service,
)

_ACTION_MAP = {
    "accept": RuleAction.ALLOW,
    "deny": RuleAction.DENY,
}
_LOGGING_MAP = {
    "all": LoggingLevel.ALL,
    "utm": LoggingLevel.SESSION,
    "disable": LoggingLevel.NONE,
}
_PROTOCOL_MAP = {
    "TCP": ServiceProtocol.TCP,
    "UDP": ServiceProtocol.UDP,
    "ICMP": ServiceProtocol.ICMP,
    "IP": ServiceProtocol.ANY,
}


def _parse_fortinet_subnet(subnet: str) -> tuple[str, int]:
    """"10.10.0.0 255.255.0.0" -> ("10.10.0.0/16", 16)."""
    ip, netmask = subnet.split(" ")
    network = ipaddress.ip_network(f"{ip}/{netmask}", strict=False)
    return str(network), network.prefixlen


def _normalize_addresses(
    raw_addresses: list[dict[str, Any]], raw_groups: list[dict[str, Any]]
) -> list[AddressObject]:
    addresses: list[AddressObject] = [synthetic_any_address()]
    for raw_addr in raw_addresses:
        cidr, prefixlen = _parse_fortinet_subnet(raw_addr["subnet"])
        if cidr in ("0.0.0.0/0",):
            addresses.append(AddressObject(name=raw_addr["name"], type=AddressType.ANY))
        elif prefixlen == 32:
            ip = cidr.split("/")[0]
            addresses.append(AddressObject(name=raw_addr["name"], type=AddressType.HOST, ip=ip))
        else:
            addresses.append(
                AddressObject(name=raw_addr["name"], type=AddressType.SUBNET, subnet=cidr)
            )

    by_name = {a.name: a for a in addresses}
    for grp in raw_groups:
        members = [canon_name(m["name"]) for m in grp.get("member", [])]
        group_obj = AddressObject(name=grp["name"], type=AddressType.GROUP, members=members)
        addresses.append(group_obj)
        by_name[group_obj.name] = group_obj

    for addr_obj in addresses:
        if addr_obj.type is AddressType.GROUP:
            addr_obj.resolved_members = resolve_group_members(addr_obj.name, by_name)
    return addresses


def _parse_portrange(spec: str) -> list[PortRange]:
    ranges: list[PortRange] = []
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-")
            ranges.append(PortRange(start=int(start), end=int(end)))
        else:
            ranges.append(PortRange(start=int(part), end=int(part)))
    return ranges


def _normalize_services(
    raw_services: list[dict[str, Any]], raw_groups: list[dict[str, Any]]
) -> list[ServiceObject]:
    services: list[ServiceObject] = [synthetic_any_service()]
    for raw_svc in raw_services:
        protocol = _PROTOCOL_MAP.get(raw_svc["protocol"], ServiceProtocol.OTHER)
        ports: list[PortRange] = []
        if "tcp-portrange" in raw_svc:
            ports = _parse_portrange(raw_svc["tcp-portrange"])
        elif "udp-portrange" in raw_svc:
            ports = _parse_portrange(raw_svc["udp-portrange"])
        services.append(ServiceObject(name=raw_svc["name"], protocol=protocol, ports=ports))

    by_name = {s.name: s for s in services}
    for grp in raw_groups:
        members = [canon_name(m["name"]) for m in grp.get("member", [])]
        group_obj = ServiceObject(
            name=grp["name"], protocol=ServiceProtocol.GROUP, members=members
        )
        services.append(group_obj)
        by_name[group_obj.name] = group_obj

    for svc_obj in services:
        if svc_obj.protocol is ServiceProtocol.GROUP:
            svc_obj.resolved_members = resolve_service_group_members(svc_obj.name, by_name)
    return services


def _fortitime_to_iso(value: str) -> str:
    """"00:00 2023/01/01" -> "2023-01-01T00:00:00"."""
    time_part, date_part = value.split(" ")
    y, m, d = date_part.split("/")
    return f"{y}-{m}-{d}T{time_part}:00"


def _normalize_schedules(
    raw_onetime: list[dict[str, Any]], raw_recurring: list[dict[str, Any]]
) -> list[Schedule]:
    schedules: list[Schedule] = []
    for sched in raw_onetime:
        schedules.append(
            Schedule(
                name=sched["name"],
                type=ScheduleType.ONCE,
                start=_fortitime_to_iso(sched["start"]),
                end=_fortitime_to_iso(sched["end"]),
                raw_ref=f"schedule/onetime:{sched['name']}",
            )
        )
    for sched in raw_recurring:
        schedules.append(
            Schedule(
                name=sched["name"],
                type=ScheduleType.RECURRING,
                days=sched["day"].split(),
                time_start=sched["start"],
                time_end=sched["end"],
                raw_ref=f"schedule/recurring:{sched['name']}",
            )
        )
    return schedules


def _normalize_interfaces_and_zones(
    raw_interfaces: list[dict[str, Any]], zone_names: set[str]
) -> tuple[list[Interface], list[Zone]]:
    interfaces = [
        Interface(
            name=i["name"],
            ip=i.get("ip", "").split(" ")[0] or None,
            vdom=i.get("vdom"),
        )
        for i in raw_interfaces
    ]
    zones = [Zone(name=z, interfaces=[]) for z in sorted(zone_names)]
    return interfaces, zones


def _normalize_rule(policy: dict[str, Any], hit: dict[str, Any] | None) -> Rule:
    profiles = SecurityProfiles(
        ips=policy.get("ips-sensor") or None,
        antivirus=policy.get("av-profile") or None,
        web_filter=policy.get("webfilter-profile") or None,
        application_control=policy.get("application-list") or None,
        ssl_inspection=policy.get("ssl-ssh-profile") or None,
    )
    schedule_name = policy.get("schedule")
    last_hit: datetime | None = None
    if hit and hit.get("last_used"):
        last_hit = datetime.fromisoformat(hit["last_used"].replace("Z", "+00:00"))

    return Rule(
        id=f"fw-{policy['policyid']}",
        vendor_rule_id=str(policy["policyid"]),
        name=policy.get("name"),
        position=policy["policyid"],
        enabled=policy["status"] == "enable",
        action=_ACTION_MAP.get(policy["action"], RuleAction.DENY),
        src_zones=[i["name"] for i in policy.get("srcintf", [])],
        dst_zones=[i["name"] for i in policy.get("dstintf", [])],
        src_addrs=[canon_name(a["name"]) for a in policy.get("srcaddr", [])],
        dst_addrs=[canon_name(a["name"]) for a in policy.get("dstaddr", [])],
        services=[canon_name(s["name"]) for s in policy.get("service", [])],
        schedule=None if schedule_name in (None, "always") else schedule_name,
        logging=_LOGGING_MAP.get(policy.get("logtraffic", "disable"), LoggingLevel.NONE),
        security_profiles=profiles,
        nat=NatInfo(enabled=policy.get("nat") == "enable"),
        hit_count=hit["hit_count"] if hit else None,
        last_hit=last_hit,
        comments=policy.get("comments") or None,
        raw_ref=f"policy:{policy['policyid']}",
    )


def _normalize_hardening(
    system_global: dict[str, Any], admins: list[dict[str, Any]]
) -> FirewallHardening:
    default_admin_present = any(a.get("name") == "admin" for a in admins)
    unrestricted_trusted_hosts = any(
        a.get("trusted-hosts1") in (None, "0.0.0.0 0.0.0.0") for a in admins
    )
    mfa_enabled = all(a.get("two-factor") == "enable" for a in admins) if admins else None
    return FirewallHardening(
        https_admin_only=system_global.get("admin-https-redirect") == "enable",
        admin_idle_timeout_minutes=system_global.get("admintimeout"),
        lockout_threshold=system_global.get("admin-lockout-threshold"),
        default_admin_account_present=default_admin_present,
        unrestricted_admin_trusted_hosts=unrestricted_trusted_hosts,
        mfa_enabled=mfa_enabled,
        raw_ref="system/global+system/admin",
    )


def normalize_fortigate(
    target: TargetConfig, raw: dict[str, Any], *, collected_at: datetime
) -> Firewall:
    """Build a normalised Firewall from a raw FortiGate data bundle."""
    addresses = _normalize_addresses(raw["addresses"], raw.get("addrgrps", []))
    services = _normalize_services(raw["services"], raw.get("service_groups", []))
    schedules = _normalize_schedules(
        raw.get("schedules_onetime", []), raw.get("schedules_recurring", [])
    )
    hit_index = {h["policyid"]: h for h in raw.get("policy_hits", [])}
    rules = [_normalize_rule(p, hit_index.get(p["policyid"])) for p in raw["policies"]]

    zone_names: set[str] = set()
    for p in raw["policies"]:
        zone_names.update(i["name"] for i in p.get("srcintf", []))
        zone_names.update(i["name"] for i in p.get("dstintf", []))
    interfaces, zones = _normalize_interfaces_and_zones(raw.get("interfaces", []), zone_names)

    status = raw.get("system_status", {})
    hardening = None
    if "system_global" in raw:
        hardening = _normalize_hardening(raw["system_global"], raw.get("admins", []))

    return Firewall(
        id=target.name,
        vendor=Vendor.FORTIGATE,
        hostname=status.get("hostname", target.name),
        version=status.get("version"),
        vdom=target.vdom,
        collected_at=collected_at,
        interfaces=interfaces,
        zones=zones,
        addresses=addresses,
        services=services,
        schedules=schedules,
        rules=rules,
        hardening=hardening,
    )
