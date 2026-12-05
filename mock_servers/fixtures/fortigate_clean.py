"""A small, fully-compliant FortiGate dataset with zero planted issues.

Used to check that the deterministic checks (Phase 3) produce zero false positives on
a clean policy. Every allow rule has full security profiles and logging, uses specific
(non-broad) addresses, avoids insecure services, and the ruleset ends with an explicit,
logged "deny all" cleanup rule. Admin/system-global settings are hardened.
"""

from __future__ import annotations

from typing import Any

from mock_servers.fixtures.fortigate_render import render_address, render_policy, render_service
from mock_servers.fixtures.scenarios import FULL_SECURITY_PROFILES, Scenario, scenario_defaults

_ADDRESSES: dict[str, dict[str, str]] = {
    "internal-net": {"type": "subnet", "cidr": "10.10.0.0/16"},
    "dmz-net": {"type": "subnet", "cidr": "10.20.0.0/24"},
    "mgmt-net": {"type": "subnet", "cidr": "10.30.0.0/24"},
    "web-server-1": {"type": "host", "ip": "10.20.0.10"},
    "db-server-1": {"type": "host", "ip": "10.20.1.10"},
    "ntp-server": {"type": "host", "ip": "10.30.0.5"},
}

_SERVICES: dict[str, dict[str, Any]] = {
    "HTTPS": {"protocol": "tcp", "ports": [(443, 443)]},
    "DNS": {"protocol": "udp", "ports": [(53, 53)]},
    "NTP": {"protocol": "udp", "ports": [(123, 123)]},
    "ALL": {"protocol": "ip"},
}

_SCENARIOS: list[Scenario] = [
    {
        "name": "Allow-Internal-To-WebServer1",
        "action": "allow",
        "src": ["internal-net"],
        "dst": ["web-server-1"],
        "svc": ["HTTPS"],
        "src_zone": "lan",
        "dst_zone": "dmz",
        "logging": "all",
        "profiles": FULL_SECURITY_PROFILES,
        "comment": "Intranet portal access",
        "hits": (500, "2026-11-20T10:00:00Z"),
        "issues": [],
    },
    {
        "name": "Allow-DMZ-To-DBServer1",
        "action": "allow",
        "src": ["web-server-1"],
        "dst": ["db-server-1"],
        "svc": ["HTTPS"],
        "src_zone": "dmz",
        "dst_zone": "dmz",
        "logging": "all",
        "profiles": FULL_SECURITY_PROFILES,
        "comment": "Web tier to database tier",
        "hits": (500, "2026-11-20T10:00:00Z"),
        "issues": [],
    },
    {
        "name": "Allow-Internal-To-DNS",
        "action": "allow",
        "src": ["internal-net"],
        "dst": ["mgmt-net"],
        "svc": ["DNS"],
        "src_zone": "lan",
        "dst_zone": "mgmt",
        "logging": "all",
        "profiles": FULL_SECURITY_PROFILES,
        "comment": "Internal DNS resolution",
        "hits": (500, "2026-11-20T10:00:00Z"),
        "issues": [],
    },
    {
        "name": "Allow-MGMT-To-NTP",
        "action": "allow",
        "src": ["mgmt-net"],
        "dst": ["ntp-server"],
        "svc": ["NTP"],
        "src_zone": "mgmt",
        "dst_zone": "mgmt",
        "logging": "all",
        "profiles": FULL_SECURITY_PROFILES,
        "comment": "Management plane time sync",
        "hits": (500, "2026-11-20T10:00:00Z"),
        "issues": [],
    },
    {
        "name": "Deny-All-Cleanup",
        "action": "deny",
        "src": ["any"],
        "dst": ["any"],
        "svc": ["any"],
        "src_zone": "any",
        "dst_zone": "any",
        "logging": "all",
        "profiles": {},
        "comment": "Explicit logged cleanup rule",
        "hits": (10, "2026-11-20T10:00:00Z"),
        "issues": [],
    },
]


def build_dataset() -> dict[str, Any]:
    """Build the full FortiGate CMDB/monitor dataset for the 'fortigate_clean' fixture."""
    policies = []
    policy_hits = []
    for position, raw_scenario in enumerate(_SCENARIOS, start=1):
        s = scenario_defaults(raw_scenario)
        policies.append(render_policy(position, s))
        hit_count, last_hit = s["hits"]
        policy_hits.append(
            {
                "policyid": position,
                "hit_count": hit_count,
                "bytes": hit_count * 1024,
                "packets": hit_count * 8,
                "last_used": last_hit,
            }
        )

    return {
        "system_status": {
            "version": "v7.4.3",
            "serial": "FGVM010000000002",
            "hostname": "fgt-clean",
        },
        "interfaces": [
            {"name": "port1", "vdom": "root", "ip": "198.51.100.1 255.255.255.0", "status": "up"},
            {"name": "port2", "vdom": "root", "ip": "10.10.0.1 255.255.0.0", "status": "up"},
        ],
        "policies": policies,
        "policy_hits": policy_hits,
        "addresses": [render_address(n, spec) for n, spec in _ADDRESSES.items()],
        "addrgrps": [],
        "services": [render_service(n, spec) for n, spec in _SERVICES.items()],
        "service_groups": [],
        "schedules_onetime": [],
        "schedules_recurring": [],
        # Hardened: non-default admin name, restricted trusted hosts, HTTPS-only admin
        # access, short idle timeout, lockout threshold configured.
        "system_global": {
            "hostname": "fgt-clean",
            "admin-https-redirect": "enable",
            "admintimeout": 10,
            "admin-lockout-threshold": 3,
            "admin-lockout-duration": 900,
        },
        "admins": [
            {
                "name": "netadmin-siva",
                "accprofile": "super_admin",
                "trusted-hosts1": "10.30.0.0 255.255.255.0",
                "two-factor": "enable",
            }
        ],
    }
