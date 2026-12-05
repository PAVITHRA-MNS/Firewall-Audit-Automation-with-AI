"""FortiGate-shaped mock dataset rendered from the shared scenario list.

This dataset deliberately contains planted issues (see planted_issues_a.json) and is
also missing an explicit logged "deny all" cleanup rule — the FortiGate implicit deny
is never visible via the CMDB policy API, so its absence here is itself the planted
MISSING-CLEANUP-RULE issue. Admin/system-global settings are deliberately weak
(ADMIN-HARDENING).
"""

from __future__ import annotations

from typing import Any

from mock_servers.fixtures.fortigate_render import (
    render_address,
    render_group,
    render_policy,
    render_schedule,
    render_service,
    render_service_group,
)
from mock_servers.fixtures.scenarios import (
    ADDRESSES,
    GROUPS,
    SCENARIOS,
    SCHEDULES,
    SERVICE_GROUPS,
    SERVICES,
    scenario_defaults,
)


def build_dataset() -> dict[str, Any]:
    """Build the full FortiGate CMDB/monitor dataset for the 'fortigate_a' fixture."""
    policies = []
    policy_hits = []
    for position, raw_scenario in enumerate(SCENARIOS, start=1):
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
            "serial": "FGVM010000000001",
            "hostname": "fgt-lab",
        },
        "interfaces": [
            {"name": "port1", "vdom": "root", "ip": "198.51.100.1 255.255.255.0", "status": "up"},
            {"name": "port2", "vdom": "root", "ip": "10.10.0.1 255.255.0.0", "status": "up"},
            {"name": "port3", "vdom": "root", "ip": "10.20.0.1 255.255.255.0", "status": "up"},
            {"name": "port4", "vdom": "root", "ip": "10.30.0.1 255.255.255.0", "status": "up"},
        ],
        "policies": policies,
        "policy_hits": policy_hits,
        "addresses": [render_address(n, spec) for n, spec in ADDRESSES.items()],
        "addrgrps": [render_group(n, members) for n, members in GROUPS.items()],
        "services": [render_service(n, spec) for n, spec in SERVICES.items()],
        "service_groups": [
            render_service_group(n, members) for n, members in SERVICE_GROUPS.items()
        ],
        "schedules_onetime": [
            render_schedule(n, spec) for n, spec in SCHEDULES.items() if spec["type"] == "once"
        ],
        "schedules_recurring": [
            render_schedule(n, spec)
            for n, spec in SCHEDULES.items()
            if spec["type"] == "recurring"
        ],
        # Deliberately weak: default admin name, unrestricted trusted hosts, HTTP admin
        # access not redirected to HTTPS, long idle timeout, no lockout threshold.
        "system_global": {
            "hostname": "fgt-lab",
            "admin-https-redirect": "disable",
            "admintimeout": 480,
            "admin-lockout-threshold": 0,
            "admin-lockout-duration": 60,
        },
        "admins": [
            {
                "name": "admin",
                "accprofile": "super_admin",
                "trusted-hosts1": "0.0.0.0 0.0.0.0",
                "two-factor": "disable",
            }
        ],
    }
