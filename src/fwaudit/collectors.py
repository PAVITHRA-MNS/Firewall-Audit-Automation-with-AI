"""Orchestrates pulling raw data from a vendor client and normalizing it into a
Firewall. This is the single place that knows which client calls make up "a full
collection" for each vendor — the Phase 4 MCP `collect_and_normalize` tool and the
Phase 5 agent collector nodes both go through here rather than re-deriving it.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fwaudit.clients.checkpoint import CheckPointClient
from fwaudit.clients.fortigate import FortiGateClient
from fwaudit.config import TargetConfig
from fwaudit.models import Firewall
from fwaudit.normalizers import normalize_checkpoint, normalize_fortigate

_CHECKPOINT_OBJECT_TYPES = (
    "hosts",
    "networks",
    "groups",
    "services-tcp",
    "services-udp",
    "service-groups",
)


async def collect_fortigate(target: TargetConfig, client: FortiGateClient) -> Firewall:
    """Pull every FortiGate endpoint this project's client supports and normalise it."""
    status = await client.get_system_status()
    interfaces = await client.get_interfaces()
    policies = await client.get_policies()
    policy_hits = await client.get_policy_hits()
    addresses = await client.get_addresses()
    addrgrps = await client.get_address_groups()
    services = await client.get_services()
    service_groups = await client.get_service_groups()
    schedules = await client.get_schedules()
    system_global = await client.get_system_global()
    admins = await client.get_admin_settings()

    raw: dict[str, Any] = {
        "system_status": status,
        "interfaces": interfaces,
        "policies": policies,
        "policy_hits": policy_hits,
        "addresses": addresses,
        "addrgrps": addrgrps,
        "services": services,
        "service_groups": service_groups,
        "schedules_onetime": schedules["onetime"],
        "schedules_recurring": schedules["recurring"],
        "system_global": system_global,
        "admins": admins,
    }
    return normalize_fortigate(target, raw, collected_at=datetime.now(UTC))


async def collect_checkpoint(target: TargetConfig, client: CheckPointClient) -> Firewall:
    """Pull every Check Point endpoint this project's client supports and normalise it."""
    layers = await client.get_access_layers()
    layer_name = layers[0]["name"] if layers else "Network"
    rulebase = await client.get_rulebase(layer_name)

    objects_by_uid: dict[str, Any] = dict(rulebase["objects_by_uid"])
    for object_type in _CHECKPOINT_OBJECT_TYPES:
        for obj in await client.get_objects(object_type):
            objects_by_uid[obj["uid"]] = obj

    raw: dict[str, Any] = {"rules": rulebase["rules"], "objects_by_uid": objects_by_uid}
    return normalize_checkpoint(target, raw, collected_at=datetime.now(UTC))
