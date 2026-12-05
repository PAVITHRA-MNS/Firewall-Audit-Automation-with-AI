"""Small CIDR helpers shared by the vendor fixture renderers."""

from __future__ import annotations

import ipaddress


def cidr_to_fortinet(cidr: str) -> str:
    """"10.10.0.0/16" -> "10.10.0.0 255.255.0.0" (FortiGate's "ipmask" subnet format)."""
    network = ipaddress.ip_network(cidr, strict=False)
    return f"{network.network_address} {network.netmask}"


def cidr_parts(cidr: str) -> tuple[str, int]:
    """"10.10.0.0/16" -> ("10.10.0.0", 16) (Check Point's subnet4/mask-length4 format)."""
    network = ipaddress.ip_network(cidr, strict=False)
    return str(network.network_address), network.prefixlen
