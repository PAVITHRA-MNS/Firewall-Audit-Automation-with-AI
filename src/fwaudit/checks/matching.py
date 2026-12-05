"""Shared rule-matching helpers: resolving groups/CIDRs/"any" into comparable forms so
overlap, shadowing, and duplicate-detection checks don't each re-walk the object graph
independently.

Address containment is computed on actual IP networks (not object names), so a host
object whose IP falls inside a subnet object is correctly recognised as contained in
it, even though the two objects have unrelated names.
"""

from __future__ import annotations

import ipaddress

from fwaudit.models import AddressObject, AddressType, Firewall, ServiceProtocol

ANY = "any"
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

_ANY_NETWORK = ipaddress.ip_network("0.0.0.0/0")


def _subnet_of(a: IPNetwork, b: IPNetwork) -> bool:
    """`a.subnet_of(b)`, but safe across mixed IPv4/IPv6 inputs (always False)."""
    if type(a) is not type(b):
        return False
    return a.subnet_of(b)  # type: ignore[arg-type]


class PolicyIndex:
    """Precomputed name->object maps for a Firewall's addresses/services, plus
    helpers to expand a rule's address/service lists into comparable forms."""

    def __init__(self, firewall: Firewall) -> None:
        self.firewall = firewall
        self.addr_by_name = {a.name: a for a in firewall.addresses}
        self.svc_by_name = {s.name: s for s in firewall.services}

    def _resolve_addr_networks(
        self, name: str, *, _seen: frozenset[str] = frozenset()
    ) -> set[IPNetwork]:
        if name in _seen:
            return set()
        obj = self.addr_by_name.get(name)
        if obj is None:
            return set()  # unresolvable reference: contributes nothing we can reason about
        if obj.type is AddressType.ANY:
            return {_ANY_NETWORK}
        if obj.type is AddressType.HOST and obj.ip:
            return {ipaddress.ip_network(f"{obj.ip}/32")}
        if obj.type is AddressType.SUBNET and obj.subnet:
            return {ipaddress.ip_network(obj.subnet, strict=False)}
        if obj.type is AddressType.GROUP:
            seen = _seen | {name}
            networks: set[IPNetwork] = set()
            for member in obj.resolved_members or obj.members:
                networks.update(self._resolve_addr_networks(member, _seen=seen))
            return networks
        return set()  # FQDN etc: no concrete IP to reason about

    def expand_addr_networks(self, names: list[str]) -> set[IPNetwork] | None:
        """The set of concrete IP networks a rule's address list resolves to, or
        None meaning "matches anything" (a literal "any" reference)."""
        if ANY in names:
            return None
        networks: set[IPNetwork] = set()
        for name in names:
            networks.update(self._resolve_addr_networks(name))
        return networks

    def expand_svcs(self, names: list[str]) -> set[str] | None:
        """The set of concrete (non-group) service names a rule's service list
        resolves to, or None meaning "matches anything" (a literal "any")."""
        if ANY in names:
            return None
        expanded: set[str] = set()
        for name in names:
            obj = self.svc_by_name.get(name)
            if obj is not None and obj.protocol is ServiceProtocol.GROUP and obj.resolved_members:
                expanded.update(obj.resolved_members)
            else:
                expanded.add(name)
        return expanded

    def is_broad_cidr(self, name: str, *, min_prefix_len: int = 10) -> bool:
        """True if `name` resolves to the ANY address type, or a subnet whose prefix
        length is <= min_prefix_len (i.e. a very large range, e.g. a /8)."""
        obj = self.addr_by_name.get(name)
        if obj is None:
            return False
        return self._object_is_broad(obj, min_prefix_len=min_prefix_len)

    @staticmethod
    def _object_is_broad(obj: AddressObject, *, min_prefix_len: int) -> bool:
        if obj.type is AddressType.ANY:
            return True
        if obj.type is not AddressType.SUBNET or obj.subnet is None:
            return False
        try:
            prefixlen = int(obj.subnet.rsplit("/", 1)[-1])
        except ValueError:
            return False
        return prefixlen <= min_prefix_len

    def is_literal_any(self, names: list[str]) -> bool:
        return ANY in names

    def is_open(self, names: list[str]) -> bool:
        """True if `names` is a literal "any" reference, or resolves (as a single
        address) to a very broad CIDR / the ANY type."""
        if self.is_literal_any(names):
            return True
        return any(self.is_broad_cidr(n) for n in names)

    @staticmethod
    def addrs_contain(
        broader: set[IPNetwork] | None, narrower: set[IPNetwork] | None
    ) -> bool:
        """Does `broader` (expanded IP networks, None == "any") contain every network
        in `narrower`? False if either side has nothing concrete to compare."""
        if broader is None:
            return True
        if narrower is None or not narrower:
            return False
        return all(any(_subnet_of(n, b) for b in broader) for n in narrower)

    @staticmethod
    def svcs_contain(broader: set[str] | None, narrower: set[str] | None) -> bool:
        """Does `broader` (expanded service names, None == "any") contain `narrower`?"""
        if broader is None:
            return True
        if narrower is None:
            return False
        return narrower.issubset(broader)

    @staticmethod
    def zones_contain(broader: list[str], narrower: list[str]) -> bool:
        """Zone containment with the same "empty or 'any' means unrestricted"
        convention used for addresses/services. Vendors that don't model zones (e.g.
        Check Point rules) pass empty lists on both sides, which trivially matches."""
        if not broader or ANY in broader:
            return True
        if not narrower:
            return True
        return set(narrower).issubset(set(broader))
