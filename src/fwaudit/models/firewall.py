"""The normalised Firewall model and its collected network objects."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field

from fwaudit.models.enums import Vendor
from fwaudit.models.hardening import FirewallHardening
from fwaudit.models.network import AddressObject, Interface, Schedule, ServiceObject, Zone
from fwaudit.models.rule import Rule


class Firewall(BaseModel):
    """A single firewall (or VDOM/domain) and the full set of normalised objects
    collected from it at a point in time."""

    id: str
    vendor: Vendor
    hostname: str
    version: str | None = None
    vdom: str | None = None  # FortiGate VDOM or Check Point domain name
    collected_at: datetime

    interfaces: list[Interface] = Field(default_factory=list)
    zones: list[Zone] = Field(default_factory=list)
    addresses: list[AddressObject] = Field(default_factory=list)
    services: list[ServiceObject] = Field(default_factory=list)
    schedules: list[Schedule] = Field(default_factory=list)
    rules: list[Rule] = Field(default_factory=list)
    hardening: FirewallHardening | None = None
