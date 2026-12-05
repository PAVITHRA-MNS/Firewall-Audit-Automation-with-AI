"""Normalised network object models: interfaces/zones, addresses, services, schedules."""

from __future__ import annotations

from pydantic import BaseModel, Field, model_validator

from fwaudit.models.enums import AddressType, ScheduleType, ServiceProtocol


class Interface(BaseModel):
    """A physical/logical network interface on a firewall."""

    name: str
    zone: str | None = None
    ip: str | None = None
    vdom: str | None = None
    raw_ref: str | None = None


class Zone(BaseModel):
    """A security zone grouping one or more interfaces."""

    name: str
    interfaces: list[str] = Field(default_factory=list)
    raw_ref: str | None = None


class AddressObject(BaseModel):
    """A normalised address object: host, subnet, range, FQDN, group, or ANY.

    For `group`, `members` holds the *names* of referenced address objects;
    normalizers are responsible for resolving groups to concrete members
    (`resolved_members`) by walking the full object set.
    """

    name: str
    type: AddressType
    ip: str | None = None
    subnet: str | None = None
    range_start: str | None = None
    range_end: str | None = None
    fqdn: str | None = None
    members: list[str] = Field(default_factory=list)
    resolved_members: list[str] | None = None
    comment: str | None = None
    raw_ref: str | None = None

    @model_validator(mode="after")
    def _check_type_fields(self) -> AddressObject:
        if self.type is AddressType.HOST and not self.ip:
            raise ValueError(f"address {self.name!r}: type 'host' requires ip")
        if self.type is AddressType.SUBNET and not self.subnet:
            raise ValueError(f"address {self.name!r}: type 'subnet' requires subnet")
        if self.type is AddressType.RANGE and not (self.range_start and self.range_end):
            raise ValueError(
                f"address {self.name!r}: type 'range' requires range_start and range_end"
            )
        if self.type is AddressType.FQDN and not self.fqdn:
            raise ValueError(f"address {self.name!r}: type 'fqdn' requires fqdn")
        if self.type is AddressType.GROUP and not self.members:
            raise ValueError(f"address {self.name!r}: type 'group' requires members")
        return self


class PortRange(BaseModel):
    """An inclusive port range; `start == end` for a single port."""

    start: int = Field(ge=0, le=65535)
    end: int = Field(ge=0, le=65535)

    @model_validator(mode="after")
    def _check_order(self) -> PortRange:
        if self.end < self.start:
            raise ValueError(f"port range end ({self.end}) < start ({self.start})")
        return self

    def __str__(self) -> str:
        return str(self.start) if self.start == self.end else f"{self.start}-{self.end}"


class ServiceObject(BaseModel):
    """A normalised service object: a protocol + port ranges, a group, or ANY."""

    name: str
    protocol: ServiceProtocol
    ports: list[PortRange] = Field(default_factory=list)
    source_ports: list[PortRange] = Field(default_factory=list)
    members: list[str] = Field(default_factory=list)
    resolved_members: list[str] | None = None
    comment: str | None = None
    raw_ref: str | None = None

    @model_validator(mode="after")
    def _check_type_fields(self) -> ServiceObject:
        if self.protocol is ServiceProtocol.GROUP and not self.members:
            raise ValueError(f"service {self.name!r}: protocol 'group' requires members")
        return self


class Schedule(BaseModel):
    """A normalised time schedule attached to a rule."""

    name: str
    type: ScheduleType
    start: str | None = None  # ISO 8601 for 'once'
    end: str | None = None  # ISO 8601 for 'once'
    days: list[str] = Field(default_factory=list)  # for 'recurring', e.g. ["mon", "tue"]
    time_start: str | None = None  # "HH:MM" for 'recurring'
    time_end: str | None = None  # "HH:MM" for 'recurring'
    raw_ref: str | None = None
