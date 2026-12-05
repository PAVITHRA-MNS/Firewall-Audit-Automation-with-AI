"""The normalised firewall Rule model."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field

from fwaudit.models.enums import LoggingLevel, RuleAction


class SecurityProfiles(BaseModel):
    """Security/UTM profiles attached to a rule. A `None` field means "not configured";
    a string holds the vendor's profile name (e.g. the FortiGate IPS sensor name)."""

    ips: str | None = None
    antivirus: str | None = None
    web_filter: str | None = None
    application_control: str | None = None
    ssl_inspection: str | None = None

    @property
    def any_enabled(self) -> bool:
        return any(
            (self.ips, self.antivirus, self.web_filter, self.application_control,
             self.ssl_inspection)
        )


class NatInfo(BaseModel):
    """Source/destination NAT configuration for a rule."""

    enabled: bool = False
    source_nat: bool = False
    destination_nat: bool = False
    translated_address: str | None = None
    translated_port: int | None = None


class Rule(BaseModel):
    """A single normalised firewall policy rule, vendor-neutral."""

    id: str
    vendor_rule_id: str
    name: str | None = None
    position: int
    enabled: bool = True
    action: RuleAction

    src_zones: list[str] = Field(default_factory=list)
    dst_zones: list[str] = Field(default_factory=list)
    src_addrs: list[str] = Field(default_factory=list)
    dst_addrs: list[str] = Field(default_factory=list)
    services: list[str] = Field(default_factory=list)
    applications: list[str] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)

    schedule: str | None = None  # Schedule.name reference; None == always
    logging: LoggingLevel = LoggingLevel.NONE
    security_profiles: SecurityProfiles = Field(default_factory=SecurityProfiles)
    nat: NatInfo = Field(default_factory=NatInfo)

    hit_count: int | None = None
    last_hit: datetime | None = None

    comments: str | None = None
    raw_ref: str | None = None
