"""Shared enums for the normalised firewall schema."""

from __future__ import annotations

from enum import Enum


class Vendor(str, Enum):
    FORTIGATE = "fortigate"
    CHECKPOINT = "checkpoint"


class RuleAction(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    DROP = "drop"
    REJECT = "reject"


class LoggingLevel(str, Enum):
    NONE = "none"
    SESSION = "session"
    ALL = "all"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class AddressType(str, Enum):
    HOST = "host"
    SUBNET = "subnet"
    RANGE = "range"
    FQDN = "fqdn"
    GROUP = "group"
    ANY = "any"


class ServiceProtocol(str, Enum):
    TCP = "tcp"
    UDP = "udp"
    ICMP = "icmp"
    IP = "ip"
    GROUP = "group"
    ANY = "any"
    OTHER = "other"


class ScheduleType(str, Enum):
    ALWAYS = "always"
    ONCE = "once"
    RECURRING = "recurring"


class ComplianceStatus(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    NOT_ASSESSED = "not_assessed"
