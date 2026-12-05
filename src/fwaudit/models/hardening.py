"""Firewall-level (not rule-level) admin/management-plane hardening posture, used by
the ADMIN-HARDENING check. Every field is optional because this data isn't uniformly
available across vendors (or API permission levels)."""

from __future__ import annotations

from pydantic import BaseModel


class FirewallHardening(BaseModel):
    https_admin_only: bool | None = None
    admin_idle_timeout_minutes: int | None = None
    lockout_threshold: int | None = None
    default_admin_account_present: bool | None = None
    unrestricted_admin_trusted_hosts: bool | None = None
    mfa_enabled: bool | None = None
    raw_ref: str | None = None
