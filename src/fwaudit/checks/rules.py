"""Deterministic audit checks. Each function is a pure `Firewall -> list[Finding]`
transform; see `fwaudit.checks.registry` for how they're wired up and run."""

from __future__ import annotations

import ipaddress
import re
import uuid
from datetime import UTC, datetime
from typing import Any

from fwaudit.checks.matching import PolicyIndex
from fwaudit.checks.registry import CheckFunc, register_check
from fwaudit.models import Finding, Firewall, LoggingLevel, Rule, RuleAction, Severity
from fwaudit.normalizers.common import schedule_is_expired, schedule_is_never_expiring_temp


def _new_finding(
    *,
    check_id: str,
    title: str,
    severity: Severity,
    firewall: Firewall,
    rule_ids: list[str],
    evidence: dict[str, Any],
    description: str,
    remediation: str,
    confidence: float = 1.0,
) -> Finding:
    return Finding(
        id=f"{check_id}:{firewall.id}:{uuid.uuid4().hex[:8]}",
        check_id=check_id,
        title=title,
        severity=severity,
        firewall=firewall.id,
        rule_ids=rule_ids,
        evidence=evidence,
        description=description,
        remediation=remediation,
        confidence=confidence,
    )


def _rule_evidence(rule: Rule) -> dict[str, Any]:
    return {
        "vendor_rule_id": rule.vendor_rule_id,
        "name": rule.name,
        "action": rule.action.value,
        "src_addrs": rule.src_addrs,
        "dst_addrs": rule.dst_addrs,
        "services": rule.services,
        "logging": rule.logging.value,
    }


# --- ANY-ANY-ALLOW / OVERLY-PERMISSIVE-* ---------------------------------------------


@register_check("ANY-ANY-ALLOW", "Any-any-allow rule", Severity.CRITICAL)
def check_any_any_allow(firewall: Firewall) -> list[Finding]:
    index = PolicyIndex(firewall)
    findings = []
    for rule in firewall.rules:
        if not rule.enabled or rule.action is not RuleAction.ALLOW:
            continue
        if (
            index.is_literal_any(rule.src_addrs)
            and index.is_literal_any(rule.dst_addrs)
            and index.is_literal_any(rule.services)
        ):
            findings.append(
                _new_finding(
                    check_id="ANY-ANY-ALLOW",
                    title="Any-any-allow rule",
                    severity=Severity.CRITICAL,
                    firewall=firewall,
                    rule_ids=[rule.id],
                    evidence=_rule_evidence(rule),
                    description=(
                        f"Rule {rule.vendor_rule_id!r} ({rule.name}) allows ANY source, "
                        "ANY destination, and ANY service."
                    ),
                    remediation=(
                        "Restrict this rule to the specific source/destination/service "
                        "combinations it is actually meant to permit, or remove it."
                    ),
                )
            )
    return findings


def _fully_open(rule: Rule, index: PolicyIndex) -> bool:
    return (
        index.is_literal_any(rule.src_addrs)
        and index.is_literal_any(rule.dst_addrs)
        and index.is_literal_any(rule.services)
    )


def _overly_permissive_dimension_check(
    check_id: str, title: str, dimension: str
) -> CheckFunc:
    @register_check(check_id, title, Severity.HIGH)
    def _check(firewall: Firewall) -> list[Finding]:
        index = PolicyIndex(firewall)
        findings = []
        for rule in firewall.rules:
            if not rule.enabled or rule.action is not RuleAction.ALLOW:
                continue
            if _fully_open(rule, index):
                continue  # already reported once via ANY-ANY-ALLOW
            names = {"src": rule.src_addrs, "dst": rule.dst_addrs, "svc": rule.services}[
                dimension
            ]
            is_open = index.is_open(names) if dimension != "svc" else index.is_literal_any(names)
            if is_open:
                findings.append(
                    _new_finding(
                        check_id=check_id,
                        title=title,
                        severity=Severity.HIGH,
                        firewall=firewall,
                        rule_ids=[rule.id],
                        evidence={**_rule_evidence(rule), "open_dimension": dimension},
                        description=(
                            f"Rule {rule.vendor_rule_id!r} ({rule.name}) has an overly "
                            f"broad {dimension} ({names})."
                        ),
                        remediation=f"Narrow the rule's {dimension} to what is actually required.",
                    )
                )
        return findings

    return _check


_overly_permissive_dimension_check(
    "OVERLY-PERMISSIVE-SRC", "Overly permissive source", "src"
)
_overly_permissive_dimension_check(
    "OVERLY-PERMISSIVE-DST", "Overly permissive destination", "dst"
)
_overly_permissive_dimension_check(
    "OVERLY-PERMISSIVE-SVC", "Overly permissive service", "svc"
)


# --- SHADOWED-RULE / DUPLICATE-RULE --------------------------------------------------


@register_check("SHADOWED-RULE", "Shadowed rule", Severity.HIGH)
def check_shadowed_rule(firewall: Firewall) -> list[Finding]:
    index = PolicyIndex(firewall)
    enabled_rules = sorted(
        (r for r in firewall.rules if r.enabled), key=lambda r: r.position
    )
    findings: list[Finding] = []
    already_flagged: set[str] = set()

    for i, earlier in enumerate(enabled_rules):
        e_src = index.expand_addr_networks(earlier.src_addrs)
        e_dst = index.expand_addr_networks(earlier.dst_addrs)
        e_svc = index.expand_svcs(earlier.services)
        if e_src is None and e_dst is None and e_svc is None:
            # A fully-open rule shadows literally everything after it; that
            # structural problem is already reported once via ANY-ANY-ALLOW.
            continue
        for later in enabled_rules[i + 1 :]:
            if later.id in already_flagged:
                continue
            l_src = index.expand_addr_networks(later.src_addrs)
            l_dst = index.expand_addr_networks(later.dst_addrs)
            l_svc = index.expand_svcs(later.services)
            if (
                PolicyIndex.addrs_contain(e_src, l_src)
                and PolicyIndex.addrs_contain(e_dst, l_dst)
                and PolicyIndex.svcs_contain(e_svc, l_svc)
                and PolicyIndex.zones_contain(earlier.src_zones, later.src_zones)
                and PolicyIndex.zones_contain(earlier.dst_zones, later.dst_zones)
            ):
                findings.append(
                    _new_finding(
                        check_id="SHADOWED-RULE",
                        title="Shadowed rule",
                        severity=Severity.HIGH,
                        firewall=firewall,
                        rule_ids=[later.id, earlier.id],
                        evidence={
                            "shadowed_rule": _rule_evidence(later),
                            "shadowing_rule": _rule_evidence(earlier),
                        },
                        description=(
                            f"Rule {later.vendor_rule_id!r} ({later.name}) can never be "
                            f"reached: earlier rule {earlier.vendor_rule_id!r} "
                            f"({earlier.name}) already matches a superset of its traffic."
                        ),
                        remediation=(
                            "Remove the shadowed rule, or reorder/narrow the earlier "
                            "rule so the intended traffic distinction is enforced."
                        ),
                    )
                )
                already_flagged.add(later.id)
    return findings


_ANY_NETWORK_SENTINEL = ipaddress.ip_network("0.0.0.0/0")
_MAX_DUPLICATE_GROUP_EVIDENCE = 20


@register_check("DUPLICATE-RULE", "Duplicate rule", Severity.MEDIUM)
def check_duplicate_rule(firewall: Firewall) -> list[Finding]:
    index = PolicyIndex(firewall)
    groups: dict[tuple[Any, ...], list[Rule]] = {}
    for rule in firewall.rules:
        if not rule.enabled:
            continue
        signature = (
            frozenset(index.expand_addr_networks(rule.src_addrs) or {_ANY_NETWORK_SENTINEL}),
            frozenset(index.expand_addr_networks(rule.dst_addrs) or {_ANY_NETWORK_SENTINEL}),
            frozenset(index.expand_svcs(rule.services) or {"<any>"}),
            rule.action,
            frozenset(rule.src_zones),
            frozenset(rule.dst_zones),
        )
        groups.setdefault(signature, []).append(rule)

    findings = []
    for duplicates in groups.values():
        if len(duplicates) < 2:
            continue
        # Evidence/rule_ids/description are capped so one large duplicate group
        # (e.g. thousands of copy-pasted rules) can't produce an unbounded finding —
        # the point is to flag the pattern, not enumerate every member.
        shown = duplicates[:_MAX_DUPLICATE_GROUP_EVIDENCE]
        rule_ids = [r.id for r in shown]
        evidence: dict[str, Any] = {"rules": [_rule_evidence(r) for r in shown]}
        shown_vendor_ids = [r.vendor_rule_id for r in shown]
        if len(duplicates) > len(shown):
            evidence["total_duplicate_count"] = len(duplicates)
            description = (
                f"{len(duplicates)} rules have identical match criteria, including: "
                f"{shown_vendor_ids} (+{len(duplicates) - len(shown)} more)."
            )
        else:
            description = (
                f"{len(duplicates)} rules have identical match criteria: {shown_vendor_ids}."
            )
        findings.append(
            _new_finding(
                check_id="DUPLICATE-RULE",
                title="Duplicate rule",
                severity=Severity.MEDIUM,
                firewall=firewall,
                rule_ids=rule_ids,
                evidence=evidence,
                description=description,
                remediation="Remove the redundant duplicate(s), keeping one.",
            )
        )
    return findings


# --- DISABLED-RULE / NO-LOGGING ------------------------------------------------------


@register_check("DISABLED-RULE", "Disabled rule", Severity.LOW)
def check_disabled_rule(firewall: Firewall) -> list[Finding]:
    findings = []
    for rule in firewall.rules:
        if rule.enabled:
            continue
        findings.append(
            _new_finding(
                check_id="DISABLED-RULE",
                title="Disabled rule",
                severity=Severity.LOW,
                firewall=firewall,
                rule_ids=[rule.id],
                evidence=_rule_evidence(rule),
                description=(
                    f"Rule {rule.vendor_rule_id!r} ({rule.name}) is disabled and should "
                    "be removed if no longer needed, to keep the ruleset auditable."
                ),
                remediation="Remove the rule if it is no longer required.",
                confidence=0.8,
            )
        )
    return findings


@register_check("NO-LOGGING", "Logging disabled", Severity.MEDIUM)
def check_no_logging(firewall: Firewall) -> list[Finding]:
    findings = []
    for rule in firewall.rules:
        if not rule.enabled or rule.logging is not LoggingLevel.NONE:
            continue
        findings.append(
            _new_finding(
                check_id="NO-LOGGING",
                title="Logging disabled",
                severity=Severity.MEDIUM,
                firewall=firewall,
                rule_ids=[rule.id],
                evidence=_rule_evidence(rule),
                description=(
                    f"Rule {rule.vendor_rule_id!r} ({rule.name}) has logging disabled, "
                    "leaving its traffic with no audit trail."
                ),
                remediation="Enable logging for this rule (at least on allow/deny decisions).",
            )
        )
    return findings


# --- MISSING-SECURITY-PROFILES -------------------------------------------------------

_UNTRUSTED_ZONE_NAMES = {"wan1", "wan2", "internet", "outside", "any"}


@register_check("MISSING-SECURITY-PROFILES", "Missing security profiles", Severity.HIGH)
def check_missing_security_profiles(firewall: Firewall) -> list[Finding]:
    index = PolicyIndex(firewall)
    findings = []
    for rule in firewall.rules:
        if not rule.enabled or rule.action is not RuleAction.ALLOW:
            continue
        if rule.security_profiles.any_enabled:
            continue
        untrusted = bool(set(rule.dst_zones) & _UNTRUSTED_ZONE_NAMES) or index.is_open(
            rule.dst_addrs
        )
        if not untrusted:
            continue
        findings.append(
            _new_finding(
                check_id="MISSING-SECURITY-PROFILES",
                title="Missing security profiles",
                severity=Severity.HIGH,
                firewall=firewall,
                rule_ids=[rule.id],
                evidence=_rule_evidence(rule),
                description=(
                    f"Rule {rule.vendor_rule_id!r} ({rule.name}) allows traffic to an "
                    "untrusted zone/destination with no IPS, antivirus, web filtering, "
                    "application control, or SSL inspection applied."
                ),
                remediation="Apply the appropriate security profiles for this zone/traffic.",
            )
        )
    return findings


# --- INSECURE-SERVICE ----------------------------------------------------------------

_ALWAYS_INSECURE_SERVICES = {"TELNET", "FTP", "TFTP", "SNMP", "SMB"}
_CONTEXT_INSECURE_SERVICES = {"RDP", "SSH"}


def _touches_management(rule: Rule) -> bool:
    haystack = " ".join([*rule.dst_zones, *rule.dst_addrs]).lower()
    return "mgmt" in haystack or "admin" in haystack


@register_check("INSECURE-SERVICE", "Insecure service permitted", Severity.HIGH)
def check_insecure_service(firewall: Firewall) -> list[Finding]:
    index = PolicyIndex(firewall)
    findings = []
    for rule in firewall.rules:
        if not rule.enabled or rule.action is not RuleAction.ALLOW:
            continue
        svc_names = {s.upper() for s in rule.services}
        reasons: list[str] = []

        always_hit = svc_names & _ALWAYS_INSECURE_SERVICES
        if always_hit:
            reasons.append(f"insecure service(s): {sorted(always_hit)}")

        src_open = index.is_open(rule.src_addrs)
        context_hit = svc_names & _CONTEXT_INSECURE_SERVICES
        if src_open and context_hit:
            reasons.append(f"{sorted(context_hit)} exposed from any source")

        if src_open and "HTTP" in svc_names and _touches_management(rule):
            reasons.append("unencrypted HTTP admin access exposed from any source")

        if reasons:
            findings.append(
                _new_finding(
                    check_id="INSECURE-SERVICE",
                    title="Insecure service permitted",
                    severity=Severity.HIGH,
                    firewall=firewall,
                    rule_ids=[rule.id],
                    evidence={**_rule_evidence(rule), "reasons": reasons},
                    description=(
                        f"Rule {rule.vendor_rule_id!r} ({rule.name}): " + "; ".join(reasons)
                    ),
                    remediation=(
                        "Replace insecure protocols with encrypted equivalents and/or "
                        "restrict the source to specific trusted hosts."
                    ),
                )
            )
    return findings


# --- MISSING-CLEANUP-RULE ------------------------------------------------------------


@register_check("MISSING-CLEANUP-RULE", "Missing logged cleanup rule", Severity.MEDIUM)
def check_missing_cleanup_rule(firewall: Firewall) -> list[Finding]:
    if not firewall.rules:
        return []
    index = PolicyIndex(firewall)
    last_rule = max(firewall.rules, key=lambda r: r.position)
    src = index.expand_addr_networks(last_rule.src_addrs)
    dst = index.expand_addr_networks(last_rule.dst_addrs)
    svc = index.expand_svcs(last_rule.services)
    is_logged_cleanup = (
        last_rule.action in (RuleAction.DENY, RuleAction.DROP, RuleAction.REJECT)
        and src is None
        and dst is None
        and svc is None
        and last_rule.logging is not LoggingLevel.NONE
    )
    if is_logged_cleanup:
        return []
    return [
        _new_finding(
            check_id="MISSING-CLEANUP-RULE",
            title="Missing logged cleanup rule",
            severity=Severity.MEDIUM,
            firewall=firewall,
            rule_ids=[last_rule.id],
            evidence=_rule_evidence(last_rule),
            description=(
                "The ruleset does not end with an explicit, logged deny-all cleanup "
                f"rule; the last rule is {last_rule.vendor_rule_id!r} ({last_rule.name})."
            ),
            remediation=(
                "Add an explicit final rule that denies and logs all otherwise-"
                "unmatched traffic, so the implicit deny is auditable."
            ),
            confidence=0.9,
        )
    ]


# --- STALE-RULE -----------------------------------------------------------------------


@register_check("STALE-RULE", "Stale (zero-hit) rule", Severity.LOW)
def check_stale_rule(firewall: Firewall) -> list[Finding]:
    findings = []
    for rule in firewall.rules:
        if not rule.enabled or rule.hit_count != 0:
            continue
        findings.append(
            _new_finding(
                check_id="STALE-RULE",
                title="Stale (zero-hit) rule",
                severity=Severity.LOW,
                firewall=firewall,
                rule_ids=[rule.id],
                evidence=_rule_evidence(rule),
                description=(
                    f"Rule {rule.vendor_rule_id!r} ({rule.name}) has zero recorded hits."
                ),
                remediation="Confirm the rule is still needed; remove it if not.",
                confidence=0.7,
            )
        )
    return findings


# --- EXPIRED-SCHEDULE / NEVER-EXPIRING-TEMP-SCHEDULE ---------------------------------


@register_check("EXPIRED-SCHEDULE", "Rule bound to an expired schedule", Severity.MEDIUM)
def check_expired_schedule(firewall: Firewall) -> list[Finding]:
    now = datetime.now(UTC).replace(tzinfo=None)
    sched_by_name = {s.name: s for s in firewall.schedules}
    findings = []
    for rule in firewall.rules:
        if not rule.enabled or not rule.schedule:
            continue
        schedule = sched_by_name.get(rule.schedule)
        if schedule is None or not schedule_is_expired(schedule, now=now):
            continue
        findings.append(
            _new_finding(
                check_id="EXPIRED-SCHEDULE",
                title="Rule bound to an expired schedule",
                severity=Severity.MEDIUM,
                firewall=firewall,
                rule_ids=[rule.id],
                evidence={**_rule_evidence(rule), "schedule": schedule.model_dump()},
                description=(
                    f"Rule {rule.vendor_rule_id!r} ({rule.name}) is bound to schedule "
                    f"{schedule.name!r}, which ended {schedule.end}."
                ),
                remediation="Remove or disable this rule; its access window has elapsed.",
            )
        )
    return findings


@register_check(
    "NEVER-EXPIRING-TEMP-SCHEDULE", "Long-lived 'temporary' schedule", Severity.MEDIUM
)
def check_never_expiring_temp_schedule(firewall: Firewall) -> list[Finding]:
    sched_by_name = {s.name: s for s in firewall.schedules}
    findings = []
    for rule in firewall.rules:
        if not rule.enabled or not rule.schedule:
            continue
        schedule = sched_by_name.get(rule.schedule)
        if schedule is None or not schedule_is_never_expiring_temp(schedule):
            continue
        findings.append(
            _new_finding(
                check_id="NEVER-EXPIRING-TEMP-SCHEDULE",
                title="Long-lived 'temporary' schedule",
                severity=Severity.MEDIUM,
                firewall=firewall,
                rule_ids=[rule.id],
                evidence={**_rule_evidence(rule), "schedule": schedule.model_dump()},
                description=(
                    f"Rule {rule.vendor_rule_id!r} ({rule.name}) is bound to schedule "
                    f"{schedule.name!r}, which spans {schedule.start} to {schedule.end} "
                    "— far longer than a genuinely temporary access window."
                ),
                remediation="Re-scope this access to a short, bounded window, or remove it.",
                confidence=0.8,
            )
        )
    return findings


# --- MISSING-COMMENTS-NAMING ---------------------------------------------------------

_DEFAULT_NAME_PATTERN = re.compile(r"^policy\s*-?\s*\d+$", re.IGNORECASE)


@register_check("MISSING-COMMENTS-NAMING", "Missing comment or default rule name", Severity.INFO)
def check_missing_comments_naming(firewall: Firewall) -> list[Finding]:
    findings = []
    for rule in firewall.rules:
        if not rule.enabled:
            continue
        missing_comment = not rule.comments
        default_name = not rule.name or bool(_DEFAULT_NAME_PATTERN.match(rule.name))
        if not (missing_comment or default_name):
            continue
        findings.append(
            _new_finding(
                check_id="MISSING-COMMENTS-NAMING",
                title="Missing comment or default rule name",
                severity=Severity.INFO,
                firewall=firewall,
                rule_ids=[rule.id],
                evidence=_rule_evidence(rule),
                description=(
                    f"Rule {rule.vendor_rule_id!r} ({rule.name}) has "
                    + (
                        "a default auto-generated name and no comment."
                        if default_name and missing_comment
                        else "a default auto-generated name."
                        if default_name
                        else "no comment."
                    )
                ),
                remediation=(
                    "Give the rule a descriptive name and a comment explaining its purpose."
                ),
                confidence=0.6,
            )
        )
    return findings


# --- ADMIN-HARDENING ------------------------------------------------------------------


@register_check("ADMIN-HARDENING", "Weak admin/management-plane hardening", Severity.HIGH)
def check_admin_hardening(firewall: Firewall) -> list[Finding]:
    hardening = firewall.hardening
    if hardening is None:
        return []  # not available for this vendor/collection

    issues: list[str] = []
    if hardening.https_admin_only is False:
        issues.append("HTTP admin access is not redirected to HTTPS")
    if hardening.default_admin_account_present:
        issues.append("a default 'admin' account is present")
    if hardening.unrestricted_admin_trusted_hosts:
        issues.append("admin trusted-hosts is unrestricted (0.0.0.0/0)")
    idle_timeout = hardening.admin_idle_timeout_minutes
    if idle_timeout is not None and idle_timeout > 60:
        issues.append(f"admin idle timeout is {idle_timeout} minutes (>60)")
    if hardening.lockout_threshold == 0:
        issues.append("account lockout threshold is disabled")
    if hardening.mfa_enabled is False:
        issues.append("multi-factor authentication is not enabled for admin accounts")

    if not issues:
        return []
    return [
        _new_finding(
            check_id="ADMIN-HARDENING",
            title="Weak admin/management-plane hardening",
            severity=Severity.HIGH,
            firewall=firewall,
            rule_ids=[],
            evidence={"issues": issues, **hardening.model_dump()},
            description=f"Management-plane hardening gaps on {firewall.id}: " + "; ".join(issues),
            remediation=(
                "Harden admin access: HTTPS-only, restrict trusted hosts, rename/remove "
                "default admin accounts, enable MFA, set a short idle timeout and a "
                "non-zero lockout threshold."
            ),
        )
    ]
