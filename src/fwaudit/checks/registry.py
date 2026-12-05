"""Registry of deterministic audit checks.

Every check is a pure function `Firewall -> list[Finding]`. Checks never call an LLM
and never invent facts: every Finding must be computed from, and cite, data already
present in the normalised Firewall (rule_ids, evidence).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from fwaudit.models import Finding, Firewall, Severity

CheckFunc = Callable[[Firewall], list[Finding]]


@dataclass(frozen=True)
class CheckMeta:
    id: str
    title: str
    severity: Severity
    func: CheckFunc


_REGISTRY: dict[str, CheckMeta] = {}


def register_check(
    check_id: str, title: str, severity: Severity
) -> Callable[[CheckFunc], CheckFunc]:
    """Decorator registering a check function under `check_id`."""

    def decorator(func: CheckFunc) -> CheckFunc:
        if check_id in _REGISTRY:
            raise ValueError(f"check {check_id!r} is already registered")
        _REGISTRY[check_id] = CheckMeta(id=check_id, title=title, severity=severity, func=func)
        return func

    return decorator


def list_checks() -> list[CheckMeta]:
    return sorted(_REGISTRY.values(), key=lambda c: c.id)


def get_check(check_id: str) -> CheckMeta:
    try:
        return _REGISTRY[check_id]
    except KeyError:
        raise KeyError(
            f"unknown check id {check_id!r}; available: {sorted(_REGISTRY)}"
        ) from None


def run_check(check_id: str, firewall: Firewall) -> list[Finding]:
    return get_check(check_id).func(firewall)


def run_all_checks(firewall: Firewall) -> list[Finding]:
    findings: list[Finding] = []
    for meta in list_checks():
        findings.extend(meta.func(firewall))
    return findings
