"""cross_vendor_analysis_node: a lightweight, deterministic consistency check
across vendors when more than one is present in this audit — e.g. a large gap in
critical/high finding counts between a FortiGate and a Check Point target can
indicate the two firewalls encode very different baseline postures for traffic
that should be governed the same way. This is intentionally simple (a count-based
heuristic, not a semantic rule-equivalence analysis); deeper cross-vendor rule
matching is a natural extension once this baseline is in place."""

from __future__ import annotations

from typing import Any

from fwaudit.agent.state import AuditState

_SEVERITIES_TO_COMPARE = ("critical", "high")
_DIVERGENCE_THRESHOLD = 3


def cross_vendor_analysis_node(state: AuditState) -> dict[str, Any]:
    plan = state.get("plan", [])
    vendor_by_target = {t["name"]: t["vendor"] for t in plan}
    vendors_present = set(vendor_by_target.values())
    if len(vendors_present) < 2:
        return {"cross_vendor_observations": []}

    counts: dict[str, dict[str, int]] = {}
    for finding in state.get("findings", []):
        vendor = vendor_by_target.get(finding["firewall"], "unknown")
        severity = finding["severity"]
        counts.setdefault(vendor, {}).setdefault(severity, 0)
        counts[vendor][severity] += 1

    observations: list[str] = []
    for severity in _SEVERITIES_TO_COMPARE:
        by_vendor = {v: c.get(severity, 0) for v, c in counts.items()}
        if len(by_vendor) >= 2 and max(by_vendor.values()) - min(by_vendor.values()) >= (
            _DIVERGENCE_THRESHOLD
        ):
            observations.append(
                f"{severity}-severity finding counts diverge substantially across "
                f"vendors: {by_vendor}"
            )
    return {"cross_vendor_observations": observations}
