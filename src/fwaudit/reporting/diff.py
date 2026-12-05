"""Diffs two AuditReports by finding signature (check_id + firewall + rule_ids),
since each run's Finding.id is a fresh random identifier and can't be compared
directly. Used by `fwaudit diff` and to show a trend line in the executive
summary when a previous report for the same target set is available."""

from __future__ import annotations

from fwaudit.models import AuditReport, Finding

FindingSignature = tuple[str, str, tuple[str, ...]]


def _signature(finding: Finding) -> FindingSignature:
    return (finding.check_id, finding.firewall, tuple(sorted(finding.rule_ids)))


def diff_reports(old: AuditReport, new: AuditReport) -> dict[str, list[Finding]]:
    """Returns `{"new": [...], "resolved": [...], "persisted": [...]}` findings."""
    old_by_sig = {_signature(f): f for f in old.findings}
    new_by_sig = {_signature(f): f for f in new.findings}

    new_sigs = set(new_by_sig) - set(old_by_sig)
    resolved_sigs = set(old_by_sig) - set(new_by_sig)
    persisted_sigs = set(old_by_sig) & set(new_by_sig)

    return {
        "new": [new_by_sig[sig] for sig in new_sigs],
        "resolved": [old_by_sig[sig] for sig in resolved_sigs],
        "persisted": [new_by_sig[sig] for sig in persisted_sigs],
    }
