"""Renders an AuditReport into Markdown, self-contained HTML, JSON, and CSV."""

from __future__ import annotations

import csv
import io
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from fwaudit.models import AuditReport, ComplianceStatus, Finding, Severity
from fwaudit.reporting.diff import diff_reports

_TEMPLATES_DIR = Path(__file__).parent / "templates"

_SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

_RISK_WEIGHTS = {
    Severity.CRITICAL: 10,
    Severity.HIGH: 5,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


def _env() -> Environment:
    return Environment(
        loader=FileSystemLoader(_TEMPLATES_DIR),
        autoescape=select_autoescape(enabled_extensions=("html",)),
        trim_blocks=True,
        lstrip_blocks=True,
    )


def risk_score(report: AuditReport) -> int:
    return sum(_RISK_WEIGHTS[f.severity] for f in report.findings)


def top_risks(report: AuditReport, n: int = 5) -> list[Finding]:
    return sorted(report.findings, key=lambda f: _SEVERITY_ORDER[f.severity])[:n]


def posture_by_framework(report: AuditReport) -> dict[str, dict[str, int]]:
    posture: dict[str, dict[str, int]] = {}
    for control in report.compliance_results:
        bucket = posture.setdefault(
            control.framework,
            {status.value: 0 for status in ComplianceStatus},
        )
        bucket[control.status.value] += 1
    return posture


def findings_by_firewall(report: AuditReport) -> dict[str, list[Finding]]:
    grouped: dict[str, list[Finding]] = {}
    for finding in sorted(report.findings, key=lambda f: _SEVERITY_ORDER[f.severity]):
        grouped.setdefault(finding.firewall, []).append(finding)
    return grouped


def checks_run(report: AuditReport) -> list[str]:
    return sorted({f.check_id for f in report.findings})


def _render_context(
    report: AuditReport, *, previous_report: AuditReport | None, narrative: Any
) -> dict[str, Any]:
    trend = None
    if previous_report is not None:
        delta = diff_reports(previous_report, report)
        trend = {
            "previous_id": previous_report.id,
            "previous_generated_at": previous_report.generated_at,
            "new_count": len(delta["new"]),
            "resolved_count": len(delta["resolved"]),
            "new_findings": delta["new"],
            "resolved_findings": delta["resolved"],
        }
    return {
        "report": report,
        "risk_score": risk_score(report),
        "top_risks": top_risks(report),
        "posture_by_framework": posture_by_framework(report),
        "findings_by_firewall": findings_by_firewall(report),
        "checks_run": checks_run(report),
        "trend": trend,
        "narrative": narrative,
    }


def render_markdown(
    report: AuditReport,
    *,
    previous_report: AuditReport | None = None,
    narrative: Any = None,
) -> str:
    template = _env().get_template("report.md.jinja")
    context = _render_context(report, previous_report=previous_report, narrative=narrative)
    return template.render(**context)


def render_html(
    report: AuditReport,
    *,
    previous_report: AuditReport | None = None,
    narrative: Any = None,
) -> str:
    template = _env().get_template("report.html.jinja")
    context = _render_context(report, previous_report=previous_report, narrative=narrative)
    return template.render(**context)


def render_json(report: AuditReport) -> str:
    return report.model_dump_json(indent=2)


def render_csv(report: AuditReport) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        ["id", "check_id", "severity", "firewall", "rule_ids", "title", "compliance_refs"]
    )
    for finding in report.findings:
        writer.writerow(
            [
                finding.id,
                finding.check_id,
                finding.severity.value,
                finding.firewall,
                ";".join(finding.rule_ids),
                finding.title,
                ";".join(finding.compliance_refs),
            ]
        )
    return buf.getvalue()


_RENDERERS = {
    "md": render_markdown,
    "html": render_html,
    "json": render_json,
    "csv": render_csv,
}


def render(report: AuditReport, fmt: str, **kwargs: Any) -> str:
    try:
        renderer = _RENDERERS[fmt]
    except KeyError:
        available = sorted(_RENDERERS)
        raise ValueError(f"unknown report format {fmt!r}; available: {available}") from None
    return renderer(report, **kwargs) if fmt in ("md", "html") else renderer(report)
