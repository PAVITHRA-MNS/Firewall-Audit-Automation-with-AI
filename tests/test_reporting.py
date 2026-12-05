"""Tests for report diffing, rendering, and the LLM narrative rule-ID guard."""

from __future__ import annotations

import pytest

from fwaudit.models import ComplianceStatus
from fwaudit.offline import run_offline_audit
from fwaudit.reporting import (
    build_report_from_offline_audit,
    diff_reports,
    render_csv,
    render_html,
    render_json,
    render_markdown,
)
from fwaudit.reporting.narrative import (
    NarrativeResult,
    generate_narrative,
    strip_unverified_rule_ids,
)
from fwaudit.reporting.render import posture_by_framework, risk_score, top_risks
from tests.fakes import FakeChatModel


@pytest.fixture(scope="module")
def report_a():
    firewall, findings, compliance = run_offline_audit("fortigate_a", "CIS Firewall")
    return build_report_from_offline_audit(
        firewall.id, findings, compliance, framework="CIS Firewall"
    )


@pytest.fixture(scope="module")
def report_clean():
    firewall, findings, compliance = run_offline_audit("fortigate_clean", "CIS Firewall")
    return build_report_from_offline_audit(
        firewall.id, findings, compliance, framework="CIS Firewall"
    )


# --- diff ------------------------------------------------------------------------


def test_diff_reports_all_new_when_no_overlap(report_a, report_clean) -> None:
    delta = diff_reports(report_clean, report_a)
    assert len(delta["new"]) == len(report_a.findings)
    assert delta["resolved"] == []
    assert delta["persisted"] == []


def test_diff_reports_identical_reports_are_all_persisted(report_a) -> None:
    delta = diff_reports(report_a, report_a)
    assert delta["new"] == []
    assert delta["resolved"] == []
    assert len(delta["persisted"]) == len(report_a.findings)


# --- render helpers ----------------------------------------------------------------


def test_risk_score_positive_for_findings(report_a) -> None:
    assert risk_score(report_a) > 0


def test_risk_score_zero_for_clean(report_clean) -> None:
    assert risk_score(report_clean) == 0


def test_top_risks_sorted_by_severity(report_a) -> None:
    risks = top_risks(report_a, n=5)
    assert len(risks) == 5
    assert risks[0].severity.value == "critical"


def test_posture_by_framework_counts(report_a) -> None:
    posture = posture_by_framework(report_a)
    assert "CIS Firewall" in posture
    assert sum(posture["CIS Firewall"].values()) == len(report_a.compliance_results)


def test_posture_by_framework_all_pass_for_clean(report_clean) -> None:
    posture = posture_by_framework(report_clean)
    counts = posture["CIS Firewall"]
    assert counts[ComplianceStatus.PASS.value] == len(report_clean.compliance_results)
    assert counts[ComplianceStatus.FAIL.value] == 0


# --- rendering: each format must at least produce well-formed, non-empty output ----


def test_render_markdown_contains_key_sections(report_a) -> None:
    md = render_markdown(report_a)
    assert "# Firewall Audit Report" in md
    assert "## Executive Summary" in md
    assert "## Compliance matrix" in md
    assert report_a.id in md


def test_render_html_is_well_formed_and_self_contained(report_a) -> None:
    html = render_html(report_a)
    assert "<!doctype html>" in html.lower()
    assert "<script>" in html  # sortable tables, inline — no external JS
    assert "http://" not in html and "https://" not in html  # no external resources
    assert report_a.id in html


def test_render_json_round_trips(report_a) -> None:
    from fwaudit.models import AuditReport

    data = render_json(report_a)
    restored = AuditReport.model_validate_json(data)
    assert restored.id == report_a.id
    assert len(restored.findings) == len(report_a.findings)


def test_render_csv_has_header_and_one_row_per_finding(report_a) -> None:
    csv_text = render_csv(report_a)
    lines = csv_text.strip().splitlines()
    assert lines[0].startswith("id,check_id,severity")
    assert len(lines) == len(report_a.findings) + 1


def test_render_markdown_shows_trend_against_previous(report_a, report_clean) -> None:
    md = render_markdown(report_a, previous_report=report_clean)
    assert "Trend vs previous run" in md
    assert "New findings since previous run" in md


# --- narrative rule-ID verification guard ------------------------------------------


def test_strip_unverified_rule_ids_keeps_known_removes_unknown() -> None:
    text = "See fw-1 and fw-9999 for details."
    result = strip_unverified_rule_ids(text, known_ids={"fw-1"})
    assert "fw-1" in result
    assert "fw-9999" not in result
    assert "unverified rule reference removed" in result


async def test_generate_narrative_strips_hallucinated_rule_ids(report_a) -> None:
    real_rule_id = next(f.rule_ids[0] for f in report_a.findings if f.rule_ids)
    fake_llm = FakeChatModel(
        {
            NarrativeResult: [
                NarrativeResult(
                    executive_summary=f"{real_rule_id} is bad; fw-doesnotexist is also bad.",
                    remediation_narrative=f"Fix {real_rule_id} and fw-alsofake.",
                )
            ]
        }
    )
    result = await generate_narrative(fake_llm, report_a)
    assert real_rule_id in result.executive_summary
    assert "fw-doesnotexist" not in result.executive_summary
    assert "fw-alsofake" not in result.remediation_narrative
    assert "unverified rule reference removed" in result.executive_summary
