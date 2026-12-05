"""Report rendering (Markdown/HTML/JSON/CSV), diffing, and LLM narrative generation."""

from fwaudit.reporting.builder import build_report_from_agent_state, build_report_from_offline_audit
from fwaudit.reporting.diff import diff_reports
from fwaudit.reporting.narrative import NarrativeResult, generate_narrative
from fwaudit.reporting.render import render, render_csv, render_html, render_json, render_markdown

__all__ = [
    "NarrativeResult",
    "build_report_from_agent_state",
    "build_report_from_offline_audit",
    "diff_reports",
    "generate_narrative",
    "render",
    "render_csv",
    "render_html",
    "render_json",
    "render_markdown",
]
