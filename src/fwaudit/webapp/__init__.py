"""A small local web dashboard: view past audit reports and collect new ones.

Built on FastAPI + Jinja2 + uvicorn — all already project dependencies (FastAPI
backs the mock servers, Jinja2 renders reports), so this adds no new stack.

Deliberately LLM-free: every action here runs the deterministic collect -> check ->
compliance pipeline directly (the same engine `fwaudit audit-offline` and the agent
both call into), so a click always completes in well under a second for a mock
fixture and needs no LLM provider configured. Running the full LangGraph agent
(with LLM-based triage/narrative) stays a CLI-only concern (`fwaudit run`).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, Form, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from jinja2 import Environment, FileSystemLoader, select_autoescape

from fwaudit.checks import run_all_checks
from fwaudit.clients.checkpoint import CheckPointClient
from fwaudit.clients.fortigate import FortiGateClient
from fwaudit.collectors import collect_checkpoint, collect_fortigate
from fwaudit.compliance import compute_compliance_results, list_frameworks
from fwaudit.config import TargetConfig, Vendor, get_settings
from fwaudit.models import AuditReport
from fwaudit.offline import normalize_fixture
from fwaudit.reporting import (
    build_report_from_offline_audit,
    render_csv,
    render_html,
    render_json,
    render_markdown,
)
from fwaudit.storage import list_reports, load_report, save_report

_TEMPLATES_DIR = Path(__file__).parent / "templates"

_DOWNLOAD_RENDERERS = {"md": render_markdown, "json": render_json, "csv": render_csv}
_DOWNLOAD_MEDIA_TYPES = {
    "md": "text/markdown; charset=utf-8",
    "json": "application/json",
    "csv": "text/csv; charset=utf-8",
}


def _configured_targets() -> list[TargetConfig]:
    try:
        return get_settings().load_targets()
    except FileNotFoundError:
        return []


def _target_options() -> list[dict[str, str]]:
    from mock_servers.fixtures import list_fixtures

    options = [{"name": name, "kind": "mock fixture"} for name in list_fixtures()]
    options.extend(
        {"name": t.name, "kind": f"configured ({t.vendor.value})"}
        for t in _configured_targets()
    )
    return options


async def _collect_and_check(target_name: str, framework: str) -> AuditReport:
    from mock_servers.fixtures import list_fixtures

    if target_name in list_fixtures():
        firewall = normalize_fixture(target_name)
    else:
        targets_by_name = {t.name: t for t in _configured_targets()}
        target = targets_by_name.get(target_name)
        if target is None:
            raise HTTPException(status_code=400, detail=f"unknown target {target_name!r}")
        if target.vendor is Vendor.FORTIGATE:
            async with FortiGateClient(target) as client:
                firewall = await collect_fortigate(target, client)
        else:
            async with CheckPointClient(target) as client:
                firewall = await collect_checkpoint(target, client)

    findings = run_all_checks(firewall)
    compliance = compute_compliance_results(findings, framework) if framework else []
    return build_report_from_offline_audit(
        firewall.id, findings, compliance, framework=framework or None
    )


def create_webapp() -> FastAPI:
    app = FastAPI(title="fwaudit dashboard")
    env = Environment(
        loader=FileSystemLoader(_TEMPLATES_DIR),
        autoescape=select_autoescape(enabled_extensions=("html",)),
        trim_blocks=True,
        lstrip_blocks=True,
    )

    @app.get("/", response_class=HTMLResponse)
    def dashboard(error: str | None = None) -> str:
        template = env.get_template("dashboard.html.jinja")
        return template.render(
            runs=list_reports(),
            targets=_target_options(),
            frameworks=list_frameworks(),
            error=error,
        )

    @app.post("/audit")
    async def collect_report(
        target: str = Form(...), framework: str = Form("")
    ) -> RedirectResponse:
        import urllib.parse

        try:
            report = await _collect_and_check(target, framework)
        except HTTPException as exc:
            message = urllib.parse.quote(str(exc.detail))
            return RedirectResponse(url=f"/?error={message}", status_code=303)
        except Exception as exc:  # noqa: BLE001 - surface as a friendly UI error
            message = urllib.parse.quote(f"could not collect {target!r}: {exc}")
            return RedirectResponse(url=f"/?error={message}", status_code=303)
        save_report(report)
        return RedirectResponse(url=f"/reports/{report.id}", status_code=303)

    @app.get("/reports/{audit_id}", response_class=HTMLResponse)
    def view_report(audit_id: str) -> str:
        try:
            report = load_report(audit_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return render_html(report)

    @app.get("/reports/{audit_id}/download/{fmt}")
    def download_report(audit_id: str, fmt: str) -> Any:
        try:
            report = load_report(audit_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        if fmt not in _DOWNLOAD_RENDERERS:
            raise HTTPException(status_code=400, detail=f"unknown format {fmt!r}")
        content = _DOWNLOAD_RENDERERS[fmt](report)
        return PlainTextResponse(content, media_type=_DOWNLOAD_MEDIA_TYPES[fmt])

    return app
