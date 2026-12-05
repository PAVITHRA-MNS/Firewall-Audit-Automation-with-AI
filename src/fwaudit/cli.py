"""Typer CLI entrypoint for the Agentic Firewall Audit System."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import typer
from rich.console import Console
from rich.table import Table

from fwaudit.config import get_settings
from fwaudit.logging_config import configure_logging
from fwaudit.models import Severity

_SEVERITY_ORDER = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


def _print_findings_table(findings: list[dict[str, Any]], title: str) -> None:
    console = Console()
    table = Table(title=title)
    table.add_column("Severity")
    table.add_column("Check")
    table.add_column("Firewall")
    table.add_column("Rule(s)")
    table.add_column("Title")
    for finding in sorted(
        findings, key=lambda f: (-_SEVERITY_ORDER[Severity(f["severity"])], f["check_id"])
    ):
        table.add_row(
            finding["severity"],
            finding["check_id"],
            finding["firewall"],
            ", ".join(finding.get("rule_ids", [])) or "-",
            finding["title"],
        )
    console.print(table)


def _print_compliance_tables(compliance_results: dict[str, list[dict[str, Any]]]) -> None:
    console = Console()
    for framework, controls in compliance_results.items():
        table = Table(title=f"{framework} compliance posture")
        table.add_column("Control")
        table.add_column("Title")
        table.add_column("Status")
        for control in controls:
            table.add_row(control["control_id"], control["title"], control["status"])
        console.print(table)


def _save_and_print_result(result: Mapping[str, Any]) -> None:
    from fwaudit.reporting import build_report_from_agent_state
    from fwaudit.storage import save_report

    for error in result.get("errors", []):
        typer.echo(f"warning: {error}", err=True)
    _print_findings_table(
        result.get("findings", []), f"Findings ({len(result.get('findings', []))} total)"
    )
    _print_compliance_tables(result.get("compliance_results", {}))
    for observation in result.get("cross_vendor_observations", []):
        typer.echo(f"cross-vendor observation: {observation}")

    report = build_report_from_agent_state(result)
    save_report(report)
    typer.echo(f"Saved audit run {report.id!r} (render with `fwaudit report render {report.id}`)")


app = typer.Typer(
    name="fwaudit",
    help="Agentic Firewall Audit System — read-only audits of FortiGate and "
    "Check Point firewalls with consolidated compliance reporting.",
    no_args_is_help=True,
)


@app.callback()
def main() -> None:
    """Configure structlog (with redaction) once, before any subcommand runs."""
    configure_logging(get_settings().fwaudit_log_level)


@app.command()
def version() -> None:
    """Print the installed fwaudit version."""
    from fwaudit import __version__

    typer.echo(__version__)


@app.command("audit-offline")
def audit_offline(
    fixture: str = typer.Option(
        ..., "--fixture", help="Mock fixture name, e.g. fortigate_a, checkpoint_a, fortigate_clean"
    ),
    framework: str = typer.Option(
        "CIS Firewall", "--framework", help="Compliance framework to map findings to"
    ),
) -> None:
    """Run the deterministic checks against a mock fixture dataset (no live firewall
    or LLM involved) and print a findings table plus a compliance posture summary."""
    from fwaudit.compliance import list_frameworks
    from fwaudit.offline import run_offline_audit

    if framework not in list_frameworks():
        typer.echo(
            f"unknown framework {framework!r}; available: {list_frameworks()}", err=True
        )
        raise typer.Exit(code=1)

    from fwaudit.reporting import build_report_from_offline_audit
    from fwaudit.storage import save_report

    try:
        firewall, findings, compliance_results = run_offline_audit(fixture, framework)
    except ValueError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc

    report = build_report_from_offline_audit(
        firewall.id, findings, compliance_results, framework=framework
    )
    save_report(report)
    typer.echo(f"Saved audit run {report.id!r} (render with `fwaudit report render {report.id}`)")

    console = Console()
    table = Table(title=f"Findings for {firewall.id} ({len(findings)} total)")
    table.add_column("Severity")
    table.add_column("Check")
    table.add_column("Rule(s)")
    table.add_column("Title")
    table.add_column("Compliance")
    for finding in sorted(
        findings, key=lambda f: (-_SEVERITY_ORDER[f.severity], f.check_id)
    ):
        table.add_row(
            finding.severity.value,
            finding.check_id,
            ", ".join(finding.rule_ids) or "-",
            finding.title,
            ", ".join(finding.compliance_refs) or "-",
        )
    console.print(table)

    compliance_table = Table(title=f"{framework} compliance posture")
    compliance_table.add_column("Control")
    compliance_table.add_column("Title")
    compliance_table.add_column("Status")
    for control in compliance_results:
        compliance_table.add_row(control.control_id, control.title, control.status.value)
    console.print(compliance_table)


@app.command()
def run(
    request: str = typer.Option(
        ..., "--request", help="Natural-language audit request, e.g. 'Audit all firewalls'"
    ),
    review: bool = typer.Option(
        False, "--review", help="Pause for human approval before the report is finalised"
    ),
    checkpoint_db: str = typer.Option(
        "audit_checkpoints.sqlite",
        "--checkpoint-db",
        help="SQLite file for LangGraph checkpointing (lets --review runs resume)",
    ),
    timeout_seconds: float = typer.Option(
        300.0, "--timeout", help="Give up (and raise) if the run takes longer than this"
    ),
) -> None:
    """Run the full LangGraph audit agent: parses `request`, discovers targets,
    collects and checks each one in parallel, triages findings, and maps them to
    compliance frameworks. Use `fwaudit review-resume` to continue a `--review` run."""
    import asyncio
    import uuid

    from langchain_core.runnables import RunnableConfig
    from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver

    from fwaudit.agent.graph import build_audit_graph, run_audit

    async def _run() -> None:
        async with AsyncSqliteSaver.from_conn_string(checkpoint_db) as checkpointer:
            graph = build_audit_graph(checkpointer=checkpointer, review=review)
            thread_id = uuid.uuid4().hex
            config: RunnableConfig = {"configurable": {"thread_id": thread_id}}
            result = await run_audit(
                request, graph=graph, config=config, timeout_seconds=timeout_seconds
            )

            if result.get("status") != "complete":
                typer.echo(
                    f"Paused for human review before finalising the report.\n"
                    f"Resume with: fwaudit review-resume --thread-id {thread_id} "
                    f"--checkpoint-db {checkpoint_db}"
                )
                return

            _save_and_print_result(result)

    asyncio.run(_run())


@app.command("review-resume")
def review_resume(
    thread_id: str = typer.Option(
        ..., "--thread-id", help="Thread id printed by `fwaudit run --review`"
    ),
    checkpoint_db: str = typer.Option(
        "audit_checkpoints.sqlite", "--checkpoint-db", help="Same SQLite file the run used"
    ),
) -> None:
    """Resume a `fwaudit run --review` that's paused before report finalisation."""
    import asyncio

    from langchain_core.runnables import RunnableConfig
    from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver

    from fwaudit.agent.graph import build_audit_graph

    async def _resume() -> None:
        async with AsyncSqliteSaver.from_conn_string(checkpoint_db) as checkpointer:
            graph = build_audit_graph(checkpointer=checkpointer, review=True)
            config: RunnableConfig = {"configurable": {"thread_id": thread_id}}
            result = await graph.ainvoke(None, config=config)
            _save_and_print_result(result)

    asyncio.run(_resume())


checks_app = typer.Typer(help="Inspect the deterministic check registry.")
app.add_typer(checks_app, name="checks")


@checks_app.command("list")
def checks_list() -> None:
    """List every registered deterministic check (id, title, severity)."""
    from fwaudit.checks import list_checks

    console = Console()
    table = Table(title="Registered checks")
    table.add_column("ID")
    table.add_column("Title")
    table.add_column("Severity")
    for check in list_checks():
        table.add_row(check.id, check.title, check.severity.value)
    console.print(table)


report_app = typer.Typer(help="Render and inspect persisted audit reports.")
app.add_typer(report_app, name="report")


@report_app.command("list")
def report_list() -> None:
    """List persisted audit runs, most recent first."""
    from fwaudit.storage import list_reports

    console = Console()
    table = Table(title="Audit runs")
    table.add_column("ID")
    table.add_column("Generated")
    table.add_column("Targets")
    table.add_column("Frameworks")
    for row in list_reports():
        table.add_row(
            row["id"],
            row["generated_at"],
            ", ".join(row["target_ids"]),
            ", ".join(row["frameworks"]),
        )
    console.print(table)


@report_app.command("render")
def report_render(
    audit_id: str = typer.Argument(..., help="Audit run id, from `fwaudit report list`"),
    fmt: str = typer.Option("md", "--format", help="One of: md, html, json, csv"),
    output: str | None = typer.Option(
        None, "--output", help="Write to this file instead of stdout"
    ),
    previous: str | None = typer.Option(
        None, "--previous", help="Another audit id to compute a trend against"
    ),
    narrative: bool = typer.Option(
        False,
        "--narrative",
        help=(
            "Generate an LLM executive summary/remediation narrative (md/html "
            "only, calls the configured LLM provider)"
        ),
    ),
) -> None:
    """Render a persisted audit run as Markdown, HTML, JSON, or CSV."""
    import asyncio

    from fwaudit.reporting import generate_narrative, render
    from fwaudit.storage import load_report

    try:
        report = load_report(audit_id)
    except KeyError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc

    previous_report = None
    if previous:
        try:
            previous_report = load_report(previous)
        except KeyError as exc:
            typer.echo(str(exc), err=True)
            raise typer.Exit(code=1) from exc

    narrative_result = None
    if narrative:
        if fmt not in ("md", "html"):
            typer.echo("--narrative only applies to --format md or html", err=True)
            raise typer.Exit(code=1)
        from fwaudit.agent.llm import build_chat_model

        narrative_result = asyncio.run(generate_narrative(build_chat_model(), report))

    kwargs: dict[str, Any] = {}
    if fmt in ("md", "html"):
        kwargs = {"previous_report": previous_report, "narrative": narrative_result}
    try:
        rendered = render(report, fmt, **kwargs)
    except ValueError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc

    if output:
        from pathlib import Path

        Path(output).write_text(rendered, encoding="utf-8")
        typer.echo(f"Wrote {output}")
    else:
        typer.echo(rendered)


@app.command()
def diff(
    audit_a: str = typer.Argument(..., help="Older audit run id"),
    audit_b: str = typer.Argument(..., help="Newer audit run id"),
) -> None:
    """Show findings that are new or resolved between two persisted audit runs."""
    from fwaudit.reporting import diff_reports
    from fwaudit.storage import load_report

    try:
        report_a = load_report(audit_a)
        report_b = load_report(audit_b)
    except KeyError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc

    delta = diff_reports(report_a, report_b)
    console = Console()
    for label in ("new", "resolved"):
        table = Table(title=f"{label.capitalize()} findings ({len(delta[label])})")
        table.add_column("Severity")
        table.add_column("Check")
        table.add_column("Firewall")
        table.add_column("Rule(s)")
        table.add_column("Title")
        for finding in delta[label]:
            table.add_row(
                finding.severity.value,
                finding.check_id,
                finding.firewall,
                ", ".join(finding.rule_ids) or "-",
                finding.title,
            )
        console.print(table)


targets_app = typer.Typer(help="Inspect and test configured firewall targets.")
app.add_typer(targets_app, name="targets")


@targets_app.command("test")
def targets_test() -> None:
    """Attempt a lightweight read-only connectivity check against every configured
    target in targets.yaml (FortiGate: system status; Check Point: login/logout)."""
    import asyncio

    from fwaudit.clients.checkpoint import CheckPointClient
    from fwaudit.clients.fortigate import FortiGateClient
    from fwaudit.config import Vendor, get_settings

    try:
        targets = get_settings().load_targets()
    except FileNotFoundError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc

    if not targets:
        typer.echo("no targets configured")
        return

    async def _test_one(target: Any) -> tuple[str, bool, str]:
        try:
            if target.vendor is Vendor.FORTIGATE:
                async with FortiGateClient(target) as client:
                    await client.get_system_status()
            else:
                async with CheckPointClient(target) as client:
                    await client.get_access_layers()
            return (target.name, True, "ok")
        except Exception as exc:  # noqa: BLE001 - reporting connectivity, not re-raising
            return (target.name, False, str(exc))

    async def _test_all() -> list[tuple[str, bool, str]]:
        return list(await asyncio.gather(*(_test_one(t) for t in targets)))

    results = asyncio.run(_test_all())
    console = Console()
    table = Table(title="Target connectivity")
    table.add_column("Target")
    table.add_column("Status")
    table.add_column("Detail")
    for name, ok, detail in results:
        table.add_row(name, "OK" if ok else "FAILED", detail)
    console.print(table)


@app.command()
def web(
    host: str = typer.Option("127.0.0.1", "--host", help="Host to bind"),
    port: int = typer.Option(8080, "--port", help="Port to bind"),
    open_browser: bool = typer.Option(
        True, "--open/--no-open", help="Open the dashboard in your default browser"
    ),
) -> None:
    """Run the local web dashboard: view past reports and collect new ones.

    Deliberately LLM-free — every report it collects runs the deterministic
    collect -> check -> compliance pipeline directly, so it needs no LLM provider
    configured and completes instantly for a mock fixture.
    """
    import threading
    import webbrowser

    import uvicorn

    from fwaudit.webapp import create_webapp

    url = f"http://{host}:{port}"
    typer.echo(f"Starting the dashboard at {url}  (Ctrl+C to stop)")
    if open_browser:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    uvicorn.run(create_webapp(), host=host, port=port, log_level="info")


mcp_app = typer.Typer(help="Run an MCP server over stdio or streamable-HTTP.")
app.add_typer(mcp_app, name="mcp")

_TRANSPORT_OPTION = typer.Option(
    "stdio", "--transport", help="One of: stdio, streamable-http"
)
_HOST_OPTION = typer.Option("127.0.0.1", "--host", help="Host to bind (streamable-http only)")
_PORT_OPTION = typer.Option(8000, "--port", help="Port to bind (streamable-http only)")


def _run_mcp(server_factory_name: str, transport: str, host: str, port: int) -> None:
    import importlib

    module = importlib.import_module(f"fwaudit.mcp_servers.{server_factory_name}_server")
    factory = getattr(module, f"create_{server_factory_name}_mcp_server")
    server = factory()
    if transport == "stdio":
        server.run(transport="stdio")
    elif transport == "streamable-http":
        server.run(transport="streamable-http", host=host, port=port)
    else:
        typer.echo(f"unknown transport {transport!r}; use stdio or streamable-http", err=True)
        raise typer.Exit(code=1)


@mcp_app.command("fortigate")
def mcp_fortigate(
    transport: str = _TRANSPORT_OPTION, host: str = _HOST_OPTION, port: int = _PORT_OPTION
) -> None:
    """Run the FortiGate MCP server."""
    _run_mcp("fortigate", transport, host, port)


@mcp_app.command("checkpoint")
def mcp_checkpoint(
    transport: str = _TRANSPORT_OPTION, host: str = _HOST_OPTION, port: int = _PORT_OPTION
) -> None:
    """Run the Check Point MCP server."""
    _run_mcp("checkpoint", transport, host, port)


@mcp_app.command("audit")
def mcp_audit(
    transport: str = _TRANSPORT_OPTION, host: str = _HOST_OPTION, port: int = _PORT_OPTION
) -> None:
    """Run the audit-analysis MCP server."""
    _run_mcp("audit", transport, host, port)


if __name__ == "__main__":
    app()
