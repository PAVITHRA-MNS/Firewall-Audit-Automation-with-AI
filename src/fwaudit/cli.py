"""Typer CLI entrypoint for the Agentic Firewall Audit System."""

from __future__ import annotations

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

    try:
        firewall, findings, compliance_results = run_offline_audit(fixture, framework)
    except ValueError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from exc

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


if __name__ == "__main__":
    app()
