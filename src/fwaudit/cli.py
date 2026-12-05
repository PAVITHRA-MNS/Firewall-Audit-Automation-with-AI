"""Typer CLI entrypoint for the Agentic Firewall Audit System."""

from __future__ import annotations

import typer

app = typer.Typer(
    name="fwaudit",
    help="Agentic Firewall Audit System — read-only audits of FortiGate and "
    "Check Point firewalls with consolidated compliance reporting.",
    no_args_is_help=True,
)


@app.command()
def version() -> None:
    """Print the installed fwaudit version."""
    from fwaudit import __version__

    typer.echo(__version__)


if __name__ == "__main__":
    app()
