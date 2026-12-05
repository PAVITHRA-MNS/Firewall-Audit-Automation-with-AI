"""CLI tests for the Phase 6 reporting commands: audit-offline persistence,
report list/render, diff, and checks list. Each test isolates FWAUDIT_DATA_DIR to
a tmp_path so runs never touch the developer's real audit_data directory."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from fwaudit.cli import app

runner = CliRunner()


@pytest.fixture(autouse=True)
def _isolated_data_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("FWAUDIT_DATA_DIR", str(tmp_path))
    return tmp_path


def _invoke(*args: str):
    result = runner.invoke(app, list(args))
    assert result.exit_code == 0, result.output
    return result


def _latest_report_id(data_dir: Path) -> str:
    from fwaudit.storage import list_reports

    rows = list_reports(db_path=data_dir / "audit_runs.sqlite3")
    return str(rows[0]["id"])


def test_checks_list() -> None:
    result = _invoke("checks", "list")
    assert "ANY-ANY-ALLOW" in result.output
    assert "ADMIN-HARDENING" in result.output


def test_audit_offline_persists_a_report(_isolated_data_dir: Path) -> None:
    result = _invoke("audit-offline", "--fixture", "fortigate_a")
    assert "Saved audit run" in result.output

    listed = _invoke("report", "list")
    assert "fortigate_a" in listed.output
    assert _latest_report_id(_isolated_data_dir)


def test_report_render_markdown_to_stdout(_isolated_data_dir: Path) -> None:
    _invoke("audit-offline", "--fixture", "fortigate_clean")
    audit_id = _latest_report_id(_isolated_data_dir)
    rendered = _invoke("report", "render", audit_id, "--format", "md")
    assert "# Firewall Audit Report" in rendered.output


def test_report_render_unknown_id_fails() -> None:
    result = runner.invoke(app, ["report", "render", "does-not-exist"])
    assert result.exit_code != 0


def test_report_render_to_file(_isolated_data_dir: Path) -> None:
    _invoke("audit-offline", "--fixture", "fortigate_clean")
    audit_id = _latest_report_id(_isolated_data_dir)
    output_path = _isolated_data_dir / "out.html"
    _invoke("report", "render", audit_id, "--format", "html", "--output", str(output_path))
    assert output_path.exists()
    assert "<!doctype html>" in output_path.read_text(encoding="utf-8").lower()


def test_report_render_json_and_csv(_isolated_data_dir: Path) -> None:
    _invoke("audit-offline", "--fixture", "fortigate_a")
    audit_id = _latest_report_id(_isolated_data_dir)
    json_result = _invoke("report", "render", audit_id, "--format", "json")
    assert '"schema_version"' in json_result.output
    csv_result = _invoke("report", "render", audit_id, "--format", "csv")
    assert csv_result.output.startswith("id,check_id,severity")


def test_diff_between_two_runs(_isolated_data_dir: Path) -> None:
    _invoke("audit-offline", "--fixture", "fortigate_clean")
    clean_id = _latest_report_id(_isolated_data_dir)
    _invoke("audit-offline", "--fixture", "fortigate_a")
    a_id = _latest_report_id(_isolated_data_dir)

    result = _invoke("diff", clean_id, a_id)
    assert "New findings" in result.output
    assert "Resolved findings" in result.output


def test_diff_unknown_id_fails() -> None:
    result = runner.invoke(app, ["diff", "nope-a", "nope-b"])
    assert result.exit_code != 0


def test_targets_test_without_targets_file_fails_gracefully() -> None:
    result = runner.invoke(app, ["targets", "test"])
    assert result.exit_code != 0
    assert "targets file not found" in result.output or "targets.yaml" in result.output
