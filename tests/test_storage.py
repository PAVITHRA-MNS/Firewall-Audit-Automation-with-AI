"""Tests for SQLite audit-run persistence."""

from __future__ import annotations

from pathlib import Path

import pytest

from fwaudit.models import AuditReport
from fwaudit.storage import list_reports, load_report, save_report


def _report(report_id: str = "r1", target: str = "fortigate_a") -> AuditReport:
    from datetime import UTC, datetime

    return AuditReport(
        id=report_id,
        generated_at=datetime.now(UTC),
        target_ids=[target],
        frameworks=["CIS Firewall"],
    )


def test_save_and_load_round_trip(tmp_path: Path) -> None:
    db_path = tmp_path / "runs.sqlite3"
    report = _report()
    save_report(report, db_path=db_path)
    loaded = load_report("r1", db_path=db_path)
    assert loaded.id == report.id
    assert loaded.target_ids == report.target_ids


def test_load_missing_raises_keyerror(tmp_path: Path) -> None:
    db_path = tmp_path / "runs.sqlite3"
    with pytest.raises(KeyError):
        load_report("nope", db_path=db_path)


def test_save_overwrites_same_id(tmp_path: Path) -> None:
    db_path = tmp_path / "runs.sqlite3"
    save_report(_report(target="a"), db_path=db_path)
    save_report(_report(target="b"), db_path=db_path)
    loaded = load_report("r1", db_path=db_path)
    assert loaded.target_ids == ["b"]
    assert len(list_reports(db_path=db_path)) == 1


def test_list_reports_most_recent_first(tmp_path: Path) -> None:
    from datetime import UTC, datetime, timedelta

    db_path = tmp_path / "runs.sqlite3"
    older = AuditReport(
        id="old", generated_at=datetime.now(UTC) - timedelta(days=1), target_ids=["x"]
    )
    newer = AuditReport(id="new", generated_at=datetime.now(UTC), target_ids=["y"])
    save_report(older, db_path=db_path)
    save_report(newer, db_path=db_path)
    rows = list_reports(db_path=db_path)
    assert [r["id"] for r in rows] == ["new", "old"]
