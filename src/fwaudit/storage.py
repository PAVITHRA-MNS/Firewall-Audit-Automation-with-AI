"""SQLite persistence for audit runs, enabling history and the `diff` command.

Each run is stored as its full `AuditReport` JSON (schema-versioned), plus a few
indexed columns for cheap listing. This is a thin, synchronous store — fine for
the CLI's usage pattern of one read/write per command invocation.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from fwaudit.config import get_settings
from fwaudit.models import AuditReport

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_runs (
    id TEXT PRIMARY KEY,
    generated_at TEXT NOT NULL,
    target_ids TEXT NOT NULL,
    frameworks TEXT NOT NULL,
    report_json TEXT NOT NULL
);
"""


def default_db_path() -> Path:
    data_dir = Path(get_settings().fwaudit_data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir / "audit_runs.sqlite3"


def _connect(db_path: Path | None) -> sqlite3.Connection:
    path = db_path or default_db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.execute(_SCHEMA)
    return conn


def save_report(report: AuditReport, *, db_path: Path | None = None) -> None:
    conn = _connect(db_path)
    try:
        with conn:
            conn.execute(
                "INSERT OR REPLACE INTO audit_runs "
                "(id, generated_at, target_ids, frameworks, report_json) VALUES (?, ?, ?, ?, ?)",
                (
                    report.id,
                    report.generated_at.isoformat(),
                    json.dumps(report.target_ids),
                    json.dumps(report.frameworks),
                    report.model_dump_json(),
                ),
            )
    finally:
        conn.close()


def load_report(audit_id: str, *, db_path: Path | None = None) -> AuditReport:
    conn = _connect(db_path)
    try:
        row = conn.execute(
            "SELECT report_json FROM audit_runs WHERE id = ?", (audit_id,)
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        raise KeyError(f"no audit run {audit_id!r}")
    return AuditReport.model_validate_json(row[0])


def list_reports(*, db_path: Path | None = None) -> list[dict[str, Any]]:
    conn = _connect(db_path)
    try:
        rows = conn.execute(
            "SELECT id, generated_at, target_ids, frameworks FROM audit_runs "
            "ORDER BY generated_at DESC"
        ).fetchall()
    finally:
        conn.close()
    return [
        {
            "id": row[0],
            "generated_at": row[1],
            "target_ids": json.loads(row[2]),
            "frameworks": json.loads(row[3]),
        }
        for row in rows
    ]
