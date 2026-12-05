"""Tests for the local web dashboard: viewing past reports and collecting new ones.

Deliberately exercised with FastAPI's TestClient against the real app (no mocking
of the collect -> check -> compliance pipeline) so these tests prove the whole
click-through flow actually works, not just that routes are wired up.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from fwaudit.webapp import create_webapp


@pytest.fixture(autouse=True)
def _isolated_data_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FWAUDIT_DATA_DIR", str(tmp_path))


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_webapp())


def test_dashboard_lists_available_targets_and_frameworks(client: TestClient) -> None:
    resp = client.get("/")
    assert resp.status_code == 200
    assert "fortigate_a" in resp.text
    assert "checkpoint_a" in resp.text
    assert "fortigate_clean" in resp.text
    assert "CIS Firewall" in resp.text
    assert "No reports yet" in resp.text


def test_dashboard_shows_unknown_target_error_without_crashing(client: TestClient) -> None:
    resp = client.post("/audit", data={"target": "not-a-real-target", "framework": ""})
    assert resp.status_code == 200
    assert "error" in str(resp.url)
    assert "unknown target" in resp.text


def test_collect_report_for_a_fixture_and_view_it(client: TestClient) -> None:
    resp = client.post(
        "/audit", data={"target": "fortigate_a", "framework": "CIS Firewall"}
    )
    assert resp.status_code == 200  # TestClient follows the redirect by default
    assert "/reports/" in str(resp.url)
    assert "Firewall Audit Report" in resp.text
    assert "fortigate_a" in resp.text


def test_collected_report_appears_on_the_dashboard(client: TestClient) -> None:
    client.post("/audit", data={"target": "fortigate_clean", "framework": ""})
    resp = client.get("/")
    assert "fortigate_clean" in resp.text
    assert "No reports yet" not in resp.text


def test_view_report_by_id(client: TestClient) -> None:
    posted = client.post("/audit", data={"target": "fortigate_clean", "framework": ""})
    audit_id = re.search(r"/reports/([a-f0-9]+)", str(posted.url)).group(1)  # type: ignore[union-attr]

    resp = client.get(f"/reports/{audit_id}")
    assert resp.status_code == 200
    assert "<!doctype html>" in resp.text.lower()


def test_view_unknown_report_is_404(client: TestClient) -> None:
    resp = client.get("/reports/does-not-exist")
    assert resp.status_code == 404


@pytest.mark.parametrize("fmt", ["md", "json", "csv"])
def test_download_formats(client: TestClient, fmt: str) -> None:
    posted = client.post("/audit", data={"target": "fortigate_a", "framework": "CIS Firewall"})
    audit_id = re.search(r"/reports/([a-f0-9]+)", str(posted.url)).group(1)  # type: ignore[union-attr]

    resp = client.get(f"/reports/{audit_id}/download/{fmt}")
    assert resp.status_code == 200
    assert resp.text


def test_download_unknown_format_is_400(client: TestClient) -> None:
    posted = client.post("/audit", data={"target": "fortigate_a", "framework": ""})
    audit_id = re.search(r"/reports/([a-f0-9]+)", str(posted.url)).group(1)  # type: ignore[union-attr]

    resp = client.get(f"/reports/{audit_id}/download/pdf")
    assert resp.status_code == 400


def test_download_for_unknown_report_is_404(client: TestClient) -> None:
    resp = client.get("/reports/does-not-exist/download/md")
    assert resp.status_code == 404


def test_collect_report_without_framework_has_no_compliance_matrix_entries(
    client: TestClient,
) -> None:
    resp = client.post("/audit", data={"target": "fortigate_clean", "framework": ""})
    assert "Compliance matrix" in resp.text  # section heading always present
    # but no control rows, since no framework was requested
    assert "CIS-FW-" not in resp.text
