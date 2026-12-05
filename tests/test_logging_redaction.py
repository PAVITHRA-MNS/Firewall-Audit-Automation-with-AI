"""Tests proving the structlog redaction processor hides secrets."""

from __future__ import annotations

from fwaudit.logging_config import REDACTED, redaction_processor


def _process(event_dict: dict) -> dict:
    return redaction_processor(None, "info", event_dict)


def test_redacts_top_level_sensitive_keys() -> None:
    event = {
        "event": "login",
        "password": "hunter2",
        "api_key": "sk-abc123",
        "token": "tok-xyz",
        "Authorization": "Bearer abc.def.ghi",
        "sid": "ABCDEF123456",
        "psk": "my-pre-shared-key",
    }
    result = _process(event)
    assert result["password"] == REDACTED
    assert result["api_key"] == REDACTED
    assert result["token"] == REDACTED
    assert result["Authorization"] == REDACTED
    assert result["sid"] == REDACTED
    assert result["psk"] == REDACTED
    assert result["event"] == "login"


def test_redacts_nested_sensitive_keys() -> None:
    event = {
        "event": "request",
        "headers": {"Authorization": "Bearer secret-token", "Content-Type": "application/json"},
        "target": {"name": "fw1", "api_key": "super-secret"},
    }
    result = _process(event)
    assert result["headers"]["Authorization"] == REDACTED
    assert result["headers"]["Content-Type"] == "application/json"
    assert result["target"]["api_key"] == REDACTED
    assert result["target"]["name"] == "fw1"


def test_redacts_sensitive_keys_in_lists() -> None:
    event = {
        "event": "batch",
        "targets": [
            {"name": "fw1", "password": "p1"},
            {"name": "fw2", "password": "p2"},
        ],
    }
    result = _process(event)
    assert result["targets"][0]["password"] == REDACTED
    assert result["targets"][1]["password"] == REDACTED
    assert result["targets"][0]["name"] == "fw1"


def test_does_not_redact_non_sensitive_keys() -> None:
    event = {"event": "collect", "rule_count": 42, "vendor": "fortigate"}
    result = _process(event)
    assert result == event
