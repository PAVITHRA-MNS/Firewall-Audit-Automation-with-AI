"""Tests for the LLM provider factory and usage tracker (no real API calls)."""

from __future__ import annotations

import pytest

from fwaudit.agent.llm import UsageTracker, build_chat_model, usage_tracker_for
from fwaudit.config import LLMProvider, Settings


def test_build_chat_model_anthropic(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    settings = Settings(_env_file=None, llm_provider=LLMProvider.ANTHROPIC, llm_model="claude-x")
    model = build_chat_model(settings)
    assert type(model).__name__ == "ChatAnthropic"
    assert model.temperature == 0.0


def test_build_chat_model_openai(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    settings = Settings(_env_file=None, llm_provider=LLMProvider.OPENAI, llm_model="gpt-x")
    model = build_chat_model(settings)
    assert type(model).__name__ == "ChatOpenAI"


def test_build_chat_model_respects_temperature_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    settings = Settings(_env_file=None, llm_provider=LLMProvider.ANTHROPIC)
    model = build_chat_model(settings, temperature=0.7)
    assert model.temperature == 0.7


def test_usage_tracker_records_tokens() -> None:
    tracker = UsageTracker(provider="anthropic", model="claude-x")
    tracker.record({"input_tokens": 100, "output_tokens": 50})
    tracker.record({"input_tokens": 10, "output_tokens": 5})
    summary = tracker.summary()
    assert summary["calls"] == 2
    assert summary["input_tokens"] == 110
    assert summary["output_tokens"] == 55
    assert summary["total_tokens"] == 165


def test_usage_tracker_handles_missing_usage() -> None:
    tracker = UsageTracker(provider="openai", model="gpt-x")
    tracker.record(None)
    assert tracker.summary()["total_tokens"] == 0


def test_usage_tracker_for_uses_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "openai")
    monkeypatch.setenv("LLM_MODEL", "gpt-5")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    settings = Settings(_env_file=None)
    tracker = usage_tracker_for(settings)
    assert tracker.provider == "openai"
    assert tracker.model == "gpt-5"
