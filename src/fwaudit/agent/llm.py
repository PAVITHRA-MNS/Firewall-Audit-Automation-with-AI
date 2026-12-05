"""LLM provider factory: Anthropic or OpenAI chat models, selected by config, with
retries and temperature 0 for analysis nodes. Also a tiny usage tracker so every
report can state its token/cost footprint (Phase 7 surfaces this in reports)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from langchain_core.language_models.chat_models import BaseChatModel
from pydantic import SecretStr

from fwaudit.config import LLMProvider, Settings, get_settings


@dataclass
class UsageTracker:
    """Accumulates token usage across an LLM-using run."""

    provider: str
    model: str
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0

    def record(self, usage: dict[str, Any] | None) -> None:
        self.calls += 1
        if not usage:
            return
        self.input_tokens += usage.get("input_tokens") or usage.get("prompt_tokens") or 0
        self.output_tokens += usage.get("output_tokens") or usage.get("completion_tokens") or 0

    def summary(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "model": self.model,
            "calls": self.calls,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "total_tokens": self.input_tokens + self.output_tokens,
        }


def build_chat_model(
    settings: Settings | None = None, *, temperature: float | None = None
) -> BaseChatModel:
    """Construct the configured provider's chat model. Analysis nodes should pass
    temperature=0 (or rely on the configured default, which is 0) for determinism."""
    settings = settings or get_settings()
    temp = settings.llm_temperature if temperature is None else temperature

    if settings.llm_provider is LLMProvider.ANTHROPIC:
        from langchain_anthropic import ChatAnthropic

        anthropic_kwargs: dict[str, Any] = {
            "model_name": settings.llm_model,
            "temperature": temp,
            "max_retries": 3,
            "timeout": None,
            "stop": None,
        }
        if settings.anthropic_api_key:
            anthropic_kwargs["api_key"] = SecretStr(settings.anthropic_api_key.get_secret_value())
        return ChatAnthropic(**anthropic_kwargs)
    if settings.llm_provider is LLMProvider.OPENAI:
        from langchain_openai import ChatOpenAI

        openai_kwargs: dict[str, Any] = {
            "model": settings.llm_model,
            "temperature": temp,
            "max_retries": 3,
        }
        if settings.openai_api_key:
            openai_kwargs["api_key"] = SecretStr(settings.openai_api_key.get_secret_value())
        return ChatOpenAI(**openai_kwargs)
    raise ValueError(f"unsupported LLM provider: {settings.llm_provider}")


def usage_tracker_for(settings: Settings | None = None) -> UsageTracker:
    settings = settings or get_settings()
    return UsageTracker(provider=settings.llm_provider.value, model=settings.llm_model)


def estimate_tokens(text: str) -> int:
    """A deliberately simple, provider-agnostic estimate (~4 chars/token). Used for
    the usage summary surfaced in reports when exact provider-reported token counts
    aren't available (e.g. behind `with_structured_output`, whose parsed result
    doesn't always carry response metadata across every provider/method)."""
    return max(1, len(text) // 4)
