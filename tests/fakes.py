"""A minimal fake chat model for deterministic agent/graph tests.

It duck-types only the subset of BaseChatModel's interface the agent nodes
actually use — `.with_structured_output(schema).ainvoke(prompt)` — and never makes
a real LLM call. Responses are keyed by schema class so intake's IntakePlan calls
and triage's TriageResult calls (on the same fake instance) each get the right
canned response regardless of call order.
"""

from __future__ import annotations

from typing import Any


class _FakeStructuredRunnable:
    def __init__(self, responses: list[Any], call_log: list[tuple[str, str]]) -> None:
        self._responses = responses
        self._call_log = call_log
        self._index = 0

    async def ainvoke(self, prompt: Any, *args: Any, **kwargs: Any) -> Any:
        self._call_log.append(("ainvoke", str(prompt)))
        if not self._responses:
            raise AssertionError("FakeChatModel: no canned response configured for this schema")
        response = self._responses[min(self._index, len(self._responses) - 1)]
        self._index += 1
        return response


class FakeChatModel:
    """`responses_by_schema`: {SchemaClass: [instance, ...]}. Each call to
    `with_structured_output(SchemaClass)` returns a fresh runnable that yields
    those instances in order (repeating the last one if called more times than
    responses provided)."""

    def __init__(self, responses_by_schema: dict[type, list[Any]]) -> None:
        self._responses_by_schema = responses_by_schema
        self.prompts_seen: list[tuple[str, str]] = []

    def with_structured_output(self, schema: Any, **kwargs: Any) -> _FakeStructuredRunnable:
        responses = self._responses_by_schema.get(schema, [])
        return _FakeStructuredRunnable(responses, self.prompts_seen)
