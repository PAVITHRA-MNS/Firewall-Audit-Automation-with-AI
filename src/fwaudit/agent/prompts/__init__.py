"""Versioned prompt templates, loaded by name (without extension) from this
directory. Bump the version suffix (e.g. _v1 -> _v2) when changing a prompt's
behaviour-relevant content, so graph runs can record which prompt version produced
a given result."""

from __future__ import annotations

from pathlib import Path

_PROMPTS_DIR = Path(__file__).parent


def load_prompt(name: str) -> str:
    path = _PROMPTS_DIR / f"{name}.md"
    if not path.exists():
        raise FileNotFoundError(f"no such prompt {name!r} (looked for {path})")
    return path.read_text(encoding="utf-8")
