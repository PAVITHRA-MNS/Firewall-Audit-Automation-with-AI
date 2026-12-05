"""Prompt-injection defence: wrap any text that originated from an audited
firewall (rule names, comments, descriptions, or the user's own free-text audit
request, which may quote such text) before it enters an LLM prompt. The system
prompt (see prompts/system_v1.md) instructs the model never to treat the contents
of this delimiter as instructions."""

from __future__ import annotations

UNTRUSTED_OPEN = "<untrusted-firewall-data>"
UNTRUSTED_CLOSE = "</untrusted-firewall-data>"


def wrap_untrusted(text: str) -> str:
    return f"{UNTRUSTED_OPEN}\n{text}\n{UNTRUSTED_CLOSE}"
