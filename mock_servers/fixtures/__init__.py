"""Registry of named mock firewall datasets ("fixtures") and their ground truth."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mock_servers.fixtures import checkpoint_a, fortigate_a, fortigate_clean

_FIXTURES_DIR = Path(__file__).parent

_BUILDERS = {
    "fortigate_a": fortigate_a.build_dataset,
    "checkpoint_a": checkpoint_a.build_dataset,
    "fortigate_clean": fortigate_clean.build_dataset,
}

_PLANTED_ISSUES_FILES = {
    "fortigate_a": "planted_issues_a.json",
    "checkpoint_a": "planted_issues_a.json",
}


def list_fixtures() -> list[str]:
    return sorted(_BUILDERS)


def get_fixture(name: str) -> dict[str, Any]:
    """Build (fresh, each call) the named fixture's vendor-raw dataset."""
    try:
        builder = _BUILDERS[name]
    except KeyError:
        raise KeyError(f"unknown fixture {name!r}; available: {list_fixtures()}") from None
    return builder()


def get_planted_issues(name: str) -> dict[str, Any]:
    """Load the ground truth planted-issues document for the named fixture.

    Returns an empty document (no findings expected) for fixtures with no associated
    planted_issues file, e.g. 'fortigate_clean'.
    """
    filename = _PLANTED_ISSUES_FILES.get(name)
    if filename is None:
        return {"description": f"{name}: clean fixture, no planted issues", "rules": []}
    path = _FIXTURES_DIR / filename
    return json.loads(path.read_text(encoding="utf-8"))  # type: ignore[no-any-return]
