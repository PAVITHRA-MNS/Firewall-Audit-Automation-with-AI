"""report_node: assembles everything the graph has gathered into a final report
dict (Phase 6 renders this into Markdown/HTML/JSON). If `review=True` was set on
the initial state, the graph is compiled with `interrupt_before=["report_node"]`,
so this node only runs after a human resumes the run — see agent/graph.py."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from fwaudit.agent.state import AuditState


def report_node(state: AuditState) -> dict[str, Any]:
    report: dict[str, Any] = {
        "id": uuid.uuid4().hex,
        "generated_at": datetime.now(UTC).isoformat(),
        "target_ids": [t["name"] for t in state.get("plan", [])],
        "frameworks": state.get("frameworks", []),
        "findings": state.get("findings", []),
        "compliance_results": state.get("compliance_results", {}),
        "errors": state.get("errors", []),
        "triage": state.get("triage", {}),
        "cross_vendor_observations": state.get("cross_vendor_observations", []),
        "usage": state.get("usage", {}),
    }
    return {"report": report, "status": "complete"}
