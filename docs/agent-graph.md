# Audit agent graph

Generated from `fwaudit.agent.graph.build_audit_graph().get_graph().draw_mermaid()`.
Regenerate after changing the graph's nodes/edges (`make agent-diagram` or run the
snippet in that command directly).

```mermaid
---
config:
  flowchart:
    curve: linear
---
graph TD;
	__start__([<p>__start__</p>]):::first
	intake(intake)
	discovery(discovery)
	fortigate_collector(fortigate_collector)
	checkpoint_collector(checkpoint_collector)
	normalize_and_check(normalize_and_check)
	triage(triage)
	retry_collection(retry_collection)
	cross_vendor_analysis(cross_vendor_analysis)
	compliance(compliance)
	report_node(report_node)
	__end__([<p>__end__</p>]):::last
	__start__ --> intake;
	checkpoint_collector --> normalize_and_check;
	compliance --> report_node;
	cross_vendor_analysis --> compliance;
	discovery -.-> checkpoint_collector;
	discovery -.-> fortigate_collector;
	discovery -.-> report_node;
	fortigate_collector --> normalize_and_check;
	intake --> discovery;
	normalize_and_check --> triage;
	retry_collection --> normalize_and_check;
	triage -. &nbsp;continue&nbsp; .-> cross_vendor_analysis;
	triage -. &nbsp;retry&nbsp; .-> retry_collection;
	report_node --> __end__;
	classDef default fill:#f2f0ff,line-height:1.2
	classDef first fill-opacity:0
	classDef last fill:#bfb6fc
```

## Notes

- **Fan-out**: `discovery -.-> {fortigate_collector, checkpoint_collector, report_node}`
  is a conditional edge using LangGraph's `Send` — one branch runs in parallel per
  planned target (dotted = conditional), dispatched to the collector matching that
  target's vendor. If discovery finds no valid targets at all, it routes straight to
  `report_node`, skipping collection/checks entirely.
- **Retry loop**: `triage -.retry.-> retry_collection -> normalize_and_check` re-runs
  collection for whichever targets still lack a snapshot, bounded by
  `max_iterations`; once every target has succeeded (or iterations are exhausted) the
  `continue` branch proceeds to `cross_vendor_analysis`.
- **Partial failure isolation**: a collector failing for one target records an error
  for that target only (`collector_node`/`discovery_node`); the rest of the fan-out
  and the whole downstream pipeline are unaffected.
- **Human-in-the-loop**: passing `review=True` to `build_audit_graph` compiles with
  `interrupt_before=["report_node"]`, so a run pauses right before the final report is
  assembled until a human resumes it (via the same `thread_id`, requires a
  checkpointer).
