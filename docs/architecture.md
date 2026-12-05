# Architecture

## Layers

```
┌─────────────────────────────────────────────────────────────────────┐
│ CLI (fwaudit.cli)                                                   │
│   run · audit-offline · review-resume · diff · checks · report ·    │
│   targets · mcp                                                     │
└───────────────┬───────────────────────────────────┬─────────────────┘
                │                                   │
                ▼                                   ▼
┌───────────────────────────────┐   ┌───────────────────────────────────┐
│ fwaudit.agent (LangGraph)     │   │ fwaudit.reporting / fwaudit.storage│
│   intake → discovery → fan-out│   │   render (md/html/json/csv)       │
│   → collect → check → triage  │──▶│   diff, narrative, SQLite persist  │
│   → cross-vendor → compliance │   │                                    │
│   → report                    │   └───────────────────────────────────┘
└───────────────┬───────────────┘
                │ (calls, in-process)
                ▼
┌─────────────────────────────────────────────────────────────────────┐
│ fwaudit.mcp_servers: fortigate_server / checkpoint_server /          │
│ audit_server — MCP tools, resources, prompts                        │
└───────┬──────────────────────────┬───────────────────────┬──────────┘
        ▼                          ▼                       ▼
┌───────────────┐          ┌───────────────┐      ┌─────────────────────┐
│ clients        │          │ clients        │      │ checks / compliance │
│ .fortigate     │          │ .checkpoint    │      │ (deterministic)     │
└───────┬────────┘          └───────┬────────┘      └──────────┬──────────┘
        │ GET only                  │ login/show-*/logout       │
        ▼                           ▼                           │
┌───────────────┐          ┌───────────────┐                     │
│ FortiGate API  │          │ Check Point   │                     │
│ (real or mock) │          │ API (real/mock)│                     │
└───────────────┘          └───────────────┘                     │
        │                           │                            │
        └──────────────┬────────────┘                            │
                        ▼                                        │
              fwaudit.normalizers ───────────────────────────────▶│
              (vendor raw → fwaudit.models, vendor-neutral)
```

## Why these design choices

### Snapshot-by-reference, not by value

A real firewall can have thousands of rules. If the agent put the full ruleset in
every tool result, a handful of tool calls would blow past any LLM's context window
— and most of that data (every rule the audit *didn't* flag) is irrelevant to the
conversation anyway.

Instead, `collect_and_normalize` (an MCP tool, `fwaudit.mcp_servers.audit_server`)
normalises the full dataset once, caches it server-side (`SnapshotStore`, in-memory,
keyed by a random `snapshot_id`), and returns only a compact summary — counts, not
rules. Every other analysis tool (`run_check`, `run_all_checks`, `map_to_compliance`,
`get_rule_details`, `compare_snapshots`) takes that `snapshot_id` and fetches by
reference. `get_rule_details` is the escape hatch: when the agent needs to look at
one specific rule in depth (e.g. triage investigating a low-confidence finding), it
fetches *that one rule*, not the whole policy. `tests/test_performance.py` proves
this holds at 5,000 rules: the summary and a single finding's evidence both stay a
small, roughly constant size regardless of ruleset size.

### Deterministic checks, LLM second

Findings are never something the LLM decides to report — they're the output of
pure, deterministic Python functions (`fwaudit.checks`) over the normalised schema.
The LLM's job (`fwaudit.agent.nodes.triage`) is to prioritise, group by root cause,
and flag suspected false positives *from that evidence* — it can explain and
contextualise, but it cannot invent a finding, because there is no path from "LLM
says so" to a Finding object. This is also why recall/precision against the planted
mock fixtures (`tests/test_checks.py`) is testable at all: the checks are pure
functions with no model variance.

### The read-only allowlist is enforced in code, not just in prompts

`fwaudit.clients.base.AsyncApiClientBase.guard()` runs on every single outgoing
request, before it reaches the network. `FortiGateClient.guard()` rejects anything
but `GET`; `CheckPointClient.guard()` rejects anything but `login`/`logout`/`show-*`.
A prompt telling the LLM "don't write to the firewall" is advisory; this guard is a
hard stop that applies even if the LLM, a bug, or a malicious tool-call sequence
tries to call something else — see `docs/threat-model.md`.

### Vendor-neutral core

`fwaudit.normalizers` converts each vendor's raw shapes into one schema
(`fwaudit.models`): FortiGate's "all" and Check Point's "Any" both become the
sentinel address/service name `"any"`; groups are flattened to concrete members;
FortiGate's admin/system-global settings become a vendor-neutral
`FirewallHardening`. Everything downstream — checks, compliance mapping, reporting,
the agent's cross-vendor analysis — operates on this one schema and has no
vendor-specific branches. Adding a third vendor means writing a client + normalizer;
nothing else in the pipeline changes (see `docs/adding-a-vendor.md`).

### MCP as the tool boundary, LangGraph as the orchestrator

The three MCP servers (`fwaudit.mcp_servers`) are the only things that know how to
talk to a firewall or run a check — they're usable standalone (`fwaudit mcp
<fortigate|checkpoint|audit>`, inspectable with any MCP client) independent of the
agent. The LangGraph agent (`fwaudit.agent.graph`) is a specific *orchestration* of
those tools for the "audit a set of firewalls" workflow: it fans out collection in
parallel per target (`langgraph.types.Send`), isolates a failing target's errors
from the rest of the run, retries only what's still failing (bounded by
`max_iterations`), and supports a human-in-the-loop pause before the report is
finalised. See `docs/agent-graph.md` for the full node/edge diagram.

## Data flow for one target

1. `collect_and_normalize(target)` → vendor client pulls raw data (GET-only /
   login+show-*+logout) → `fwaudit.normalizers` builds a `Firewall` → cached as a
   snapshot, summary returned.
2. `run_all_checks(snapshot_id)` → every check in the registry runs against the
   `Firewall` → a list of `Finding`s (each citing `rule_ids` + `evidence`).
3. `map_to_compliance(snapshot_id, framework)` → findings mapped to framework
   controls (YAML, `fwaudit.compliance.mappings`) → pass/fail/not-assessed per
   control.
4. The agent's `triage` node prioritises/groups findings (optionally fetching
   `get_rule_details` for low-confidence ones), `cross_vendor_analysis` compares
   posture across vendors if more than one is present, and `report_node` assembles
   everything into a schema-versioned `AuditReport`.
5. `fwaudit.storage` persists the report (SQLite); `fwaudit.reporting` renders it as
   Markdown/HTML/JSON/CSV and can diff it against a previous run.
