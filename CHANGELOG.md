# Changelog

All notable changes to the Agentic Firewall Audit System, by phase (see
[CLAUDE.md](CLAUDE.md) for the phase definitions this project was built against).

## Post-7 — Local web dashboard

- `fwaudit web`: a small FastAPI + Jinja2 dashboard (no new dependency) with two
  things on it — collect a new report (pick a target + optional framework, runs the
  deterministic collect → check → compliance pipeline directly, no LLM needed) and
  view/download past reports (HTML/Markdown/JSON/CSV). Added on request.

## Phase 7 — Hardening, packaging, docs

- Reliability: per-client concurrency limiting (5 concurrent requests), a circuit
  breaker (opens after 5 consecutive failures, 30s cooldown), and a loud warning
  when TLS verification is disabled for a target.
- Fixed a real scalability bug the new 5,000-rule performance test caught:
  `DUPLICATE-RULE` previously put every member of a duplicate group into one
  `Finding`'s evidence unbounded — a large duplicate group (plausible on a real
  messy policy) could have produced a single finding too large for an LLM's
  context. Evidence/rule_ids are now capped per finding.
- Estimated LLM token/call usage is now tracked across intake/triage and surfaced
  in every report's appendix (character-based estimate, not an exact
  provider-reported count — see `fwaudit.agent.llm.estimate_tokens`).
- Packaging: `Dockerfile` (non-root user), `docker-compose.yml` (`app` service runs
  a self-contained sample audit by default; `mocks` service behind a Compose
  profile), GitHub Actions CI (lint, type-check, test, build+smoke-test the image),
  `uv.lock` for reproducible installs.
- Docs: `docs/architecture.md`, `docs/adding-a-vendor.md`, `docs/adding-a-check.md`,
  `docs/threat-model.md`.

## Phase 6 — Reporting and CLI

- `AuditReport` is schema-versioned and carries cross-vendor observations.
- `fwaudit.storage`: SQLite persistence for every audit run.
- `fwaudit.reporting`: Markdown/self-contained-HTML/JSON/CSV rendering (executive
  summary with risk score and trend, per-firewall findings, cross-vendor section,
  compliance matrix, methodology appendix); `diff_reports` (new/resolved findings
  between two runs, matched by signature since finding ids are per-run); LLM
  narrative generation with a post-check that strips any rule ID the model
  mentions that isn't actually in the findings it was given.
- New CLI commands: `checks list`, `report list`/`render`, `diff`, `targets test`.

## Phase 5 — LangGraph agent

- `fwaudit.agent`: a `StateGraph` (intake → discovery → `Send` fan-out per target →
  vendor collectors → normalize_and_check → triage → retry-or-continue →
  cross-vendor analysis → compliance → report). Partial-failure isolation: one
  target failing to collect never aborts the others; a bounded retry loop
  re-attempts only targets still missing a snapshot.
- MCP tools bridged into LangChain `StructuredTool`s directly from the `mcp` SDK's
  own types, avoiding the optional `langchain-mcp-adapters` dependency.
- Prompt-injection defence: firewall-derived text is always delimited before
  reaching an LLM prompt; verified deterministically against an "ignore previous
  instructions" rule comment.
- Human-in-the-loop: `--review` pauses before report finalisation
  (`interrupt_before`, SQLite checkpointer), resumable by thread id.
- `fwaudit run`/`review-resume` CLI commands; Mermaid graph diagram in
  `docs/agent-graph.md`.

## Phase 4 — MCP servers

- Three MCP servers (`fortigate_server`, `checkpoint_server`, `audit_server`)
  exposing read-only firewall access and audit analysis as tools/resources/prompts.
  A shared error boundary converts any tool exception into a structured
  `{"error", "error_type", "message"}` payload — never a stack trace or a secret.
  `collect_and_normalize` is the only tool that talks to a vendor client; everything
  else operates on a cached snapshot by reference.

## Phase 3 — Normalisers and deterministic checks

- `fwaudit.normalizers`: vendor raw data → the shared schema, with group
  flattening and any/all/Any canonicalisation.
- `fwaudit.checks`: 16 deterministic checks. Address/service containment for
  shadow/duplicate detection is computed on actual IP networks, not object names.
  100% (FortiGate) / 97.2% (Check Point — no hit-count data, so `STALE-RULE` is
  intentionally FortiGate-only) recall against planted-issue ground truth; zero
  findings on the dedicated clean fixture.
- `fwaudit.compliance`: CIS Firewall / PCI-DSS 4.0 / NIST 800-53 control mappings.

## Phase 2 — Mock firewall servers and vendor API clients

- FastAPI mocks for FortiGate and Check Point, fixtures rendered from one shared
  vendor-neutral scenario list so both datasets encode identical planted issues.
  Async clients with a read-only allowlist guard enforced before any request is
  sent, tenacity retries, and redacted logging.

## Phase 1 — Project scaffold, config, normalised schema

- Project scaffold (ruff/mypy/pytest, pre-commit), pydantic-settings
  configuration with secrets referenced by env-var name only, the vendor-neutral
  normalised schema, and structlog logging with a recursive redaction processor.
