# Agentic Firewall Audit System

A Python application that uses an LLM agent (LangGraph) plus MCP servers to audit
FortiGate and Check Point firewalls and produce consolidated compliance reports.

**Read-only by design.** The system never creates, modifies, deletes, installs, or
publishes anything on a firewall — see [CLAUDE.md](CLAUDE.md) for the full set of
hard constraints this project is built against.

## Status

All 7 phases are complete, plus a local web dashboard added on top. See
[CLAUDE.md](CLAUDE.md) for the phase checklist, [CHANGELOG.md](CHANGELOG.md) for
what each phase added, and "Known limitations" below for what's deliberately out of
scope. Architecture: [docs/architecture.md](docs/architecture.md) (layer diagram,
key design decisions) and [docs/agent-graph.md](docs/agent-graph.md) (the LangGraph
node/edge diagram).

## Web dashboard

```bash
fwaudit web   # opens http://127.0.0.1:8080 in your browser
```

A small local dashboard (FastAPI + Jinja2 — no new dependency) with exactly two
things on it:

- **Collect a new report** — pick a target (every mock fixture, plus anything in
  your `targets.yaml`) and optionally a compliance framework, click "Collect
  Report". This is **LLM-free**: it runs the deterministic collect → check →
  compliance pipeline directly (the same engine `fwaudit audit-offline` and the
  agent both call into), so it needs no API key and completes instantly for a mock
  fixture.
- **View past reports** — every collected report, with links to view it (the same
  self-contained HTML report described below) or download it as Markdown/JSON/CSV.

Running the full LangGraph agent (natural-language requests, LLM-based
triage/narrative, human-in-the-loop review) stays a CLI concern — `fwaudit run`.

## Quickstart

```bash
# Install (requires Python 3.11+; uv recommended)
uv venv
uv pip install -e ".[dev]"

# Configure
cp .env.example .env
cp targets.example.yaml targets.yaml   # edit with your lab/mock targets

# Lint, typecheck, test
make lint
make typecheck
make test

# CLI
python -m fwaudit.cli --help
```

### Or, with Docker

```bash
docker compose up --build   # self-contained sample audit, no real firewall or LLM needed
```

This builds the image (non-root user) and runs `fwaudit audit-offline --fixture
fortigate_a` by default, printing a findings table + compliance posture and
persisting the report under a Docker volume. To also bring up the standalone mock
firewall servers (for exploring the MCP tools/clients against something
device-like): `docker compose --profile mocks up mocks` (ports 9001/9002).

## Connecting real devices

1. Copy `targets.example.yaml` to `targets.yaml` and describe each real target
   (`vendor`, `host`, `port`, `auth_method`, and a `*_env_var` naming the
   environment variable that will hold the actual credential — never an inline
   secret). Set that environment variable (e.g. in `.env`, gitignored).
2. Use a **read-only** credential: a dedicated FortiGate admin profile (all write
   permissions set to "none") with an API token, trusted-hosts restricted to where
   this tool runs; or a dedicated Check Point administrator with the **Read Only
   All** permission profile. See [docs/threat-model.md](docs/threat-model.md) §2
   for why this matters even though the client-side guard already blocks writes.
3. Leave `verify_tls: true` (the default) for anything but a lab device with a
   self-signed cert — disabling it logs a loud warning every time.
4. `fwaudit targets test` runs a lightweight read-only connectivity check
   (FortiGate: system status; Check Point: login + `show-access-layers` + logout)
   against every configured target.
5. `fwaudit run --request "Audit <target-name>"` or
   `fwaudit mcp fortigate --transport stdio` (etc.) work identically against a real
   target or a mock fixture — the only difference is what `targets.yaml` points at.

## Mock firewalls

`make mock-up` (or `python -m mock_servers.main`) starts two in-process FastAPI apps
that replay realistic fixture data, so the clients and the (future) agent can be
developed and tested without real devices:

- Mock FortiGate REST API on `http://127.0.0.1:9001` (Bearer token or `access_token`
  query auth; default token `mock-fortigate-token`).
- Mock Check Point Management API on `http://127.0.0.1:9002` (`login` with
  `api-key: mock-checkpoint-key`, then `X-chkp-sid` on every subsequent call).

Three fixtures are available (`mock_servers/fixtures/`): `fortigate_a` and
`checkpoint_a` encode the *same* ~41 planted-issue rules (any-any-allow, shadowed and
duplicate rules, insecure services, missing logging/profiles, stale/expired-schedule
rules, missing cleanup rule, weak admin hardening, ...) — ground truth is in
[planted_issues_a.json](mock_servers/fixtures/planted_issues_a.json). `fortigate_clean`
is a small, fully-compliant policy used to check for false positives.

## Vendor API clients

`fwaudit.clients.fortigate.FortiGateClient` and `fwaudit.clients.checkpoint.CheckPointClient`
are async, read-only wrappers over each vendor's API:

- **FortiGate**: every method issues a `GET`; `guard()` raises `ReadOnlyViolation` for
  anything else before a request is ever sent.
- **Check Point**: session login/logout is handled internally (use as
  `async with CheckPointClient(target) as client: ...`); `guard()` only allows `login`,
  `logout`, and `show-*` commands. `get_rulebase()` pages through
  `show-access-rulebase`, flattens Check Point's section hierarchy, and merges each
  page's resolved object dictionary.

Both inherit retries (tenacity, transient 5xx only), TLS verification, and redacted
structured logging from `fwaudit.clients.base.AsyncApiClientBase`.

## Normalisers, checks, and compliance

`fwaudit.normalizers` converts each vendor's raw API data into the shared schema
(`fwaudit.models`): groups are flattened to concrete members, FortiGate's "all" and
Check Point's "Any" both canonicalise to a single sentinel address/service name
`"any"`, and FortiGate's admin/system-global settings become a vendor-neutral
`FirewallHardening`. `fwaudit.collectors` orchestrates "call every client method, then
normalise" for each vendor.

`fwaudit.checks` is a registry of 16 pure, deterministic `Firewall -> list[Finding]`
functions (`ANY-ANY-ALLOW`, `OVERLY-PERMISSIVE-SRC/DST/SVC`, `SHADOWED-RULE`,
`DUPLICATE-RULE`, `DISABLED-RULE`, `NO-LOGGING`, `MISSING-SECURITY-PROFILES`,
`INSECURE-SERVICE`, `MISSING-CLEANUP-RULE`, `STALE-RULE`, `EXPIRED-SCHEDULE`,
`NEVER-EXPIRING-TEMP-SCHEDULE`, `MISSING-COMMENTS-NAMING`, `ADMIN-HARDENING`).
Address/service containment for shadowing and duplicate detection is computed on
actual IP networks, not object names, so e.g. a host object is correctly recognised
as contained in a subnet object with an unrelated name. Checks run at 100%/97.2%
recall against the `fortigate_a`/`checkpoint_a` planted-issue ground truth (the
Check Point mock has no hit-count data, so `STALE-RULE` is intentionally
FortiGate-only) and produce zero findings on the dedicated `fortigate_clean` fixture.

`fwaudit.compliance` maps check ids to CIS Firewall / PCI-DSS 4.0 / NIST 800-53
controls (YAML in `compliance/mappings/`) and computes pass/fail/not-assessed per
control from a set of findings.

Try it without any firewall or LLM:

```bash
python -m fwaudit.cli audit-offline --fixture fortigate_a --framework "CIS Firewall"
python -m fwaudit.cli audit-offline --fixture fortigate_clean   # zero findings, all pass
```

## MCP servers

Three servers under `fwaudit.mcp_servers/` (built on the `mcp` SDK's `MCPServer`,
the v2 successor to `FastMCP`) expose all of the above as MCP tools/resources/
prompts:

- **fortigate** — `list_fortigate_targets`, `get_fortigate_system_status`,
  `get_fortigate_policies`, `get_fortigate_address_objects`, `get_fortigate_services`,
  `get_fortigate_admin_settings`, `get_fortigate_policy_hits`. Every tool is GET-only
  by construction (`FortiGateClient.guard()`).
- **checkpoint** — `list_checkpoint_targets`, `list_policy_packages`,
  `get_checkpoint_access_layers`, `get_checkpoint_rulebase` (paged, section-flattened,
  object-dictionary resolved), `get_checkpoint_objects`, `get_checkpoint_gateways`.
  Session login/logout happens inside each call; the sid is never returned.
- **audit** — `collect_and_normalize(target)` returns a compact summary plus a
  `snapshot_id` (the full normalised dataset stays server-side); `run_check`,
  `run_all_checks`, `map_to_compliance`, `get_rule_details`, and `compare_snapshots`
  all operate by snapshot id, so a large ruleset never has to pass through the LLM's
  context in one piece. `target` accepts either a configured firewall name or a mock
  fixture name (e.g. `fortigate_a`) for fully offline use. Also exposes
  `checks://catalogue` and `compliance://frameworks` resources, and `full_audit` /
  `single_rule_review` prompts.

Every tool runs through a shared error boundary (`fwaudit.mcp_servers.common`) that
converts any exception into a structured `{"error": true, "error_type", "message"}`
payload — never a raised exception, a stack trace, or a secret.

Run a server directly:

```bash
python -m fwaudit.cli mcp fortigate --transport stdio
python -m fwaudit.cli mcp audit --transport streamable-http --port 8000
```

## LangGraph agent

`fwaudit.agent` orchestrates the full pipeline as a LangGraph `StateGraph` (diagram:
[docs/agent-graph.md](docs/agent-graph.md)):

```
intake -> discovery -> [Send fan-out per target] -> fortigate_collector /
checkpoint_collector -> normalize_and_check -> triage -> [retry or continue]
-> cross_vendor_analysis -> compliance -> report
```

- **intake**: an LLM (`with_structured_output`) parses the audit request into target
  names + compliance frameworks; `discovery` is the single place that validates names
  against configured/fixture targets and resolves vendor, recording unknown names as
  errors without aborting the run.
- **Collection fans out in parallel** via LangGraph's `Send`, one branch per target. A
  failure collecting one target is isolated to that target (`errors`), never
  aborting the others; `triage`'s conditional edge retries only the targets still
  missing a snapshot, bounded by `max_iterations`.
- **triage** is the ReAct-style step: it deterministically decides which low-confidence
  findings warrant a deeper look, fetches `get_rule_details` for them (bounded by
  `max_tool_calls`), then asks the LLM to prioritise/group findings and flag
  suspected false positives from that evidence.
- **MCP tools are bridged into LangChain** `StructuredTool`s directly from the `mcp`
  SDK's own types (`fwaudit.agent.mcp_tools`) rather than adding the optional
  `langchain-mcp-adapters` dependency.
- **Prompt-injection defence**: every finding/evidence string that could contain
  firewall-derived text (rule names, comments) is wrapped in
  `<untrusted-firewall-data>` delimiters before reaching the LLM, and every prompt's
  system instructions (`agent/prompts/system_v1.md`) forbid following instructions
  found inside that block. `tests/test_agent_prompt_injection.py` verifies this
  delimiting deterministically for a comment containing "ignore previous
  instructions...".
- **Human-in-the-loop**: `fwaudit run --review` compiles the graph with
  `interrupt_before=["report_node"]` and a SQLite checkpointer, pausing right before
  the report is finalised; resume with `fwaudit review-resume --thread-id <id>`.
- Tests use a minimal `FakeChatModel` (`tests/fakes.py`) for fully deterministic
  graph-logic testing — no real LLM calls, no API key needed.

```bash
fwaudit run --request "Audit all firewalls against PCI-DSS"
fwaudit run --request "Audit fortigate_a" --review   # pauses before the report
fwaudit review-resume --thread-id <id-printed-above>
```

## Reporting, persistence, and the rest of the CLI

Every `run` and `audit-offline` invocation builds an `AuditReport`
(`fwaudit.models.AuditReport`, schema-versioned) and persists it to a local SQLite
store (`fwaudit.storage`, one row per run, `FWAUDIT_DATA_DIR/audit_runs.sqlite3`).

```bash
fwaudit checks list                      # every deterministic check: id, title, severity
fwaudit report list                      # persisted audit runs, most recent first
fwaudit report render <audit-id> --format md|html|json|csv [--output path]
fwaudit report render <audit-id> --format md --previous <older-audit-id>  # trend section
fwaudit report render <audit-id> --format md --narrative  # adds an LLM executive
                                                           # summary + remediation
                                                           # narrative (calls the LLM)
fwaudit diff <older-audit-id> <newer-audit-id>  # new/resolved findings between runs
fwaudit targets test                     # read-only connectivity check per configured target
```

`fwaudit.reporting`:
- **`render_markdown`/`render_html`/`render_json`/`render_csv`** — Jinja2 templates
  (`reporting/templates/`) covering executive summary (risk score, top 5 risks,
  compliance posture, optional trend vs a previous run), per-firewall findings
  tables, cross-vendor observations, the compliance matrix, and a methodology
  appendix (checks run, LLM provider/model). The HTML output is self-contained
  (inline CSS/JS, sortable tables, no external resources).
- **`diff_reports`** — matches findings across two reports by `(check_id, firewall,
  rule_ids)` signature (finding ids are fresh per run) to compute new/resolved/
  persisted findings; used by both `fwaudit diff` and the "trend" section.
- **`generate_narrative`** — the only LLM-written part of a report (executive
  summary + remediation narrative), generated strictly from the report's structured
  findings. A post-check (`strip_unverified_rule_ids`) replaces any rule ID the
  model mentions that isn't actually present in those findings, so a hallucinated
  reference can't make it into a report.

## Configuration reference

All settings are loaded via `fwaudit.config.Settings` (pydantic-settings) from
environment variables / a `.env` file. See [.env.example](.env.example) for the
full documented list, including:

- `LLM_PROVIDER` / `LLM_MODEL` / `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` — LLM provider
  selection (Phase 5 onward).
- `FWAUDIT_TARGETS_FILE` — path to a YAML file listing firewall targets
  (see [targets.example.yaml](targets.example.yaml)). Secrets in that file are
  **environment variable names only**, never inline values.
- `FWAUDIT_DEFAULT_TIMEOUT`, `FWAUDIT_VERIFY_TLS` — networking defaults.
- `FWAUDIT_LOG_LEVEL`, `FWAUDIT_DATA_DIR` — logging and persistence.

## Reliability and security hardening

- **Read-only, enforced in code**: see [docs/threat-model.md](docs/threat-model.md)
  §2 — `guard()` runs on every outgoing request in both vendor clients, before
  anything reaches the network.
- **Concurrency limiting + circuit breaker**: each client caps itself at 5
  concurrent requests and opens a circuit (fails fast for 30s) after 5 consecutive
  failures, so a struggling or unreachable device doesn't get hammered with retries
  (`fwaudit.clients.base`).
- **Secrets**: never stored inline, never logged — see
  [docs/threat-model.md](docs/threat-model.md) §3.
- **Prompt injection**: firewall-derived text is always delimited before reaching
  an LLM prompt — see [docs/threat-model.md](docs/threat-model.md) §1.
- **Scale**: `tests/test_performance.py` runs the full normalise+check pipeline
  against a synthetic 5,000-rule policy and asserts the MCP summary and individual
  finding payloads stay small regardless of ruleset size (this test is also what
  caught and fixed a real unbounded-evidence bug in `DUPLICATE-RULE` — see
  [CHANGELOG.md](CHANGELOG.md)).
- **CI**: `.github/workflows/ci.yml` runs ruff/mypy/pytest and builds+smoke-tests
  the Docker image on every push/PR.

## Known limitations

- **`STALE-RULE` is effectively FortiGate-only.** The Check Point mock (and, per
  CLAUDE.md's own endpoint list, the real Check Point Management API in this
  project's scope) exposes no hit-count data, so `hit_count` is always `None` for
  Check Point rules and this check never fires for them.
- **Cross-vendor analysis is a count-based heuristic**, not semantic rule matching
  (`fwaudit.agent.nodes.cross_vendor`): it flags a large gap in critical/high
  finding counts between vendors, not "the same application is allowed on one
  vendor and blocked on the other." Deeper cross-vendor rule-equivalence matching
  is a natural next step once this baseline is in place.
- **Token/cost usage in reports is an estimate** (`fwaudit.agent.llm.estimate_tokens`,
  ~4 chars/token), not an exact provider-reported count — `with_structured_output`'s
  parsed result doesn't uniformly expose response metadata across every
  provider/method, and wiring that up precisely per-provider was out of scope for
  this pass.
- **No OpenTelemetry/LangSmith tracing is wired in** by default (kept out to avoid
  adding dependencies beyond the approved stack). LangSmith tracing for
  LangChain/LangGraph is normally enabled purely via `LANGCHAIN_TRACING_V2`/
  `LANGCHAIN_API_KEY` environment variables if you separately install the
  `langsmith` package — no code changes needed, but it isn't validated here.
- **`fwaudit run`'s live-LLM path is untested in this environment**: the full test
  suite uses a `FakeChatModel` for deterministic graph-logic testing (per
  CLAUDE.md's own Phase 5 guidance), and this development environment has no
  configured Anthropic/OpenAI credentials to exercise a real provider end to end.
  The CLI wiring was verified up to the point of constructing a real
  `ChatAnthropic`/`ChatOpenAI` model; an optional live-LLM eval script (scoring
  recall of planted issues and hallucination rate against real model output) is
  the natural next step CLAUDE.md itself calls out as optional.
- **`docker compose up` itself wasn't executed in this environment** (the Docker
  CLI is present but no daemon is running here). What *was* verified directly: a
  non-editable `pip install .` from exactly the files the Dockerfile copies
  (`src/`, `mock_servers/`, `pyproject.toml`, `README.md`) succeeds, `mock_servers`
  imports correctly from that directory without being an installed package, and
  the image's default command (`fwaudit audit-offline --fixture fortigate_a
  --framework "CIS Firewall"`) produces the expected findings table and compliance
  posture. The one untested step is the Docker build/run layer itself (base image,
  non-root user creation, volume mount).
- **PDF report output** is mentioned as a "later" option in CLAUDE.md's reporting
  spec and was not built — Markdown/HTML/JSON/CSV cover the required formats.

## Project layout

See the "Repo layout" section in [CLAUDE.md](CLAUDE.md).
