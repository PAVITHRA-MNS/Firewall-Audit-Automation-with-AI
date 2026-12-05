# Agentic Firewall Audit System — Project Context

A Python application that uses an LLM agent (LangGraph) plus MCP servers to audit
FortiGate and Check Point firewalls and produce consolidated compliance reports.

## Hard constraints

1. **READ-ONLY.** The system only audits. It must never create, modify, delete, install,
   or publish anything on a firewall. Only GET endpoints for FortiGate; for Check Point
   only `login`, `show-*`, and `logout`. Enforce this in code with an allowlist in the
   API client layer (reject any non-allowlisted method/endpoint), and add tests proving it.
2. **No secrets** in code, logs, reports, prompts, or git. Use env vars / `.env`
   (gitignored) and pydantic-settings. Redact tokens, passwords, API keys, session IDs,
   and pre-shared keys in all logs and in any data sent to an LLM.
3. **Dev/test must work WITHOUT real firewalls.** Build mock servers (FastAPI) that
   replay realistic fixture data for both vendors. Real devices are an opt-in config.
4. **Deterministic checks first, LLM second.** Rule findings (any-any, shadowing, etc.)
   are computed by deterministic Python code. The LLM is used for orchestration,
   prioritisation, explanation, remediation advice, and executive summaries. The LLM
   must never invent findings; every reported finding must reference rule IDs/evidence
   from tool output.
5. **Vendor-neutral core.** All vendor data is normalised into one schema before analysis.

## Tech stack

- Python 3.11+, uv (or poetry) for deps, pydantic v2, httpx (async), tenacity for retries
- MCP: official `mcp` Python SDK (FastMCP), stdio transport by default, streamable HTTP optional
- Orchestration: LangGraph (StateGraph, conditional edges, Send for fan-out, checkpointer)
- LLM: provider abstraction supporting Anthropic Claude and OpenAI via LangChain chat
  models with tool calling; selected by config (`LLM_PROVIDER`, `LLM_MODEL`)
- Testing: pytest, pytest-asyncio, respx, ruff, mypy (strict on core), pre-commit
- Reports: Jinja2 -> Markdown, HTML, JSON (optionally PDF later)
- Logging: structlog (JSON), with redaction processor

## Repo layout

```
firewall-audit/
  pyproject.toml, README.md, CLAUDE.md, .env.example, Dockerfile, docker-compose.yml
  src/fwaudit/
    config.py            # pydantic-settings
    models/              # normalised schema (Firewall, Rule, Address, Service, Finding, ...)
    clients/
      base.py            # async httpx base, retries, timeouts, TLS opts, redaction, allowlist
      fortigate.py
      checkpoint.py
    normalizers/         # vendor -> normalised schema
    checks/              # deterministic audit checks + registry
    compliance/          # control mappings (CIS, PCI-DSS, NIST 800-53) as YAML + loader
    mcp_servers/
      fortigate_server.py
      checkpoint_server.py
      audit_server.py    # analysis tools operating on normalised data
    agent/
      state.py, graph.py, nodes/, prompts/, llm.py
    reporting/           # templates + renderers
    cli.py               # typer CLI
  mock_servers/          # fake FortiGate + Check Point APIs + fixtures
  tests/                 # unit, integration, e2e (mock-based)
```

## Engineering standards

- Type hints everywhere, docstrings on public functions, small modules.
- Every phase ends with: tests passing, ruff + mypy clean, README section updated, and a
  short summary of what was built, what was deferred, and how to run it.
- Before writing code in each phase, state the plan briefly and list files to create.
- Ask before adding any dependency not listed above.
- Commit after each phase with a conventional-commit message.

## Phase status

- [x] Phase 1 — Project scaffold, config, normalised schema
- [x] Phase 2 — Mock firewall servers and vendor API clients
- [x] Phase 3 — Normalisers and deterministic audit checks
- [x] Phase 4 — MCP servers
- [x] Phase 5 — LangGraph agent with stateful workflow
- [x] Phase 6 — Reporting and CLI
- [x] Phase 7 — Hardening, packaging, docs
- [x] Post-7 — Local web dashboard (`fwaudit web`): view past reports, collect new
      ones. Added on request, LLM-free, no new dependency (FastAPI/Jinja2 already
      used elsewhere in the project).
