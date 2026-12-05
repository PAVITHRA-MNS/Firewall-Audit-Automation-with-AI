# Agentic Firewall Audit System

A Python application that uses an LLM agent (LangGraph) plus MCP servers to audit
FortiGate and Check Point firewalls and produce consolidated compliance reports.

**Read-only by design.** The system never creates, modifies, deletes, installs, or
publishes anything on a firewall — see [CLAUDE.md](CLAUDE.md) for the full set of
hard constraints this project is built against.

## Status

Phase 1 (project scaffold, configuration, normalised schema) and Phase 2 (mock
firewall servers + read-only vendor API clients) are complete. See
[CLAUDE.md](CLAUDE.md) for the phase checklist.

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

## Project layout

See the "Repo layout" section in [CLAUDE.md](CLAUDE.md).
