# Agentic Firewall Audit System

A Python application that uses an LLM agent (LangGraph) plus MCP servers to audit
FortiGate and Check Point firewalls and produce consolidated compliance reports.

**Read-only by design.** The system never creates, modifies, deletes, installs, or
publishes anything on a firewall — see [CLAUDE.md](CLAUDE.md) for the full set of
hard constraints this project is built against.

## Status

Phase 1 (project scaffold, configuration, normalised schema) is complete. See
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
