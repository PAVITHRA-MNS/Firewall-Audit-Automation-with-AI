# Adding a vendor

The pipeline is vendor-neutral from `fwaudit.models` downward: checks, compliance
mapping, reporting, and the agent's cross-vendor analysis never branch on vendor.
Adding vendor #3 means writing a client, a normalizer, an MCP server, and fixtures —
nothing else changes. Using "Palo Alto" as a running example:

## 1. Read-only client (`fwaudit/clients/paloalto.py`)

- Subclass `fwaudit.clients.base.AsyncApiClientBase`.
- Implement `guard(method, path, json_body)` to raise `ReadOnlyViolation` for
  anything that isn't part of the vendor's read-only surface (for Palo Alto's
  XML/REST API, that's `type=config&action=get` and `type=op` with a read-only
  `<show>` command — reject `action=set/edit/delete/move/rename`,
  `type=commit`, etc.).
- Add one method per endpoint you need, each calling `self.request(...)` and
  returning the parsed body via `unwrap_json`-style error handling.
- **Write the guard test first** (mirroring `tests/test_client_guard.py`): assert it
  accepts every read-only call you're about to add and rejects representative write
  calls. This is the one piece of this project that must never regress.

## 2. Normalizer (`fwaudit/normalizers/paloalto.py`)

- Write `normalize_paloalto(target, raw, *, collected_at) -> Firewall`.
- Map the vendor's "match everything" sentinel to the canonical `"any"` (see
  `fwaudit.normalizers.common.canon_name`) — this is what lets `fwaudit.checks` work
  unmodified across vendors.
- Resolve address/service groups to their concrete members
  (`resolve_group_members`/`resolve_service_group_members`) so containment-based
  checks (`SHADOWED-RULE`, `DUPLICATE-RULE`) work correctly; address containment is
  computed on actual IP networks (`fwaudit.checks.matching`), not object names, so
  this step matters.
- Populate `FirewallHardening` if the vendor's API exposes admin/management-plane
  settings; leave it `None` if not — `ADMIN-HARDENING` already handles "no data
  available" by skipping, not failing.
- Write golden-ish tests mirroring `tests/test_normalizers_fortigate.py`.

## 3. Collector (`fwaudit/collectors.py`)

- Add `collect_paloalto(target, client) -> Firewall`: call every client method that
  makes up "a full collection," assemble the raw bundle, call your normalizer. This
  is the one place that knows which calls constitute a full pull for this vendor.

## 4. Mock server + fixtures (`mock_servers/`)

- Add `mock_servers/paloalto_app.py`: a FastAPI app replaying fixture data over the
  vendor's real endpoint shapes (so the real client works unchanged against the mock
  or a real device — only the host/port differ).
- Add a fixture module under `mock_servers/fixtures/`. The existing `fortigate_a`/
  `checkpoint_a` are both *rendered from the same vendor-neutral scenario list*
  (`mock_servers/fixtures/scenarios.py`) — doing the same for a third vendor is the
  easiest way to get planted-issue parity for free; see that module's docstring.
- Register the fixture in `mock_servers/fixtures/__init__.py`.

## 5. MCP server (`fwaudit/mcp_servers/paloalto_server.py`)

- Mirror `fortigate_server.py`: a `create_paloalto_mcp_server(*, targets=None,
  transport_factory=None)` factory, one tool per client method, each wrapped in the
  shared error boundary (`fwaudit.mcp_servers.common.guarded`) so a tool exception
  never reaches the LLM as a stack trace.
- Add it to `fwaudit.mcp_servers.__init__` and the `fwaudit mcp <vendor>` CLI
  subcommand.

## 6. Wire it into discovery/collection

- `fwaudit.agent.nodes.discovery._fixture_vendor` and the vendor->collector-node map
  in `fwaudit.agent.nodes.collect` need the new vendor name.
- Add a `paloalto_collector` node in `fwaudit.agent.graph` alongside
  `fortigate_collector`/`checkpoint_collector` (they can share one implementation,
  as the existing two already do — vendor dispatch happens before the node runs).

## Checklist

- [ ] Client with a tested read-only guard
- [ ] Normalizer with golden-ish tests, canonicalising "any" and resolving groups
- [ ] Collector function
- [ ] Mock server + fixtures (ideally rendered from `scenarios.py` for planted-issue
      parity)
- [ ] MCP server, registered in `mcp_servers/__init__.py` and the CLI
- [ ] Discovery/collector-node wiring in the agent graph
- [ ] `fwaudit checks list` / `fwaudit audit-offline --fixture <new>_a` work end to
      end with no code changes to `checks/`, `compliance/`, or `reporting/`
