# Adding a check

A check is a pure function `Firewall -> list[Finding]` registered with
`@register_check`. It never calls an LLM, never raises for "no findings" (returns
`[]`), and every `Finding` it produces must cite `rule_ids`/`evidence` actually
present in the normalised data — that's what lets the agent's system prompt say
"never invent a finding" and have it be enforceable, not just requested.

## 1. Write the check (`src/fwaudit/checks/rules.py`)

```python
@register_check("MY-CHECK-ID", "Short human title", Severity.MEDIUM)
def check_my_thing(firewall: Firewall) -> list[Finding]:
    index = PolicyIndex(firewall)  # see fwaudit.checks.matching
    findings = []
    for rule in firewall.rules:
        if not rule.enabled:
            continue
        if _condition(rule, index):
            findings.append(
                _new_finding(
                    check_id="MY-CHECK-ID",
                    title="Short human title",
                    severity=Severity.MEDIUM,
                    firewall=firewall,
                    rule_ids=[rule.id],
                    evidence=_rule_evidence(rule),  # or your own, bounded, dict
                    description=f"Rule {rule.vendor_rule_id!r} ... because ...",
                    remediation="What to actually do about it.",
                )
            )
    return findings
```

- Use `fwaudit.checks.matching.PolicyIndex` for anything involving addresses/
  services/groups — it resolves groups to concrete IP networks (not object names),
  which is what makes `SHADOWED-RULE`/`DUPLICATE-RULE`-style containment checks
  correct across vendors with differently-named objects.
- **Bound the evidence.** A check that groups rules (like `DUPLICATE-RULE`) must cap
  how many rule ids/evidence entries go into one `Finding` — `tests/test_performance.py`
  exists specifically because an earlier version of `DUPLICATE-RULE` put all 5,000
  rule ids from one duplicate group into a single finding, which would have blown
  the LLM's context on a real large policy. If your check can match many rules at
  once, cap it (see `_MAX_DUPLICATE_GROUP_EVIDENCE` in `rules.py` for the pattern)
  and say "+N more" rather than enumerating everything.
- Set `confidence` below `1.0` (default) if the finding is a heuristic rather than
  a certainty (e.g. `STALE-RULE`'s "zero hits" is a strong signal but not 100%
  proof the rule is unused) — the agent's `triage` node uses confidence to decide
  which findings are worth a deeper `get_rule_details` look.
- Keep it vendor-neutral: operate only on `fwaudit.models` fields, never on
  `raw_ref` or vendor-specific data. If a vendor genuinely doesn't have the data a
  check needs (e.g. Check Point's mock has no hit counts), the check should find
  nothing to flag for that vendor rather than erroring — see `STALE-RULE`, which is
  effectively FortiGate-only today because `hit_count` is only ever populated there.

## 2. Map it to compliance controls

Add the check id to the relevant control(s) in `src/fwaudit/compliance/mappings/*.yaml`
(CIS Firewall, PCI-DSS 4.0, NIST 800-53). A control can cite multiple checks; a
check can appear under multiple controls across frameworks. If no existing control
fits, add one — `title`/`check_ids` is the whole schema
(`fwaudit.compliance.loader.ControlMapping`).

## 3. Test it

- **Unit test** (`tests/test_checks.py`): construct a minimal `Firewall` by hand
  (see the `_bare_firewall`/`_rule` helpers already there) for the exact scenario
  your check should and shouldn't fire on. Test both the positive and a clear
  negative case.
- **Fixture recall**: if the new check is meant to catch something in the planted
  mock data, add a scenario to `mock_servers/fixtures/scenarios.py` with an `issues`
  entry naming your check id, and add the matching row to
  `mock_servers/fixtures/planted_issues_a.json` (position, name, issues — see that
  file's own description). `tests/test_checks.py::test_fortigate_a_recall_meets_threshold`
  /`test_checkpoint_a_recall_meets_threshold` will then hold your check to the same
  ≥95% recall bar as every other check.
- **Clean-fixture false positives**: run `fwaudit audit-offline --fixture
  fortigate_clean` (or add to `test_fortigate_clean_has_zero_findings`) — your check
  must not fire on it. If it does, the clean fixture is missing something your check
  needs (fix the fixture) or your check's condition is too broad (fix the check) —
  decide which before changing either.

## 4. Nothing else to touch

The registry (`fwaudit.checks.list_checks`/`run_all_checks`/`run_check`), the audit
MCP server's `list_available_checks`/`run_check`/`run_all_checks` tools, the
`checks://catalogue` resource, and the `fwaudit checks list` CLI command all pick up
a newly-registered check automatically — nothing to wire by hand beyond the
registration decorator itself.
