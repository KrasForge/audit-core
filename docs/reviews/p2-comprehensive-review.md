# Phase 2 (threat modeling) — comprehensive file review

Scope: **every file** of the Phase-2 surface.

| Surface | Files | Lines |
|---|---|---|
| `src/audit_core/phases/p2_threat_modeling/` | 22 modules | 15,171 |
| `src/audit_core/json/p2_threat_modeling/` | 4 artifact templates | — |
| p2 registration in `src/audit_core/cli.py` | ~28 handlers + parsers | — |
| p2 registration in `src/audit_core/mcp_server.py` | 21 tools | — |
| `docs/phases/p2-threat-modeling.md`, `.claude/skills/p2-threat-model/` | 3 files | 296 |
| p2 test files | 16 files | — |

Baseline before review: **1,036 p2 tests pass**. (`tests/test_adversary_hypotheses.py::test_mcp_tool_writes`
fails with `ModuleNotFoundError: mcp` — a missing dev dependency in this container, not a code defect.)

Method: 17 parallel reviewers, one per module/surface area, produced 90 raw findings. Each was
then put to two independent adversarial verifiers (a *correctness* lens and a *triggerability*
lens). The verification pass was cut short by a session limit, so the remainder was verified by
hand against the source. Findings below are tiered by how they were verified.

---

## Tier A — Confirmed defects

### A1. `externalStateDependencies` is silently wiped by three Phase-2 producers · **High**

`trust_boundaries.py:458`, `spec_reconstruction.py:1135`, `threat_tooling.py:1703`

Each producer rebuilds a fresh `ThreatModel` and preserves a hardcoded tuple of keys from the
existing artifact. All three tuples omit `externalStateDependencies`. Because the CLI and MCP
wrappers merge with `out = existing_tm.copy(); out.update(result.to_dict())`, the fresh model's
default `[]` clobbers whatever Phase 2.1.3 (`environment_audit`) wrote.

The three sibling producers get this right — `boundary_analysis.py:546`,
`review_planning.py:511`, `threat_outputs.py:366` all list the key. There is even a regression
test for exactly this failure mode (`tests/test_review_planning.py:280`,
`test_preserves_external_state_dependencies`); the fix was never propagated to the other three.

In the canonical pipeline order (`run_pipeline._STEPS`: trust-boundaries → boundary-analysis →
**environment-audit** → **threat-tooling** → review-planning → **spec-reconstruction** →
threat-outputs), `environment-audit` populates the array and the very next step empties it.
Downstream, `boundary_analysis.py:595` (`_flag_unvalidated_external_state`) sees `[]`, so
oracle-manipulation and sandwich surfaces are never flagged, and `render.py:1061` drops the
"External State Dependencies" section from the report.

Fix: add `"externalStateDependencies"` to the preserve tuple in all three modules.

### A2. Soroban detection reads a field that does not exist · **High**

`environment_audit.py:1256`

```python
framework = (fingerprint.get("framework") or "").lower()
is_soroban = framework == "soroban"
```

`framework` is a field of the `Environment` model (`environment.json`), not `Fingerprint` —
confirmed by introspection: `Fingerprint` has no `framework` field. So `is_soroban` is always
`False` and the entire Soroban branch is dead; a Soroban engagement silently gets zero
TTL/panic/`require_auth`/WASM-upgrade assumptions and instead runs the EVM path.

This is the same bug the sibling module already fixed. `trust_boundaries.py:429-439` carries an
explicit comment (#962) — *"Framework lives in environment.json … reading it off the fingerprint
always came back empty, so the Soroban branch never ran"* — and reads `environment` first with a
substring match. `environment_audit` receives `environment` as a parameter but never consults it.

Fix: mirror the `trust_boundaries.py` resolution (`environment.get("framework") or
fingerprint.get("framework")`, substring match).

### A3. Scope filter keyed on a nonexistent key — no-op at 3 sites · **Medium**

`environment_audit.py:455`, `:988`, `:1160` — `scope_files = scope.get("files", [])`

`scope.json` has no `files` key; the in-scope list is `inScope`. Every other module in the
codebase reads it correctly (`composability_detectors.py:65/134/215/293`,
`graph_analysis.py:2996`). All three scope filters in `environment_audit` are therefore permanent
no-ops: out-of-scope contracts are scanned and reported as in-scope findings.

### A4. `_POLICY_SIGNAL_RE` cannot match its own stem alternatives · **High**

`expected_policies.py:86`

The alternation closes with `)\b`, but three alternatives are deliberately truncated stems
(`distribut`, `allocat`, `entitl`). A trailing `\b` after a word character requires the *next*
character to be a non-word character — which never happens in real English. Verified by direct
execution:

```
'Rewards are distributed to stakers.'              -> NO-MATCH
'Fees are allocated to the treasury.'              -> NO-MATCH
'Yield is distributed proportionally to LP shares.'-> NO-MATCH
'Holder is entitled to a share.'                   -> NO-MATCH
'distribut'  (bare stem)                           -> distribut
```

This producer exists to reconstruct reward-basis / loss-allocation / fee-routing policies for the
Phase-4 spec-conformance lane. Those are exactly the statements it drops. `proportional` likewise
cannot match `proportionally`.

Fix: move the stems out of the `\b`-anchored group, or write them as `distribut\w*` etc.

### A5. Three state-machine extraction defects · **High**

**`state_machine_analysis.py:564`** — machines are deduped on `(contract, enum_name)`. A contract
declaring two state variables of the same enum (`Status public buyerState; Status public
sellerState;`) drops the second variable's machine entirely, along with all its risks. The
comment above only justifies adding `contract` (#985, shared enum across two contracts); it never
accounted for two variables of one enum inside one contract. `raw_trans` at 578-582 is already
scoped by `varName`, so the machine would be correct if it were built.

**`state_machine_analysis.py:545`** — `func_guards` is keyed on the bare function name, globally
across every contract and file:

```python
func_guards.setdefault(g["function"], []).append(g)
```

A `require(phaseA == Phase.Live)` in one contract is attached to a same-named `finish()` in an
unrelated contract, producing a `fromState` that isn't a member of that machine's enum and
suppressing its `unguarded-transition` finding. The sibling analyses in the same file already
fixed this — `_analyze_temporal_ordering` (797-800) and `_analyze_cross_contract_coupling`
(827-830) both key on `(contract, function)` with comments warning about exactly this
cross-attribution. `_extract_guards` doesn't even record a contract on the guard dict.

**`state_machine_analysis.py:350`** — `header_end = min(fm.end() + 200, end)`, where `end` is the
*next function* match. `_RE_FUNCTION` does not match `modifier`, so a modifier declared between
two functions falls inside the preceding function's `funcHeader` window. `_RE_ACCESS_MODIFIER`
then matches the modifier's own definition and marks a permissionless function as
access-controlled, suppressing the high-severity no-access-control finding. The same window feeds
a bare-substring `mod_name in func_header` test at 604-609.

### A6. CLI `config-interaction` always analyses zero surfaces · **High**

`cli.py:2585` and `cli.py:2593`

Both branches of `_cmd_config_interaction` hardcode `surfaces=[]`. The `--input` branch never
reads `jf.get("surfaces")` despite `--input` being documented as "a JSON file supplying all
inputs"; the flag branch declares `surfaces: list[ConfigSurface] = []` and never appends to it —
the `ConfigSurface` import exists solely to annotate that permanently-empty list.

The MCP twin (`mcp_server.py:1747-1757`) calls `scan_cross_chain_code` +
`build_config_input_from_scan` and passes real surfaces. Every scenario generator in
`config_interaction_analysis.py` is surface-driven, so the CLI writes an empty artifact with
`riskSummary: "low — no dangerous config interactions detected"` for a repo the MCP tool flags as
critical. Exit status 0, no `validationErrors` entry.

`cli.py:2561` — `_cmd_message_lifecycle` and `_cmd_oapp_integration_misuse` have the same
CLI-vs-MCP divergence (flags/`--input` only, no auto-scan).

### A7. Privilege-matrix keywords match the file path baked into the power string · **High**

`threat_outputs.py:73`

`_build_privilege_matrix` lowercases and strips spaces from the *whole* power string, then runs
the dangerous-keyword regexes over it. But Phase 1 formats every power as
`"<function> (<relative/path.sol>)"` (`control_plane_scan.py:516/529/557/584/1004/…`), so
directory and file names decide `canSteal`/`canFreeze`/`canBrick`:

- `"initialize (contracts/upgradeable/Vault.sol)"` → `canBrick=True` from the *directory* name
- `"setConfig (src/mint/Params.sol)"` → `canSteal=True` from the *directory* name
- `"transferOwnership (src/TokenTransfer.sol)"` → `canSteal=True`, because after the `(?!ownership)`
  lookahead blocks the match at index 0 the regex re-matches `transfer` inside the path — defeating
  the exclusion the comment at lines 49-56 says it added to prevent this exact bogus escalation path

The correct handling already exists elsewhere: `forge_coverage.py:340` strips the parenthesised
path with `re.search(r"\(([^()]*\.(?:sol|rs))\)", power)` before matching. The p2 unit tests only
pass bare names (`"transferOwnership"`, `"setFee"`), so the real format is never exercised.

### A8. VM-diff harness generator reads keys the producer never emits · **Medium**

`scenario_harness_generator.py:290`

```python
desc = str(diff.get("description", diff.get("mismatch", f"diff-{idx}")))
severity = diff.get("severity", "medium")
```

The only producer, `vm_semantic_diff.py`, emits `SemanticMismatch`, whose fields are
`['id','category','sourceEnv','destEnv','difference','impact','invariants','testIdeas','confidence','riskScore']`
— no `description`, no `mismatch`, no `severity`. Every VM harness is therefore pure placeholder
text (`"Harness: VM mismatch — diff-0"`, `severity=medium`) with the real difference, impact,
risk score and test ideas discarded. The sibling generators do read real fields.

`render.py:1187` reportedly has the mirror-image problem in the Suggested Harnesses table.

### A9. `cross_chain_code_scan` detector defects · **High/Medium**
*(confirmed by both adversarial verifiers, each reporting end-to-end reproduction)*

- `:606` — receive detectors flag bodyless interface declarations as unguarded handlers
- `:271` — `_RECEIVE_AUTH_RE` hardcodes five auth shapes and misses `if (...) revert` guards, the
  modern idiom → false "missing auth" on correctly guarded receivers
- `:193` — `set\w+` matches `settle`/`setup`, producing critical-severity false positives
- `:117`, `:125`, `:225-228` — four patterns close their alternation with `)\b` while several
  alternatives end in `(`; after consuming the `(` the `\b` cannot hold, so call-site matches die
  (the same class of regex bug as A4)
- `:225` — `_INSPECTOR_SOL` matches the receive handler `onMessageReceived`
- `:804` — unguarded-receive reports the wrong function name (`setdefault` at 778 keeps the
  contract's *first* hit, not the offending one)

### A10. `threat_tooling.py:337` — vendor filter tests the absolute path · **Medium**
*(confirmed by both verifiers)*

`if "node_modules" not in f.parts and "lib" not in f.parts` runs against the resolved absolute
path, so any repo checked out under a directory named `lib` (or `node_modules`) has its entire
source tree filtered out — and conversely the filter is not anchored to the repo root.

### A11. `assumption_liveness` importer misses this phase's own artifact key · **High**

`assumption_liveness_analysis.py:254`

```python
_KEYS = ("assumptions", "assumption", "environmentNotes", "configDependencies",
         "externalDependencies", "timingAssumptions", "feeAssumptions")
```

`threat-model.json` — the Phase-2 artifact that actually holds the environment assumptions — keys
them under `environmentAssumptions`, which is not in the tuple. Pointing the tool at it yields an
empty ledger, and because `_validate_input` (line 743) suppresses the "No assumptions provided"
error whenever `priorPhaseArtifacts` is non-empty, the run reports
`riskSummary: "low — no weird-condition scenarios detected"` with `validationErrors == []`. A
clean bill of health for a protocol whose assumptions were never analysed.

Two of the seven keys (`environmentNotes`, `externalDependencies`) match no artifact model in the
repo at all.

### A12. CLI↔MCP name parity broken for 6 p2 tools · **Medium**

`AGENTS.md` states "MCP tools match CLI command names". They do not, for:

| MCP tool | CLI subcommand |
|---|---|
| `vm_semantic_diff` | `vm-diff` (alias `vmd`) |
| `message_lifecycle_analysis` | `message-lifecycle` |
| `config_interaction_analysis` | `config-interaction` |
| `oapp_integration_misuse_analysis` | `oapp-integration-misuse` |
| `assumption_liveness_analysis` | `assumption-liveness` |
| `scenario_harness_generator` | `scenario-harness` |

### A13. `world_model.py:113` — `or True` makes the detection unreachable · **Low**

```python
failable = (
    "hasRetryMechanism" in features
    or any(... p.get("pattern") == "retry" ...)
    or True  # cross-chain messages are failable unless proven atomic
)
```

`failable` is unconditionally `True`; the two real detectors above it are dead. Either the flag
should be a constant (and the detectors deleted) or the `or True` should go.

### A14. `register_comparator` silently no-ops outside `_CATEGORIES` · **Low**

`vm_semantic_diff.py:164` stores into `_COMPARATORS[category]`, but the only consumer (line 433)
iterates `for category in _CATEGORIES` and looks up `_COMPARATORS.get(category, _default_comparator)`.
A comparator registered for any category not in the built-in list is accepted and never called.
Public extension point that silently does nothing.

### A15. Documentation drift · **Medium/Low**

- `docs/phases/p2-threat-modeling.md:93` — "The p2 surface is **17 tools**". The live `p2` gate
  has **21** (verified by regexing `Phase 2` out of every registered MCP tool docstring).
- `docs/phases/p2-threat-modeling.md:63` — claims each invariant carries a status of `stated` /
  `inferred` / `broken` / `untested`. No such field exists: `invariants.json` is four bare arrays
  (`accounting`, `authorization`, `lifecycle`, `economic`) and `spec_reconstruction.py` never
  writes a status. **The doc says "the untested set is the hand-off to Phase 5" — that hand-off
  has no data behind it.**
- `docs/phases/p2-threat-modeling.md:206` — claims `threat_tooling` no-ops with a `skippedReason`
  when threagile/pytm are absent; neither the producer nor its wrapper ever writes one.
- `expected_policies`, `message_catalog` and `cross_instance_invariants` are registered p2 MCP
  tools with CLI subcommands and `_Artefact` models but appear in none of the reference docs.

### A16. Test-coverage gaps · **High/Medium**

- **`tests/test_attack_tree_asp.py`** — 4 of 5 tests are `@pytest.mark.skipif(not ata.HAS_CLINGO)`.
  `clingo` lives in the optional `solvers` extra (`pyproject.toml:57`); CI installs `.[dev]` and
  `.[dev,sim]` only (`.github/workflows/ci.yml:26/58/94`). The cut-set enumeration — minimality,
  mitigated-leaf exclusion, plausibility ranking — is **never exercised in CI**. Only the
  graceful-degradation path runs.
- **`tests/test_scenario_harness_generator.py:240`** — the tests feed `_gen_from_vm_diff` and
  `_gen_from_message_lifecycle` hand-built dicts using the keys the code *expects* rather than the
  keys the real producers emit. That is precisely why A8 was never caught: the tests encode the
  bug's assumption.
- **`tests/test_threat_outputs.py:233`** — 3 of the 5 privilege-escalation patterns
  (instant-steal, freeze-then-drain, drain-then-brick) have no test. Combined with A7 (tests pass
  bare power names, production passes `"func (path.sol)"`), the whole privilege matrix is
  effectively untested against real input.
- **`tests/test_review_planning.py:455`** — `test_complexity_integration` and `test_skip_tools`
  assert only `isinstance(result, ThreatModel)`, which holds unconditionally. Vacuous.
- **`tests/test_threat_outputs.py:547`** — one of the two `score_privilege_matrix_risk` tests
  asserts on the function's *docstring text*; the other uses a single-entry fixture, so sort order
  is untested.
- **`tests/test_world_model.py:46`** — the module's own docstring calls the per-edge
  delivery-semantics flags "load-bearing"; `failable` is never asserted (see A13).

---

## Tier B — Reported, not independently verified

The verification pass was cut short. These came from the module reviewers with cited line numbers
and concrete scenarios, but neither adversarial verifier ran and I did not re-check them by hand.
Treat as leads, not confirmed defects.

**Correctness / logic**
- `spec_reconstruction.py:1000` — `TypeError` when `entryFunctions`/`exitFunctions` is a bare
  string (the shape p4 explicitly defends against, #1921)
- `spec_reconstruction.py:793` — `_looks_checkable` drifted from its p5 twin (tightened in #1801);
  emits uncompilable asserts
- `spec_reconstruction.py:39` — absent `scribble` binary returns `[]`, indistinguishable from
  "no annotations", and the caller fabricates drift findings from it
- `assumption_liveness_analysis.py:895` — importer mutates the caller's input object and escapes
  the duplicate check
- `assumption_liveness_analysis.py:61/77` — `blocks` / `\block(ed|s)?\b` re-introduce the #982
  block-production mislabel
- `config_interaction_analysis.py:170/740` — `resolve_config` resolves by list position, not the
  documented precedence; traces are stamped `eras[0]` but carry `eras[-1]` values
- `state_machine_analysis.py:425` — guard ranges span modifier bodies (same root cause as A5's
  third defect)
- `world_model.py:128` — send→handler pairing is a repo-wide cross product gated on a single
  `if receives:`
- `adversary_hypotheses.py:196` — coalition filter drops same-named parties, yielding lone-actor
  cartels
- `boundary_analysis.py:447` — a boundary that *records a mitigation* is scored as the risk it
  mitigates
- `boundary_analysis.py:530` — `bugClass="price-manipulation [SWC-120]"` puts display metadata in
  the identifier field, defeating p3's `select_rule_categories`
- `trust_boundaries.py:397` — name-only dedup discards the higher-risk duplicate
- `scenario_harness_generator.py:256` — reads `severity`; `EdgeCaseScenario` serialises
  `severityHypothesis`
- `environment_audit.py:1133/198/786/379/947` — enforcement probes match bare declarations;
  `#[cfg(test)]` code counted as enforcement; transient-storage entry inverts EIP-1153 revert
  semantics; double-reported Soroban dependency; `risk="critical"` unknown to
  `boundary_analysis._RISK_ORDER`

**LayerZero protocol semantics** (`oapp_integration_misuse_analysis.py:64/174/226/531) — four
rules that reviewers argue encode the wrong LayerZero v2 semantics (`lzReceiveAlert` as a
MessageLib-called inspector hook; inspector-reject modelled as inbound censorship when it is a
send-path `view`; a partial-mutation scenario asserting an EVM-impossible outcome and always
firing `critical`; a value-conservation assumption written `>=` where the invariant is `==`).
**These need a LayerZero-literate reviewer** — I could not verify them against the spec here.

**Dead code / dead parameters** — `state_machine_analysis.py:710/328/538`,
`message_lifecycle_analysis.py:453`, `spec_reconstruction.py:151`,
`adversary_hypotheses.py:371`, `review_planning.py:76`, `cli.py:2186` (`--markdown` read but never
registered), `oapp_integration_misuse_analysis.py:767`, `assumption_liveness_analysis.py:309`,
`threat_outputs.py:535`

**Other** — `statemachine_datalog.py:32` (`StateReachability` not `frozen=True, slots=True`,
against the AGENTS.md value-object rule), `scenario_harness_generator.py:39` (non-object JSON
crashes instead of degrading), `vm_semantic_diff.py:118/216` (Soroban upgrade model names a
nonexistent mechanism; symmetric diff carries an asymmetric impact hint),
`message_lifecycle_analysis.py:250/799`, `boundary_analysis.py:127`, `review_planning.py:348`

---

## Tier C — Refuted

- **`threat_tooling.py:1688`** — "riskClusters merge is not deduped, duplicates on every re-run".
  Both verifiers refuted: the upstream producer in the same phase resets `riskClusters` before the
  append, so duplicates don't accumulate in any real run.
- **`review_planning.py:344`** — "complexity top-25% threshold is off by one, boosts everything".
  The claim is overstated. `threshold = scores[len(scores)//4]` with `score >= threshold` boosts
  `n//4 + 1` entries — 25% for n=12, 37% for n=8, one entry for n≤3. A mild off-by-one, not
  "boosts everything".
- **Phase gating** — I checked every registered p2 MCP tool's docstring for the `Phase\s+(\d+)`
  marker that `mcp_phases.group_for` regexes out. All 21 correctly carry "Phase 2".
  `derive_invariants` is tagged "Phase 5", which is correct — it is a p5 tool. **No gating defect.**

---

## Verdict

Phase 2's producers are individually thorough, but the phase has a **systemic
propagation problem**: the same class of bug is fixed in one module and left in its siblings,
repeatedly, with the fixed module carrying an explanatory comment the unfixed one lacks.

Three independent instances, each verified:

1. `externalStateDependencies` — fixed in 3 producers (one with a regression test), left broken in 3 (A1)
2. Soroban framework lookup — fixed in `trust_boundaries.py` with comment #962, left broken in `environment_audit.py` (A2)
3. Contract-scoped keying — fixed in two `state_machine_analysis.py` functions with explicit warning comments, left broken in a third in the same file (A5)

The second theme is **producer/consumer key drift** that the tests bless rather than catch: A8
(`description` vs `difference`), A11 (`environmentAssumptions`), A3 (`files` vs `inScope`), and
A7 (bare power name vs `"func (path.sol)"`) are all cases where the consumer reads a key the
producer never writes, and the unit test supplies the key the consumer expects. Those tests are
worse than absent — they encode the defect.

Highest-leverage fixes, in order: **A1** (data loss in the main pipeline path), **A6** (CLI
reports "low risk" where MCP reports "critical" on the same repo), **A4** and **A7** (silently
empty / systematically wrong output from producers whose whole job is that output), **A2/A3**
(Soroban and scope handling are inert), **A16** (test fixtures using producer-real shapes would
have caught most of the above).

Recommended structural follow-up: replace the hand-maintained preserve tuples with a single shared
constant, and add a cross-phase test that asserts every consumer's `.get(key)` names a field the
producing `_Artefact` model actually declares. Both defect families above would have been caught
mechanically.
