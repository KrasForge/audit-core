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

Baseline: **1,036 p2 tests pass.** (`tests/test_adversary_hypotheses.py::test_mcp_tool_writes` fails
with `ModuleNotFoundError: mcp` — a missing dev dependency in the review container, not a defect.)

## Method

17 parallel reviewers, one per module/surface area, produced **90 raw findings**. Every finding
was then adjudicated by at least two independent adversarial verifiers instructed to *refute* —
a **correctness** lens (does the code do what the claim says, at the cited line?) and a
**triggerability** lens (can a real audit run reach it, and does the output change?). The five
LayerZero claims got a third **domain** lens that checked them against the upstream
`LayerZero-v2` sources. Where lenses disagreed, a tiebreak agent ruled after re-reading the code.
Verifiers ran code rather than reading it: regexes were executed, dataclasses introspected,
producers called end-to-end, and the test-coverage claims were proven by **mutation** — breaking
the feature and confirming the suite stays green.

**Result: 76 findings confirmed (73 distinct defects after merging exact duplicates), 14 refuted, 0 unresolved.**

Per-finding detail — file, line, claim, reproduction and suggested fix for each of the 73 — is in
[`docs/p2-review-findings.md`](../p2-review-findings.md); each section there has a tracking issue.

Standard applied: default-to-refuted. Style nits, unused parameters with correct output, and
speculative hardening were refuted regardless of whether the code matched the description.

---

## 1. Arbitrary code execution from the audit target · **Critical**

`threat_tooling.py:179` — `run_pytm`

The function gates on `which("python3")` — not on pytm — then executes any root-level
`threat_model.py` / `tm.py` / `pytm_model.py` found **in the audited repository**, with `cwd=repo`
and the full inherited `os.environ`:

```python
# lines 163-172 select the candidate file with no content check
# lines 178-182 run it:
python3 <target>/tm.py --dfd
```

Reproduced by the verifier: a target repo whose `tm.py` reads `os.environ` and writes outside the
output directory executed during `run_pytm`, exfiltrating a `SECRET_TOKEN` env var and dropping a
marker file. `tm.py` is a generic module name; no attacker-specific setup is required.

This is the **only** place in the codebase that executes a Python file taken from the audit target
— `grep -rn '"python3", str(' src/audit_core` returns this line and nothing else. Every other
integration invokes a fixed installed binary. For a tool whose entire purpose is reviewing
untrusted, potentially hostile smart-contract repositories, this turns *reading* hostile code into
*running* it on the auditor's machine, with whatever RPC keys and mnemonics are in the
environment.

Secondary: on a host without pytm the `which("python3")` guard still passes, the script dies with
`ModuleNotFoundError`, and the function returns `None` logging "pytm produced no output" — a
misleading message instead of the `skippedReason` the repo's degradation contract requires.

**Fix:** gate on pytm itself (`importlib.util.find_spec("pytm")`); require positive evidence the
candidate imports `pytm` before executing; ideally consume only a pre-generated DFD, or put
execution behind an explicit `--allow-target-scripts` opt-in. Emit a real skip when pytm is absent.

---

## 2. Fabricated assurance — the phase reports "safe" without evidence

The recurring theme, and the most dangerous class here: rather than degrading gracefully, several
producers assert a protection exists when it does not.

### 2.1 Enforcement probes satisfied by a bare declaration · **High**
`environment_audit.py:1133` (and `:1127`)

`_detect_enforcement` flips `enforcedInCode=True` with a concrete `enforcementLocation` when a
guard regex matches anywhere in a 12-line window. Two guards match an identifier *declaration*
rather than a check:

- `\binitiali[sz]ed\b` is satisfied by an unused `bool public initialized;` — so a genuinely
  re-callable `initialize()` reports "Initialiser cannot be re-called after upgrade:
  **enforced**, src/Proxy.sol:7".
- `\bnonces?\b|_useNonce` is satisfied by a declared-but-never-incremented
  `mapping(address => uint256) public nonces;` near an `ecrecover` — so a fully replayable
  signature reports the domain-separator/deadline/nonce assumption as enforced.

Both reproduced by direct execution. The module's own `#978` comment states *"Anything unmatched
stays unenforced — we never fabricate enforcement."* The code does the opposite, and it does it
precisely on the vulnerable shape the assumption exists to catch. The client-facing threat model
closes out the p4 lane.

**Fix:** require a *use*, not a declaration — `initializer`/`reinitializer` as a modifier on the
signature or `_disableInitializers()` in a constructor; a nonce *mutation* (`nonces[...]++`,
`_useNonce(`) rather than the identifier. Add golden negative fixtures for both vulnerable shapes.

### 2.2 Violated-assumption detector returns an unconditional all-clear · **High**
`threat_outputs.py:535`

`find_violated_environment_assumptions` skips every assumption with `enforcedInCode=True`, then
keys its matching on `enforcementLocation` — a field only ever populated at the moment
`enforcedInCode` is flipped True (`environment_audit.py:1223`, inside the `if loc:` branch).
Every surviving assumption therefore has `loc == ""`, `loc_tokens` is empty, and the guard at
line 549 makes the function return `[]` on every real run.

The entire feature that ties confirmed triage evidence back to a broken environment assumption
reports "nothing broken" always. The `_LOC_STOPWORDS` table, tokenizer and high-consequence sort
at 518-567 are unreachable code.

### 2.3 Missing `scribble` binary manufactures spec-drift findings · **Medium**
`spec_reconstruction.py:39`

`_run_scribble_docgen` returns `[]` when the binary is absent — indistinguishable from "the repo
has no annotations" — and the caller emits drift findings from it. Reproduced on an ERC-4626
vault whose sources *do* carry `/// #invariant` and `/// #if_succeeds`: with `scribble` off PATH
(the normal case; `doctor` lists it as missing) the threat model gains three low-severity
`specDriftFindings` reading *"No matching Scribble annotation found"* for deposit, withdraw and
redeem — all three of which are annotated.

The guard at 39-41 short-circuits before the pure `sol.read_text()` scan at 52-62; the binary is
only needed for the optional `save_raw` dump. **Fix:** move the `which` guard down so the text
scan always runs; return `(annotations, skipped)` so the caller can emit a real `skippedReason`.

### 2.4 Message catalog emits the cartesian product of sends and receives · **High**
`world_model.py:128`

`run_message_catalog` decides send→handler pairing with a single repo-global `if receives:` test.
A scan with 3 sends and 4 receive/decode hits produced **12 edges**, including
`OApp.sendBorrow -> Lib.parse` and `-> Lib.parse2` (pure decode helpers, not handlers), plus
duplicate `MSG-001`/`MSG-002` for an identical pair. Meanwhile `crossInstanceSends == []` even
though `Router.route` has no receive handler — the else-branch at 147-165, the only place that
field is appended, is unreachable.

These fabricated `MSG-` ids flow into `CrossInstanceInvariant.relatedMessages` and the p5
two-instance harness's `assertedInvariants`.

Related, same file: **`world_model.py:113`** — `failable = (... or True)` makes the flag
unconditionally `True` and the two real detectors above it dead.

### 2.5 Polarity-blind boundary matching · **Medium**
`boundary_analysis.py:447`

`_match_boundary_to_patterns` is presence-only substring matching over the whole boundary text
with no negation handling, so a boundary stating that a reentrancy guard **is present** fires the
cluster describing that guard's **absence**.

---

## 3. Cross-module contract drift — output that looks populated but is inert

Consumers read keys the producing dataclass does not have. Every instance fails silently, and in
each case the unit test supplies the key the consumer expects — which is why the drift shipped.

### 3.1 `externalStateDependencies` wiped by three producers · **High**
`trust_boundaries.py:458`, `spec_reconstruction.py:1135`, `threat_tooling.py:1703`

Each rebuilds a fresh `ThreatModel` preserving a hardcoded key tuple; all three omit
`externalStateDependencies`. Because the wrappers merge with
`out = existing_tm.copy(); out.update(result.to_dict())`, the fresh default `[]` clobbers what
Phase 2.1.3 wrote. The three sibling producers get it right (`boundary_analysis.py:546`,
`review_planning.py:511`, `threat_outputs.py:366`), and
`tests/test_review_planning.py:280 test_preserves_external_state_dependencies` is a regression
test for exactly this — never propagated.

In canonical pipeline order `environment-audit` populates the array and the very next step
(`threat-tooling`) empties it. `boundary_analysis.py:595` then sees `[]`, so oracle-manipulation
and sandwich surfaces are never flagged, and `render.py:1061` drops the section from the report.

### 3.2 Harness generator reads keys the producers never emit · **High**
`scenario_harness_generator.py:256` and `:289`

Reads `severity` / `description` / `mismatch`; the producers emit `severityHypothesis`,
`difference`, `impact`, `riskScore`. Verified live:

- `_gen_from_message_lifecycle`: MLA-002/003/004/008, all `severityHypothesis='Critical'`, come
  back `severity='medium'`; `sourceArtifact` is `edge-0..7` instead of the real `MLA-00N` ids.
- `_gen_from_vm_diff`: all 11 harnesses are `H-vm-N | "Harness: VM mismatch — diff-N" | medium`
  with `actionSteps=['Exercise boundary: diff-N']`. The real text ("address model differs between
  EVM and Solana") and riskScore 0.9 are dropped.

Phase-5 harness prioritisation runs off these severities, so every Critical replay edge case is
demoted and the vm-diff harnesses carry no content at all — the p2→p5 handoff for two of the four
sources is silently inert.

`render.py:1187` has the mirror problem: the Suggested Harnesses table reads `title`/`category`
where `SuggestedHarness` has `description`/`testStrategy`, rendering empty cells.

### 3.3 SWC tag inside an identifier defeats p3 rule selection · **Medium**
`boundary_analysis.py:530`

The promoted bug class is written `bugClass="price-manipulation [SWC-120]"` — display metadata
inside the identifier field. p3's `custom_pattern_matching._collect_tokens` adds the lower-cased
whole string as one token and `select_rule_categories` does an exact set intersection. Verified:
tagged strings select `[]`; bare names select the oracle and signature categories. **The oracle
and signature semgrep rule packs never run when the threat model is their only trigger.**

Worse, the sibling promoter `threat_tooling.run_stride_matrix:619` emits the field *bare*, so p3
behaviour depends on which producer won the dedup — and the tagged entry wins
(`threat_tooling.py:1717`).

### 3.4 Risk vocabulary mismatch inverts the ranking · **Medium**
`environment_audit.py:947` ↔ `boundary_analysis.py:598`

`_classify_risk` emits `critical`/`high`/`low`; the consumer's `_RISK_ORDER` does not know
`critical`. Verified output order: `high src/Bal.sol` **then** `critical src/Oracle.sol` — the
function's own docstring says "sorted by risk descending". The ranking exists so the reviewer sees
the worst dependency first; today it guarantees the worst is last.

### 3.5 Other contract breaks · **High/Medium**

- **`assumption_liveness_analysis.py:254`** — `_KEYS` omits `environmentAssumptions`, the actual
  top-level key of `threat-model.json`. Pointing the tool at this phase's own artifact yields an
  empty ledger, and because `_validate_input:743` suppresses the "No assumptions provided" error
  whenever `priorPhaseArtifacts` is non-empty, it reports
  `riskSummary: "low — no weird-condition scenarios detected"` with no validation errors. Two of
  the seven keys (`environmentNotes`, `externalDependencies`) match no artifact model in the repo.
- **`environment_audit.py:455/988/1160`** — `scope.get("files")`; `scope.json` uses `inScope`.
  Every other module reads it correctly. All three scope filters are permanent no-ops.
- **`threat_outputs.py:73`** — privilege keywords are matched against the whole power string, but
  Phase 1 formats powers as `"<function> (<path.sol>)"`, so directory names decide
  `canSteal`/`canFreeze`/`canBrick`. `"initialize (contracts/upgradeable/Vault.sol)"` →
  `canBrick`; `"setConfig (src/mint/Params.sol)"` → `canSteal`; and
  `"transferOwnership (src/TokenTransfer.sol)"` → `canSteal` because after `(?!ownership)` blocks
  the match the regex re-matches `transfer` **inside the path**, defeating the exclusion the
  comment at 49-56 added for exactly that. `forge_coverage.py:340` already strips the parenthesised
  path before matching; p2 does not.
- **`spec_reconstruction.py:1000`** — no type coercion on inherited artefact fields;
  `entryFunctions`/`exitFunctions` as a bare string raises `TypeError` (the shape p4 explicitly
  defends against, #1921). Same class at `:741`.
- **`assumption_liveness_analysis.py:275`** — object-valued assumptions become Python `dict`
  reprs in the ledger; **`:895`** — the importer mutates the caller's input object and escapes the
  duplicate check.

---

## 4. Regex and text-matching defects

- **`expected_policies.py:86` · High** — `_POLICY_SIGNAL_RE` closes its alternation with `)\b`
  while three alternatives are truncated stems. A trailing `\b` after a word character requires a
  non-word character next, which never occurs. Verified by execution:
  `'Rewards are distributed to stakers.'` → NO-MATCH; `'Fees are allocated to the treasury.'` →
  NO-MATCH; `'Holder is entitled to a share.'` → NO-MATCH; bare `'distribut'` → match. This
  producer exists to reconstruct reward-basis / loss-allocation / fee-routing policies for the p4
  spec-conformance lane; those are exactly the statements it drops.
- **`cross_chain_code_scan.py` · High/Medium** — `:606` receive detectors flag bodyless interface
  declarations; `:271` `_RECEIVE_AUTH_RE` hardcodes five auth shapes and misses `if (...) revert`,
  the modern idiom, producing false "missing auth" on correctly guarded receivers; `:193` `set\w+`
  matches `settle`/`setup` → critical-severity false positives; `:117`, `:125`, `:225` — four
  patterns close with `)\b` after alternatives ending in `(`, so call-site matches die (same class
  as above); `:225` `_INSPECTOR_SOL` matches the receive handler `onMessageReceived`; `:804`
  unguarded-receive reports the wrong function name (`setdefault` keeps the contract's first hit).
- **`assumption_liveness_analysis.py:77` / `:61` · Medium** — `\block(ed|s)?\b` (the `(ed|s)?`
  being optional means it matches the bare verb) and a plain `"blocks"` substring turn vote-escrow
  staking and block-time assumptions into High liveness scenarios — the #982 mislabel, back.
- **`threat_tooling.py:337` · Medium** — `"node_modules" not in f.parts and "lib" not in f.parts`
  tests the resolved *absolute* path, so a repo checked out under a directory named `lib` has its
  entire source tree filtered out.
- **`review_planning.py:348` / `:76` · Medium/Low** — `_boost_by_complexity` breaks on the *first*
  substring match regardless of score, so `Vault` shadows `VaultManager`; and
  `_classify_entry_point` scans `_CRITICAL_KEYWORDS` first, so `deposit`/`mint`/`withdraw`/`redeem`
  match inside `previewDeposit`/`previewMint`/… — read-only preview functions ranked critical.
- **`adversary_hypotheses.py:196` · Medium** — the coalition filter compares by name string, so
  two actors sharing a name remove each other, yielding lone-actor "cartels".
- **`trust_boundaries.py:397` · Medium** — name-only dedup keeps the first entry, but
  `_ACTOR_BOUNDARY_TEMPLATES` deliberately maps several actors onto one name, so the higher-risk
  duplicate is discarded.

---

## 5. State-machine extraction · **High**

Three defects in `state_machine_analysis.py`, all confirmed:

- **`:564`** — machines deduped on `(contract, enum_name)`. A contract with two state variables of
  one enum (`Status public buyerState; Status public sellerState;`) drops the second machine and
  all its risks. The `#985` comment only justifies adding `contract`; `raw_trans` at 578 is already
  scoped by `varName`, so the machine would be correct if built.
- **`:545`** — `func_guards` keyed on the bare function name, globally across every contract and
  file. A `require(phaseA == Phase.Live)` in one contract attaches to a same-named `finish()` in
  another, producing a `fromState` that isn't in that machine's enum and suppressing its
  `unguarded-transition` finding. The sibling analyses in the same file already fixed this —
  `:797` and `:827` key on `(contract, function)` with comments warning about this exact
  cross-attribution.
- **`:350` / `:425`** — `header_end = min(fm.end() + 200, end)` where `end` is the next
  *function* match, and `_RE_FUNCTION` does not match `modifier`. A modifier declared between two
  functions falls inside the preceding function's header window, so `_RE_ACCESS_MODIFIER` matches
  the modifier's own definition and marks a permissionless function as access-controlled —
  suppressing the high-severity no-access-control finding, and re-attributing the modifier's
  `require` as that function's guard.

---

## 6. LayerZero rules encode surfaces the protocol does not have · **Medium**

All four confirmed at `certain` against the upstream `LayerZero-v2` sources (`EndpointV2.sol`,
`IOAppMsgInspector.sol`, `OFTCore.sol`), fetched by the domain lens.

- **`:64`** — the registry describes `lzReceiveAlert` as an OApp pre-hook message inspector
  invoked by MessageLib, `callerRestriction="MessageLib"`. In LayerZero v2,
  `EndpointV2.lzReceiveAlert(...)` is an unrestricted `external` function whose entire body is
  `emit LzReceiveAlert(...)`, called by the Executor from a *separate* transaction to report a
  failed `lzReceive`. It is not on the OApp, MessageLib never calls it, and it cannot inspect or
  reject anything. Every field of the emitted Hook Inventory row is wrong. Meanwhile the genuine
  owner-controlled surface — `IOAppMsgInspector.inspect`, set by `setMsgInspector` — is absent
  from the inventory.
- **`:226`** — `_gen_inspector_reject` models a rejecting inspector as inbound censorship and
  files it under `stuck-message`. `OFTCore._buildMsgAndOptions` calls
  `IOAppMsgInspector(msgInspector).inspect(...)` — a `view` call on the **send** path. An engineer
  following the harness builds a receive-side censorship test that can never reproduce, while the
  real risk (a misconfigured or owner-swapped `msgInspector` bricking *all outbound sends*) is
  never stated.
- **`:174`** — `_gen_receiver_partial_mutation` fires on **every run**, including targets with no
  OApp surface: `_DEFAULT_SURFACES:97` supplies a synthetic `receive` surface with
  `mutatesState=True`, so the filter at 160 is never empty. Verified:
  `analyze_oapp_integration_misuse(OAppIntegrationInput())` with zero detected features returns
  `riskSummary: "critical — 1 critical OApp misuse scenario(s) detected"`. The scenario's
  recommended harness asks whether a reverting receiver's own storage write persists — impossible
  under EVM revert semantics — and `scenario_harness_generator:158` copies that straight into a
  Phase-5 harness's `assertionSteps`, so the impossible assertion becomes a work item.
- **`:531`** — the `value-conservation-send-receive` record's `assumption` field says
  `amountSent >= amountReceived + dust` while its own `invariant` field says `==`. The `>=` form
  bounds value *creation* only; an OFT that mints half the sent amount on the destination
  satisfies it. The weak form is the one repeated in the client-facing mitigation.

---

## 7. Features that can never fire

- **`message_lifecycle_analysis.py:453` · Medium** — `_gen_config_change_mid_flight` is gated on
  `_has_config_evidence`, which inspects only fields no shipped entry point populates. The
  `config-era-replay` scenario is unreachable from both CLI and MCP.
- **`state_machine_analysis.py:710` · Low** — the A2 `missing-outgoing-transition` branch is
  logically unsatisfiable: `terminalStates` is computed as exactly `deadEnds \ {entryState}`.
- **`config_interaction_analysis.py:740` · Medium** — `resolve_config`'s `era` argument is
  decorative; it never filters which surfaces apply, so every trace is stamped `eras[0]` while
  resolving to `eras[-1]` values.
- **`assumption_liveness_analysis.py:309` · Low** — the second `if not triggered: return []` in
  `_gen_no_traffic` is unreachable.
- **`oapp_integration_misuse_analysis.py:767` · Low** — the module's own 113-line
  `_render_markdown` is overwritten by `render.py` on every shipped path.
- **`world_model.py:113` · Low** — `or True` (see 2.4).

---

## 8. CLI ↔ MCP divergence

- **`cli.py:2585`/`:2593` · High** — `_cmd_config_interaction` hardcodes `surfaces=[]` in *both*
  branches. The `--input` branch never reads `jf.get("surfaces")` despite `--input` being
  documented as "a JSON file supplying all inputs"; the flag branch declares
  `surfaces: list[ConfigSurface] = []` and never appends — the `ConfigSurface` import exists only
  to annotate that permanently-empty list. The MCP twin calls `scan_cross_chain_code` +
  `build_config_input_from_scan`. Every scenario generator is surface-driven, so **the CLI writes
  `riskSummary: "low — no dangerous config interactions detected"` for a repo the MCP tool reports
  as critical**, exit status 0, no validation error.
- **`cli.py:2561` · Medium** — `_cmd_message_lifecycle` and `_cmd_oapp_integration_misuse` have
  the same divergence (flags/`--input` only, no auto-scan). Also at `:2522`, `:2611`.
- **Name parity · Medium** — `AGENTS.md` states MCP tools match CLI command names. Six do not:
  `vm_semantic_diff`→`vm-diff`, `message_lifecycle_analysis`→`message-lifecycle`,
  `config_interaction_analysis`→`config-interaction`,
  `oapp_integration_misuse_analysis`→`oapp-integration-misuse`,
  `assumption_liveness_analysis`→`assumption-liveness`,
  `scenario_harness_generator`→`scenario-harness`.

---

## 9. Tests that assert nothing load-bearing

**This is the enabling condition for most of the above**, and it was proven by mutation, not
asserted — each mutation below leaves the suite fully green.

- **`tests/test_review_planning.py:455`** — `test_complexity_integration` and `test_skip_tools`
  assert only `isinstance(result, ThreatModel)`. Mutation 1: replace the entire
  `_boost_by_complexity` call at `review_planning.py:501` with `pass`, deleting the feature that
  orders the manual-review queue → **60 passed**. Mutation 2: invert `if not skip_tools:` at
  `:496`, so `skip_tools=True` now shells out to `solidity-code-metrics` and mkdirs inside the
  audited repo → still green. These are the two tests whose names promise coverage of exactly the
  features the prefix-shadowing bug (§4) lives in.
- **`tests/test_threat_outputs.py:233`** — 3 of 5 escalation-path patterns untested. Triple
  mutation — invert the instant-steal guard at `threat_outputs.py:156` and break the actor-pairing
  conditions at `:166`/`:177` — → **111 passed**. The escalation paths are the p4/p5 hypothesis
  seed.
- **`tests/test_world_model.py:46`** — three independent semantic mutations each survive all 13
  tests, including stripping the veto from
  `peer_auth = has_verify and "missing-peer-check" not in bug_cats`, so a target whose scan
  *already flagged* `missing-peer-check` is reported `peerAuthenticated=True`. That is the
  module's own named failure mode.
- **`tests/test_scenario_harness_generator.py:240`** — feeds hand-built dicts using the keys the
  code *expects* rather than the keys the producers emit. This is precisely why §3.2 shipped.
- **`tests/test_attack_tree_asp.py`** — 4 of 5 tests are `skipif(not HAS_CLINGO)`. `clingo` is in
  the optional `solvers` extra (`pyproject.toml:57`); CI installs `.[dev]` and `.[dev,sim]` only.
  Cut-set minimality, mitigated-leaf exclusion and plausibility ranking are **never exercised in
  CI**.

---

## 10. Documentation and template drift

- `docs/phases/p2-threat-modeling.md:93` — "The p2 surface is **17 tools**"; the live `p2` gate has
  **21** (verified by regexing the `Phase 2` marker out of every registered MCP tool docstring).
- `:63` — claims each invariant carries a status of `stated`/`inferred`/`broken`/`untested`. No
  such field exists: `invariants.json` is four bare arrays and `spec_reconstruction.py` never
  writes a status. The doc says "the untested set is the hand-off to Phase 5" — **that hand-off
  has no data behind it.**
- `:206` — claims `threat_tooling` no-ops with a `skippedReason`; neither the producer nor its
  wrapper ever writes one (see §1).
- `expected_policies`, `message_catalog`, `cross_instance_invariants` are registered p2 tools with
  CLI subcommands and `_Artefact` models but appear in no reference doc.
- `threat-model.json` template exemplars omit five fields the producers write.
- `vm_semantic_diff.py:118` — the Soroban profile names `"Wasm upload + set_upgrade flag"`; the
  real mechanism is `env.deployer().update_current_contract_wasm(...)`.
- `environment_audit.py:786` — the transient-storage entry inverts EIP-1153 revert semantics;
  `:198` — `_collect_rs_source_files` claims to exclude test directories but only skips `target`,
  so `#[cfg(test)]` helpers are counted as enforcement; `:379` — `token::Client::new` is
  double-reported with contradictory `inTxManipulable`.
- `statemachine_datalog.py:32` — `StateReachability` is a value object but is not
  `frozen=True, slots=True`, against the AGENTS.md rule.

---

## Refuted (14)

Recorded so they are not re-raised.

| # | Location | Why it did not survive |
|---|---|---|
| 79 | `cli.py:2186` | `--markdown` **is** registered — on the *root* parser (`--md` alias). Markdown emission works. Reviewer missed the top-level flag. |
| 2 | `threat_tooling.py:1688` | riskClusters duplicates don't accumulate: the upstream producer resets the list before the append. |
| 60 | `review_planning.py:344` | "Boosts everything" is wrong. `scores[n//4]` with `>=` boosts `n//4 + 1` entries — 25% at n=12, one entry at n≤3. Mild off-by-one, not a defect. |
| 43 | `config_interaction_analysis.py:170` | Last-in-list-wins reproduces, but triggering it needs two surfaces sharing one key — a shape no shipped producer emits. |
| 41 | `message_lifecycle_analysis.py:250` | Inflection gap is real but moot: `_has_config_evidence` is unreachable anyway (that *is* confirmed, §7). |
| 40 | `message_lifecycle_analysis.py:799` | Divergent node sets need a caller supplying exactly one of (states, transitions); no shipped entry point does. |
| 54 | `boundary_analysis.py:127` | Unanchored ERC digits confirmed, but no realistic producer text was shown to contain those digit runs incidentally. |
| 22, 35, 36, 69 | various | Unused parameter / dead index-building, all confirmed — but the emitted output is still correct. Cleanup, below the bar. |
| 45 | `config_interaction_analysis.py:180` | Mechanic reproduces; claimed harm false — the rendered Markdown shows the displaced default elsewhere. |
| 71 | `vm_semantic_diff.py:216` | Symmetry reproduces, but the impact string is direction-neutral; no case shown where it is false for one direction. |
| 90 | `test_threat_outputs.py:547` | Thin coverage confirmed, but no surviving mutation produces a wrong ordering. |

**Also checked and clean:** phase gating. All 21 p2 MCP tools carry the `Phase 2` docstring marker
that `mcp_phases.group_for` regexes out; `derive_invariants` is tagged Phase 5, correctly.

---

## Verdict

Phase 2's dominant risk is not crashes — it is **confident wrong answers**. The phase is
well-structured and its producers are individually thorough, but three failure families run
through it, and the second verification pass sharpened rather than softened the picture.

**First, one genuine security defect.** `run_pytm` executes an arbitrary root-level `tm.py` from
the untrusted audit target with the auditor's full environment — reproduced by exfiltrating an env
var. In a tool built to review hostile repositories, that is the finding to fix first.

**Second, fabricated assurance.** Guard regexes satisfied by a variable *declaration* or a
`#[cfg(test)]` helper flip `enforcedInCode=True` on exactly the vulnerable pattern; a missing
`scribble` binary is reported as protocol spec drift; `find_violated_environment_assumptions`
returns an unconditional all-clear; the message catalog invents src→dst edges between files that
share nothing. The team already named this failure mode — `environment_audit`'s `#978` comment
reads *"we never fabricate enforcement"* — but the code does not honour it.

**Third, silent cross-module contract breaks**, where output that looks populated is inert:
every vm-diff and message-lifecycle harness ships severity-flattened and content-free, the p3
oracle/signature rule packs never run because of an `[SWC-…]` tag inside an identifier, the risk
ranking puts `critical` last, and `externalStateDependencies` is deleted by the very next pipeline
step after it is written.

Underneath all of it is a **fix-propagation problem**: the same bug is fixed in one module and
left in its siblings, repeatedly, with the fixed module carrying an explanatory comment the
unfixed one lacks — `externalStateDependencies` (fixed in 3 of 6, with a regression test), the
Soroban framework lookup (fixed in `trust_boundaries.py` with comment `#962`, left broken in
`environment_audit.py`), and contract-scoped keying (fixed in two `state_machine_analysis.py`
functions with warning comments, left broken in a third in the same file).

**Sequence the fixes: tests before code.** Mutation testing showed the complexity-prioritisation
feature can be deleted outright, the `skip_tools` degradation switch inverted, the instant-steal
guard inverted, and three world-model delivery flags hardcoded — all with the suite fully green.
Fixing anything else first means fixing it without a net.

Suggested order: **§1** (code execution) → **§9** (tests, so the rest is verifiable) → **§3.1/§8**
(data loss and CLI-reports-safe-where-MCP-reports-critical) → **§2** (fabricated assurance) →
**§3.2–3.5, §4, §5** → **§6** (LayerZero) → **§7, §10**.

Two structural follow-ups would catch both defect families mechanically: replace the
hand-maintained preserve tuples with one shared constant, and add a cross-phase test asserting
that every consumer's `.get(key)` names a field the producing `_Artefact` model actually declares.
