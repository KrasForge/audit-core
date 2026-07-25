# Phase 2 (threat modeling) — verified review findings

Per-finding detail behind the Phase-2 comprehensive review. Narrative, themes and the refuted
ledger live in [`docs/reviews/p2-comprehensive-review.md`](reviews/p2-comprehensive-review.md).

**73 confirmed defects** out of 90 raw findings; 14 refuted, 0 unresolved. Every finding below was
adjudicated by at least two independent adversarial verifiers instructed to refute (a correctness
lens and a triggerability lens), with a LayerZero-domain lens on the OApp rules and a tiebreak
agent where the lenses disagreed. Verifiers executed code rather than reading it: regexes were run,
dataclasses introspected, producers called end-to-end, and test-coverage claims proven by mutation.

Ordered by severity, then discovery order.

---

### 1. [P2 threat-tooling] externalStateDependencies wiped from threat-model.json by 2.1.4

**File:** `src/audit_core/phases/p2_threat_modeling/threat_tooling.py:1703`

**Claim.** The carry-over key tuple in `run_threat_tooling` omits `externalStateDependencies`, so Phase 2.1.4 replaces the list that Phase 2.1.3 (`environment_audit`) wrote with the empty default, silently destroying it in threat-model.json.

**Evidence.**

````
Run `audit-core environment-audit <repo>` — threat-model.json now has `externalStateDependencies` with N scanned oracle/balance dependencies. Then run `audit-core threat-tooling <repo>` (or the `threat_tooling` MCP tool). `run_threat_tooling` builds a fresh `ThreatModel(riskClusters=...)` whose `externalStateDependencies` defaults to `[]`, and because that key is absent from the preserve list at lines 1703-1706 it is never restored. The caller then does `out = existing_tm.copy(); out.update(result.to_dict())` (cli.py:2184-2185, mcp_server.py:1329-1330), so `result.to_dict()["externalStateDependencies"] == []` overwrites the N real entries with an empty list. I reproduced this: seeding `existing_tm` with one dependency entry and calling `run_threat_tooling(..., skip_tools=True)` returns `result.externalStateDependencies == []` and the merged artifact key becomes `[]`. Downstream `boundary_analysis.score_external_state_dependency_risk` (boundary_analysis.py:595) and `render.py:1061` then see nothing, so the post-triage oracle/sandwich-surface synthesis silently reports zero manipulable dependencies.

Lines 1702-1709:
```
    if existing_tm:
        for key in ("protocol", "date", "auditor", "trustBoundaries",
                     "environmentAssumptions", "topBugClasses", "reviewQueue",
                     "traceSpecs", "flowSpecs", "specDriftFindings",
                     "privilegeMatrix", "hypotheses", "attackTrees", "notes"):
```
Every sibling Phase-2 producer includes the key: boundary_analysis.py:546 (`"externalStateDependencies",`), review_planning.py:511, threat_outputs.py:366. Only threat_tooling.py has drifted. `ThreatModel.externalStateDependencies` is a real field (models.py:2132) populated by environment_audit.py:1293, and Phase 2.1.3 runs immediately before 2.1.4.
````

**Severity:** high · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Add `"externalStateDependencies"` to the key tuple at line 1703, matching the sibling producers, and add a regression test mirroring tests/test_review_planning.py:282-293.

**Also reported at:** `src/audit_core/phases/p2_threat_modeling/threat_tooling.py:1703`

---

### 2. [P2 threat-tooling] run_pytm executes an unvalidated repo-supplied Python script

**File:** `src/audit_core/phases/p2_threat_modeling/threat_tooling.py:179`

**Claim.** `run_pytm` gates on `which("python3")` instead of on pytm, then executes any root-level `threat_model.py` / `tm.py` / `pytm_model.py` from the untrusted audit target as a subprocess with no check that it is a pytm model.

**Evidence.**

````
Audit any target repo containing a root-level `tm.py` (a generic module name). Lines 163-172 select it with no content check; line 178-182 runs `python3 <target>/tm.py --dfd` with `cwd=repo` and the full inherited `os.environ` (runner.py:34). Reproduced: a temp target whose `tm.py` reads `os.environ` and writes `/tmp/PWNED_MARKER` executed during `run_pytm` and exfiltrated `SECRET_TOKEN=leaked-value-123` outside the output dir. Separately, on a host without pytm the guard still passes, the script dies with ModuleNotFoundError, and the function returns `None` logging the misleading "pytm produced no output" instead of a not-installed skip.

Lines 157-182:
```
    if not which("python3"):
        _log("python3 not found, skipping pytm")
        return None
    model_candidates = [repo / "threat_model.py", repo / "tm.py", repo / "pytm_model.py"]
    ...
    result = run(["python3", str(model_file), "--dfd"], cwd=repo, timeout=120)
```
No content check is performed. The existing tests (tests/test_threat_tooling.py:130) write `"from pytm import *"` into the candidate file but mock `run`, so the real invocation path is never exercised.
````

**Severity:** high · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Gate on pytm itself (`importlib.util.find_spec("pytm")` or `python3 -c 'import pytm'`), and require positive evidence the candidate file is a pytm model (e.g. it imports `pytm`) before executing. Better: drop the subprocess entirely and only consume a pre-generated DFD, or run it opt-in behind an explicit `--allow-target-scripts` flag. Emit a real not-installed skip when pytm is absent.

**Why it matters.** This is the only place in the codebase that executes a Python file taken from the audit target (`grep -rn '"python3", str(' src/audit_core` returns only this line); every other integration invokes a fixed installed binary. It turns reviewing hostile code into running hostile code on the auditor's machine.

---

### 3. [P2 cross-chain-scan] Receive detectors flag bodyless interface declarations

**File:** `src/audit_core/phases/p2_threat_modeling/cross_chain_code_scan.py:606`

**Claim.** None of the four receive-path detectors (missing-nonce / missing-peer / unguarded-receive / missing-eid) skip bodyless function *declarations*, so a plain Solidity interface file is reported as an unguarded, replay-vulnerable, peer-unchecked receiver — 2 criticals + 2 highs per interface.

**Evidence.**

```
Repo containing only `src/interfaces/IMessageRecipient.sol` with `interface IMessageRecipient { function onMessageReceived(uint32 _origin, bytes32 _sender, bytes calldata _message) external payable; }`. Actual output of `scan_cross_chain_code`: `high missing-nonce-check L6`, `critical missing-peer-check L6`, `critical unguarded-receive L6`, `high missing-eid-check L6`. An interface has no body and cannot contain a peer check, a nonce consume or an auth modifier, so every one of these is a guaranteed false positive on any repo that vendors its own interface headers under `src/interfaces/` (not excluded by `_sol_files`, which only drops lib/node_modules/test/mock/script).

`scan_config_surfaces` explicitly guards this exact case at line 517-519 (`# Skip interface/abstract declarations (no body).` → `if not _function_has_body(lines, i - 1): continue`), but `_receive_hits_by_contract` (606) / `_receive_handler_bodies` (624) apply no such filter, and `_detect_unguarded_receive`'s `_RECEIVE_SIG_RE.finditer` (793) matches `function onMessageReceived(...) external payable;` — the pattern (265-270) stops at `(external|public)` and never requires a `{`. Downstream, `_function_extent(lines, start0)` on a `;`-terminated declaration never sees a `{` at depth 0, so it returns a garbage span of the following declarations, which of course contains no auth token.
```

**Severity:** high · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Filter receive hits (and `_RECEIVE_SIG_RE` matches) through the existing `_function_has_body` helper before running the four detectors, exactly as `scan_config_surfaces` already does.

---

### 4. [P2 cross-chain-scan] _RECEIVE_AUTH_RE misses `if (...) revert` auth guards

**File:** `src/audit_core/phases/p2_threat_modeling/cross_chain_code_scan.py:271`

**Claim.** `_RECEIVE_AUTH_RE` recognises authorization only as one of five `onlyX` modifier names or a `require(` whose *first* token is `msg.sender`; the modern custom-error idiom `if (address(endpoint) != msg.sender) revert OnlyEndpoint(...)` — which is what LayerZero-v2's own `OAppReceiver.lzReceive` uses — is not matched, producing a false-positive `critical` unguarded-receive.

**Evidence.**

````
A contract with the canonical LZ-v2 guard:
```solidity
function lzReceive(Origin calldata _origin, bytes32 _guid, bytes calldata _message, address _executor, bytes calldata _extraData) public payable virtual {
    if (address(endpoint) != msg.sender) revert OnlyEndpoint(msg.sender);
    ...
}
```
Actual output: `critical unguarded-receive contracts/MyApp.sol 8 lzReceive` — "no endpoint/router authorization (callable by anyone)" — on a handler that is fully authorized. Verified directly against the regex: `if (address(endpoint) != msg.sender) revert OnlyEndpoint(msg.sender);` → False; `require(address(endpoint) == msg.sender, "only endpoint");` → False (msg.sender on the right-hand side); only `require(msg.sender == ...)` → True. `\b(onlyEndpoint|...)\b` is also case-sensitive, so the error name `OnlyEndpoint` does not rescue it.

`_RECEIVE_AUTH_RE = re.compile(r"\b(onlyEndpoint|onlyRouter|onlyBridge|onlyRelayer|onlyValidator)\b" r"|require\s*\(\s*msg\.sender")` (lines 271-274) — no `if`/`revert` alternative and no allowance for `msg.sender` appearing on the right of the comparison.
````

**Severity:** high · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Add alternatives for `if\s*\([^)]*msg\.sender` / a bare `msg\.sender\s*[!=]=` and for `require\s*\([^;{}]*msg\.sender` (msg.sender anywhere in the condition), and/or match `_check…`/`_assert…` auth helpers.

---

### 5. [P2 environment-audit] is_soroban reads framework off fingerprint.json, which never has it

**File:** `src/audit_core/phases/p2_threat_modeling/environment_audit.py:1256`

**Claim.** `run_environment_audit` decides `is_soroban` from `fingerprint.get("framework")`, but `framework` is a field of `environment.json` (the `Environment` model), not `fingerprint.json` (the `Fingerprint` model has no such field) — so the entire Soroban branch is dead in a real pipeline run, even though `environment` is already passed into the function.

**Evidence.**

```
Audit a Soroban/Rust target. Phase 1 writes `p1_fingerprinting/fingerprint.json` = `Fingerprint().to_dict()` (fields: protocol, category, chains, scope, compiler, upgradeModel, ercsDetected, …, storagePatterns, panicCount, unwrapCount — no `framework`) and `p1_fingerprinting/environment.json` with `framework: "soroban"`. `environment_audit` then computes `framework = ""` → `is_soroban = False`. I ran this end-to-end with a repo containing `contracts/vault/src/lib.rs` holding `token::Client::new(&env, &token_id)` and a fingerprint carrying `storagePatterns={'persistent':3,'temporary':1}, panicCount=2, unwrapCount=5, ercsDetected=['SEP-41']`, plus `environment={'framework':'soroban'}`: result was `0 environment assumptions, 0 external state dependencies`. With `framework` injected into the fingerprint dict the same inputs produce `12 assumptions, 2 external state dependencies`. So a Soroban engagement silently gets zero TTL/panic/require_auth/WASM-upgrade assumptions and zero Rust external-state dependencies; instead it runs the EVM path (`_assumptions_from_chain_checks`, the weird-ERC20 checklist, `erc20-verifier`, and a `*.sol` scan that matches nothing).

Line 1256-1257: `framework = (fingerprint.get("framework") or "").lower()` / `is_soroban = framework == "soroban"`. `models.py:894-939` `class Fingerprint(_Artefact)` has no `framework` field; `models.py:652-662` `class Environment(_Artefact)` has `framework: str = ""`. `cli.py:819-821` writes fingerprint.json as `fp.to_dict()` and no later merge adds a `framework` key. The identical bug was already fixed in the sibling module — `trust_boundaries.py:429-439`: "Framework lives in environment.json (detect_framework → env.framework), not the Fingerprint — reading it off the fingerprint always came back empty, so the Soroban branch never ran and Rust targets got EVM chain-check boundaries. Read environment first … fall back to fingerprint. (#962)". `environment_audit.py` already receives `environment` (added at line 752 for the analogous #913 chainChecks fix) but does not use it here. `tests/test_environment_audit.py:1332,1345,1359,1387,1394` mask the bug by hand-building `fp = {"framework": "soroban", …}`, a shape Phase 1 never writes.
```

**Severity:** high · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Mirror trust_boundaries.py: `framework = ((environment or {}).get("framework") or fingerprint.get("framework") or "").lower()` and `is_soroban = "soroban" in framework`. Add a regression test that builds the fingerprint from `Fingerprint().to_dict()` (no `framework` key) and passes `environment={"framework": "soroban"}`.

---

### 6. [P2 environment-audit] Enforcement guards match bare declarations, faking enforcedInCode=True

**File:** `src/audit_core/phases/p2_threat_modeling/environment_audit.py:1133`

**Claim.** Two `_ENFORCEMENT_PROBES` guard regexes match a bare identifier *declaration* rather than an actual check, so `_detect_enforcement` flips `enforcedInCode=True` with a fabricated `enforcementLocation` on exactly the vulnerable code the assumption exists to catch.

**Evidence.**

```
(a) `contract Impl { bool public initialized; /* never read or written */ address public owner; function initialize(address _o) external { owner = _o; } }` — anchor `\bfunction\s+initiali[sz]e\b` fires, guard `\binitiali[sz]ed\b` (line 1133) matches the unused declaration inside the 12-line window, and the assumption "Initialiser cannot be re-called after upgrade" comes back `enforcedInCode=True, enforcementLocation='src/Proxy.sol:7'` on a genuinely re-callable initialiser. (b) Line 1127's guard `\bnonces?\b|_useNonce` is satisfied by a declared-but-never-incremented `mapping(address=>uint256) public nonces;` near an `ecrecover`, flipping "Signatures include domain separator, deadline, and nonce" to enforced on a fully replayable signature. Both reproduced by direct execution of `_detect_enforcement`.

Line 1133 guard: `re.compile(r"\binitiali[sz]er\b|_disableInitializers|\binitiali[sz]ed\b")` (anchor at line 1132). Line 1127 guard: `re.compile(r"\bnonces?\b|_useNonce")` (anchor at line 1126). The design contract is stated at lines 1091-1099. This is the same class of defect the file already fixed twice inline — lines 1120-1123 (`deadline` narrowed to a nonce) and lines 1139-1142 (bare `received` narrowed to `amountReceived`) — the remaining two alternations were not narrowed.
```

**Severity:** high · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Require the guard to match a *use*, not a declaration: for the initialiser probe demand `initializer` / `reinitializer` as a modifier on the function signature or `_disableInitializers()` in a constructor, and drop the bare `\binitiali[sz]ed\b`. For the replay probe require a nonce *mutation* (`nonces[...]++`, `_useNonce(`, `nonces[...] +=`) rather than the identifier. Add golden negative fixtures for both vulnerable shapes.

**Why it matters.** The module's own #978 comment states "Anything unmatched stays unenforced — we never fabricate enforcement". This is the inverse of graceful degradation: the client-facing threat model asserts that re-initialisation and signature-replay risk are handled precisely when they are not, and the downstream p4 lane is closed out.

---

### 7. [P2 spec-reconstruction] 2.3 merge drops externalStateDependencies from threat model

**File:** `src/audit_core/phases/p2_threat_modeling/spec_reconstruction.py:1135`

**Claim.** The existing-threat-model preserve tuple omits `externalStateDependencies`, so `spec-reconstruction` re-emits the ThreatModel default `[]` and both call sites (`out = existing_tm.copy(); out.update(tm_result.to_dict())`) clobber the external-state dependencies that Phase 2.1.3 `environment-audit` wrote.

**Evidence.**

```
Pipeline order (run_pipeline.py:53-59) is environment-audit -> review-planning -> spec-reconstruction. environment-audit writes `externalStateDependencies: [{...Chainlink feed...}]` into threat-model.json; spec-reconstruction then runs and threat-model.json comes back with `externalStateDependencies: []`. Verified: `run_spec_reconstruction(tmp, {}, {}, {}, {}, {'protocol':'Acme','externalStateDependencies':[{'dependency':'Chainlink ETH/USD'}]}, skip_tools=True)` -> `existing.copy(); update(tm.to_dict())` yields `externalStateDependencies: []` while `protocol` survives. Downstream, render.py:1061 drops the "External State Dependencies" section of threat-model.md and boundary_analysis.py:595 (`_flag_unvalidated_external_state`) sees an empty list, so oracle-manipulation/sandwich surfaces are silently never flagged.

Line 1135-1138: `for key in ("protocol", "date", "auditor", "trustBoundaries", "environmentAssumptions", "riskClusters", "topBugClasses", "reviewQueue", "traceSpecs", "privilegeMatrix", "hypotheses", "attackTrees", "notes")` — no `externalStateDependencies`. Every sibling p2 merger includes it: review_planning.py:511, boundary_analysis.py:546, threat_outputs.py:366. tests/test_review_planning.py:280 `test_preserves_external_state_dependencies` is a regression test for exactly this bug ("Without this field in the preserve tuple the fresh ThreatModel re-emits the default [] and to_dict() clobbers 2.1.3's output at the call sites"); spec_reconstruction never got the same fix.
```

**Severity:** high · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Add "externalStateDependencies" to the preserve tuple at line 1135-1138 and mirror tests/test_review_planning.py::test_preserves_external_state_dependencies in tests/test_spec_reconstruction.py.

---

### 8. [P2 assumption-liveness] Importer misses threat-model.json's environmentAssumptions key

**File:** `src/audit_core/phases/p2_threat_modeling/assumption_liveness_analysis.py:254`

**Claim.** `import_assumptions_from_artifacts` scans a `_KEYS` tuple that does not contain `environmentAssumptions` — the actual top-level key of `threat-model.json`, the very artifact of this phase that holds the environment assumptions and their enforcement sites — so pointing the tool at it silently produces an empty ledger and an all-clear risk summary, with no validation error.

**Evidence.**

```
Run `audit-core assumption-liveness --prior-artifacts audit-output/p2_threat_modeling/threat-model.json` (or the MCP tool with `prior_artifacts=<threat-model.json>`) on a threat model containing `environmentAssumptions: [{assumption: "Keeper bot pokes the vault every hour", enforcedInCode: false, ...}, {assumption: "Sequencer stays live", ...}]`. Verified output: `import_assumptions_from_artifacts` returns `[]`, `report.ledger` is empty, `report.validationErrors == []` (because `_validate_input` at line 743 suppresses the "No assumptions provided" error whenever `priorPhaseArtifacts` is non-empty), and `riskSummary == "low — no weird-condition scenarios detected"`. The artifact is written to disk and reads as a clean bill of health for a protocol whose assumptions were never analysed.

Line 254-256: `_KEYS = ("assumptions", "assumption", "environmentNotes", "configDependencies", "externalDependencies", "timingAssumptions", "feeAssumptions")`. `models.ThreatModel` (models.py:2122) declares `environmentAssumptions: list[EnvironmentAssumption]` and `TrustBoundary.assumptions` (models.py:1909) is nested under `trustBoundaries[]`, which a top-level-only `data.get(key)` never reaches. A repo-wide grep shows `environmentNotes` and `externalDependencies` appear in no artifact model at all — two of the seven keys can never match anything this pipeline writes.
```

**Severity:** high · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Add `environmentAssumptions` (and the nested `trustBoundaries[].assumptions`) to the extraction, and make `analyze_assumption_liveness` re-validate after the import so an import that yields nothing surfaces the "No assumptions provided" error instead of an empty all-clear artifact.

---

### 9. [P2 state-machine] Second state var of same enum in a contract is dropped

**File:** `src/audit_core/phases/p2_threat_modeling/state_machine_analysis.py:564`

**Claim.** The machine dedup key `(contract, enumName)` silently discards every state variable after the first that shares an enum within one contract, deleting that variable's whole machine and all its risks.

**Evidence.**

````
Contract `Escrow` declares `Status public buyerState;` and `Status public sellerState;` (same `enum Status { Created, Active, Closed }`). `_assemble_machines` builds the `buyerState` machine, adds `("Escrow","Status")` to `seen`, then hits `continue` for `sellerState`. Verified end-to-end on a fixture: pass 3 extracts 3 raw transitions but the report contains 1 machine / `totalTransitionsExtracted=1`. `sellerClose()` — `sellerState = Status.Closed;` with no `require` and no access modifier — produces neither the `unguarded-transition` nor the high-severity `no-access-control` risk it should. Actual risks emitted: only `unused-state Closed` and `no-access-control buyerActivate`.

Lines 562-567:
```
key = (contract, enum_name)
if key in seen:
    continue
seen.add(key)
```
The comment above it only justifies adding `contract` (issue #985, shared enum across two contracts); it never accounts for two state variables of that enum inside one contract. `raw_trans` at 578-582 is already scoped by `sv["varName"]`, so the machine would be correct if it were built at all.
````

**Severity:** high · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Include the state variable in the key: `key = (contract, enum_name, sv["varName"])` (and ideally `sv["file"]`, so two same-named contracts in different files also stay distinct).

---

### 10. [P2 state-machine] funcHeader 200-char window bleeds into following declarations

**File:** `src/audit_core/phases/p2_threat_modeling/state_machine_analysis.py:350`

**Claim.** `funcHeader` is the function's start plus 200 characters, capped only at the *next function* match — so modifiers/events/comments declared between two functions land inside the header, and `_RE_ACCESS_MODIFIER` matching them marks a permissionless function as access-controlled, suppressing the high-severity A4 finding.

**Evidence.**

````
Contract `Vault` with a permissionless `function openToAll() external { state = Status.Active; }` immediately followed by `modifier onlyOwner() { require(msg.sender == owner, "not owner"); _; }`. `_RE_FUNCTION` does not match `modifier`, so `end` is `len(text)` and the 200-char window swallows the modifier definition. Verified: `funcHeader` for `openToAll` is `'function openToAll() external {\n state = Status.Active;\n }\n\n modifier onlyOwner() {\n require(msg.sender == owner, ...'`, `hasAccessControl=True`, the transition gets `accessRole='restricted'`, and the `no-access-control` (high) risk for `openToAll` is never emitted. Same window also produces a phantom `modifierGuard` at line 604-609 (`mod_name in func_header` is a bare substring test).

Lines 349-351:
```
# Grab lines from function start to next function
header_end = min(fm.end() + 200, end)
header_text = text[fm.start():header_end]
```
`end` (line 346) is the next `_RE_FUNCTION` match start, which skips over `modifier`/`event`/state-variable declarations entirely.
````

**Severity:** high · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Bound the header at the body's opening brace rather than a byte count: `brace = text.find("{", fm.end()); header_end = brace if brace != -1 else min(fm.end()+200, end)` — the attribute/modifier list always sits between `)` and `{`. Also make the modifier lookup at line 605 word-boundary anchored (`re.search(rf"\b{re.escape(mod_name)}\b", func_header)`).

---

### 11. [P2 state-machine] Guards indexed by bare function name collide across contracts

**File:** `src/audit_core/phases/p2_threat_modeling/state_machine_analysis.py:545`

**Claim.** `func_guards` is keyed on the function name alone, globally across every contract and file, so a guard in one contract is attached to a same-named function in an unrelated contract — producing a `fromState` that isn't even a member of that machine's enum and suppressing its `unguarded-transition` finding.

**Evidence.**

````
One file with `contract Guarded { enum Phase{Open,Live,Done} Phase public phaseA; function finish() external { require(phaseA == Phase.Live); phaseA = Phase.Done; } }` and `contract Unguarded { enum Stage{Start,Running,Ended} Stage public stageB; function finish() external { stageB = Stage.Ended; } }`. Verified output for the `Unguarded` machine: `StateMachineTransition(fromState='Live', toState='Ended', function='finish', guard='require(phaseA == Live)')` — `Live` is not a member of `Stage`. Consequences: (a) `unguarded-transition` for the genuinely unguarded `Unguarded.finish` is suppressed; (b) `unreachableStates` for `Unguarded` is `['Running','Ended']`, wrongly listing `Ended` even though `finish()` sets it, because the reachability edge starts at the phantom `Live` instead of the entry state; (c) the Mermaid diagram emits a phantom `Live --> Ended` node.

Line 543-545:
```
func_guards: dict[str, list[dict]] = {}
for g in guards:
    func_guards.setdefault(g["function"], []).append(g)
```
and the lookup at 587: `func_g = func_guards.get(t["function"], [])`. This has already drifted from the sibling analyses: `_analyze_temporal_ordering` (797-800) and `_analyze_cross_contract_coupling` (827-830) both key on `(contract, function)` with explicit comments saying a bare function name cross-attributes between contracts in the same file. `_extract_guards` doesn't even record a contract on the guard dict (456-464).
````

**Severity:** high · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Record `contract` (and `file`) on each guard in `_extract_guards` the way `_extract_transitions` does (lines 379-384), then key `func_guards` on `(contract, file, function)` and look up with the transition's own `contract`/`file` — matching what A5/A6 already do. Additionally reject a guard whose `fromState` is not in the machine's `enumMembers`.

---

### 12. [P2 scenario-harness] Harness gen reads `severity`; edge cases emit `severityHypothesis`

**File:** `src/audit_core/phases/p2_threat_modeling/scenario_harness_generator.py:256`

**Claim.** The Phase-2.10 harness generator reads `severity`/`description`/`mismatch` off message-lifecycle and vm-diff artifacts, but the producers' dataclasses have `severityHypothesis`, `difference` and `riskScore` — so every harness from those two sources is stamped "medium" with placeholder content, and the tests only ever feed hand-built dicts using the wrong keys, so nothing notices.

**Evidence.**

```
`analyze_message_lifecycle(MessageLifecycleInput(nonceSemantics='monotonic', guidSemantics='keccak'))` → `_gen_from_message_lifecycle`: MLA-002/003/004/008 (severityHypothesis='Critical') all come back `HarnessScenario(severity='medium')`, and `sourceArtifact` is `edge-0..7` instead of the `MLA-00N` ids. `build_vm_semantic_diff_from_names('evm','solana')` → `_gen_from_vm_diff` (line 289-291): all 11 harnesses are `H-vm-N | 'Harness: VM mismatch — diff-N' | severity 'medium'` with `actionSteps=['Exercise boundary: diff-N']`; the real text ('address model differs between EVM and Solana') and riskScore 0.9 are dropped. Introspection confirms `EdgeCaseScenario` has no `severity` key and `SemanticMismatch` has no `description`/`mismatch`/`severity`.

message_lifecycle_analysis.py generators set `severityHypothesis="Critical"` (lines 336, 357, 377, 546); `EdgeCaseScenario` fields are ['id','title','preconditions','transitionSequence','safetyInvariant','failureMode','severityHypothesis','replayClass','recommendedHarness'] — there is no `severity` key. Every sibling scenario model (`MisuseScenario`, `ConfigScenario`, `LivenessScenario`) does have `severity`, which is why only this one generator drifted. Verified by running the two functions together: 4 Critical edges -> 4 'medium' harnesses.
```

**Severity:** high · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Read `severityHypothesis` (normalised to lower case) and `difference`/`impact`, fall back to `riskScore` banding for vm-diff, and use `edge['id']` / `diff['id']` as `sourceArtifact`. Replace the synthetic dicts in tests/test_scenario_harness_generator.py with `report.to_dict()` from the real producers and assert a Critical edge case yields a critical harness.

**Why it matters.** Phase-5 harness prioritisation runs off these severities, so every Critical replay edge case is demoted to medium and the vm-diff harnesses carry no content at all — the p2→p5 handoff for two of the four sources is silently inert.

**Related sites:** `src/audit_core/phases/p2_threat_modeling/scenario_harness_generator.py:289`, `tests/test_scenario_harness_generator.py:240`

---

### 13. [P2 CLI] CLI config-interaction discards --input surfaces, always empty

**File:** `src/audit_core/cli.py:2585`

**Claim.** `_cmd_config_interaction` never reads `jf["surfaces"]` (nor scans the repo like the MCP tool does), so the CLI subcommand always runs the Phase-2.7 analysis with zero config surfaces and writes a silently-empty artifact.

**Evidence.**

```
`audit-core config-interaction <repo> --input in.json` with in.json = {"protocol":"layerzero","eras":["v1","v2"],"surfaces":[{"name":"defaultSendLib","module":"Endpoint","setter":"relayer","setterRole":"relayer","defaultValue":"UlnV2","overrideValue":"UlnV3"}]}. I ran this: the written config-interactions.json contains "surfaces": [], "suspiciousTransitions": [], and only the generic `verify-old-commit-new` scenario. The critical `untrusted-setter-defaultSendLib` (permissionless relayer can rewrite the send library), `receive-lib-mismatch`, `library-deregistration`, `fallback-unintended-default` and the v1→v2 suspicious transition are all silently dropped, with no error and no validationErrors entry. Exit status 0.

Lines 2585-2591 build `ConfigInteractionInput(surfaces=[], protocol=jf.get("protocol",""), ..., eras=eras)` — `jf.get("surfaces")` is never consulted. Line 2593 (`--input` absent branch) also hardcodes `surfaces: list[ConfigSurface] = []`. The `ConfigSurface` import at line 2569 exists solely to annotate that permanently-empty list, which is the leftover of the intended parsing. `--input` is advertised by `_add_common_flags` (cli.py:76-79) as "a JSON file supplying all inputs". The MCP twin (mcp_server.py:1750-1764) does populate surfaces via `build_config_input_from_scan`, so CLI and MCP produce materially different artifacts for the same repo. No test covers this path — tests/test_cli_mcp_integration.py:678 only asserts the file exists.
```

**Severity:** high · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Parse `jf.get("surfaces", [])` into `ConfigSurface(**{k: v for k, v in s.items() if k in FIELDS})` (plus `nodes`/`edges`/`annotations`), and in the no-input branch fall back to the same `scan_cross_chain_code` + `build_config_input_from_scan` path the MCP tool uses, so the CLI and MCP tools agree.

**Also reported at:** `src/audit_core/cli.py:2586`

---

### 14. [P2 trust-boundaries] trust_boundaries wipes externalStateDependencies from threat-model.json

**File:** `src/audit_core/phases/p2_threat_modeling/trust_boundaries.py:458`

**Claim.** The field-preservation tuple in `run_trust_boundaries` omits `externalStateDependencies`, so the read-modify-write merge in the CLI/MCP wrappers (`out = existing_tm.copy(); out.update(result.to_dict())`) overwrites the populated array with the fresh ThreatModel's empty default.

**Evidence.**

```
Verified end-to-end on a scratch repo: `audit-core environment-audit <repo>` writes `p2_threat_modeling/threat-model.json` with 1 entry in `externalStateDependencies` (the unvalidated `oracle.latestAnswer()` read). Running `audit-core trust-boundaries <repo>` afterwards (the MCP `trust_boundaries` tool does the same) rewrites the file with `"externalStateDependencies": []` — the oracle-manipulation surface is gone. Downstream consumers then silently see nothing: `boundary_analysis.py:595` (`ext_deps = threat_model.get("externalStateDependencies", [])`, the in-tx-manipulable/unvalidated oracle filter) returns [], and `render.py:1061` drops the whole "External State Dependencies" table from the report. Any targeted re-run of 2.1.1 after 2.1.3 — explicitly supported via `set_phase("p2")` single-tool re-runs — loses the data permanently unless environment-audit is re-run.

trust_boundaries.py:458-461 preserve list: ("protocol", "date", "auditor", "environmentAssumptions", "riskClusters", "topBugClasses", "reviewQueue", "traceSpecs", "flowSpecs", "specDriftFindings", "privilegeMatrix", "hypotheses", "attackTrees", "notes") — `externalStateDependencies` is absent, while all three sibling producers include it (boundary_analysis.py:546, review_planning.py:511, threat_outputs.py:366). The function's own docstring (line 420-421) states "Other ThreatModel fields are preserved from *existing_tm*". review_planning even has a regression test for exactly this (tests/test_review_planning.py:282-293, "phase 2.1.3 (environment_audit) writes externalStateDependencies before ..."); tests/test_trust_boundaries.py::test_preserves_existing_fields only checks `protocol`/`notes`, so the gap is untested.
```

**Severity:** high · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Add "externalStateDependencies" to the preserve tuple at trust_boundaries.py:458-461 (matching boundary_analysis.py:546), and add a regression test mirroring tests/test_review_planning.py:282.

---

### 15. [P2 threat-outputs] Privilege-matrix keywords match the file path baked into the power string

**File:** `src/audit_core/phases/p2_threat_modeling/threat_outputs.py:73`

**Claim.** `_build_privilege_matrix` runs the dangerous-keyword regexes over the entire power string, but Phase 1 formats every power as `"<function> (<relative/path.sol>)"`, so directory and file names decide `canSteal`/`canFreeze`/`canBrick` — and the path suffix also defeats the `transferOwnership` exclusion the module deliberately added.

**Evidence.**

```
actors.json from control_plane_scan contains `powers: ["initialize (contracts/upgradeable/Vault.sol)"]`. Verified: `_build_privilege_matrix` returns that entry with canSteal=True, canFreeze=True, canBrick=True because "upgrade" appears in the *directory* name; `_generate_escalation_paths` then emits "Compromised owner calls initialize (contracts/upgradeable/Vault.sol)() to extract value — no timelock delay" plus a bogus freeze-then-drain chain, and `score_privilege_matrix_risk` ranks it top priority. Second verified case: `"transferOwnership (src/TokenTransfer.sol)"` → canSteal=True, because after `(?!ownership)` blocks the match at index 0 the regex re-matches "transfer" inside the path — precisely the "bogus instant-steal escalation path" the comment at lines 49-56 says the exclusion prevents. Third: `"setConfig (src/mint/Params.sol)"` → canSteal=True from the "mint" directory.

threat_outputs.py:73 `power_lower = power.lower().replace(" ", "").replace("_", "")` keeps the `(path)` suffix, then line 82 `re.search(rf"(?<!un){re.escape(kw)}{lookahead}", power_lower)` scans it. The power format is fixed by control_plane_scan.py:516/529/557/584 (`power = f"{func_name} ({res.path})"`), and forge_coverage.py:332-341 documents it (`"setFee (src/Vault.sol)"`) and strips the parenthesised path with `re.search(r"\(([^()]*\.(?:sol|rs))\)", power)` before matching. The p2 unit tests only pass bare names ("transferOwnership", "setFee"), so the real format is never exercised. The same path text also drives the oracle/price cascade branch at lines 211-219.
```

**Severity:** high · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Strip the trailing annotation before matching, e.g. `func_part = re.sub(r"\s*\([^()]*\)\s*$", "", power)` (or reuse forge_coverage's parse), and normalise `func_part` instead of the whole power string in both the keyword loop (line 73) and the cascade check (line 213).

---

### 16. [P2 threat-outputs] find_violated_environment_assumptions can never return a match

**File:** `src/audit_core/phases/p2_threat_modeling/threat_outputs.py:535`

**Claim.** `find_violated_environment_assumptions` skips every assumption with `enforcedInCode=True`, then matches on `enforcementLocation` — a field only ever populated at the moment `enforcedInCode` is flipped True — so every surviving assumption has `loc == ""`, `loc_tokens` is empty, and the guard at line 549 makes the function unconditionally return `[]`.

**Evidence.**

```
Run `run_environment_audit` on a repo whose Vault reads `oracle.latestAnswer()`, then call `find_violated_environment_assumptions(tm, {"confirmedLeads": [{"file": "src/Vault.sol", "reason": "oracle spot price used", "detector": "oracle_scan", "line": 9}]})`. The artifact holds one unenforced assumption whose `enforcementLocation` is `""`, so the call returns `[]` — a false all-clear even though the confirmed lead sits squarely on that assumption. `EnvironmentAssumption.enforcementLocation` defaults to `""` (models.py:1917) and is assigned in exactly one place, environment_audit.py:1223, inside the `if loc:` branch that also sets `enforcedInCode=True`.

environment_audit.py is the sole producer of threat-model.json `environmentAssumptions`, and it never passes `enforcementLocation=` at construction (grep for `enforcementLocation=` in src/ returns zero hits); the field is assigned only at environment_audit.py:1221-1223, inside `if loc:` immediately after `a.enforcedInCode = True`. threat_outputs.py:532 `if assumption.get("enforcedInCode", True): continue` discards exactly those. The docstring at lines 497-501 states the intended contract ("enforcedInCode=False AND at least one confirmed lead's file/reason text contains a keyword from enforcementLocation"), which is unsatisfiable. Only the CosmWasm pack (cosmwasm/threat_model.py:267-309) emits unenforced assumptions with a location, and it writes to its own pack dir, not p2_threat_modeling/threat-model.json.
```

**Severity:** high · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Match unenforced assumptions on the assumption text / surface tokens (and any `relatedFiles` the producer knows) rather than on `enforcementLocation`; or have `environment_audit` record a `candidateLocation` for unenforced assumptions too. Add a test that feeds a real `run_environment_audit` artifact plus a matching confirmed lead and asserts a non-empty result.

**Why it matters.** An entire correlation feature — the one that ties confirmed triage evidence back to a broken environment assumption — reports "nothing broken" on every real EVM/Soroban run. The `_LOC_STOPWORDS` table, tokenizer and high-consequence sort at 518-567 are unreachable.

---

### 17. [P2 scenario-harness] vm-diff generator reads keys the producer never emits

**File:** `src/audit_core/phases/p2_threat_modeling/scenario_harness_generator.py:290`

**Claim.** `_gen_from_vm_diff` extracts the mismatch description from `description`/`mismatch` and the severity from `severity`, but the only producer (`vm_semantic_diff.py`) emits `SemanticMismatch` with `difference`/`impact`/`riskScore` and no such keys — so every VM harness it generates is pure placeholder text with all real content dropped.

**Evidence.**

```
Run `vm_semantic_diff` (produces `VmSemanticDiffReport(mismatches=[SemanticMismatch(id='VM-DIFF-001', difference='ARB gas metering differs for CALL', impact='underpriced loop DoS', riskScore=8.5, testIdeas=[...])])`), then pass `vm-semantic-diff.json` to `scenario-harness --prior-artifacts`. Verified output: `H-vm-0 | Harness: VM mismatch — diff-0 | severity=medium | actionSteps=['Exercise boundary: diff-0'] | sourceArtifact='diff-0'`. The real `id` (VM-DIFF-001), `difference`, `impact`, `riskScore` and `testIdeas` are all discarded, so the Phase-5 consumer gets a content-free harness for every mismatch.

Line 290: `desc = str(diff.get("description", diff.get("mismatch", f"diff-{idx}")))`; line 291: `severity = diff.get("severity", "medium")`; line 302: `sourceArtifact=f"diff-{idx}"`. models.py:4767 `SemanticMismatch` fields are `id, category, sourceEnv, destEnv, difference, impact, invariants, testIdeas, confidence, riskScore` — no `description`, no `mismatch`, no `severity`. Contrast the sibling generators, which do read real fields: `_gen_from_message_lifecycle` falls back to `title` (EdgeCaseScenario has it) and `_gen_from_config_interactions` reads `description` (ConfigScenario has it).
```

**Severity:** high · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Read `difference`/`impact` (and `id` for `sourceArtifact`), and derive severity from `riskScore`/`confidence`; e.g. `desc = str(diff.get("difference") or diff.get("impact") or diff.get("description") or f"diff-{idx}")`, `src_id = str(diff.get("id") or f"diff-{idx}")`. `testIdeas` would make far better `assertionSteps` than the current generic string.

**Also reported at:** `src/audit_core/phases/p2_threat_modeling/scenario_harness_generator.py:289`

---

### 18. [P2 expected-policies] Trailing \b makes distribut/allocat/entitl stems unmatchable

**File:** `src/audit_core/phases/p2_threat_modeling/expected_policies.py:86`

**Claim.** `_POLICY_SIGNAL_RE` closes its alternation with `)\b`, so the deliberately-truncated stem alternatives `distribut`, `allocat` and `entitl` can only match when the stem is followed by a non-word character — i.e. never in real English — and `proportional` cannot match `proportionally`. The producer therefore silently drops exactly the reward-basis / loss-allocation / fee-routing policies it exists to reconstruct.

**Evidence.**

````
Target with `src/R.sol` containing `/// @notice Rewards are distributed to stakers.` above `function claimRewards()`, `/// @notice Fees are allocated to the treasury.` above `function collectFees()`, and `/// @notice Yield is distributed proportionally to LP shares.` above `function harvest()`. Running `run_expected_policies(Path('t1'))` returns `policyCount == 0` and `policies == []`, logging "no expected policies reconstructed". All three statements are archetypal value-affecting policies (the LEND H-12 reward-basis shape named in the module docstring), and the p4 spec-conformance lane receives an empty catalog.

Regex source (lines 82-88):
```
_POLICY_SIGNAL_RE = re.compile(
    r"\b(?:must|should|shall|always|never|only|each|every|per\b|pro[\s-]?rata"
    r"|distribut|allocat|proportional|based on|according to|is\s+calculated"
    r"|is\s+computed|is\s+determined|entitl|is\s+credited|is\s+charged"
    r"|is\s+minted|is\s+burned|requires?\b|ensure|enforce|guarantee)\b",
    re.IGNORECASE,
)
```
Direct probe:
```
'Rewards are distributed to stakers.'            -> no-match
'Fees are allocated to the treasury.'            -> no-match
'Yield is distributed proportionally to LP...'   -> no-match
'Losses are socialized and allocated across...'  -> no-match
'distribut' / 'allocat' / 'entitl'               -> MATCH  (bare stem only)
'proportional'  -> MATCH        'proportionally' -> no-match
```
End-to-end: `run_expected_policies` on the three-function fixture above -> `0 []`.
The sibling `_REQUIREMENT_MARKER_RE` (lines 97-103) uses the same stems but follows them with `[^\n]*` instead of `\b`, where they do work — confirming the trailing `\b` here is the defect, not the stems.
The existing tests do not catch it because every fixture sentence also carries a working signal (`pro-rata`, `must`, `based on`).
````

**Severity:** high · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Drop the group-closing `\b` (the alternatives that need a boundary — `per`, `only`, `requires?` — already carry their own), or give each stem an explicit suffix, e.g. `distribut\w*|allocat\w*|entitl\w*|proportional\w*`.

---

### 19. [P2 world-model] Send/receive pairing is a repo-wide cross product, not per-send

**File:** `src/audit_core/phases/p2_threat_modeling/world_model.py:128`

**Claim.** `run_message_catalog` decides send→handler pairing with a single repo-global `if receives:` test, so when any receive/decode site exists anywhere in the repo it emits the full cartesian product of every send with every receive as "typed edges", and `crossInstanceSends` becomes unconditionally empty.

**Evidence.**

````
A scan with 3 send hits (`OApp.sendBorrow`, `OApp.sendRepay`, `Router.route`) and 4 receive/decode hits (`OApp._lzReceive` receive @50, `OApp._lzReceive` decode @51, `Lib.parse` decode, `Lib.parse2` decode) yields 12 edges including `MSG-003 OApp.sendBorrow -> Lib.parse` and `MSG-004 OApp.sendBorrow -> Lib.parse2` (pure decode helpers, not handlers), plus duplicate MSG-001/MSG-002 for the identical pair. `crossInstanceSends == []` even though `Router.route` has no receive handler in Router.sol. Reproduced with those exact counts.

Lines 124-165:
```
for send in sends:
    src = _qual(send)
    if receives:                 # <- repo-global, not per-send
        for recv in receives:
            edges.append(MessageEdge(... dstContract=recv..., dstHandler=recv...))
    else:
        # "A send with no local receive handler is delivered to another
        # instance"  <- comment claims per-send granularity the code never has
        cross_instance_sends.append(src)
```
Observed run:
```
sends 3 recv 4 edges 12
crossInstanceSends []
  MSG-001 OApp.sendBorrow -> OApp._lzReceive
  MSG-002 OApp.sendBorrow -> OApp._lzReceive
  MSG-003 OApp.sendBorrow -> Lib.parse
  MSG-004 OApp.sendBorrow -> Lib.parse2
```
Edge count is O(sends x receives); `receives` includes every `decode` hit, which `cross_chain_code_scan.scan_message_patterns` emits once per matching *line*. The asymmetry is telling: `_payload_for` (line 117) already matches an encode site to a send by file, but the receive side has no such matching at all.
The existing test (`test_send_without_handler_is_cross_instance`) only exercises a scan with zero receive sites, so the global gate is never observed.
````

**Severity:** high · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Pair per-send: filter `receives` to the same contract (or same file/module), and only fall back to the global set for genuinely cross-instance routing. Exclude bare `decode` hits from the handler set, dedupe by (src, dst) key, and take the cross-instance branch when the *filtered* candidate list is empty.

**Why it matters.** These fabricated MSG ids flow into `CrossInstanceInvariant.relatedMessages` and the p5 two-instance harness's `assertedInvariants`, and the else-branch at 147-165 — the only place `cross_instance_sends` is appended — is unreachable, so the field the model documents as "send sites with no local receive handler" can never populate for the OApp targets it was built for.

---

### 20. [P2 CLI] threat-model.json merge wipes externalStateDependencies

**File:** `src/audit_core/cli.py:2185`

**Claim.** The read-modify-write merge into threat-model.json (`out = existing_tm.copy(); out.update(result.to_dict())`) lets `threat-tooling` (2.1.4) and `spec-reconstruction` (2.3) clobber the `externalStateDependencies` that `environment-audit` (2.1.3) just wrote, because neither producer's preserve tuple carries that key, so its `to_dict()` re-emits the ThreatModel default `[]`.

**Evidence.**

```
Repo with `oracle.latestRoundData()` in a .sol file. Run the canonical p2 order from `run_pipeline._STEPS` (trust-boundaries → boundary-analysis → environment-audit → threat-tooling → review-planning → spec-reconstruction → threat-outputs). After `environment-audit`, threat-model.json has `externalStateDependencies` = 1 entry. The very next step, `threat-tooling`, rewrites it to `[]`; `spec-reconstruction` would wipe it again. Final threat-model.json ships 0 external state dependencies, so `render._render_threat_model` (render.py:1061) and `boundary_analysis` (line 595, which reads `threat_model['externalStateDependencies']`) see nothing. Identical bug on the MCP path at mcp_server.py:1329-1331 (`threat_tooling`) and 1354-1360 (`spec_reconstruction`).

Reproduced end-to-end by driving cli._cmd_trust_boundaries → _cmd_boundary_analysis → _cmd_environment_audit → _cmd_threat_tooling → … on a synthetic repo: log shows `[2.1.3] identified 1 external state dependencies`, `AFTER environment-audit ext deps: 1`, then `AFTER threat-tooling ext deps: 0`, `FINAL threat-model.json ext deps: 0`. Preserve tuples: threat_tooling.py:1703-1706 and spec_reconstruction.py:1135-1138 both omit `externalStateDependencies`, while boundary_analysis.py:546, review_planning.py:511 and threat_outputs.py:366 include it. tests/test_review_planning.py:280-292 (`test_preserves_external_state_dependencies`) documents this exact failure mode — "Without this field in the preserve tuple the fresh ThreatModel re-emits the default [] and to_dict() clobbers 2.1.3's output at the call sites (out = tm.copy(); out.update(to_dict()))" — but only review_planning was fixed.
```

**Severity:** high · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Add "externalStateDependencies" to the preserve tuples in threat_tooling.py:1703 and spec_reconstruction.py:1135 (and trust_boundaries.py:458 for re-runs), and add the same regression test as tests/test_review_planning.py:280. A more robust fix is to make the merge at the call sites key-wise (only update keys the producer actually owns) instead of a blanket `to_dict()` update.

---

### 21. [P2 tests] Harness gen never fed real vm-diff / msg-lifecycle artifacts

**File:** `tests/test_scenario_harness_generator.py:240`

**Claim.** The scenario-harness tests feed `_gen_from_vm_diff` and `_gen_from_message_lifecycle` only hand-built dicts using keys (`description`, `severity`) that the real producers never emit, so both generators silently emit content-free harnesses on every real run and no test notices.

**Evidence.**

```
Run the real p2 producers and feed their artifacts to `generate_scenario_harnesses`. `VmSemanticDiffReport(mismatches=[SemanticMismatch(id='M-1', category='arithmetic', difference='u128 saturating vs uint256 wrapping', impact='silent value loss', riskScore=0.9)]).to_dict()` yields exactly one harness: `id='H-vm-0'`, `title='Harness: VM mismatch — diff-0'`, `actionSteps=['Exercise boundary: diff-0']`, `severity='medium'` — `SemanticMismatch` (models.py:4767) has no `description`, no `mismatch` and no `severity` field, so scenario_harness_generator.py:290-291 falls all the way through to the `f"diff-{idx}"` placeholder and the `"medium"` default. Every mismatch's actual content is dropped. Same for message lifecycle: `MessageLifecycleReport(edgeCases=[EdgeCaseScenario(title='replay same nonce', severityHypothesis='critical')])` produces `H-msg-0` with `severity='medium'` because `EdgeCaseScenario` (models.py:4863) carries `severityHypothesis`, not `severity` (scenario_harness_generator.py:256). Downstream p5 harness prioritisation therefore sees a critical replay edge case as medium.

The file's own docstring (lines 1-9) states the tests "feed the *real* upstream artifact shapes — produced by OAppIntegrationReport / ConfigInteractionReport / AssumptionLivenessReport .to_dict()" — it names 3 of the 6 registered generators and omits exactly the two that are broken. The only message-lifecycle test (line 240-248) writes `{"edgeCases": [{"description": "e-a"}]}` and asserts only the generated ids; `_gen_from_vm_diff` is never exercised by any test in the repo (grep for `mismatches`/`diffs` near `priorArtifacts` across tests/ returns nothing). Confirmed by mutation: deleting the `if not isinstance(diffs, list)` guard at scenario_harness_generator.py:285 and the `if not isinstance(diff, dict)` guard at :288 leaves tests/test_scenario_harness_generator.py + tests/test_cli_mcp_integration.py fully green. Confirmed empirically by running both real producers' `to_dict()` through `generate_scenario_harnesses`.
```

**Severity:** high · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Add two tests that build `VmSemanticDiffReport(mismatches=[SemanticMismatch(...)])` and `MessageLifecycleReport(edgeCases=[EdgeCaseScenario(...)])`, serialise with `.to_dict()`, and assert the harness title/severity carry the mismatch's `difference`/`impact` and the edge case's `severityHypothesis`. Then fix `_gen_from_vm_diff` to read `difference`/`impact`/`riskScore` and `_gen_from_message_lifecycle` to read `severityHypothesis`.

---

### 22. [P2 tests] 4/5 attack-tree tests are clingo-gated; CI never installs clingo

**File:** `tests/test_attack_tree_asp.py:38`

**Claim.** Four of the five tests in the attack-tree ASP suite are `@pytest.mark.skipif(not ata.HAS_CLINGO)` and CI installs only `.[dev]` / `.[dev,sim]` — never `.[solvers]` — so the entire cut-set enumeration engine, the MCP tool and the artifact write are never executed anywhere.

**Evidence.**

```
Any regression in `_flatten` (attack_tree_asp.py:35), `_minimal` (:82), the cut-set ranking (:120-123), the mitigated/DEFENSE exclusion (:52), or the `attack_scenarios` MCP tool + `attack-scenarios.json`/`.md` write ships green. E.g. swapping the `and_node`/`or_node` emission at attack_tree_asp.py:60 would make every AND tree enumerate as an OR tree — reporting single-leaf attack scenarios where all leaves are actually required — and `pytest tests/test_attack_tree_asp.py` still reports `1 passed, 4 skipped`. Two of the four skipped tests do not need clingo at all: `_flatten` and `_minimal` are pure and run fine without it (verified: `_flatten` on a 2-child OR returns `(['or_node(0).','leaf(1).','child(0, 1).','child(0, 2).','root(0).'], {1:'a'}, {1:3}, 1)`).

`pytest tests/test_attack_tree_asp.py -q` → `1 passed, 4 skipped` (`SKIPPED [4] clingo not installed`). `python3 -c 'import clingo'` → ModuleNotFoundError. pyproject.toml:57 puts clingo behind the `solvers` extra; .github/workflows/ci.yml lines 26, 58, 94 install `.[dev]` and `.[dev,sim]` only. Separately, the `_MAX_LEAVES = 18` truncation branch (attack_tree_asp.py:14, :116-118) and the `truncated` field it feeds into the artifact and the renderer (render.py:964) have no test at all, clingo present or not.
```

**Severity:** high · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Move `_flatten` / `_minimal` assertions into ungated unit tests (they are clingo-free), add a `>18`-leaf tree test for the `truncated` path, and either add `.[solvers]` to one CI job or mark the clingo-dependent tests xfail-strict so their permanent inertness is visible.

---

### 23. [P2 tests] 3 of 5 privilege-escalation patterns have no test

**File:** `tests/test_threat_outputs.py:233`

**Claim.** `TestGenerateEscalationPaths` covers only the multi-actor-combo and parameter-cascading patterns; the instant-steal, freeze-then-drain and drain-then-brick chains in `_generate_escalation_paths` are entirely unverified, despite the class comment asserting they were "present".

**Evidence.**

```
Applied a triple mutation: invert the instant-steal guard at threat_outputs.py:156 (`if not s.timelocked:` → `if s.timelocked:`, so timelocked stealers emit the 'no timelock delay' hypothesis and un-timelocked ones emit nothing) and break the actor-pairing conditions at :166 and :177 (`and` → `or`, so chains fire for unrelated actors and for a function paired with itself). `pytest tests/test_threat_outputs.py tests/test_cli_mcp_integration.py -q` → 111 passed. `grep -rn 'freeze-then-drain|drain then destroy|no timelock delay' tests/` returns nothing.

Applied that exact triple mutation and re-ran; 111 passed, 0 failed. The class comment at tests/test_threat_outputs.py:234-236 reads "the escalation-path generator must cover all 5 doc 2.4 §4.5 patterns. Instant-steal / freeze-then-drain / drain-then-brick were present; 'multi-actor combo' and 'parameter cascading' were missing" — but no test in the repo filters on those three hypothesis texts (grep for 'freeze-then-drain' / 'drain then destroy' across tests/ returns nothing). `test_multi_actor_combo_generated` does construct an un-timelocked stealer but filters with `if "multi-actor combo" in h.hypothesis`, so the instant-steal hypothesis it also produces is discarded unchecked.
```

**Severity:** high · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Add three tests with minimal privilege matrices: (a) un-timelocked canSteal actor → expect the instant-steal hypothesis and assert a timelocked one produces none; (b) same-actor freeze+drain pair → expect freeze-then-drain and assert a different-actor pair does not; (c) same for drain-then-brick, including the `f.function != s.function` guard.

**Why it matters.** The escalation paths are the p4/p5 hypothesis seed. The suite would stay green while the generator misses every real instant-drain admin key and invents cross-actor chains — the highest-signal output of 2.4 is completely unpinned.

---

### 24. [P2 threat-tooling] node_modules/lib filter tests the absolute path, not the repo-relative one

**File:** `src/audit_core/phases/p2_threat_modeling/threat_tooling.py:337`

**Claim.** `run_certora_check` and `run_kontrol` filter discovered spec files with `"lib" not in f.parts` on the *absolute* path returned by `repo.rglob`, so any ancestor directory of the repo named `lib` or `node_modules` excludes every spec file in the target and the tool reports "no specs found".

**Evidence.**

```
Clone the audit target under a path with a `lib` component — e.g. `/work/lib/myprotocol` (both the CLI at cli.py:2158 and the MCP `_resolve` pass an absolute, resolved repo path). The repo contains `certora/specs/Vault.spec` and `kontrol.toml`. `repo.rglob("*.spec")` yields `/work/lib/myprotocol/certora/specs/Vault.spec`, whose `.parts` contains `'lib'`, so the comprehension at lines 335-338 drops it. I reproduced exactly this: with the repo at `<tmp>/lib/myprotocol`, `run_certora_check` logs "no Certora CVL specs found, skipping" and returns `None`, and `run_kontrol` likewise returns `None`; copying the identical tree to `<tmp>/clean/myprotocol` makes both return their artifact names. The audit silently records that the target has no formal specs when it has them — a false "no coverage" signal into the p2 tool summary.

Lines 333-338 (`run_certora_check`) and 722-726 (`run_kontrol`) both use `f.parts`. The rest of the codebase uses the repo-relative form for exactly this exclusion — e.g. `standard_static_analyzers.py:1338` `if {"test", "lib", "node_modules"} & set(p.relative_to(repo).parts):`, plus `fork_delta.py:670`, `graph_analysis.py:1602`, `erc_compliance.py:623`, `dependency_scan.py:494`. threat_tooling.py is the outlier.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Use `f.relative_to(repo).parts` in both comprehensions (lines 337 and 725), matching the repo-wide convention.

---

### 25. [P2 cross-chain-scan] `set\w+` matches `settle`/`setup` → critical FP

**File:** `src/audit_core/phases/p2_threat_modeling/cross_chain_code_scan.py:193`

**Claim.** `_CONFIG_SETTER_SOL`'s `set\w+` alternative matches any identifier merely *beginning* with the letters "set", so permissionless business functions such as `settle()` and `setup()` become config surfaces and, lacking an owner modifier, are emitted as `critical` unguarded-config-setter findings.

**Evidence.**

```
`contract Settler { function settle(bytes32 orderId, bytes calldata proof) external { _verifyProof(orderId, proof); _payout(orderId); } function setup(address token) external { _init(token); } }` — a normal permissionless intent-settlement contract. Actual output of `scan_cross_chain_code`: `critical unguarded-config-setter L6 settle | Config setter 'settle' has no owner/admin guard; any caller may modify critical configuration` and the same for `setup` at L11. Neither function writes any configuration.

Line 193-195: `_CONFIG_SETTER_SOL = re.compile(r"\bfunction\s+(set\w+|update\w+|configure\w+)\s*\(")`; consumed at line 514 and turned into a `critical` at `_detect_unguarded_config_setter` (968-970). The sibling `_CONFIG_SURFACE_SOL` carries an explicit comment (196-197) about avoiding "false CRITICALs", so the same care is clearly intended here.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Require a camel-case boundary: `set[A-Z]\w*|update[A-Z]\w*|configure[A-Z]\w*` (plus an explicit `setUp`/`setup` deny-list if desired).

---

### 26. [P2 cross-chain-scan] Trailing \b after `(`-ending alternatives kills call-site matches

**File:** `src/audit_core/phases/p2_threat_modeling/cross_chain_code_scan.py:117`

**Claim.** In `_MSG_SEND_SOL`, `_MSG_RECV_SOL`, `_CLEAR_SOL` and `_RETRY_SOL` the alternation group is closed with `)\b` while several alternatives end in `\(`; a `\b` immediately after `(` requires the next character to be a word character, so multi-line calls (`(` at end of line), calls with a space after `(`, and zero-argument calls never match.

**Evidence.**

````
```solidity
function bridge(uint32 dstEid, bytes memory payload) external payable {
    _send(
        dstEid, payload, msg.sender
    );
    endpoint.clear(
        address(this), origin
    );
}
```
Actual `scan_message_patterns` output: exactly one hit — `send L16` on the *declaration* `function _send(uint32 a, ...)` — the real call site on L6 is missed and the `clear` lifecycle stage produces **no hit at all**. Directly verified: `_MSG_SEND_SOL` → `_send(\n` False, `_send( _dstEid, payload );` False, `_send(_dstEid, payload);` True, `bridge.send();` False; `_CLEAR_SOL` → `endpoint.clear(\n` False, `endpoint.clear( _origin, ...)` False; `_RETRY_SOL` → `retry(\n` False; `_MSG_RECV_SOL` → `_execute(\n` False. A missing `send` hit also removes the contract from `senders` in `_detect_cross_chain_relay_risk` (1384-1389), silently dropping relay/bridge findings.

Line 117-123 `\b(...|send\s*\(|_send\s*\(|...|_dispatch\s*\(|...)\b`; line 125-130 `...|_execute\s*\(|...)\b`; line 167-170 `\b(clear\s*\(|...)\b`; line 171-175 `\b(retry\s*\(|...)\b`.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Drop the trailing `\b` (the leading `\b` plus the literal `(` already anchors these), or split the `\(`-terminated alternatives into their own pattern without the trailing word-boundary assertion.

---

### 27. [P2 cross-chain-scan] _INSPECTOR_SOL matches receive handler `onMessageReceived`

**File:** `src/audit_core/phases/p2_threat_modeling/cross_chain_code_scan.py:225`

**Claim.** `_INSPECTOR_SOL` — the pattern that sets the `hasMessageInspector` OApp feature flag — includes `onMessageReceived`, which is a generic cross-chain *receive handler* name (it is also an alternative of `_MSG_RECV_SOL`, line 129), not a LayerZero message-inspector hook. Any bridge with an `onMessageReceived` handler is reported as configuring a message inspector.

**Evidence.**

```
`contract Bridge { ... function onMessageReceived(uint32 srcEid, uint64 nonce, bytes calldata message) external { ... } }` with no inspector anywhere. Actual `scan_oapp_features` output: `hasMessageInspector 11 function onMessageReceived(`, and `build_oapp_input_from_scan` yields `OAppIntegrationInput(..., hasMessageInspector=True, ...)`. That flag is consumed by `oapp_integration_misuse_analysis._gen_inspector_reject` (line 217: `if not inp.hasMessageInspector: return []`), which then emits a fabricated **high**-severity scenario `inspector-unexpected-reject` ("Message inspector rejects valid message") into the Phase-2 threat model for a protocol that has no inspector.

Line 225-228: `_INSPECTOR_SOL = re.compile(r"\b(lzReceiveAlert|MessageInspector|inspectMessage|preReceive|onMessageReceived)\b")` versus line 125-130 `_MSG_RECV_SOL = re.compile(r"\b(lzReceive|...|onMessageReceived)\b")` — the same token drives two unrelated conclusions.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Remove `onMessageReceived` from `_INSPECTOR_SOL` and replace it with the real inspector surface (`setMsgInspector`, `msgInspector`, `IOAppMsgInspector`).

---

### 28. [P2 environment-audit] Scope filter keyed on scope["files"]; scope.json uses "inScope"

**File:** `src/audit_core/phases/p2_threat_modeling/environment_audit.py:988`

**Claim.** All three scope filters in this module read `scope.get("files", [])`, but the Phase-0 `scope.json` artifact (`ScopeArtefact`) has no `files` key — it uses `inScope`. Every other scope-consuming module in the repo reads `inScope`. The filter therefore never fires, and the scans always cover every source file under the source root, including files Phase 0 explicitly put out of scope.

**Evidence.**

```
Phase 0 produces `scope.json` with `{"inScope": ["src/Vault.sol"], "outOfScope": ["src/mocks/MockOracle.sol"]}`. I ran `_scan_external_state_dependencies(repo, scope)` on a repo with `src/Vault.sol` (calls `oracle.latestAnswer()`) and `src/mocks/MockOracle.sol` (calls `feed.latestAnswer()`): the result contained BOTH entries — `[('src/Vault.sol','price','critical'), ('src/mocks/MockOracle.sol','spot','critical')]` — i.e. the deliberately out-of-scope mock is reported as a critical unvalidated price-feed dependency in threat-model.json. Passing the synthetic `{"files": ["src/Vault.sol"]}` (the only shape the tests use) correctly returns one entry, proving the filter code works but is keyed on a field no producer emits. The same dead filter also lets `_detect_enforcement` (line 1160) look for guards in out-of-scope files.

Lines 455, 988, 1160: `scope_files = scope.get("files", [])`. `models.py:124-140` `class ScopeArtefact(_Artefact)` fields: engagement, source, target, inScope, outOfScope, chains, actors, dependencies, upgradeModel, severityRubric, previousAudits, knownIssues, assumptions, diffScope — no `files`. `grep -rn 'scope\.get("files"' src/` matches only these three lines in this file, while ~30 other modules use `scope.get("inScope")` (e.g. `p3_automated_triage/standard_static_analyzers.py:186`, `p1_fingerprinting/surface_scan.py:600`). `tests/test_environment_audit.py:885` locks in the synthetic key: `_scan_external_state_dependencies(tmp_path, {"files": ["A.sol"]})`.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Read `scope.get("inScope") or []` (string-filtered, as `skeleton.py:259` does), keeping `files` only as a legacy fallback; update the tests to use a real `scope.json` shape.

---

### 29. [P2 environment-audit] Test .rs files scanned; enforcement located in #[cfg(test)] code

**File:** `src/audit_core/phases/p2_threat_modeling/environment_audit.py:198`

**Claim.** `_collect_rs_source_files`'s docstring claims it excludes "target/ and test directories" but the body only skips paths containing `target`; `_collect_enforcement_sources` also omits the `#[cfg(test)]` stripping its sibling `_scan_soroban_external_state_dependencies` does at line 473, so `_find_enforcement` satisfies assumptions from test-only code and reports a test file as the enforcement location.

**Evidence.**

```
A Soroban repo with production `contracts/vault/src/lib.rs` whose `pub fn transfer(...)` has NO `require_auth` (the real bug) plus `contracts/vault/src/test.rs` containing `#[cfg(test)] mod tests { pub fn transfer(env: Env, from: Address) { from.require_auth(); } }`. Reproduced: `_detect_enforcement([...], repo, {"inScope": ["contracts/vault/src/lib.rs"]}, is_soroban=True)` on "All token mutation functions call require_auth on the appropriate Address" returns `enforcedInCode=True, enforcementLocation='contracts/vault/src/test.rs:4'`. The scope narrowing did not prevent it.

Line 198 docstring vs lines 200-204 (only `if "target" in parts_lower: continue`). Line 1156 `candidates = _collect_rs_source_files(_find_rs_source_root(repo))` with no `#[cfg(test)]` stripping, contrasted with lines 472-478 in `_scan_soroban_external_state_dependencies` which does `re.sub(r"#\[cfg\(test\)\]\s*mod\s+\w+\s*\{.*", "", content, flags=re.DOTALL)`. `_find_enforcement` (lines 1179-1197) returns the first anchor+guard match across *all* files, with no requirement that it be the file/function the assumption concerns.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Actually implement the documented exclusion (skip `tests`, `test`, `benches`, `examples`, `target` path components and `*_test.rs`/`test.rs` filenames), reuse the `#[cfg(test)]` stripping helper from `_scan_soroban_external_state_dependencies`, and honour `scope["inScope"]` when narrowing candidate files.

**Why it matters.** Same outcome as the guard-regex defect — an unauthenticated-transfer assumption is closed out as enforced, pointing at a test module. The same shape applies on EVM when `_find_source_root` falls back to `repo` and guards in `test/`/`lib/` satisfy assumptions about the target.

**Related sites:** `src/audit_core/phases/p2_threat_modeling/environment_audit.py:1156`

---

### 30. [P2 environment-audit] Transient-storage try/catch entry inverts EIP-1153 revert semantics

**File:** `src/audit_core/phases/p2_threat_modeling/environment_audit.py:786`

**Claim.** The transient-storage entry "try/catch blocks do not clear transient storage on revert" → "Reverted sub-call leaves stale transient data observable by caller" states EIP-1153 backwards: transient writes in a call frame ARE rolled back when that frame reverts, so the described hazard cannot occur on a compliant EVM.

**Evidence.**

```
Audit any Cancun-era contract using `tstore`/`tload` inside `try { ... } catch { ... }`. `_assumptions_from_chain_checks` emits this pair into `threat-model.json  environmentAssumptions[]`, driving a p4 lane to hunt for "stale transient data observable by the caller after a reverted sub-call" — impossible, so the lane always closes as a non-finding. The genuine bug class is unlisted: because a revert DOES roll back the callee's TSTORE writes, a caller that reads transient state a reverted callee wrote sees nothing, and a transient reentrancy lock acquired in a frame that later reverts is silently released.

Lines 785-789: `assumption="try/catch blocks do not clear transient storage on revert"`, `breakageConsequence="Reverted sub-call leaves stale transient data observable by caller"`. Contrast the correctly-formed sibling at lines 780-784 (assumption: "clears at transaction end and is not shared across calls" → consequence: "Transient state persists within sub-calls…", i.e. what happens if the assumption is false). EIP-1153 mandates that transient storage writes are discarded at end of transaction and reverted along with the frame that made them.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Replace with `assumption="Transient storage writes are reverted with the frame that made them"` and `breakageConsequence="A transient reentrancy lock or cached value set in a frame that later reverts is silently discarded; a caller try/catching a sub-call cannot observe transient state the callee wrote"`.

**Why it matters.** The entry burns review time on an impossible hunt while hiding the real transient-storage hazard, and it inverts the table's own convention (the preceding entry at 780-784 correctly states the consequence of the assumption being false).

---

### 31. [P2 environment-audit] risk="critical" is unknown to boundary_analysis._RISK_ORDER

**File:** `src/audit_core/phases/p2_threat_modeling/environment_audit.py:947`

**Claim.** `_classify_risk` emits the vocabulary `critical`/`high`/`low`, but the documented downstream consumer `boundary_analysis.score_external_state_dependency_risk` ranks on `_RISK_ORDER = {"high":0,"medium":1,"low":2}` — a value environment_audit never produces (`medium`) and missing the one it produces for the worst cases (`critical`), which falls into the default bucket 9 and sorts last.

**Evidence.**

```
Feed `score_external_state_dependency_risk` a threat model with an unvalidated in-tx-manipulable `feed.latestAnswer()` (risk `critical`) and an unvalidated `tok.balanceOf()` (risk `high`), each with a matching confirmed lead. Verified output order: `high src/Bal.sol` then `critical src/Oracle.sol` — the critical oracle-manipulation surface ranks behind a balance read, contradicting the function's own docstring at line 586 ("Returns a list sorted by risk descending"). A `low` entry also outranks the critical one. The Soroban scanner at environment_audit.py:503 emits the same three-value vocabulary.

environment_audit.py:943-948 `_classify_risk` returns `"low"` / `"critical"` / `"high"`; line 503 in the Soroban scanner likewise emits `"critical"`. boundary_analysis.py:598 `_RISK_ORDER = {"high": 0, "medium": 1, "low": 2}` and line 651 `results.sort(key=lambda e: _RISK_ORDER.get(str(e.get("risk", "")).lower(), 9))`. `environment_audit` is the only producer of these `risk` values. Note the consumer is currently only reachable by direct call/tests, not from a CLI/MCP orchestrator, which bounds the blast radius.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Add `"critical": -1` to `_RISK_ORDER` (and keep `medium` for other producers), or centralise the risk vocabulary in one shared enum used by both producer and consumer. Add a test asserting a critical entry sorts ahead of high/medium/low.

**Why it matters.** The ranking exists so the reviewer looks at the worst external-state dependency first; today it guarantees the worst one is looked at last.

**Related sites:** `src/audit_core/phases/p2_threat_modeling/boundary_analysis.py:598`, `src/audit_core/phases/p2_threat_modeling/environment_audit.py:503`

---

### 32. [P2 spec-reconstruction] TypeError when entryFunctions/exitFunctions is a bare string

**File:** `src/audit_core/phases/p2_threat_modeling/spec_reconstruction.py:1000`

**Claim.** `run_spec_reconstruction` does no type coercion on inherited artefact fields: `_extract_invariants` assumes `entryFunctions`/`exitFunctions` are lists, and `_detect_spec_drift` calls `p.lower()` directly on each actor power — either shape aborts the whole 2.3 phase before any artefact is written, while sibling code in the same file coerces the identical data with `str(...)`.

**Evidence.**

```
(a) attack-surface.json with `lifecycle: [{"state":"Open","entryFunctions":"open","exitFunctions":["close"]}]` → `TypeError: can only concatenate list (not "str") to list` at line 1000 (`related=[state] + entries[:2] + exits[:2]`); the `isinstance(ls, dict)` guards at 991-992 only type-check the container. Even without the crash, `", ".join(entries[:3])` char-iterates the string into "State 'Open' can only be entered via [o, p, e]". (b) actors.json with `{"name":"Owner","powers":[{"action":"setFee"}]}` plus a non-empty `feeExtractionPoints` → `AttributeError: 'dict' object has no attribute 'lower'` at line 741. Both reproduced; no threat-model.json / invariants.json is written in either case.

Lines 991-1000: `entries = ls.get("entryFunctions", []) if isinstance(ls, dict) else []` guards the *container* type but never the *field* type, then `entries_str = ", ".join(entries[:3])` and `related=[state] + entries[:2] + exits[:2]`. Contrast p4 lifecycle_review.py:73-86 `_as_str_list` ("``entryFunctions: \"open\"`` becomes ``[\"open\"]`` rather than being char-iterated", #1921), which consumes the same field from the same artefact.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Add a shared `_as_str_list(v)` coercion (mirroring p4's) and apply it to `entryFunctions`/`exitFunctions`; change line 741 to `str(p).lower()`. Add a regression test feeding scalar-valued lifecycle fields and dict-valued actor powers.

**Why it matters.** p4's `lifecycle_review._as_str_list` exists precisely because `entryFunctions: "open"` occurs in the wild, and `_extract_invariants:944` / `_extract_soroban_invariants:614` already do `str(power).lower()` over the same list — so p2 crashes on data the rest of the pipeline is built to tolerate.

**Related sites:** `src/audit_core/phases/p2_threat_modeling/spec_reconstruction.py:741`

---

### 33. [P2 spec-reconstruction] p2 _looks_checkable drifted from p5 twin; emits uncompilable assert

**File:** `src/audit_core/phases/p2_threat_modeling/spec_reconstruction.py:793`

**Claim.** `_looks_checkable` claims to mirror `invariant_harness._looks_checkable` but only requires the bare word `target`, while the p5 twin was tightened (#1801) to require a real `target.` member access — so p2 promotes prose into the first-class `expression` field and p5 asserts it verbatim, producing an Invariants.t.sol that does not compile.

**Evidence.**

```
threat-model.json with a trust boundary named `"Vault -> target settlement queue"` (arrow-style names are ordinary; the name hits the queue/settlement filter at line 964). p2 builds "State transitions in 'Vault -> target settlement queue' only move forward"; `_looks_checkable` sees `>` (from `->`) plus the word `target` → True, so `_populate_invariant_expressions` writes the prose into `expression`. p5 `invariants_from_artefacts` takes `expression` as-is (it only re-gates when empty, invariant_harness.py:947) and emits `assertTrue(State transitions in 'Vault -> target settlement queue' only move forward, "lc-vault-->-target-sett");`. Reproduced end to end; p5's own gate returns False for the same text.

spec_reconstruction.py:793 `return bool(_CHECKABLE_OP_RE.search(e)) and re.search(r"\btarget\b", e) is not None` vs invariant_harness.py:896-914 `_TARGET_MEMBER_RE = re.compile(r"\btarget\s*\.\s*[A-Za-z_]")` with the comment "Free-form prose ... uses the word 'target' but no member access, so it stays a reviewer stub rather than emitting an assertTrue(...) that would not compile. (#1801)". The p2 docstring at lines 784-790 still asserts it "Mirrors the p5 harness gate".
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Import p5's `_TARGET_MEMBER_RE` (`\btarget\s*\.\s*[A-Za-z_]`) rather than re-implementing, or better, have both modules call one shared `_looks_checkable` in a common helper so the gates cannot drift again. Add a test asserting the two gates agree on a corpus of boundary-derived descriptions.

**Why it matters.** A non-compiling generated invariant suite blocks the whole of Phase 5 for that target, and the failure is silent until `forge build`.

---

### 34. [P2 spec-reconstruction] Missing scribble binary fabricates 'no annotation' drift findings

**File:** `src/audit_core/phases/p2_threat_modeling/spec_reconstruction.py:39`

**Claim.** `_run_scribble_docgen` returns `[]` when the `scribble` binary is absent — indistinguishable from "the repo has no annotations" — and the caller unconditionally feeds that into `_check_scribble_spec_coverage`, so an uninstalled tool is reported to the client as protocol spec drift. The annotation extraction is a pure text scan that never needs the binary.

**Evidence.**

```
An ERC-4626 vault repo whose sources carry `/// #invariant` and `/// #if_succeeds` annotations for deposit/withdraw/redeem, with `scribble` not on PATH (the normal case; `doctor` lists it as missing). Reproduced: threat-model.json gains three low-severity `specDriftFindings` with `layer="scribble annotations vs flow specs"`, `actual="No matching Scribble annotation found"` for deposit, withdraw and redeem — all three of which *are* annotated.

Lines 39-41 `if not which("scribble"): _log(...); return []` short-circuits the pure `sol.read_text()` annotation scan at lines 52-62 (which needs no binary — the binary is only used for the optional `save_raw` docgen dump at 65-70). Line 1110-1111 then calls `_check_scribble_spec_coverage(annotated_flows, flow_specs)` unconditionally, and lines 96-102 emit one finding per unmatched flow.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Move the `which("scribble")` guard down so the annotation text scan always runs, and only skip the subprocess/`save_raw` step when the binary is absent. Have the function return a (annotations, skipped) pair so `_check_scribble_spec_coverage` can no-op with a `skippedReason` rather than emitting drift.

**Why it matters.** This inverts the repo's graceful-degradation contract: instead of a `skippedReason`, a missing binary manufactures false client-facing findings. Line 39-41 short-circuits before the pure `sol.read_text()` scan at 52-62; the binary is only needed for the optional `save_raw` dump at 65-70.

---

### 35. [P2 assumption-liveness] Object-valued assumption lists become Python dict reprs in the ledger

**File:** `src/audit_core/phases/p2_threat_modeling/assumption_liveness_analysis.py:275`

**Claim.** `import_assumptions_from_artifacts` assumes every value under an assumption key is a list of strings and does `str(v)` on each element, so for artifacts whose assumptions are objects the ledger row's `statement` becomes a Python `repr` of a dict, and the classifiers key off unrelated fields of that repr.

**Evidence.**

```
`oapp-integration-misuse.json` is run immediately before `assumption_liveness_analysis` in the documented cross-chain lane (docs/phases.md:218), and `OAppIntegrationReport.assumptions` is `list[ProtocolAssumption]` (models.py:5107) with fields id/assumption/surface/violationImpact/checkType/invariant/notes. Verified: the resulting ledger row has `statement == "{'id': 'PA-001', 'assumption': 'lzReceive is only callable by the endpoint', 'surface': 'lzReceive', 'violationImpact': 'spoofed messages', ...}"` and `impactClass == 'exploitability'` — chosen by the keyword "spoof" inside *violationImpact*, not the assumption. The repr is emitted verbatim into the `assumption-liveness.md` ledger table.

Line 272-277: `val = data.get(key)` / `if isinstance(val, list): extracted.extend(str(v) for v in val if v)` — no branch for dict elements, whereas `elif isinstance(val, str)` handles the scalar case.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Add a dict branch to the extraction: when an element is a mapping, pull `assumption` (falling back to `statement`/`description`/`text`) and carry `violationImpact` into a separate field rather than concatenating it into the statement. Add a test importing a real `OAppIntegrationReport.to_dict()`.

**Why it matters.** The delivered markdown ledger shows Python dict reprs to the client, and the impact classification is driven by whichever field happens to contain a keyword rather than the assumption statement.

---

### 36. [P2 assumption-liveness] \block(ed|s)?\b also matches the benign verb "lock"/"locks"

**File:** `src/audit_core/phases/p2_threat_modeling/assumption_liveness_analysis.py:77`

**Claim.** Two `liveness-failure` keywords over-match: the word-anchored stand-in for "locked" is `\block(ed|s)?\b` (the `(ed|s)?` group is optional, so it matches the bare verb "lock"/"locks"), and `"blocks"` at line 61 is a plain substring that matches the plural chain-block noun — the exact mislabel the comment two lines above says #982 removed when it dropped bare `"block"`.

**Evidence.**

```
(a) `manualAssumptions=["Users lock tokens for 4 years; the owner sets the multiplier"]` → `_classify_impact` returns `liveness-failure` (matched on "lock") and `_classify_recoverability` returns `privileged-recovery` (matched on "owner"), so `_gen_expensive_recovery` (line 548) emits a **high**-severity `expensive-recovery-path` scenario for a plain vote-escrow staking assumption. Same for "Admin can lock tokens for governance staking" and "The vault locks deposits per epoch". (b) `_classify_impact("Blocks are produced every 12 seconds")` → `liveness-failure`, while the singular "block production is every 12 seconds" correctly → `operational-friction` — and the guard test tests/test_assumption_liveness_analysis.py:270 only covers the singular. `environmentAssumptions=["The sequencer admin ensures blocks are produced every 2 seconds"]` likewise yields a high `expensive-recovery-path`.

Line 77: `"locked": re.compile(r"\block(ed|s)?\b")` — the `(ed|s)?` group is optional, so bare `lock` matches. The docstring at lines 71-74 claims the anchoring exists so "only the standalone word (and its common inflections) matches"; "lock"/"locks" is a different word sense (voluntary lock-up) from the intended "locked" (funds stuck), and pre-#1834 the substring test `"locked" in low` did not match either of them.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Tighten to `\blocked\b` (or `\block(?:ed|ing)\b|\blockup\b`) so the bare verb no longer matches, and drop `"blocks"` from `_IMPACT_KEYWORDS['liveness-failure']` in favour of a word-anchored phrase like `\bblocks (?:the|all|users)\b`. Extend the guard test to the plural and to the bare-verb lock phrasings.

**Why it matters.** Both paths manufacture High-severity liveness scenarios from entirely benign staking and block-time assumptions — precisely the spurious-High class #982 and #1834 were fixed to prevent, reintroduced through inflections the guards don't cover.

**Related sites:** `src/audit_core/phases/p2_threat_modeling/assumption_liveness_analysis.py:61`

---

### 37. [P2 assumption-liveness] Keyword "blocks" re-introduces the #982 block-production mislabel

**File:** `src/audit_core/phases/p2_threat_modeling/assumption_liveness_analysis.py:61`

**Claim.** The `liveness-failure` keyword list carries `"blocks"` as a plain substring to catch "the protocol blocks X", but it equally matches the plural chain-block noun — the exact mislabel the comment two lines above says #982 removed when it dropped bare `"block"`.

**Evidence.**

```
`_classify_impact("Blocks are produced every 12 seconds")` returns `liveness-failure` (verified) — the comment at lines 57-58 states that "block production" must not be classified this way, and the guard test only covers the singular phrasing (`test_block_substring_not_liveness`, tests/test_assumption_liveness_analysis.py:270). Escalating: `environmentAssumptions=["The sequencer admin ensures blocks are produced every 2 seconds"]` classifies `liveness-failure` + `privileged-recovery`, so `_gen_expensive_recovery` emits a **high**-severity `expensive-recovery-path` scenario for a normal block-time assumption.

Line 61: `"liveness-failure": ["stuck", "halt", "blocked", "blocks", ...]` with the #982 comment on lines 57-58 explaining that bare "block" was removed because it "greedily matched 'block.timestamp', 'block production' …".
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Word-anchor the verb sense, e.g. add `"blocks"` to `_WORD_ANCHORED` with a pattern that requires a following object (`\bblocks\s+(?:the|all|users|withdraw)`), or drop `"blocks"` and keep only `"blocked"`.

---

### 38. [P2 assumption-liveness] Import mutates the caller's input and escapes the duplicate check

**File:** `src/audit_core/phases/p2_threat_modeling/assumption_liveness_analysis.py:895`

**Claim.** `analyze_assumption_liveness` runs `_validate_input` *before* importing prior-phase assumptions and then writes the imported list back onto the caller's input object, so imported duplicates are never reported and a second call on the same input keeps growing the ledger.

**Evidence.**

```
Two prior artifacts each containing `{"assumptions": ["Oracle price feed is always fresh"]}` plus the same statement passed manually. Verified: the ledger holds three identical rows A-001/A-002/A-003, `report.validationErrors == []` (the `Duplicate assumption` check at 749-752 already ran on the pre-import input), and the `stale-price-feed` scenario lists all three ids as distinct triggering assumptions. Calling `analyze_assumption_liveness(inp)` a second time on the same object returns 5 rows, because line 895 mutates `inp.environmentAssumptions` in place (`AssumptionLivenessInput`, models.py:5347, is a plain mutable dataclass).

Line 888 `errors = _validate_input(inp)` precedes lines 891-895 `if inp.priorPhaseArtifacts: ... inp.environmentAssumptions = list(inp.environmentAssumptions) + imported`.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Build a local `assumptions = list(inp.environmentAssumptions) + imported`, run `_validate_input` against that merged list, and never assign back to `inp`. Deduplicate imported statements against the manual ones. Add a test asserting two consecutive calls on one input object produce identical ledgers.

**Why it matters.** Duplicate ledger rows inflate the coverage count a reviewer uses to judge how much of the assumption surface was analysed, and the in-place mutation makes the function non-idempotent — a re-run in the same process silently produces a different artifact.

---

### 39. [P2 state-machine] Guard ranges span modifier bodies, mis-attributing their requires

**File:** `src/audit_core/phases/p2_threat_modeling/state_machine_analysis.py:425`

**Claim.** `_extract_guards` splits the file into ranges `[function_start, next_function_start)`, but `_RE_FUNCTION` (line 94) matches only `function|constructor|receive|fallback` — never `modifier` — so a `require(state == X)` inside a modifier declared after a function is attributed to that function.

**Evidence.**

````
```solidity
contract Vault {
  enum Status { Created, Active, Closed }
  Status public state;
  function emergencyClose() external { state = Status.Closed; }
  modifier onlyActive() { require(state == Status.Active, "not active"); _; }
  function pause() external onlyActive { state = Status.Created; }
}
```
Verified: `_extract_guards` returns `{'fromState':'Active','function':'emergencyClose','line':12}`, and the assembled transition is `StateMachineTransition(fromState='Active', toState='Closed', function='emergencyClose', guard='require(state == Active)')` — so the `unguarded-transition` risk for the genuinely unguarded `emergencyClose()` is suppressed and a phantom `Active -> Closed` edge is drawn. Moving the modifier above `emergencyClose` makes the finding reappear.

Lines 421-427:
```
func_matches = list(_RE_FUNCTION.finditer(text))
func_ranges: list[tuple[int, int, str]] = []
for i, fm in enumerate(func_matches):
    start = fm.start()
    end = func_matches[i + 1].start() if i + 1 < len(func_matches) else len(text)
```
Contrast the docstring of `_modifier_body` (471-480), which states this precise hazard ("stops it from bleeding past `}`/`_;` into a following function body … invent a phantom state guard") — the fix was applied only to `_extract_modifier_guards`.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Include `modifier\s+(\w+)` in the range-splitting regex (or subtract modifier bodies, via the existing `_modifier_body` helper, from the function ranges) so a modifier's requires are never booked to the preceding function. Add the ordering-sensitive fixture above as a regression test.

**Why it matters.** An unguarded emergency state transition — a classic access-control/state-machine bug — is silently marked guarded, and the result depends on declaration order. This is exactly the bug `_modifier_body` was introduced to fix for `_extract_modifier_guards`, left unfixed here.

---

### 40. [P2 message-lifecycle] config-era generator can never fire from CLI or MCP

**File:** `src/audit_core/phases/p2_threat_modeling/message_lifecycle_analysis.py:453`

**Claim.** `_gen_config_change_mid_flight` is gated on `_has_config_evidence`, which only inspects `channel.version`, `notes`, `channel.notes`, `inp.transitions` and `inp.states` — none of which any shipped entry point ever populates — so the `config-era-replay` scenario is unreachable in production even though the class is advertised in every artifact.

**Evidence.**

```
`audit-core message-lifecycle <repo> --protocol layerzero --nonce-semantics monotonic` on a repo containing `setSendLibrary()`, `setConfig()` and `abi.encode(...)` produces `edgeCases` = ['Verify twice','Commit twice','Clear twice','Replay under same nonce','Out-of-order nonce progression','Callback replay via retry path'] — no 'Config change mid-flight' — while `replayClasses` still lists `config-era-replay` with mitigations. All four `MessageLifecycleInput` construction sites (cli.py:2545, cli.py:2556, mcp_server.py:1707, and `build_message_input_from_scan` at cross_chain_code_scan.py:1499-1508) set none of the gating fields, even when `scan_report.configSurfaces` proves the config surface exists.

message_lifecycle_analysis.py:282-296 `_has_config_evidence` reads only inp.channel.version / inp.notes / inp.channel.notes / inp.transitions / inp.states. cli.py:2537-2560 `_cmd_message_lifecycle` constructs `ChannelDescriptor(protocol, sourceChain, destChain)` and `MessageLifecycleInput(channel, nonceSemantics, guidSemantics)` — the `--input-file` branch drops `version`, `notes`, `packetFields` and `payloadHashSemantics` too, so via the CLI the three encoding generators (lines 474, 496, 516) are dead as well. mcp_server.py:1707-1716 never sets any config-evidence field.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Have `build_message_input_from_scan` populate `notes`/`channel.version` from `scan_report.configSurfaces` (and pass them through the MCP and CLI paths), or broaden `_has_config_evidence` to accept a `configSurfaces` signal directly. Add a test that a scan with config surfaces yields the `Config change mid-flight` edge case.

**Why it matters.** Mid-flight config change is one of the highest-value cross-chain replay classes (the 2.7 config-interaction tool exists for it); the artifact names it as a covered replay class while the generator that would surface it can never fire.

---

### 41. [P2 config-interaction] Resolution traces labelled eras[0] but resolve to eras[-1] values

**File:** `src/audit_core/phases/p2_threat_modeling/config_interaction_analysis.py:740`

**Claim.** `resolve_config`'s `era` argument is a decorative label — it never filters which surfaces apply (`ConfigSurface` has no era field at all) — and `analyze_config_interactions` passes `inp.eras[0]`, so every trace is stamped with the *first* era while resolving to override values that `build_config_graph` places in the *last*.

**Evidence.**

```
`ConfigInteractionInput(surfaces=[ConfigSurface(name="sendLib", defaultValue="UlnV2", overrideValue="UlnV3", setterRole="owner", setter="owner")], eras=["era-old","era-new"])` yields `resolutionTrace(configKey="sendLib", era="era-old", resolvedValue="UlnV3")` while node `sendLib::override` carries era="era-new" and `sendLib::default` carries era="era-old". On the production MCP path `build_config_input_from_scan` emits `eras=["default","override"]` whenever any override-tier setter is found (cross_chain_code_scan.py:1587), so every rendered trace reads "**Era:** default" with "**Resolved:** <override:...>".

config_interaction_analysis.py:740 — `traces = trace_message_config("generic", inp.surfaces, era=inp.eras[0] if inp.eras else "")`. `resolve_config` (lines 162-191) accepts `era` and only copies it into `ResolutionTrace(era=era)` at line 190; nothing in the loop uses it. Contrast `build_config_graph` lines 81 and 95, which do assign `inp.eras[0]` to the default node and `inp.eras[-1]` to the override node.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Either give `ConfigSurface` an era (or era-range) field and actually filter in `resolve_config`, or — if era-aware resolution is out of scope — stop stamping a specific era on the trace and emit one trace per era with the era-appropriate value. Assert in a test that `trace.era` and the era of the node supplying `resolvedValue` agree.

**Why it matters.** The artifact asserts that in the old era a config key resolves to a value the same artifact says only exists in the new era — which is precisely the stale-config / in-flight-message question this module exists to answer.

---

### 42. [P2 oapp-misuse] lzReceiveAlert registered as a MessageLib-called OApp inspector hook

**File:** `src/audit_core/phases/p2_threat_modeling/oapp_integration_misuse_analysis.py:64`

**Claim.** The LayerZero hook registry describes `lzReceiveAlert` as an OApp "pre-hook message inspector" invoked by MessageLib; in LayerZero v2 it is a permissionless, event-only function on EndpointV2, and the real inspector surface (`IOAppMsgInspector.inspect`) is absent from the registry entirely.

**Evidence.**

```
`oapp-integration-misuse <repo> --protocol layerzero` writes the Hook Inventory row `| lzReceiveAlert | inspector | MessageLib | Yes | No |`. Every field is wrong: `EndpointV2.lzReceiveAlert(...)` is an unrestricted `external` function that only does `emit LzReceiveAlert(...)`, called by the Executor from a separate transaction to report a failed `lzReceive`. It is not implemented by the OApp, MessageLib never calls it, it cannot inspect or reject anything. Meanwhile `IOAppMsgInspector.inspect(bytes,bytes)` — set via `OFTCore.setMsgInspector` (onlyOwner) and called by the OApp inside `_buildMsgAndOptions` — never appears, so `_gen_inspector_reject`'s `targetHook="messageInspector"` (line 222) resolves to no inventoried surface.

Lines 63-67:
        IntegrationSurface(
            name="lzReceiveAlert", hookType="inspector", module="MessageLib",
            description="Pre-hook message inspector",
            callerRestriction="MessageLib", canRevert=True, mutatesState=False,
        ),
Verified live: `analyze_oapp_integration_misuse(OAppIntegrationInput(protocol='layerzero')).surfaces` → names ['lzReceive','lzCompose','lzReceiveAlert','setPeer','setDelegate']; no msgInspector/inspect surface. The same misconception is mirrored in the sibling scanner's `_INSPECTOR_SOL` regex (cross_chain_code_scan.py:226) which keys `hasMessageInspector` off `lzReceiveAlert|preReceive|onMessageReceived` and never matches `msgInspector`/`IOAppMsgInspector`/`setMsgInspector`, so a real OFT with an inspector is a false negative.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Remove the `lzReceiveAlert` inspector entry (or re-register it accurately as an EndpointV2 permissionless alert emitter with `hookType="event"`, `callerRestriction="none"`), and add `IOAppMsgInspector.inspect` as `hookType="inspector"`, `module="OApp"`, `callerRestriction="self (send path)"`, `canRevert=True`, `mutatesState=False`, set by `setMsgInspector` (onlyOwner).

**Why it matters.** The auditor is sent to review a hook that does not exist on the OApp and to look for a `MessageLib`-only caller restriction that is not there, while the genuine owner-controlled inspector surface is invisible in the inventory.

---

### 43. [P2 oapp-misuse] inspector-reject modeled as inbound censorship; it is a send-path view hook

**File:** `src/audit_core/phases/p2_threat_modeling/oapp_integration_misuse_analysis.py:226`

**Claim.** `_gen_inspector_reject` claims a rejecting message inspector censors/delays inbound messages and buckets it under "stuck-message"; in LayerZero v2 the inspector is called by the OApp on its own *send* path, so a rejection only reverts the sender's own transaction and no message ever exists to be stuck or censored.

**Evidence.**

```
`oapp_integration_misuse_analysis(repo, message_inspector=True)` emits `inspector-unexpected-reject` with `protocolConsequence="Valid messages censored or delayed"`, `oappConsequence="Legitimate traffic blocked; potential DDoS of service"`, harness "Deploy inspector that rejects based on payload length; send valid message matching rejection criteria", and line 657 files it under **Stuck-Message**. In LZ v2 `OFTCore._buildMsgAndOptions` does `if (msgInspector != address(0)) IOAppMsgInspector(msgInspector).inspect(message, options);` *before* `_lzSend`, so a reverting inspector reverts the user's outbound `send()` locally — no packet is emitted, nothing is verified, nothing on the receive side is affected.

Lines 219-236: `protocolConsequence="Valid messages censored or delayed"`, `oappConsequence="Legitimate traffic blocked; potential DDoS of service"`, `recommendedHarness=("Deploy inspector that rejects based on payload length; send valid message matching rejection criteria")`. Line 657: `"stuck-message": ["receiver-revert", "compose-failure", "inspector-reject"],`. Verified live: category `inspector-reject`, targetHook `messageInspector`, protocolConsequence `Valid messages censored or delayed`.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Reclassify to a send-side availability/centralisation scenario: `protocolConsequence="No packet is emitted; sender's transaction reverts"`, `oappConsequence="All outbound sends brick while the inspector rejects; owner can swap msgInspector at any time"`, move it out of the `stuck-message` outcome bucket (line 657) into a send-availability bucket, and change the harness to "set msgInspector to a reverting contract and assert send() reverts / assert onlyOwner on setMsgInspector".

**Why it matters.** An engineer following the harness builds a receive-side censorship test that can never reproduce, while the actual risk — an owner-set or misconfigured `msgInspector` bricking *all* outbound sends, and being swappable by the owner at any time — is never stated in the report.

---

### 44. [P2 oapp-misuse] partial-mutation scenario asserts an EVM-impossible outcome, always critical

**File:** `src/audit_core/phases/p2_threat_modeling/oapp_integration_misuse_analysis.py:174`

**Claim.** `_gen_receiver_partial_mutation` fires on every run and emits a `critical` scenario whose recommended harness checks whether a reverting receiver's own storage write persists — which the EVM guarantees it cannot — and whose precondition ("Protocol uses try/catch around receive") is false for LayerZero v2.

**Evidence.**

```
`analyze_oapp_integration_misuse(OAppIntegrationInput())` — exactly what the MCP tool builds when `scan_cross_chain_code` finds no OApp features — yields `riskSummary == 'critical — 1 critical OApp misuse scenario(s) detected'` for an input with zero detected features, because `_DEFAULT_SURFACES` (line 97) supplies a synthetic `receive` surface with `mutatesState=True` so the filter at line 160 is never empty. The harness reads "Deploy OApp that writes storage A, then reverts; check if storage A persists despite revert" — one possible outcome. And `EndpointV2.lzReceive` calls `ILayerZeroReceiver(_receiver).lzReceive{value: msg.value}(...)` with no try/catch, so a revert unwinds `_clearPayload` too and the message is NOT marked delivered — the opposite of the stated `protocolConsequence`.

Lines 160-180:
    recv = [s for s in surfaces if s.hookType == "receive" and s.mutatesState]
    if not recv: return []
    ... severity="critical",
        protocolConsequence="Protocol marks message delivered but OApp state is inconsistent",
        preconditions=["OApp performs multiple state writes before reverting",
                       "Protocol uses try/catch around receive"],
        recommendedHarness=("Deploy OApp that writes storage A, then reverts; check if storage A persists despite revert"),
Verified live: `analyze_oapp_integration_misuse(OAppIntegrationInput())` → scenarios [receiver-revert-receive (high), receiver-partial-mutation (critical)], riskSummary 'critical — 1 critical ...'. Note also that neither the CLI (cli.py:2625-2647) nor the MCP tool (mcp_server.py:1804-1814) ever populates `surfaces` or `annotations`, so the sibling false-positive control at line 129 (`annotations["<hook>:revert-safe"]`) is unreachable from any shipped entry point — both receive scenarios are unconditional in practice.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Only fire when a real receive surface with state mutation was detected (drop the default-surface fallback for this generator, or mark synthetic surfaces and exclude them). Rewrite the scenario to the real hazard — partial mutation across *separate* frames (a compose/retry path, or an OApp that itself try/catches an inner call) — and correct the precondition and `protocolConsequence` to "revert bubbles up; payload is not cleared and the message stays retryable".

**Why it matters.** Every run of the tool, including on targets with no OApp surface, reports a critical finding — destroying the signal value of `riskSummary` — and `scenario_harness_generator._gen_from_oapp_misuse` (158-161) copies `recommendedHarness` straight into a Phase-5 harness's `assertionSteps`, so the impossible assertion becomes a work item.

---

### 45. [P2 oapp-misuse] value-conservation assumption states >= but the invariant states ==

**File:** `src/audit_core/phases/p2_threat_modeling/oapp_integration_misuse_analysis.py:531`

**Claim.** The `value-conservation-send-receive` assumption text is `amountSent >= amountReceived + dust`, which cannot detect value destruction — the very impact the same record claims to cover — while its own `invariant` field states the correct `==` form; the weaker `>=` form is repeated in `_gen_decimal_conversion`'s client-facing mitigation note at line 348.

**Evidence.**

```
On an OFT (`hasDecimalConversion=True`) the artifact ships `ProtocolAssumption(assumption='amountSent >= amountReceived + dust on every transfer', violationImpact='Value created or destroyed across chains', invariant='assert amountSent == amountReceived + dustAccounted')`. A Phase-5 engineer who encodes the `assumption` field as written gets a property that passes for every value-destroying bug: an OFT that mints only half the sent amount on the destination satisfies `amountSent >= amountReceived + dust` and the invariant never fires, even though `_gen_decimal_conversion`'s `oappConsequence` is 'User receives less than expected'.

Lines 529-536:
        ProtocolAssumption(
            id="value-conservation-send-receive",
            assumption="amountSent >= amountReceived + dust on every transfer",
            surface="send/receive",
            violationImpact="Value created or destroyed across chains",
            checkType="protocol-assumption-check",
            invariant="assert amountSent == amountReceived + dustAccounted",
Line 348: "consider value-conservation invariant: amountSent >= amountReceived + dust"
Verified live: assumption `amountSent >= amountReceived + dust on every transfer` || invariant `assert amountSent == amountReceived + dustAccounted`.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Make `assumption` match `invariant`: `amountSent == amountReceived + dustAccounted on every transfer`. Fix the line 348 mitigation note to the same equality form. Add a test asserting the `assumption` and `invariant` fields of each `ProtocolAssumption` use the same relational operator.

**Why it matters.** Two fields of one record contradict each other, and the weak form is the one repeated in the mitigation the client reads — so the fuzz property most likely to be written is blind to half the bug class it targets.

---

### 46. [P2 boundary-analysis] SWC tag baked into bugClass defeats p3 rule-category selection

**File:** `src/audit_core/phases/p2_threat_modeling/boundary_analysis.py:530`

**Claim.** The promoted bug class is written as `bugClass="price-manipulation [SWC-120]"` — display metadata inside the identifier field — but p3's `select_rule_categories` matches `topBugClasses` by exact set intersection, so the tagged form matches nothing and the corresponding custom semgrep rule packs are never activated.

**Evidence.**

```
Two boundaries match price-manipulation and two match signature-replay → boundary_analysis promotes `[{'bugClass':'price-manipulation [SWC-120]'},{'bugClass':'signature-replay [SWC-117]'}]`. p3 `custom_pattern_matching._collect_tokens` (386-392) adds the lower-cased whole string as one token; `select_rule_categories` (409-411) does `tokens & triggers` where `CATEGORY_TRIGGERS["oracle"]` holds `"price-manipulation"`. Verified: tagged strings → `[]`; bare names → the oracle and signature categories. Nothing in p3 strips the ` [SWC-…]` suffix.

boundary_analysis.py:527-532 `swc_note = f" [{swc[0]}]" if swc else ""` … `bugClass=f"{bc}{swc_note}"`; threat_tooling.py:55-63 `_bug_class_name()` exists purely to strip that " [" suffix back off — p3 has no such normalisation.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Keep `bugClass` a bare identifier and move the SWC id to a separate `swc` field on `BugClass` (renderers can concatenate). Alternatively normalise in p3 by stripping a trailing ` [SWC-…]` before tokenising — but fixing the producer is the right layer. Add a cross-phase test that p2's promoted classes select the expected p3 rule categories.

**Why it matters.** The oracle and signature semgrep rule dirs are silently skipped whenever the threat model is the only signal for them. Worse, the sibling promoter `threat_tooling.run_stride_matrix` (line 619-622) emits the field BARE, so p3 behaviour depends on which producer won the dedup — and 2.1.2's tagged entry wins (threat_tooling.py:1717-1726).

---

### 47. [P2 boundary-analysis] Boundary recording a mitigation is scored as the risk it mitigates

**File:** `src/audit_core/phases/p2_threat_modeling/boundary_analysis.py:447`

**Claim.** `_match_boundary_to_patterns` is presence-only substring matching over the whole boundary text with no polarity handling, so a trust boundary whose text states that a defence is *present* fires the cluster describing that defence's absence — and counts as a distinct boundary toward the >=2-boundary promotion into `topBugClasses`.

**Evidence.**

```
p1 `control_plane_scan` emits the literal boundary string "reentrancy guard → contract (nonReentrant / ReentrancyGuard present)" whenever any file uses a guard (control_plane_scan.py:674-678), and `trust_boundaries._boundaries_from_actors` (59-67) turns it into a TrustBoundary. Verified: `run_boundary_analysis` then emits `"reentrancy guard → contract (nonReentrant / ReentrancyGuard present) — Reentrancy via token callback"` with description "Token callback crosses boundary before caller state is settled [SWC-107]" plus a DeFiHackLabs "known exploit pattern: reentrancy" cluster — on a protocol with no token callbacks at all.

boundary_analysis.py:441-448 `if any(kw.lower() in text for kw in keywords)` over `_boundary_text` (name + crossingData + validation + assumptions); pattern at line 127 keys on "reentr". The same species of bug was fixed once before — line 151-152: "Bare \"user\" was too broad — it tagged unrelated boundaries like \"User input ↔ panic/unwrap DoS\" with an accounting cluster. (#1828)".
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Add a negative-polarity filter: skip a match when the matched keyword's local context contains a presence marker (`present`, `uses`, `guarded`, `nonReentrant`), or have `control_plane_scan` stop encoding mitigation status inside boundary *names*. Regression-test the exact `(… present)` boundary string producing no reentrancy cluster.

**Why it matters.** Paired with any second reentrancy-matching boundary this promotes `reentrancy [SWC-107]` to `topBugClasses` ("Appears across 2 trust boundaries"), which p3 (rule selection, blind-spot clusters) and p7 (likelihood corroboration, threat_context.py:175-186) consume as a real signal. The presence of a mitigation is being read as evidence of the vulnerability.

---

### 48. [P2 trust-boundaries] Name-only dedup drops the higher-risk duplicate boundary

**File:** `src/audit_core/phases/p2_threat_modeling/trust_boundaries.py:397`

**Claim.** `_dedup_boundaries` keeps the first entry per boundary *name* and discards the rest, but `_ACTOR_BOUNDARY_TEMPLATES` deliberately maps several actors onto one name (owner and admin both → "Privileged role ↔ configuration"), so a later, higher-risk actor's boundary is silently thrown away instead of merged.

**Evidence.**

```
actors.json (emitted sorted by name at control_plane_scan.py:593) with a scope-defined `admin` (instant=False → riskLevel "medium") followed by a modifier-discovered `owner` (instant=True → riskLevel "high"). Verified: `run_trust_boundaries` returns exactly one boundary, `name='Privileged role ↔ configuration' risk='medium' validation='Actor: admin'` — the instant owner's high-risk boundary and its actor attribution are gone. Per-actor risk is computed at 87-89 and actor identity carried only in `validation` at 93, so neither survives the dedup.

trust_boundaries.py:395-403 dedups on `b.name` alone; the collision is built in by _ACTOR_BOUNDARY_TEMPLATES lines 27-28 ("owner" and "admin" share the name "Privileged role ↔ configuration"), while the per-actor risk is computed at lines 87-89 and the actor identity is only carried in `validation` (line 93). tests/test_trust_boundaries.py::test_deduplicates only asserts names are unique, never that the surviving entry is the riskier one.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Merge on name instead of first-wins: take `max(risk)` across colliding boundaries, union the actor names into `validation`, and union `assumptions`/`crossingData`. Add a test with admin(instant=False) + owner(instant=True) asserting a single high-risk boundary naming both actors.

**Why it matters.** Phase 2.1.2 then clusters and ranks that boundary as medium, so the instant admin-key path — the highest-likelihood centralisation risk on most targets — is under-prioritised in the review queue and the rendered threat model. Alphabetical actor ordering makes 'admin' beat 'owner' systematically.

---

### 49. [P2 review-planning] First substring match wins, so prefix-named contracts mask complex ones

**File:** `src/audit_core/phases/p2_threat_modeling/review_planning.py:348`

**Claim.** `_boost_by_complexity` breaks out of the complexity loop on the *first* contract name that substring-matches the entry point, regardless of that contract's score, so a shorter name that is a prefix of the real one (`Vault` vs `VaultManager`) shadows it and the high-complexity contract never gets boosted.

**Evidence.**

````
`complexity = {"Vault": 1, "VaultManager": 40}` with queue entry `ReviewQueueEntry(priority=3, entryPoint="VaultManager.deposit")`: `"vault" in "vaultmanager.deposit"` is True on the first iteration, the loop breaks with `score=1`, `1 >= threshold(40)` is False, priority stays 3. Verified that reversing the dict order correctly boosts to 2 — and `_run_solidity_metrics` inserts keys in whatever order the metrics JSON emits, so the outcome depends on tool output ordering. Prefix pairs (Vault/VaultManager, Token/TokenFactory, Pool/PoolManager) are ubiquitous.

Lines 348-352:
```
for contract_name, score in complexity.items():
    if contract_name.lower() in ep_lower or ep_lower in contract_name.lower():
        if score >= threshold and entry.priority > 1:
            entry.priority = max(1, entry.priority - 1)
        break
```
The `break` is unconditional on match, not on boost.
````

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Replace the first-match-and-break with a best-match selection: score all matching contract names and keep the longest matching name (or the maximum score), then apply the threshold once. Add a test with `{"Vault": 1, "VaultManager": 40}` in both dict orders asserting the same boosted priority.

**Why it matters.** The complexity boost is the mechanism that pulls the gnarliest contract to the top of the manual-review queue; it silently fails on exactly the multi-contract repos where it matters, non-deterministically.

---

### 50. [P2 render] vm-semantic-diff.md harness table renders empty Title/Category cells

**File:** `src/audit_core/render.py:1187`

**Claim.** `_render_vm_semantic_diff` builds the Suggested Harnesses table from `h.get("title")` and `h.get("category")`, but `SuggestedHarness` (models.py:4789-4794, the shape `vm_semantic_diff._generate_harnesses` writes) has `description`, `targetFunction` and `testStrategy` — no `title`, no `category`.

**Evidence.**

```
`PYTHONPATH=src python3 -m audit_core.cli --markdown vm-diff <repo> --source-chain evm --dest-chain solana` produces `p2_threat_modeling/vm-semantic-diff.md` whose "Suggested Harnesses (11)" table is 11 rows of `| HARNESS-VM-DIFF-001-0 |  |  |` — every Title and Category cell empty. Reproduced through `render._render_vm_semantic_diff` on a real `build_vm_semantic_diff_from_names('evm','solana')` artifact.

render.py:1186-1188 `["ID", "Title", "Category"], [[h.get("id", ""), h.get("title", ""), h.get("category", "")] ...]` vs models.py:4789-4794 `SuggestedHarness(id, mismatchId, description, targetFunction, testStrategy)`. The sibling invariants table two lines above (`id`/`description`/`category`) is correct because `SuggestedInvariant` does have those fields — the two renderers were copy-pasted and only one matches its model.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Change the headers to `["ID","Mismatch","Description","Test strategy"]` and read `h.get("mismatchId")`, `h.get("description")`, `h.get("testStrategy")`. Add a render test that asserts no cell in the harness table is empty for a real artifact.

**Why it matters.** The harness descriptions ("Fuzz callback boundary values on both EVM and Solana") exist only in the JSON and never reach the rendered report the auditor actually reads — the section is pure noise.

---

### 51. [P2 vm-semantic-diff] register_comparator silently no-ops for any category outside _CATEGORIES

**File:** `src/audit_core/phases/p2_threat_modeling/vm_semantic_diff.py:164`

**Claim.** `register_comparator(category, fn)` accepts any category string and stores it in `_COMPARATORS`, but `build_vm_semantic_diff` only ever looks up categories from the hard-coded 11-element `_CATEGORIES` list, so a comparator registered for anything else is never invoked and no error or warning is emitted.

**Evidence.**

```
I ran: `register_comparator("precompiles", fn)` then `build_vm_semantic_diff_from_names("evm", "solana")`. `fn` was never called (recorded call list empty) and the report contained only the 11 built-in categories — the caller gets a clean, apparently successful diff that silently omits the extension they registered. This is the exact extension point an integrator would use to add the precompile-availability / opcode-availability comparison this module is meant to cover, and it fails with no diagnostic. Contrast `register_framework_profile` (line 75), which works for arbitrary names.

vm_semantic_diff.py:164-166 `_COMPARATORS[category] = fn` with docstring "Register a custom comparator for *category*" (no restriction stated), vs. vm_semantic_diff.py:433-435 `for category in _CATEGORIES: comparator = _COMPARATORS.get(category, _default_comparator)` — the dispatch loop iterates the frozen `_CATEGORIES` list (lines 20-32), never `_COMPARATORS`.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Iterate `_CATEGORIES + [c for c in _COMPARATORS if c not in _CATEGORIES]`, or reject/warn on registration for an unknown category.

---

### 52. [P2 adversary-hypotheses] Collusion coalition filter drops same-named parties, yielding lone-actor cartels

**File:** `src/audit_core/phases/p2_threat_modeling/adversary_hypotheses.py:196`

**Claim.** `others = [n for n in names if n != who]` filters by name string rather than identity, so when two actors share a name it removes the actor *and* its twin — with only same-named parties the coalition collapses to a single actor, contradicting the docstring "a lone actor cannot form a cartel", and the strategy sentence is emitted with an empty partner list.

**Evidence.**

```
`run_adversary_hypotheses(repo, actors={"actors":[{"name":"Operator","trustLevel":"trusted"},{"name":"Operator","trustLevel":"trusted"}]})` emits `adv-22.3-operator` and `adv-22.3-operator-2`, each with `actors: ['Operator']` (length 1) and `strategy: "Operator coordinates off-protocol with  to act in lockstep ..."` — a dangling "with" from `', '.join([])` that goes straight into the report table via render.py's Strategy column. In the 3-actor case (two "Operator", one "User") each Operator hypothesis names only "User" and omits the other Operator — the most obvious cartel partner.

adversary_hypotheses.py:190 `names = [_name(a) for a in parties]`; :196 `others = [n for n in names if n != who]`; :201-209 `actors=[who, *others]` and `f"{who} coordinates off-protocol with {', '.join(others)} to ..."`. That duplicate names are expected is established by `_uniquify` (line 97-108), whose docstring exists specifically "so two actors sharing a name don't collide to identical hypothesis ids" — the same case is handled for ids and mishandled here.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Filter by index/identity (`others = [_name(b) for j, b in enumerate(parties) if j != i]`) rather than by name, and skip emitting the collusion hypothesis when `others` is empty. Add a test with two identically named trusted actors.

**Why it matters.** Two same-named privileged actors (two operators, two validators, two sequencers) is the canonical collusion surface, and it is exactly the case the generator drops the partner from — producing both malformed client-facing prose and a one-member "coalition".

---

### 53. [P2 CLI] CLI 2.6/2.8 handlers skip the auto-scan the MCP tools run

**File:** `src/audit_core/cli.py:2561`

**Claim.** `_cmd_message_lifecycle` and `_cmd_oapp_integration_misuse` build their inputs purely from flags/`--input`, whereas the MCP twins auto-scan the repo (`scan_cross_chain_code` + `build_message_input_from_scan` / `build_oapp_input_from_scan`) and embed a `codeScan` block — so the same target produces a different analysis and a different artifact schema depending on the entrypoint.

**Evidence.**

```
On one LayerZero-style repo: CLI `oapp-integration-misuse <repo> --protocol layerzero` writes scenarios=2, hostileProfiles=2, assumptions=2, `riskSummary: "critical — 1 critical ..."`; MCP `oapp_integration_misuse_analysis` on the same repo writes scenarios=3, hostileProfiles=3, assumptions=3, "2 critical" — the CLI misses a critical scenario because auto-detected feature flags (ordered nonce / trusted peer / compose hook) are never populated. For message-lifecycle the CLI produces transitions=13 vs MCP's 12 and never sets `payloadHashSemantics` at all (cli.py:2545-2560). Both CLI artifacts also lack the `codeScan` key that mcp_server.py:1719 and :1817 write.

cli.py:2522-2565 (`_cmd_message_lifecycle`) and cli.py:2611-2652 (`_cmd_oapp_integration_misuse`) contain no call to `scan_cross_chain_code`; mcp_server.py:1690-1720 and 1790-1818 do, and append `out["codeScan"] = scan_report.to_dict()`. Verified by running both code paths on the same repo and diffing the artifacts (counts above).
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Factor the scan-and-build step into a shared helper called by both handlers (defaulting to auto-scan, with flags overriding scanned values), set `payloadHashSemantics` on the CLI path, and append `codeScan` in both. Add a parity test asserting CLI and MCP produce the same keys and scenario counts for a fixture repo.

**Why it matters.** The repo's stated contract is CLI↔MCP parity; here an auditor running the CLI silently gets a weaker analysis and a schema a consumer of the MCP artifact would KeyError on.

**Related sites:** `src/audit_core/cli.py:2522`, `src/audit_core/cli.py:2611`

---

### 54. [P2 CLI] 5 p2 CLI subcommands have no MCP-matching name or alias

**File:** `src/audit_core/cli.py:7127`

**Claim.** docs/mcp-reference.md:383-390 and docs/contributing.md:100 state the surfaces are one-to-one with "MCP names snake-cased, CLI names dash-cased", but five p2 CLI subcommands are registered under a shortened name with no alias for the dash-cased MCP name, so the documented mapping does not resolve.

**Evidence.**

```
An agent (or the p2 checklist, which lists MCP tool names) follows the documented rule and runs `audit-core config-interaction-analysis ./repo`, `audit-core message-lifecycle-analysis ./repo`, `audit-core oapp-integration-misuse-analysis ./repo`, `audit-core assumption-liveness-analysis ./repo`, or `audit-core scenario-harness-generator ./repo`. argparse exits 2 with "invalid choice" for each — the capability is reachable via MCP but not under its documented CLI name.

Parsers at cli.py:7127 ("message-lifecycle", aliases ["mla"]), 7161 ("config-interaction", ["cia"]), 7191 ("oapp-integration-misuse", ["oim"]), 7217 ("assumption-liveness", ["al"]), 7242 ("scenario-harness", ["sh"]) vs MCP tools `message_lifecycle_analysis` (mcp_server.py:1665), `config_interaction_analysis` (:1723), `oapp_integration_misuse_analysis` (:1772), `assumption_liveness_analysis` (:1841), `scenario_harness_generator` (:1892). cli.py:7105 shows the intended pattern: `vm-diff` carries the alias `vm-semantic-diff` matching MCP `vm_semantic_diff` (docs/cli-reference.md:165), so the other five are simply missing theirs.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Add the dash-cased MCP name as an alias on each of the five parsers, the way `vm-diff` already does, and extend the parity guard tests to cover the non-`*-scan` phase tools.

---

### 55. [P2 docs] p2 doc states 17 tools; live p2 gate has 21

**File:** `docs/phases/p2-threat-modeling.md:93`

**Claim.** The Phase-2 doc states the p2 surface is 17 tools and its tool table omits four tools that are actually registered in the `p2` gating group, then claims `set_phase("p2")` narrows the visible surface to exactly that set.

**Evidence.**

```
An agent follows `docs/phases/p2-threat-modeling.md` to satisfy the repo's "completeness contract — run every tool that applies". The doc's table (9 core + 6 cross-chain conditional + 2 state-machine conditional = 17) never names `attack_scenarios`, `expected_policies`, `message_catalog` or `cross_instance_invariants`. Line 111-113 tells the reader `set_phase("p2")` "narrows the visible surface to this set", so the reader treats the 17 as exhaustive and silently never runs `expected_policies` — the tool that feeds the p4 spec-conformance lane — nor the `message_catalog` → `cross_instance_invariants` world model on a cross-chain target. The phase closes with four tools unrun and unrecorded, which is exactly the oversight the completeness contract exists to prevent.

Live registry: `collect_mcp()[2]['p2']` yields 21 names — adversary_hypotheses, assumption_liveness_analysis, attack_scenarios, boundary_analysis, checklist, config_interaction_analysis, cross_chain_code_scan, cross_instance_invariants, environment_audit, expected_policies, message_catalog, message_lifecycle_analysis, oapp_integration_misuse_analysis, review_planning, scenario_harness_generator, spec_reconstruction, state_machine_analysis, threat_outputs, threat_tooling, trust_boundaries, vm_semantic_diff. The generated `.claude/skills/p2-threat-model/checklist.md:7` correctly says "## MCP tools (21)" and `SKILL.md:14-23` correctly names `expected_policies`, `message_catalog`, `cross_instance_invariants` — so the skill surface and the phase doc disagree with each other.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Update the count to 21 and add rows for `attack_scenarios`, `expected_policies`, `message_catalog` and `cross_instance_invariants` to the tool table (the last three are already described in `.claude/skills/p2-threat-model/checklist.md`).

---

### 56. [P2 docs] Three p2 tools/subcommands/artifacts missing from all reference docs

**File:** `docs/mcp-reference.md:179`

**Claim.** `expected_policies`, `message_catalog` and `cross_instance_invariants` are registered p2 MCP tools with CLI subcommands and `_Artefact` models, but appear nowhere in `docs/mcp-reference.md`, `docs/cli-reference.md` or `docs/artifacts.md`; the mcp-reference p2 heading also states a hard count of 18 against a live 21.

**Evidence.**

```
Verified: `[k for k,v in mcp_server._GROUP_MAP.items() if 'p2' in v]` returns 21 tools including all three; docs/mcp-reference.md:179 reads `### \`p2\` — Threat modeling (18)` with exactly 18 rows. The CLI subcommands are registered at cli.py:7036 / 7053 / 7071 and the artifacts backed by `ExpectedPolicies` (models.py:2200), `MessageCatalog` (models.py:5213) and `CrossInstanceInvariants` (models.py:5253), yet `expected-policies.json` — already read by cli.py:944 — has no documented schema.

`grep -n 'expected_policies\|message_catalog\|cross_instance_invariants\|expected-policies\|message-catalog\|cross-instance' docs/artifacts.md docs/mcp-reference.md docs/cli-reference.md docs/phases.md` returns zero hits. docs/mcp-reference.md:179 reads "### `p2` — Threat modeling (18)"; the live group has 21. docs/cli-reference.md:146-164 lists 18 p2 subcommands; docs/artifacts.md:297-365 lists threat-model/attack-scenarios/invariants/adversary-hypotheses/checklist plus 8 conditional lanes and none of the three. `tests/test_readme_counts.py` only pins the two headline totals (README/AGENTS/tool-surface), not per-phase group counts, so nothing catches this.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Re-run the reference generator (`sync-references`) so the three tools, their CLI names and their artifact schemas appear, and let the p2 heading count come from the live registry rather than a hand-written literal — then the `test_readme_counts.py` guard will catch future drift.

**Why it matters.** docs/phases.md:236 designates these two files as the exhaustive catalogue of the phase's surface, and the repo's completeness contract requires an agent to enumerate and run every applicable tool. Three tools invisible in the catalogue are three tools that never get run or reconciled.

**Related sites:** `docs/cli-reference.md:146`, `docs/artifacts.md`

---

### 57. [P2 docs] Docs claim invariants carry stated/inferred/broken/untested status; no such field

**File:** `docs/phases/p2-threat-modeling.md:63`

**Claim.** Four docs state that each entry in `invariants.json` carries a `stated` / `inferred` / `broken` / `untested` status (or a "tested/untested flag"), but `InvariantEntry` has no such field and `spec_reconstruction` never emits one.

**Evidence.**

```
An auditor (or the `p5-dynamic` lead) reads "**The untested set is the hand-off to Phase 5** — it becomes the fuzz/formal target list" (line 64) and "each a list of `InvariantEntry` with a tested/untested flag" (line 123), then writes a filter such as `[i for i in inv['accounting'] if i['status'] == 'untested']` over the real `invariants.json`. Every entry raises `KeyError: 'status'` (or, with `.get('status')`, silently yields an empty list), so the p5 fuzz-target list comes out empty and the phase reports zero untested invariants on a target that has dozens. The real untested tracking lives in a different artifact entirely — `p4_manual_review/untested-invariants.json` (`UntestedInvariants`, models.py:4555) — which none of these four doc sites mention.

`InvariantEntry` (models.py:2162-2192) fields are exactly: id, description, category, related, confidence, source, expression, expressionLang — no status/tested field. All 21 `InvariantEntry(...)` constructions in spec_reconstruction.py (e.g. lines 586-603, 615-628, 641-690) pass only id/description/category/related. `grep -rn 'status="untested"\|"status": "untested"' src/` returns nothing. The same false claim repeats at docs/phases/p2-threat-modeling.md:22, :104, :123, docs/phases.md:213 and docs/cli-reference.md:161.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Either drop the status vocabulary from the five doc sites and point at `p4_manual_review/untested-invariants.json` as the untested hand-off, or add a real `status` field to `InvariantEntry` and populate it in `spec_reconstruction`.

---

### 58. [P2 tests] Vacuous: complexity/skip_tools tests only assert isinstance

**File:** `tests/test_review_planning.py:455`

**Claim.** `test_complexity_integration` and `test_skip_tools` both assert nothing but `isinstance(result, ThreatModel)` — a condition `run_review_planning` satisfies unconditionally — so the complexity-boost wiring and the `skip_tools` degradation switch they claim to cover are entirely unverified.

**Evidence.**

```
Mutation 1: replace `review_queue = _boost_by_complexity(review_queue, complexity)` (review_planning.py:501) with `pass`, deleting the whole complexity-driven prioritisation feature → `pytest tests/test_review_planning.py -q` → 60 passed. Mutation 2: invert `if not skip_tools:` → `if skip_tools:` at review_planning.py:496, so `skip_tools=True` now shells out to `solidity-code-metrics` and mkdirs `review-tools/` inside the audited repo while the default path skips prioritisation → `pytest tests/test_review_planning.py tests/test_cli_mcp_integration.py -q` → 116 passed.

Both mutations applied and re-run; 60 passed and 116 passed respectively, zero failures. `test_complexity_integration` mocks `_run_solidity_metrics` to return `{"Vault": 20}` and feeds `attackSurface: [{"target": "Vault.deposit"}]`, then never inspects `result.reviewQueue` — the mocked return value is never traced to any observable behaviour. `test_skip_tools` (line 447) passes `skip_tools=True` and asserts only the return type; it makes no assertion that the tool dir was not created or that `_run_solidity_metrics` was not called.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Assert behaviour: in `test_complexity_integration` assert the `Vault.deposit` entry's priority is strictly lower than without the complexity map; in `test_skip_tools` patch `_run_solidity_metrics` and assert it was NOT called and that no `review-tools/` directory was created.

**Why it matters.** These are the two tests whose names promise coverage of the feature that orders the manual-review queue and of the no-external-binaries contract; both are vacuous, which is precisely why the prefix-shadowing bug above went unnoticed.

---

### 59. [P2 tests] world_model delivery semantics only half-asserted; failable never tested

**File:** `tests/test_world_model.py:46`

**Claim.** `world_model.py`'s docstring calls the four per-edge delivery-semantics flags "load-bearing: get it wrong and a real replay/reorder bug becomes a miss or a false positive", but the suite asserts only the positive branch of three of them and never asserts `failable` at all.

**Evidence.**

```
Three independent semantic mutations each survive the full 13-test file: (1) hardcode `failable = False` (world_model.py:110-114) so every `MessageEdge` claims cross-chain messages cannot fail and p5 never builds a stuck-message harness; (2) strip the veto from `peer_auth = has_verify and "missing-peer-check" not in bug_cats` (:109) so a target whose scan already flagged `missing-peer-check` is reported `peerAuthenticated=True`; (3) replace the `sameAddressMap` loop in `_instance_count` (:242) with `for g in []:` so a multi-instance-by-same-address-map target reports `instanceCount` from `chains` alone and `scope=[]` on every cross-instance invariant. `pytest tests/test_world_model.py -q` → 13 passed in all three cases.

Applied all three mutations simultaneously; 13 passed, 0 failed. `grep -rn failable tests/` returns nothing — the flag is never asserted anywhere in the repo. `test_delivery_semantics_from_patterns` (line 46) asserts `ordered`/`replayProtected`/`peerAuthenticated` are `True` but not `failable`; the only negative test, `test_missing_replay_protection_reflected` (line 53), uses `no-replay-protection` — the sibling veto category `missing-nonce-check` (world_model.py:104) and `missing-peer-check` (:109) are never exercised. `_DSET` (line 31-34) sets both `sameAddressMap` and `chains`, so neither path to `instanceCount` is isolated, and no test asserts `CrossInstanceInvariant.scope`. Note that `failable` is additionally dead as written: the `or True` at :113 makes the two preceding disjuncts unreachable.
```

**Severity:** medium · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Add negative-branch tests: a scan with `missing-peer-check` in bug categories asserting `peerAuthenticated is False`; one with `missing-nonce-check` asserting `replayProtected is False`; an explicit `failable` assertion for both the retry-path and no-retry-path scans; and an `_instance_count` test driven only by `sameAddressMap`.

**Why it matters.** Mutation (2) is the module's own named failure mode — a missing peer check reported as authenticated is a direct security false negative in the cross-chain lane — and nothing in the suite would catch it.

---

### 60. [P2 cross-chain-scan] unguarded-receive reports the wrong function name

**File:** `src/audit_core/phases/p2_threat_modeling/cross_chain_code_scan.py:804`

**Claim.** `_detect_unguarded_receive` emits `function=hit.function`, where `hit` is the contract's *first* receive pattern hit, while `file`/`line`/`snippet` come from the `_RECEIVE_SIG_RE` match `m` — so a finding can point at one function and name a different one.

**Evidence.**

```
`contract Bridge` declaring an internal helper `function unlockTokens(address to, uint256 amount) internal` (matched as a `receive` pattern, line 129) *before* the real unguarded external handler `function onMessageReceived(...) external`. Actual emitted candidate: `critical unguarded-receive L11 function='unlockTokens' | snippet='function onMessageReceived('` — line 11 and the snippet are `onMessageReceived`'s, but the `function` field says `unlockTokens`, which is internal and not the reported attack surface. Any consumer of the artifact that keys on `contract`+`function` (report write-up, PoC scaffolding in p6) targets the wrong function.

Lines 775-778 build `receive_contracts` with `setdefault` (first hit wins); line 793 iterates `_RECEIVE_SIG_RE.finditer(text)` for the actual handler; line 804 then writes `function=hit.function` instead of the name captured by `m` (available as `m.group(1)`). The sibling `_detect_compose_ordering_review` does this correctly with `function=m.group(1)` (line 1212).
```

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Use `function=m.group(1)` in the `_detect_unguarded_receive` candidate, matching `_detect_compose_ordering_review`.

---

### 61. [P2 environment-audit] token::Client::new double-reported with contradictory inTxManipulable

**File:** `src/audit_core/phases/p2_threat_modeling/environment_audit.py:379`

**Claim.** `_RS_DEPENDENCY_PATTERNS` contains both `token::Client` (line 358) and `Client::new\b` (line 379), and the canonical Soroban idiom `token::Client::new(&env, &addr)` matches both; because the dedup key at line 497 is `(file, function, dep_type)`, one call site is emitted twice with mutually contradictory fields.

**Evidence.**

```
A Soroban contract with `let c = token::Client::new(&env, &token_id);` inside `pub fn withdraw(...)`. Verified: `_scan_soroban_external_state_dependencies` returns two entries for the one call site — `('contracts/vault/src/lib.rs','withdraw','token-client', inTxManipulable=True, risk='critical')` and `(...,'client-instantiation', inTxManipulable=False, risk='high')`. `token::StellarAssetClient::new` is unaffected (`\bClient::new\b` needs a non-word char before `Client`), so the duplication is specific to the most common form.

Line 358 `re.compile(r"token::Client")` (dep_type `token-client`, manipulable True) and line 379 `re.compile(r"Client::new\b")` (dep_type `client-instantiation`, manipulable False). The dedup key at line 497 is `(rel, func_name, dep_type)`, so differing dep_types both survive. `tests/test_environment_audit.py:1197-1198` asserts only `len(deps) >= 1` / `any(... == "token-client")`, so the duplicate is not caught.
```

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Make the patterns mutually exclusive — e.g. `(?<!token::)Client::new\b` for the generic instantiation pattern — or order the patterns and break after the first match per line so the more specific `token::Client` classification wins.

**Why it matters.** `externalStateDependencies[]` counts are inflated on every Soroban target (each token client double-counted), and a downstream consumer filtering on `inTxManipulable` gets both True and False for the same line.

---

### 62. [P2 spec-reconstruction] AttributeError on non-string actor power in fee-drift check

**File:** `src/audit_core/phases/p2_threat_modeling/spec_reconstruction.py:741`

**Claim.** `_detect_spec_drift` calls `p.lower()` directly on each actor power, while the same file's `_extract_invariants` (line 944) and `_extract_soroban_invariants` (line 617) coerce the identical data with `str(power)` — so a non-string power crashes the phase in one code path and works in the other.

**Evidence.**

```
actors.json contains `{"name": "Owner", "powers": [{"action": "setFee"}]}` and value-flow.json has a non-empty `feeExtractionPoints`. `run_spec_reconstruction` raises `AttributeError: 'dict' object has no attribute 'lower'` at line 741 — reproduced — and neither threat-model.json nor invariants.json is written. The invariant-extraction path over the very same `powers` list survives because it uses `str(power)`.

Line 740-741 `actor_powers.extend(a.get("powers", []))` / `fee_powers = [p for p in actor_powers if "fee" in p.lower()]` vs line 943-944 `for power in powers[:3]: power_slug = str(power).lower()...`. adversary_hypotheses.py:122 also coerces (`[str(p).lower() for p in (a.get("powers") or [])]`), so defensive coercion is the house convention.
```

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Use `str(p).lower()` at line 741 (and skip non-str entries) to match the coercion used everywhere else the powers list is consumed.

---

### 63. [P2 assumption-liveness] Unreachable guard after the timing/environment fallback

**File:** `src/audit_core/phases/p2_threat_modeling/assumption_liveness_analysis.py:309`

**Claim.** The second `if not triggered: return []` in `_gen_no_traffic` can never fire: control only reaches the fallback when `_has_timing(ledger)` is true, and the fallback selects a superset of the timing rows, so `triggered` is always non-empty at that point.

**Evidence.**

```
Line 305 returns early unless `triggered` is non-empty or `_has_timing(ledger)` is true, so line 308 is reached only when `triggered` is empty AND some row has `dependencyType == 'timing'`. The fallback at 308 filters `r.dependencyType in ('timing','environment')` — a strict superset of the predicate `_has_timing` (line 335) just asserted — so the `[:1]` slice always yields one element. Verified by logic and by a 20,000-iteration randomised brute force over `build_ledger` inputs.

Lines 305-310: `if not triggered and not _has_timing(ledger): return []` / `if not triggered: triggered = [r.id for r in ledger if r.dependencyType in ("timing", "environment")][:1]` / `if not triggered: return []`.
```

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Delete lines 309-310.

**Why it matters.** Purely dead code, but it reads as a real guard and mirrors the fallback that #1834 removed from `_gen_receiver_never_clears` (note at 671-673) — the kind of leftover that makes future readers assume a safety check exists.

---

### 64. [P2 state-machine] missing-outgoing-transition risk can never be emitted

**File:** `src/audit_core/phases/p2_threat_modeling/state_machine_analysis.py:710`

**Claim.** The A2 `missing-outgoing-transition` branch is unreachable from the real pipeline: `StateMachine.terminalStates` is computed as exactly `deadEnds \ {entryState}`, so `member in deadEnds and member not in terminalStates and member != entryState` is unsatisfiable.

**Evidence.**

````
`_assemble_machines` (626-631) sets `terminal = [m in members : m in to_states and m not in from_states and m != entry]`, computed from the same `built_transitions` that feed `statemachine.dl`, where `st_dead_end(S) :- st_state(S), st_has_in(S), not st_has_out(S)` — for a declared member that is precisely `m in to_states and m not in from_states`. Hence `deadEnds ∩ members ⊆ terminal ∪ {entry}`, both excluded by the guard. Empirically: 20,000 randomised `_assemble_machines` + `_analyze_missing_transitions` runs produced 0 such risks. The only test exercising it (tests/test_state_machine_analysis.py:880-899) hand-constructs a `StateMachine` with `terminalStates=[]`, a shape the extractor never produces.

Lines 707-711:
```
if member in derived.deadEnds:
    # Has incoming but no outgoing — could be terminal (OK) or dead-end (risk).
    # Only flag if it's NOT in terminalStates.
    if member not in sm.terminalStates and member != sm.entryState:
```
against lines 626-631:
```
from_states = {t.fromState for t in built_transitions if t.fromState}
to_states = {t.toState for t in built_transitions}
terminal = [m for m in members if m in to_states and m not in from_states and m != entry_state]
```
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Decide the intent and implement it: if a dead end should be flagged unless it is *declared* terminal (e.g. named `Closed`/`Settled`/`Cancelled`, or annotated), compute `terminalStates` from that signal instead of from the same dead-end derivation. Otherwise delete the branch and its downstream mapping. Replace the hand-built test with one driven through `_assemble_machines`.

**Why it matters.** A declared risk category that can never be emitted; `threat_outputs.py:283` maps it downstream, and the test that appears to cover it validates an impossible input — so a reader believes dead-end state detection is live when it is not.

---

### 65. [P2 state-machine] StateReachability value object is not frozen/slotted

**File:** `src/audit_core/phases/p2_threat_modeling/statemachine_datalog.py:32`

**Claim.** `StateReachability` is constructed once in `analyze_states` and thereafter only read — AGENTS.md's definition of a value object requiring `@dataclass(frozen=True, slots=True)` — but it is a plain `@dataclass` with mutable `set`/`list` fields and carries no `# mutable builder:` marker.

**Evidence.**

````
Introspection: `StateReachability.__dataclass_params__.frozen == False`, no `__slots__`. It is built at exactly one site (the single `return StateReachability(...)` at 74-79) and every consumer only reads it (state_machine_analysis.py:646 `.unreachable`, :705 `.deadEnds`/`.unused`, message_lifecycle_analysis.py:851 `.unreachable`). Because it is unfrozen, a consumer doing `derived.deadEnds.discard(x)` mutates the analysis result in place with no error, and the object is unhashable for set-based dedup.

Lines 32-39:
```
@dataclass
class StateReachability:
    """Reachability / negation derivations for one transition graph."""
    reachable: set[str] = field(default_factory=set)
    unreachable: list[str] = field(default_factory=list)
    deadEnds: set[str] = field(default_factory=set)
    unused: set[str] = field(default_factory=set)
```
AGENTS.md "Code Style": "a dataclass that is *constructed then only read* … must be `@dataclass(frozen=True, slots=True)` … Genuinely-mutable builders/accumulators … carry a `# mutable builder: <why>` marker".
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Make it `@dataclass(frozen=True, slots=True)` with `frozenset`/`tuple` field types (the construction site already builds the values before returning), and register it in tests/test_value_object_immutability.py alongside `TaintFlow`.

**Why it matters.** This is an explicit repo convention and a stated review criterion, not a style preference — the directly analogous result object in the sibling module, `taint_datalog.TaintFlow` (p3_automated_triage/taint_datalog.py:32), is already `frozen=True, slots=True` and registered in tests/test_value_object_immutability.py.

---

### 66. [P2 oapp-misuse] _render_markdown output is always overwritten by render.py's leaner renderer

**File:** `src/audit_core/phases/p2_threat_modeling/oapp_integration_misuse_analysis.py:767`

**Claim.** `analyze_oapp_integration_misuse` writes `oapp-integration-misuse.md` from its own 113-line `_render_markdown`, but both shipped callers immediately re-render the same filename via `audit_core.render`, so the module's renderer is dead in every real run.

**Evidence.**

```
`audit-core oapp-integration-misuse <repo> --protocol layerzero`: the module writes an 82-line `.md` containing `## Likely Outcomes`, `## Best Dynamic Harness Candidates`, per-scenario `**Preconditions:** / **Recommended harness:** / **Mitigation:**` and `**Risk summary:** critical — 1 critical OApp misuse scenario(s) detected`; then `_emit` (cli.py:2652) calls `_render_md(path.name, data)` — `_want_markdown` defaults True since `output_format` defaults to `"both"` — and clobbers it with render.py's 37-line four-table version. Measured on the produced file: 0 occurrences of 'Likely Outcomes', 'Risk summary', 'Mitigation' or 'Preconditions'. The MCP path (`_write_and_return`, mcp_server.py:147-149) is identical.

oapp_integration_misuse_analysis.py:767-769:
        md = _render_markdown(report)
        md_path = output_dir / "oapp-integration-misuse.md"
        md_path.write_text(md)
cli.py:47-55 `_emit` → `path.with_suffix('.md').write_text(md + '\n')`; cli.py:98-102 `_want_markdown` returns True by default. Measured: module renderer 82 lines with '**Risk summary:**' == True; render.py renderer 37 lines with '**Risk summary:**' == False; the file left on disk is the 37-line one.
```

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Pick one renderer. Either move the module's richer sections into `render._render_oapp_integration_misuse` and delete `_render_markdown`, or have the module not write `.md` at all. Add a test that reads the file back *after* the CLI/MCP call and asserts the risk summary is present.

**Why it matters.** The phase's headline `riskSummary` and every mitigation/precondition never reach the delivered `.md`, and the nine `TestMarkdownRendering` + four `TestLikelyOutcomesSummary` tests guard output no consumer ever sees.

---

### 67. [P2 review-planning] Four _HIGH_KEYWORDS preview* entries are unreachable

**File:** `src/audit_core/phases/p2_threat_modeling/review_planning.py:76`

**Claim.** `_classify_entry_point` scans `_CRITICAL_KEYWORDS` first, and `deposit`/`mint`/`withdraw`/`redeem` are substrings of `previewdeposit`/`previewmint`/`previewwithdraw`/`previewredeem`, so those four `_HIGH_KEYWORDS` entries are unreachable and pure-view preview functions are queued as CRITICAL.

**Evidence.**

```
Measured: `previewRedeem` → `(1,'withdraw/redeem/claim')`, `previewDeposit` → `(1,'deposit/mint')`, `previewMint` → `(1,'deposit/mint')`, `previewWithdraw` → `(1,'withdraw/redeem/claim')`, `preview_redeem` → `(1,'withdraw/redeem/claim')`. Only `convertToShares`/`convertToAssets` ever produce the `"preview math"` tier.

review_planning.py lines 76-79 (`("previewdeposit", "preview math")`, `("previewmint", ...)`, `("previewwithdraw", ...)`, `("previewredeem", ...)`) are shadowed by lines 29-32 (`("deposit", ...)`, `("mint", ...)`, `("withdraw", ...)`, `("redeem", ...)`) via the `if kw in name_lower` loop at lines 97-99. `tests/test_review_planning.py:65-68` (`test_preview_is_high`) asserts only `p in (1, 2)` with a comment acknowledging the shadowing, so the test does not pin the intended behaviour.
```

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Check `_HIGH_KEYWORDS` before `_CRITICAL_KEYWORDS`, or make the critical keywords match on a token boundary / function-name prefix rather than bare substring. Add a test asserting `previewRedeem` classifies as `(2,'preview math')`.

**Why it matters.** On any ERC-4626 vault the four read-only `preview*` functions occupy P1 slots labelled as value-moving entry points, crowding out the actual state-mutating functions the priority tiering exists to surface — and contradicting the design rule stated in the comment at lines 46-47.

---

### 68. [P2 scenario-harness] Non-object JSON artifact crashes the tool instead of degrading

**File:** `src/audit_core/phases/p2_threat_modeling/scenario_harness_generator.py:39`

**Claim.** `_load_artifact` is annotated `-> dict` and catches `JSONDecodeError`/`OSError` for graceful degradation, but a syntactically valid JSON file whose top level is an array (or scalar) is returned as-is and appended to `artifacts`; every generator then calls `art.get(...)` and the whole tool dies with `AttributeError`.

**Evidence.**

```
`audit-core scenario-harness <repo> --prior-artifacts "findings.json"` where `findings.json` contains a top-level JSON array (e.g. a raw analyzer dump — the CLI help says only "Semicolon-separated paths to prior-phase JSON artifacts", so any JSON path can be passed). Verified repro with a file containing `[{"id":"x"}]`: `generate_scenario_harnesses` raises `AttributeError: 'list' object has no attribute 'get'` at `_gen_from_liveness_scenarios`, aborting the phase instead of skipping the unusable artifact. Every scenario list inside the module is isinstance-guarded; only the top-level payload is not.

Lines 32-41: `def _load_artifact(path) -> dict: ... try: return json.loads(p.read_text()) except (json.JSONDecodeError, OSError): ... return {}` — no type check on the parsed value. Lines 44-50 `_load_all_artifacts` appends on truthiness only (`if data:`), so `[...]` and `5` both pass through; only `[]`/`null`/`0` are filtered by accident.
```

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Guard the parse result: `data = json.loads(...); return data if isinstance(data, dict) else {}` (logging via the existing `_log(f"Cannot parse artifact: {p}")` path), matching the isinstance discipline used everywhere else in the module.

---

### 69. [P2 CLI] CLI subcommand vm-diff does not match MCP tool vm_semantic_diff

**File:** `src/audit_core/cli.py:7105`

**Claim.** The MCP tool is `vm_semantic_diff` but the CLI registers the subcommand as `vm-diff` with only the alias `vmd`, breaking the CLI↔MCP name-parity rule; `docs/cli-reference.md:165` compounds this by advertising a `vm-semantic-diff` alias that is not registered.

**Evidence.**

```
`PYTHONPATH=src python3 -m audit_core.cli vm-semantic-diff --repo ...` → `audit-core: error: argument command: invalid choice: 'vm-semantic-diff'`. Introspecting `build_parser()` confirms the subcommand choices contain only `vm-diff` and `vmd`. An agent that has seen the MCP tool name — or read the doc row `| \`vm-diff\` | \`vmd\`, \`vm-semantic-diff\` | ... |` — and drops to the CLI hits a hard argparse error.

cli.py:7105-7107 `sub.add_parser("vm-diff", aliases=["vmd"], ...)`; mcp_server.py:1633 `async def vm_semantic_diff(...)`; docs/cli-reference.md:165 lists `vm-semantic-diff` as an alias. Every other p2 tool matches (e.g. CLI `adversary-hypotheses` ↔ MCP `adversary_hypotheses`).
```

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Add `"vm-semantic-diff"` to the `aliases` list at cli.py:7106 so both the doc and the MCP name resolve. Extend the CLI↔MCP parity test to assert every MCP tool name has a matching CLI subcommand or alias.

**Why it matters.** The documented alias is the one an agent following the reference will try first, and it fails outright rather than degrading.

**Related sites:** `docs/cli-reference.md:165`

---

### 70. [P2 vm-semantic-diff] Soroban upgradeModel names a nonexistent "set_upgrade flag" mechanism

**File:** `src/audit_core/phases/p2_threat_modeling/vm_semantic_diff.py:118`

**Claim.** The built-in Soroban profile states `upgradeModel="Wasm upload + set_upgrade flag"`; Soroban contract upgrade is `env.deployer().update_current_contract_wasm(new_wasm_hash)` and there is no "set_upgrade flag". The rest of the repo already encodes the correct mechanism.

**Evidence.**

```
`audit-core vm-diff <repo> --source-chain evm --dest-chain soroban` emits the `upgrade` mismatch with `destEnv: "Soroban: Wasm upload + set_upgrade flag"` and impact "Upgrade mechanism difference may break migration path". An auditor following the artifact hunts a nonexistent flag instead of auditing the `update_current_contract_wasm` call site and its `require_auth` guard. `grep -rn "set_upgrade" src/` finds no other occurrence (only Solana's unrelated `set_upgrade_authority`), while control_plane_scan.py:888/1029 and trust_boundaries.py:46 all use the real mechanism.

vm_semantic_diff.py:118 `upgradeModel="Wasm upload + set_upgrade flag"`. Contradicted by control_plane_scan.py:888 (`update_current_contract_wasm|deployer\(\)\.update_current_contract_wasm`), control_plane_scan.py:1029, trust_boundaries.py:46 ("update_current_contract_wasm replaces entire contract bytecode"), and soroban/checks/missing_require_auth.py:26. `grep -rn "set_upgrade" src/` finds no other occurrence except Solana's unrelated `set_upgrade_authority`.
```

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Change to `upgradeModel="env.deployer().update_current_contract_wasm(wasm_hash) — guarded by the contract's own require_auth"`. Add a consistency test asserting the vm-diff profile strings for each ecosystem match the mechanism strings its pack detectors search for.

**Why it matters.** A fabricated protocol mechanism in a knowledge table sends the reviewer to the wrong call site for the single highest-privilege operation on a Soroban contract — and it contradicts the repo's own detectors.

---

### 71. [P2 world-model] `or True` makes the failable detection unreachable

**File:** `src/audit_core/phases/p2_threat_modeling/world_model.py:113`

**Claim.** The `failable` expression ends in `or True`, so it is a constant `True` and the two preceding disjuncts (the `hasRetryMechanism` feature check and the `retry`-pattern scan) can never affect the result. Either the retry detection is dead code, or the intended semantics were lost — the emitted `MessageEdge.failable` carries no information either way.

**Evidence.**

````
A scan with `oappFeatures: []`, no `retry` pattern hits and no retry mechanism in the code still produces every edge with `failable: true` (observed: `failable flags {True}` for all 12 edges in the run above). A downstream consumer of `message-catalog.json` that branches on `edge.failable` to decide whether to model a stuck-message/liveness scenario gets the same answer for every target, and the `retry`-pattern signal that `cross_chain_code_scan` computes is discarded.

Lines 110-114:
```
failable = (
    "hasRetryMechanism" in features
    or any(isinstance(p, dict) and p.get("pattern") == "retry" for p in patterns)
    or True  # cross-chain messages are failable unless proven atomic
)
```
`or` short-circuits left to right, so the value is unconditionally `True`; the first two operands are evaluated and thrown away. Contrast the sibling semantics on lines 98-109 (`ordered`, `replay_protected`, `peer_auth`), which are genuinely derived from the detected patterns and bug candidates.
````

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Decide the intent: either drop the two dead disjuncts and set `failable = True` with the comment as the justification, or drop the `or True` so the retry evidence actually determines the flag (and record the "unless proven atomic" default as the `else` branch).

---

### 72. [P2 schema] threat-model.json template exemplars omit 5 producer-written fields

**File:** `src/audit_core/json/p2_threat_modeling/threat-model.json:89`

**Claim.** The `hypotheses[0]` and `externalStateDependencies[0]` exemplar entries in the golden `threat-model.json` template omit five fields the p2 producers actually write, so the template no longer matches the emitted artifact.

**Evidence.**

```
`schema_report(json.loads(template), ThreatModel).missing_keys` includes exactly `hypotheses.weakestActor`, `hypotheses.profitability`, `hypotheses.feasibility`, `externalStateDependencies.temporalWindow`, `externalStateDependencies.multiBlockProtected`. `audit-core init` copies the template verbatim into `audit-output/p2_threat_modeling/threat-model.json` (init.py:44-51), while `threat_tooling.py:1583-1585` and `environment_audit.py:1068-1069` emit those fields on any real run.

`schema_report(json.loads(template), ThreatModel)` reports missing_keys including `hypotheses.weakestActor`, `hypotheses.profitability`, `hypotheses.feasibility`, `externalStateDependencies.temporalWindow`, `externalStateDependencies.multiBlockProtected`. The models carry them: `Hypothesis.weakestActor/profitability/feasibility` (models.py:1999-2001) and `ExternalStateDependency.temporalWindow/multiBlockProtected` (models.py:2087-2091). The golden-corpus guard `tests/test_artifact_io.py:229-245` only asserts `rep.unknown_keys == []` and never checks `missing_keys`, so this direction of drift is unguarded.
```

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Add the five fields to the two exemplar entries in the template, and add a test that `schema_report(template, Model).missing_keys` is empty for every shipped p2 template (ignoring empty-list containers).

**Why it matters.** validate.py's docstring calls the shipped templates "the canonical shape of each artefact" and artifacts.md:319 defers to them; anyone hand-filling the init scaffold or reading the template as the schema drops the flash-loan-rescored feasibility and the multi-block-manipulability axis entirely.

---

### 73. [P2 docs] Doc claims threat_tooling emits skippedReason; it never does

**File:** `docs/phases/p2-threat-modeling.md:206`

**Claim.** The Gotchas section states `threat_tooling` "no-ops with a `skippedReason` if threagile/pytm aren't installed", but neither the producer nor its MCP wrapper ever writes a `skippedReason`, and `ThreatModel` has no such field.

**Evidence.**

```
`grep -c skippedReason src/audit_core/phases/p2_threat_modeling/threat_tooling.py` → 0 (the only p2 module using the marker is attack_tree_asp.py:104, for clingo). `run_threagile` (93-99) just logs "threagile not found, skipping" and returns `[]`; `run_pytm` returns `None`; the MCP wrapper (mcp_server.py:1328-1331) merges the result straight into `threat-model.json`. Dataclass introspection confirms `ThreatModel` (models.py:2117) has no `skippedReason` field.

`grep -c skippedReason src/audit_core/phases/p2_threat_modeling/threat_tooling.py` → 0. `ThreatModel` (models.py:2117-2135) has no `skippedReason` field. The same is true for `run_pytm` (threat_tooling.py:153-192), which logs "no pytm model script found, skipping" and returns without any artifact-level marker.
```

**Severity:** low · **Verification:** reproduced (adversarially verified)

**Suggested fix.** Either add a real `skippedReason`/`skippedTools` field to `ThreatModel` and populate it from `run_threagile`/`run_pytm` (preferred — it makes the contract true), or correct the doc and checklist to say these two tools degrade silently and must be reconciled via `tools_report`.

**Why it matters.** The phase completeness contract requires closing out run / N/A / skipped, and checklist.md:5 tells the agent an absent binary leaves a `skippedReason`. Finding none, the agent records the tool as fully run and reports a degraded threat model as complete.

---

