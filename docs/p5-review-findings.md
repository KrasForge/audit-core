# Phase 5 (dynamic analysis) — review findings

Full detail for the Phase-5 review batch. Each section corresponds to one issue.

**How these were produced.** Every file under `src/audit_core/phases/p5_dynamic_analysis/`
(20 modules, ~11.5k lines) was read, plus the `invariant_derivation.dl` ruleset, the p5 CLI
and MCP wiring, `tools_report.py`, the `p5-dynamic` skill checklist, the p5 subagents and the
p5 tests. Findings came from two sources: a direct review, and an eight-lane automated review
(five lanes completed; the wiring, tests and cross-phase-dataflow lanes and the whole
independent-verification stage did not run, having hit a session limit).

**Verification levels** — stated per finding:

| level | meaning |
|---|---|
| compiler-verified | the generated Solidity was compiled with solc 0.8.26 (solc-js) against a minimal forge-std stub; a baseline fixture compiles clean, so the error is in the generated code |
| reproduced | executed against the real code path (`PYTHONPATH=src`) and the wrong output observed |
| code inspection | read-only; not executed |
| unconfirmed (lane) | an automated lane ran its own repro, but the independent adversarial verification stage never ran — re-check before fixing |

The p5 test suite is green (371 passed, 9 skipped), so none of these are caught by existing tests.
No external audit binaries (solc, forge, halmos, echidna, medusa, scribble, certoraRun, vertigo,
gambit, anvil) were installed in the review environment; `solc-js` was installed from npm
specifically to settle the code-generation findings.


## Critical (4)


### 1. [P5 5C results] 5C drops timed-out / errored invariants from untested-invariants.json as if verified

**File:** `src/audit_core/phases/p5_dynamic_analysis/manual_dynamic_analysis.py:1051`

### Claim
The "tested" set excludes only `_INCONCLUSIVE`, so runs the parsers deliberately classified as `timeout` (budget exhausted, no verdict) or `error` (Medusa `not_started`, forge `Skipped`/unknown status) still count as tested and are deleted from `untested-invariants.json`.

### Failure scenario
An Echidna campaign hits its budget on the solvency property (`{"name":"prop_totalSupplySolvent","status":"timeout"}`) and a Medusa property never starts (`{"name":"prop_neverInsolvent","status":"not_started"}`). Both properties are removed from `p4_manual_review/untested-invariants.json`, the artifact p4/p8 read to report which invariants remain unchecked. The report shows 0 untested invariants when 2 of 3 were never decided.

### Evidence
Confirmed independently:
```
runs = [timeout 'solvency', error 'rounding', inconclusive 'inflow']
tested-set -> {'solvency', 'rounding'}      # only 'inconclusive' is excluded
update_untested_invariants(...)['invariants'] -> [{'property': 'inflow'}]
```
Both the timed-out and the errored invariant were removed from untested-invariants.json as if verified.

Original lane evidence:
$ PYTHONPATH=src python - (calls parse_echidna_results / parse_medusa_results / update_untested_invariants directly)
echidna timeout -> [('prop_totalSupplySolvent', 'timeout')] violations: 0
medusa not_started -> [('prop_neverInsolvent', 'error')]
tested set: {'prop_totalSupplySolvent', 'prop_neverInsolvent'}
remaining untested: [{"property": "prop_untouched", "severity": "high"}]

The same gap exists in 5B: semi_automated_testing.py:1652 (`if key and r.result != "inconclusive"`) counts the same non-verdicts toward `testedInvariants` and decrements `untestedInvariants`.

### Suggested fix
Use an allow-list of real verdicts (`r.result in ("pass", "fail")`) instead of the deny-list `!= _INCONCLUSIVE`, at both manual_dynamic_analysis.py:1051 and semi_automated_testing.py:1652; map Medusa `not_started` explicitly to `_INCONCLUSIVE`.


**Severity: **critical** · Verification: reproduced independently (PYTHONPATH=src) during triage of this batch**


### 2. [P5 dynamic] p8 coverage dashboard marks a merely configured/generated 5B placeholder as fuzzed + invariantTested

**File:** `src/audit_core/phases/p8_reporting/coverage_dashboard.py:167`

### Claim
`_scan_tests` decides `fuzzed`/`invariantTested` from `testRuns[].method` alone and never looks at `result`, so the deliberately-non-verdict placeholder runs `carry_forward_workspace` emits (`result="configured"` / `"generated"` / `"pending"`) light up the client-facing coverage matrix as if a fuzz/invariant campaign had actually executed.

### Failure scenario
Foundry/echidna are not installed. 5B writes `test-workspace.json` with `fuzzCampaigns:[{tool:echidna,targets:[Vault],status:configured}]` and `handlerScaffolds:[{contract:Vault,status:generated,invariants:[...]}]`. 5C runs nothing (`degraded` is correctly set) but `carry_forward_workspace` (manual_dynamic_analysis.py:757-872) appends two SuiteRuns with `method='invariant-fuzz'`, `target='Vault'`, `result='configured'/'generated'`. p8 then reports `Vault: fuzzed=True, invariantTested=True, tiersCovered=2, missingTiers=[staticAnalyzed, manuallyReviewed, mutationTested, monitored]` — the report tells the client Vault was fuzz- and invariant-tested when nothing ever ran.

### Evidence
PYTHONPATH=src python -c ... carry_forward_workspace + build_coverage_dashboard:
placeholder run: SuiteRun(method='invariant-fuzz', tool='echidna', target='Vault', result='configured', notes='5B fuzz campaign; resultsPath=')
placeholder run: SuiteRun(method='invariant-fuzz', tool='foundry-invariant', target='Vault', property='total supply is conserved', result='generated', notes='5B harness scaffold: x.sol')
dashboard row: ContractCoverage(contract='Vault', fuzzed=True, invariantTested=True, tiersCovered=2, missingTiers=['staticAnalyzed','manuallyReviewed','mutationTested','monitored'], priority='high')

### Suggested fix
In `_scan_tests`, gate `acc.fuzzed`/`acc.invariantTested` on a run whose `result` is an actual verdict (`pass`/`fail`), excluding `configured`/`generated`/`pending`/`inconclusive`/`error`/`timeout`; 5C already distinguishes them.


**Severity: **critical** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 3. [P5 fuzz harness] _primary_contract matches "contract <word>" in NatSpec prose, so a comment names the deploy target

**File:** `src/audit_core/phases/p5_dynamic_analysis/invariant_harness.py:883`

### Claim
_DECL_KIND_RE is applied to raw source with no comment stripping, so the very common NatSpec phrase "This contract implements …" is parsed as a `contract` declaration named `implements`, and that word is then used as the import symbol, the state-variable type, and the `new` expression in both generated files.

### Failure scenario
src/Vault.sol begins `/// @notice This contract implements a simple vault for depositors.` followed by `contract Vault {…}`. gen_invariants emits `import {implements} from "src/Vault.sol"; implements internal target; target = new implements();` (and the same in Handler.sol). `implements` is additionally a Solidity reserved keyword, so the file cannot even be tokenised. forge build fails, run_invariants returns skippedReason "forge build/setup failed", and the whole Foundry invariant campaign silently never runs — while test-workspace.json records status "generated" with machineCheckedCount=1.

### Evidence
Confirmed independently:
```
_primary_contract('/// @notice This contract implements a simple vault...\ncontract Vault {...}', 'Vault')
 -> 'implements'
```
(`implements` is also a Solidity reserved keyword, so the emitted file cannot even be tokenised.)

Original lane evidence:
Ran `PYTHONPATH=src python t2.py` (generate_from_repo on a repo whose only source is `/// @notice This contract implements a simple vault for depositors.` + `contract Vault {deposit,withdraw}`).
Manifest: {"contract": "implements", "functions": ["deposit","withdraw"], "machineChecked": ["erc20_balance_within_supply"], "status": "generated"}
Invariants.t.sol:
  import {implements} from "src/Vault.sol";
  implements internal target;
  target = new implements();
Handler.sol: `implements internal target;` / `constructor(implements _target)`.
(Also reproduced standalone: _primary_contract(SRC,"Vault") -> 'implements'.)

### Suggested fix
Strip `//` and `/* */` comments (invariant_library._strip_comments already exists) before running _DECL_KIND_RE / _DECL_RE / _ENUM_RE / _STRUCT_RE / _UDVT_RE, and require the match to be followed by an inheritance list or `{` so prose can never look like a declaration.


**Severity: **critical** · Verification: reproduced independently (PYTHONPATH=src) during triage of this batch**


### 4. [P5 fuzz harness] p2 promotes prose into `expression`; p5 asserts it verbatim, a parse error that kills the whole suite

**File:** `src/audit_core/phases/p5_dynamic_analysis/invariant_harness.py:928`

### Claim
invariants_from_artefacts reads `entry["expression"]` unconditionally with no `_looks_checkable` re-gate, while p2 `spec_reconstruction._looks_checkable` promotes a description to `expression` on the much looser test "an operator plus the bare word `target`", so free-form prose is emitted directly inside `assertTrue(...)`.

### Failure scenario
An LLM/auditor-supplied p2 InvariantEntry with description "The target's totalAssets must be >= totalDebt at all times" (no `expression`). p2 `_populate_invariant_expressions` copies it into `expression`. p5 emits `assertTrue(The target's totalAssets must be >= totalDebt at all times, "acc-llm-1");` — a ParserError. One such entry makes Invariants.t.sol unparseable, so every other (correct) invariant in the suite is lost too, and invariant_coverage still reports machineCheckedCount=1.

### Evidence
Ran `PYTHONPATH=src python t7.py` using the real p2 code:
  p2 artefact expression: "The target's totalAssets must be >= totalDebt at all times"
  p5 coverage: {'total': 1, 'machineCheckedCount': 1, 'descriptiveOnlyCount': 0, 'machineChecked': ['acc-llm-1']}
  function invariant_acc_llm_1() public view {
      assertTrue(The target's totalAssets must be >= totalDebt at all times, "acc-llm-1");
  }
Also: sr._looks_checkable(s)=True while invariant_harness._looks_checkable(s)=False — the two gates disagree, and only the weaker one runs on this path.

### Suggested fix
Re-gate the explicit `expression` field through p5's `_looks_checkable` (or a stricter full-expression validator) before asserting it, and tighten p2's `_looks_checkable` to require `target\s*\.\s*[A-Za-z_]` so the two phases share one contract.


**Severity: **critical** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


## High (35)


### 5. [P5 5A test prep] 5A suite result is status "ok" 0/0/0 for --skip-tools, missing runner and unsupported framework

**File:** `src/audit_core/phases/p5_dynamic_analysis/automated_test_prep.py:353`

### Claim
All three not-run paths (`skip_tools`, framework detected but binary absent at line 394, and an unsupported framework such as truffle/brownie which `scope_recon.detect_framework` can emit) return `ExistingSuiteResults(framework=...)` with the default `status="ok"`, zero counts, empty `coverage` and no `skippedReason` — indistinguishable from a suite that genuinely ran with zero failures.

### Failure scenario
`audit-core test-prep <repo> --skip-tools` on a Foundry repo writes `test-prep.json` with `{"framework":"foundry","totalTests":0,"passed":0,"failed":0,"status":"ok"}`. 5B `_finalise_agg` copies `existingSuitePassed=0, existingSuiteFailed=0` into `test-workspace.json`, and `render._render_test_prep` (render.py:1850) prints "Total: 0 | Passed: 0 | Failed: 0" without ever rendering `status` — so even the #1123 `compile-failed` signal is invisible in the markdown. The reader concludes the project's suite has no failures.

### Evidence
cat audit-output/p5_dynamic_analysis/test-prep.json after `test-prep <repo> --skip-tools`:
{"existingSuiteResults": {"framework": "foundry", "totalTests": 0, "passed": 0, "failed": 0, "skipped": 0, "coverage": {}, "failedTests": [], "gasReport": {}, "status": "ok"}, ...}
And run_existing_test_suite(truffle repo) -> ExistingSuiteResults(framework='truffle', totalTests=0, ..., status='ok') with log "[5A] framework truffle detected but tool not on PATH".

### Suggested fix
Add a `skippedReason`/`status="not-run"` to `ExistingSuiteResults` for all three paths (5C already does this with `DynamicAnalysisResults.degraded`, #1279) and render `status` in `_render_test_prep`.


**Severity: **high** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 6. [P5 5A test prep] A failed `forge coverage` run is recorded as collected:True with 0.0% — a fabricated 0% baseline

**File:** `src/audit_core/phases/p5_dynamic_analysis/automated_test_prep.py:309`

### Claim
The Foundry branch of `_collect_coverage` unconditionally sets `collected: True` and reads the numbers off `records_to_test_coverage([])`, which defaults every percentage to 0.0, so a coverage run that produced no parseable table is indistinguishable from a genuine 0% — exactly the distinction #1122 says it preserves (and which the hardhat branch does preserve).

### Failure scenario
`forge coverage --report summary` fails to build (missing remappings) and prints only `Error: ...`. `_collect_coverage` returns `{"tool":"forge coverage","collected":True,"line":0.0,"statement":0.0,"branch":0.0,"function":0.0}`. 5B's `_baseline_coverage_pct` reads 0.0 (not None) and `coverageDelta` becomes `{"before": 0.0}` — the report states the existing suite has 0% line coverage when in fact coverage was never measured.

### Evidence
PYTHONPATH=src python:
forge path on a FAILED coverage run -> {'tool': 'forge coverage', 'collected': True, 'line': 0.0, 'statement': 0.0, 'branch': 0.0, 'function': 0.0, 'zeroCoverage': [], 'lowBranchCoverage': []}
  _baseline_coverage_pct -> 0.0 ; coverageDelta -> {'before': 0.0}
hardhat path on the same failure -> {'tool': 'hardhat coverage', 'collected': True} ; _baseline_coverage_pct -> None

### Suggested fix
Return `{"tool": ..., "collected": False}` when `parse_forge_coverage` yields no records (and/or `result.returncode != 0`), matching the hardhat branch.


**Severity: **high** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 7. [P5 5C results] 5C marks the artefact non-degraded whenever a runner binary is on PATH, even if nothing ran

**File:** `src/audit_core/phases/p5_dynamic_analysis/manual_dynamic_analysis.py:1025`

### Claim
`degraded` uses binary *presence* (`_no_test_runner`) as a proxy for "a run could have happened", so an environment with `forge` installed but a non-Foundry target and zero result files produces `degraded: false` with empty violations/provenProperties — an empty result that reads as a clean one.

### Failure scenario
A Hardhat target is audited in a container where `forge` is installed (the standard audit-core toolchain image). No result files exist; `should_autorun_campaign` is false (no foundry.toml), so 0 runs are collected. `test-results.json` gets `degraded: false, violations: [], provenProperties: []`, notes "Violations: 0. Proven: 0.". automated_report_prep.py:129 only emits the "absence of violations is unverified, not a clean result" coverage limitation when `degraded` is true — so the report silently omits it and the empty section reads as a pass.

### Evidence
$ PYTHONPATH=src python - (temp repo, no foundry.toml, no result files, `which` patched so only forge resolves)
[5C] found 0 result files ...
testRuns: 0 violations: 0 proven: 0 degraded: False
notes: Collected from 0 result files. Violations: 0. Proven: 0.
p8 would emit 'did not run' limitation? False

### Suggested fix
Base `degraded` on whether a run was attempted and produced output (skip_tools, or zero result files AND no autorun campaign reporting `ran`), not on `which()`. `collected_anything == False` should imply degraded regardless of installed binaries.


**Severity: **high** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 8. [P5 5C results] _SKIP_NAMES substring match silently drops result files named *invariant*/*findings*/*report*

**File:** `src/audit_core/phases/p5_dynamic_analysis/manual_dynamic_analysis.py:502`

### Claim
`_SKIP_NAMES` is matched as a substring of the basename, so any result file whose name contains "invariant", "findings", "report", "exploit", "severity", "threat" or "scope" is skipped — including the most natural names for an invariant-fuzzing campaign's own output.

### Failure scenario
An auditor saves an Echidna run that *solved* (broke) `echidna_solvency` to `echidna-invariant-run.json` (or `invariants-fuzz.json`, or `medusa-invariant.json`) in the scan dir. `scan_result_files` skips all of them, so the broken property never produces a Violation and never reaches findings.json; `test-results.json` reports zero collected files. The code comment at line 517 explicitly reasons about exactly this hazard for the `medusa` token but not for `invariant`.

### Evidence
PYTHONPATH=src python (each file contains one solved echidna property):
echidna-invariant-run.json -> SKIPPED/DROPPED ; invariants-fuzz.json -> SKIPPED/DROPPED ; medusa-invariant.json -> SKIPPED/DROPPED ; fuzz-findings.json -> SKIPPED/DROPPED ; coverage-report.json -> SKIPPED/DROPPED ; prop-test.json -> echidna

### Suggested fix
Skip by exact basename / a known-artifact allowlist (as `_SKIP_EXACT` already does for `medusa.json`), not by substring; or only apply the substring skip to files inside the audit-output tree.


**Severity: **high** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 9. [P5 5C results] _detect_format misroutes forge --json to echidna/medusa on a suite-path substring, dropping every run

**File:** `src/audit_core/phases/p5_dynamic_analysis/manual_dynamic_analysis.py:477`

### Claim
`_detect_format` tests the `medusa`/`echidna` substrings against `json.dumps(data)[:2000]` before the `test_results` forge indicator, so a forge result file whose suite id contains "echidna" or "medusa" (an Echidna/Medusa handler contract kept beside the Foundry tests — a routine layout) is parsed by the wrong parser, which returns nothing.

### Failure scenario
`forge test --json > results.json` on a repo with `test/echidna/EchidnaVault.t.sol:EchidnaVaultTest`. The file contains a `Failure` result for `test_deposit()`. `_detect_format` returns "echidna"; `parse_echidna_results` sees a dict with no `tests`/`results` key and returns `([], [])`. The failing test never becomes a SuiteRun or a Violation, `test-results.json` records 0 runs, and the aggregate reports 0 campaigns — a silent total loss of the forge suite.

### Evidence
PYTHONPATH=src python:
test/Vault.t.sol:VaultTest                       -> fmt=forge   forge-parsed-runs=2
test/echidna/EchidnaVault.t.sol:EchidnaVaultTest -> fmt=echidna forge-parsed-runs=2 ; echidna parser gives 0 runs 0 viols
test/MedusaHandler.t.sol:MedusaHandlerTest       -> fmt=medusa  forge-parsed-runs=2 ; medusa parser gives 0 runs 0 viols

### Suggested fix
Check the structural forge indicator (a dict whose values are dicts carrying `test_results`) before any substring heuristic, and restrict the substring probe to top-level keys rather than the serialized blob.


**Severity: **high** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 10. [P5 certora] CVL methods block omits public state variables, so invariants call undeclared non-envfree methods

**File:** `src/audit_core/phases/p5_dynamic_analysis/certora_spec.py:141`

### Claim
`_methods_block` is built only from `extract_entry_points`, which parses explicit `function` declarations; public state variables (the getters that discovered/seeded invariants overwhelmingly reference) are never declared, so the emitted `invariant` bodies call methods with no `envfree` declaration.

### Failure scenario
Target with `uint256 public totalAssets;` and an invariant `target.totalAssets() >= 0`. The generated Vault.spec contains `invariant INV_1()\n    totalAssets() >= 0;` with a methods block that lists only `balanceOf/previewDeposit/totalSupply` — `totalAssets` is absent. A bare (env-less) call in a CVL invariant requires an `envfree` methods entry, so certoraRun fails to type-check the spec; for a contract whose entire read surface is public state variables the methods block is emitted empty and *every* invariant is unresolvable. The p5 artefact still records `generatedFiles`/`specPath` and `status: generated`.

### Evidence
Ran `generate_cvl_spec([Invariant('INV-1', 'target.totalAssets() >= 0')], 'Vault', extract_entry_points(Vault.sol))`:
```
methods {
    function balanceOf(address) external returns (uint256) envfree;  // TODO: ...
    function previewDeposit(uint256) external returns (uint256) envfree;
    function totalSupply() external returns (uint256) envfree;
}

invariant INV_1()
    totalAssets() >= 0;
```
(Needs certoraRun to settle the exact diagnostic; the missing declaration is objective.)

### Suggested fix
Parse public state variables (and public constants/immutables) into synthetic getters — mapping/array getters with their key params — and emit them in the methods block, or drop invariants whose symbols cannot be declared.


**Severity: **high** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 11. [P5 certora] Certora console errors become high-severity "formal" violations named after the error line's first word

**File:** `src/audit_core/phases/p5_dynamic_analysis/certora_spec.py:266`

### Claim
`_BRACKET_RE` matches `[ERROR] <word>` anywhere in certoraRun's console log (ERROR is in `_STATUS_FAIL`), so a compile/CVL-syntax failure — the case where *nothing was verified* — is emitted as a violated rule with `severity: "high"`.

### Failure scenario
certoraRun cannot find the solc binary (the conf's `solc` is the generic fallback set at generate_certora_conf:250) and prints `[ERROR] Compilation failed: could not find solc8.19 on PATH` and `[ERROR] Cvl syntax error in certora/specs/Vault.spec line 12`. `parse_certora_output` returns two violations, `_to_violations` stamps them `severity: "high", method: "formal", tool: "certora"`, and `fold_into_test_results` writes properties named `Compilation` and `Cvl` into `test-results.json.violations` — phantom high-severity formal failures that p7 counts as evidence and p8 lists in the report.

### Evidence
$ PYTHONPATH=src python - (parse_certora_output on the two-line console log)
certora compile failure -> {'proven': [], 'violations': [{'name': 'Compilation', 'counterexample': '[ERROR] Compilation failed: could not find solc8.19 on PATH'}, {'name': 'Cvl', 'counterexample': '[ERROR] Cvl syntax error in certora/specs/Vault.spec line 12'}]}
violations emitted -> [{'property': 'Compilation', 'method': 'formal', 'tool': 'certora', 'severity': 'high', ...}, {'property': 'Cvl', ...}]
This is the live path whenever no `.certora_internal/**/output.json` exists (the cloud-prover default).

### Suggested fix
Detect tool-level failure first (an `[ERROR]`/`Error:` line not attached to a rule name, or a non-zero returncode with no rule verdicts) and return a `skippedReason` instead of violations; restrict name capture to identifiers present in the generated spec.


**Severity: **high** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 12. [P5 fork testing] Fork harness emits duplicate address constants for same-named addresses on different chains

**File:** `src/audit_core/phases/p5_dynamic_analysis/fork_testing.py:173`

### Claim
The constant identifier is `b.name.upper()` while `_bound_addresses` de-duplicates on `(name, address)`, so the same label on two chains — or two case variants of one label — produces two or more `address internal constant WETH = ...` declarations in one contract.

### Failure scenario
A multichain engagement whose scope.json lists `chains: [{name: ethereum, addresses:{WETH: 0xc02a…}}, {name: arbitrum, addresses:{WETH: 0x82aF…, weth: 0x82aF…}}]` — the canonical shape for a fork harness. ForkHarness.t.sol gets three `WETH` constants → `DeclarationError: Identifier already declared`; the harness never compiles, so every FT### fork scenario is unrunnable while `fork-testing.json` still reports `harnessScaffoldPath` and N scenarios.

### Evidence
Ran `_harness(_bound_addresses(scope, None), _scenarios(...), 12345)` with that scope:
```
    address internal constant WETH = 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2; // token
    address internal constant 1INCH_ROUTER = 0x1111111254EEB25477B68fb85Ed929f73A960582; // router
    address internal constant WETH = 0x82aF49447D8a07e3bd95BD0d56f35241523fBab1; // token
    address internal constant WETH = 0x82aF49447D8a07e3bd95BD0d56f35241523fBab1; // token
```

### Suggested fix
Uniquify the emitted identifier (suffix with chain and/or an index) in the same pass that sanitises it, and prefix a digit-leading name.


**Severity: **high** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 13. [P5 fork testing] fork_testing emits an invalid Solidity identifier for a digit-leading address name

**File:** `src/audit_core/phases/p5_dynamic_analysis/fork_testing.py:173`

### Claim
`re.sub(r"[^A-Za-z0-9_]", "_", b.name).upper()` does not guard against a leading digit, so an address named e.g. `1inch-router` becomes the constant name `1INCH_ROUTER`, which is not a valid Solidity identifier.

### Failure scenario
scope.json declares `addresses: {"1inch-router": "0x1111..."}`. ForkHarness.t.sol contains `address internal constant 1INCH_ROUTER = 0x1111...;` and does not parse. This is the same compilability class as the EIP-55 fix (#1816), which fixed the value side but not the identifier side.

### Evidence
Compiled the emitted ForkHarness.t.sol:
```
ParserError: Expected identifier but got 'ILLEGAL'
 --> test/ForkHarness.t.sol:12:31
```

### Suggested fix
Prefix the sanitised identifier with `A_` (or similar) when its first character is not a letter or underscore — the same guard `generate_boa_fork_scaffold` already applies for Python (#1793).


**Severity: **high** · Verification: compiler-verified — the generated Solidity was compiled with solc 0.8.26 (solc-js) against a minimal forge-std stub; a baseline fixture compiles clean, so the error is in the generated code**


### 14. [P5 fork testing] fork_testing sets reproduced=true from the mere existence of fork-results.json

**File:** `src/audit_core/phases/p5_dynamic_analysis/fork_testing.py:246`

### Claim
`status` becomes "run" if `p5_dynamic_analysis/fork-results.json` exists at all — its contents are never read — and `summarize_for_test_results` derives `reproduced = (status == "run")`, so an empty or failed fork run folds into `test-results.json.forkSummary` as fork-reproduced evidence.

### Failure scenario
A CI fork job errors out and writes an empty `fork-results.json` (`{}`), or a stale file survives from a previous engagement in the same output dir. The next `fork_test` run emits `status:"run"` and `fold_into_test_results` writes `forkSummary: {"reproduced": true, "scenarioCount": 2, ...}` listing the two *planned* scenarios as if exercised against forked state. docs/severity-model.md:152 weights "p5 reproduced" at 1.00 validation.

### Evidence
$ PYTHONPATH=src python -
status: planned | reproduced: False
... (out/'p5_dynamic_analysis'/'fork-results.json').write_text("{}") ...
after empty fork-results.json -> status: run reproduced: True
folded: {"status": "run", "reproduced": true, "chains": ["ethereum", "arbitrum"], "scenarioCount": 2, "scenarios": [{"id": "FT001", "kind": "oracle-staleness", ...}]}
The generated scenario bodies are `// TODO: exercise the scenario against forked state and assert` (fork_testing.py:193), so nothing is asserted even in the best case.

### Suggested fix
Parse `fork-results.json` and require per-scenario outcomes; set `reproduced` only for scenarios whose recorded outcome is a reproduction, and gate `status="run"` on at least one parsed scenario result.


**Severity: **high** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 15. [P5 formal-verify] halmos_check then formal_verify double-counts every violation and proven property

**File:** `src/audit_core/phases/p5_dynamic_analysis/formal_verify.py:274`

### Claim
`_fold_all` appends each tool's result onto the existing `test-results.json` with no dedupe, and the per-tool MCP tools fold the same run in independently, so the checklist-mandated "run every applicable tool" sequence duplicates every formal violation and proven property.

### Failure scenario
.claude/skills/p5-dynamic/checklist.md lists `halmos_check` (line 15) and `formal_verify` (line 12) as separate must-run items. `halmos_check` (mcp_server.py:3062) folds the halmos result into `test-results.json`; `formal_verify` (mcp_server.py:3197 → `_fold_all`) runs halmos again and appends the same entries. p8 renders two identical high-severity violations for one property and p7's evidence counts inflate. `_dedupe_violations`/`_dedupe_proven` are applied only to the in-memory `formal-verification.json` summary, never to `test-results.json`.

### Evidence
$ PYTHONPATH=src python - (fold halmos result via halmos_harness.fold_into_test_results, then run_formal_verify with run_halmos returning the same result)
halmos_check + formal_verify -> violations: ['check_solvency', 'check_solvency'] | provenProperties: ['check_supplyCap', 'check_supplyCap']
Re-running formal_verify alone twice:
after run 1: test-results.json violations=1 proven=1 testRuns=1
after run 2: test-results.json violations=2 proven=2 testRuns=2

### Suggested fix
Apply `_dedupe_violations`/`_dedupe_proven` inside `_fold_all` after merging into the loaded `test-results.json` (and in each tool's `fold_into_test_results`), keying on (tool, property, counterexample) so a re-run replaces rather than appends.


**Severity: **high** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 16. [P5 fuzz harness] A dot-qualified reference type (`IFoo.Order calldata`) defeats the #1963 out-of-scope-struct guard

**File:** `src/audit_core/phases/p5_dynamic_analysis/invariant_harness.py:864`

### Claim
The unscoped_params test requires `_USER_TYPE_RE.match(t)` (`^[A-Z]\w*$`), which never matches a namespaced type token, so an out-of-file struct referenced as `IFoo.Order` is classified as in-scope and a `IFoo.Order memory _p0;` local is emitted for a symbol the handler never imports.

### Failure scenario
`contract Router { function submit(IFoo.Order calldata o, uint256 amt) external {} }` with `import {IFoo} from "./IFoo.sol";`. Handler.sol imports only `{Router}` and emits `IFoo.Order memory _p0;` -> `DeclarationError: Identifier not found or not unique`. This is exactly the class #1963 claims to have closed (ERC-4337 user-op structs are commonly written in qualified form).

### Evidence
Ran `PYTHONPATH=src python t3.py`:
  EntryPoint(name='submit', param_types=('IFoo.Order','uint256'), ref_params=(0,), unscoped_params=())   <- guard did not fire
  Handler body: `IFoo.Order memory _p0;` then `try target.submit(_p0, p1) {} catch {}`

### Suggested fix
Treat any ref-typed parameter whose token contains `.` as unscoped (or resolve the qualifier against the file's imports), and add a regression fixture with a qualified struct param.


**Severity: **high** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 17. [P5 fuzz harness] An interface-only file can win target selection, producing `target = new IVault();`

**File:** `src/audit_core/phases/p5_dynamic_analysis/invariant_harness.py:1030`

### Claim
generate_from_repo scores every source by its state-changing entry-point count; `_primary_contract`'s concrete-over-interface preference only applies within a file, so an `src/interfaces/IVault.sol` (whose declarations are all `external` non-view) can outscore every concrete contract and be deployed with `new`.

### Failure scenario
Repo with `src/Vault.sol` (`contract Vault { function poke() external {} }`) and `src/interfaces/IVault.sol` declaring deposit/withdraw/mint/redeem. gen_invariants picks IVault: `import {IVault} from "src/interfaces/IVault.sol"; IVault internal target; target = new IVault();` → `TypeError: Cannot instantiate an interface.` Nothing runs, yet the manifest reports contract "IVault" with 4 driven functions, status "generated".

### Evidence
Ran `PYTHONPATH=src python t5.py`:
  contract picked: IVault functions: ['deposit', 'withdraw', 'mint', 'redeem']
  target = new IVault();
  Handler.h_deposit.selector … (4 selectors wired)

### Suggested fix
Record the declaration kind alongside the name and exclude files whose primary declaration is an interface/library/abstract contract from target selection (or fall back to the next-best concrete candidate).


**Severity: **high** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 18. [P5 fuzz harness] Handler.sol references user-defined types it never imports (interface params, nested structs/enums,...

**File:** `src/audit_core/phases/p5_dynamic_analysis/invariant_harness.py:216`

### Claim
generate_handler emits only `import {<Target>} from "<path>";`, but `_default_value`/the zero-init-local branch emit bare `IOracle(address(0))`, `Order memory _p0;`, `Mode(0)`, `T.wrap(0)` — none of which are in scope in Handler.sol, and a struct/enum declared inside the target contract must be written `Target.Order` / `Target.Mode` even if it were imported.

### Failure scenario
`contract Vault { struct Order{…} enum Mode{…} function setOracle(IOracle o) external; function submit(Order calldata o) external; function setMode(Mode m) external; }` with `interface IOracle` in the same file. The handler emits `try target.setOracle(IOracle(address(0)))`, `Order memory _p0;`, `try target.setMode(Mode(0))` → three DeclarationErrors (`Identifier not found or not unique`), so forge build fails and the whole invariant campaign is skipped.

### Evidence
Ran `PYTHONPATH=src python t1.py` on that exact fixture; generated Handler.sol contains:
  import {Vault} from "src/Vault.sol";      <- only symbol imported
  try target.setOracle(IOracle(address(0))) {} catch {}
  Order memory _p0;
  try target.setMode(Mode(0)) {} catch {}
tests/test_invariant_harness.py:166 and :211 assert exactly these strings (`"Rebalance memory _p0;" in h`, `"IOracle(address(0))" in h`), i.e. the broken output is currently locked in by tests.

### Suggested fix
Either import the whole file / every referenced user-defined type, qualify contract-nested types as `<Target>.<Type>`, or extend the #1963 unscoped-param filter to drop entry points referencing any non-target user-defined type.


**Severity: **high** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 19. [P5 fuzz harness] _contract_body brace-matching ignores strings/comments, silently dropping or over-collecting functions

**File:** `src/audit_core/phases/p5_dynamic_analysis/invariant_harness.py:799`

### Claim
The depth counter walks raw characters, so a `}` inside a string literal terminates the body early (functions after it are never driven, with no warning) and a `{` inside a comment extends the body into the following contract (handlers are generated for functions the target does not have).

### Failure scenario
(a) `contract A { function f1(uint256 x) external { revert("bad }"); } function f2(uint256 x) external {} } contract B {…}` -> only `f1` is extracted; `f2` is silently absent from Handler.sol and from the manifest's `functions`, so the campaign reports a clean pass over a surface that never included f2. (b) `contract A { // if (x) {\n function f1(...) external {} } contract B { function g() external {} }` -> A's body swallows B, the handler emits `try target.g()` on a target that has no `g` -> `Member not found`, whole suite fails to build.

### Evidence
Ran `PYTHONPATH=src python t3.py`:


*B: brace inside a string literal*


### 20. [P5 fuzz harness] _looks_checkable accepts an expression embedded in prose, so mixed text is asserted verbatim

**File:** `src/audit_core/phases/p5_dynamic_analysis/invariant_harness.py:947`

### Claim
`_looks_checkable` only requires that a comparison operator and a `target.<member>` access appear somewhere in the string, not that the whole string is an expression, so the #1254 description-promotion path emits non-expression text into `assertTrue(...)`.

### Failure scenario
invariants.json entry {"id":"acct-1","description":"At all times target.totalAssets() >= target.totalDebt() must hold (see docs §4)."} yields `assertTrue(At all times target.totalAssets() >= target.totalDebt() must hold (see docs §4)., "acct-1");` — a ParserError that takes the entire generated suite (all other invariants included) out of the run, while invariant_coverage reports it as machineChecked.

### Evidence
Ran `PYTHONPATH=src python t4.py`:
  function invariant_acct_1() public view {
      // At all times target.totalAssets() >= target.totalDebt() must hold (see docs §4).
      assertTrue(At all times target.totalAssets() >= target.totalDebt() must hold (see docs §4)., "acct-1");
  }
  coverage: {'total': 2, 'machineCheckedCount': 2, 'descriptiveOnlyCount': 0}
tests/test_invariant_harness.py::test_prose_description_still_stubs only covers prose with no operator/member, so this shape is untested.

### Suggested fix
Validate the whole string as an expression (anchored conservative grammar, reject apostrophes/section marks/letter-space-letter runs), instead of a substring search for an operator plus `target.`.


**Severity: **high** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 21. [P5 fuzz harness] `address payable` params are recorded as `address`, so the handler passes an unconvertible argument

**File:** `src/audit_core/phases/p5_dynamic_analysis/invariant_harness.py:754`

### Claim
_parse_types keeps only the first whitespace token of each declaration, collapsing `address payable to` to `address`; the handler then passes `actors[pNSeed % actors.length]` (an `address`) and `_ctor_default_value` passes `address(this)`, but Solidity 0.8 forbids implicit `address` -> `address payable` conversion.

### Failure scenario
`function withdrawTo(address payable to, uint256 amt) external` (an extremely common shape) produces `try target.withdrawTo(actors[p0Seed % actors.length], p1) {…}`. solc: `TypeError: Invalid implicit conversion from address to address payable requested.` Same for `constructor(address payable treasury)` -> `new C(address(this))`. Build fails, whole campaign skipped.

### Evidence
Ran `PYTHONPATH=src python t1.py`; extracted EntryPoint(name='withdrawTo', param_types=('address','uint256')) and the handler emitted `try target.withdrawTo(actors[p0Seed % actors.length], p1) { ghost_sumWithdrawals += p1; } catch {}` — the `payable` qualifier is gone. (Observing the exact solc text needs a compiler; the language rule — implicit address->address payable disallowed since 0.5.0 — is unambiguous.)

### Suggested fix
Preserve `address payable` as its own type token in _parse_types (join the leading type words when the second word is `payable`), and emit `payable(actors[…])` / `payable(address(this))` for it.


**Severity: **high** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 22. [P5 fuzz harness] run_invariants reports ok=true / "pass" when forge executed zero tests

**File:** `src/audit_core/phases/p5_dynamic_analysis/invariant_harness.py:608`

### Claim
The "tests actually ran" guard is only applied on a non-zero exit, so a `forge test` that exits 0 without executing any test (nothing matched `test/audit-core/*`) yields `ran=true, ok=true` and an `invariant-fuzz` testRun with `result: "pass"`.

### Failure scenario
The target's `foundry.toml` sets `test = "tests"` (or the generated suite was never written). `forge test --match-path test/audit-core/*` prints "No tests match the provided pattern" and exits 0. `run_invariants` records a passing invariant-fuzz campaign; `_campaign_to_models` folds it into `test-results.json`, `collected_anything` becomes true so `degraded=False`, and automated_severity_prep.py:428 then sets `p5_ran=True`, granting every unreproduced finding weak validation credit — all from a run in which no invariant was evaluated.

### Evidence
$ PYTHONPATH=src python - (runner patched to returncode=0, stdout="No tests match the provided pattern:\n\tmatch-path: `test/audit-core/*`")
{'tool': 'forge test (invariant)', 'ran': True, 'ok': True, 'skippedReason': '', 'violations': [], 'testRuns': [{'method': 'invariant-fuzz', 'tool': 'forge', 'target': 'Invariants', 'property': '', 'result': 'pass', ...}]}
Halmos (halmos_harness.py:449) and Certora (certora_spec.py:580) both carry the `recognized = bool(proven or violations)` guard for exactly this; the forge path does not.

### Suggested fix
Make the guard unconditional: `if not failures and not _tests_executed(text): result["skippedReason"] = "forge executed no tests"; return result`, mirroring the halmos/certora `recognized` check.


**Severity: **high** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 23. [P5 gas/DoS] gas regression reports "compared" / 0 regressions when baseline and current keys never intersect

**File:** `src/audit_core/phases/p5_dynamic_analysis/gas_dos_testing.py:513`

### Claim
`_parse_gas_snapshot` keys the Foundry `.gas-snapshot` baseline as `Contract:test_name()` while `_read_gas_figures` keys the current `gas-snapshot.json` by whatever the interchange file uses; `_compare_gas` joins on exact key and treats every non-matching function as "new measurement, delta 0", so a zero-overlap join is reported as a successful comparison with zero regressions.

### Failure scenario
Repo commits `.gas-snapshot` containing `VaultTest:test_deposit() (gas: 51234)`; the current run drops `{"functions": {"test_deposit": 90000}}` into `p5_dynamic_analysis/gas-snapshot.json` (a +75% regression). `_gas_regression` returns `status="compared", baselineFunctions=2, regressions=0` and the note "0 gas regression(s) over 1% across 2 function(s) vs the committed baseline" — the doc-5.11 §11.2 regression gate reports clean while gas nearly doubled.

### Evidence
PYTHONPATH=src python:
baseline keys: {'VaultTest:test_deposit()': 51234, 'VaultTest:test_payoutAll()': 120000}
status: compared regressions: 0 baselineFunctions: 2
notes: 0 gas regression(s) over 1% across 2 function(s) vs the committed baseline
  GasRegressionEntry(function='test_deposit', baselineGas=0, currentGas=90000, deltaGas=0, regressed=False)
  GasRegressionEntry(function='test_payoutAll', baselineGas=0, currentGas=400000, deltaGas=0, regressed=False)

### Suggested fix
Normalise both sides to a common key (strip the `Contract:` prefix and the `()` suffix, or match on suffix), count matched functions, and downgrade to `status="recorded"` with an explicit note when the intersection is empty.


**Severity: **high** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 24. [P5 gas/DoS] gas_dos scans comments: a commented-out loop becomes a high-severity external-call-in-loop hotspot

**File:** `src/audit_core/phases/p5_dynamic_analysis/gas_dos_testing.py:251`

### Claim
`_scan_file` runs `_LOOP_RE`/`_EXTERNAL_CALL`/`_STORAGE_WRITE` over raw source text with no comment or string stripping (unlike `mutation_testing._strip_noncode`), so commented-out code produces hotspots — and `_enclosing_function` then attributes them to whatever function last appeared, which may be a `view`.

### Failure scenario
A contract documents a removed design in a `//` block: `// for (uint256 i = 0; i < queue.length; i++) { payable(queue[i]).transfer(1); }`. `run_gas_dos_testing` emits `GasHotspot(line=9, kind='external-call-in-loop', severity='high', growthClass='O(n)-user', function='view1')` with the rationale "external call inside a loop … bricks the whole batch (push-payment DoS)". It ranks first (highest severity), lands in `gas-dos.json` and, via `fold_into_test_results`, in `test-results.json` `gasDosSummary.topHotspots` that p7/p8 use to corroborate a griefing finding — a high-severity DoS claim against a line of comment inside a `view` function.

### Evidence
PYTHONPATH=src python _scan_file on a 22-line fixture whose only loop is inside a `//` comment block:
line=  9 kind=external-call-in-loop    sev=high   growth=O(n)-user    fn='view1'
      rationale: external call inside a loop: one reverting/expensive callee, or a large collection, bricks the whole batch (push-payment DoS)
      snippet: for (uint256 i = 0; i < queue.length; i++)

### Suggested fix
Strip comments and string literals before scanning (reuse/lift `mutation_testing._strip_noncode` to a shared helper), and verify the hotspot's index lies inside the enclosing function's brace body.


**Severity: **high** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 25. [P5 halmos] Prose-only invariants become empty halmos check_* bodies that pass and are recorded as proven properties

**File:** `src/audit_core/phases/p5_dynamic_analysis/halmos_harness.py:164`

### Claim
An invariant with no Solidity expression emits `function check_<id>() public { // TODO ... }` — an empty body. It is named `check_*`, so it is matched by `--function check_`, halmos reports `[PASS]`, and `_to_proven` records it in `provenProperties`.

### Failure scenario
invariants.json carries a prose invariant "Only the admin can upgrade the vault". halmos prints `[PASS] check_prose_only()`, and test-results.json gains `{"property": "check_prose_only", "tool": "halmos", "scope": "symbolic"}`. p7/p8 then read a property that was never encoded as symbolically proven — the same vacuous-PASS-as-proof failure `_bind_symbolic_holder` documents fighting for #1135.

### Evidence
```
generated: function check_prose_only() public { // TODO: encode invariant: Only the admin can upgrade the vault }
_to_proven(parse_halmos_output('[PASS] check_prose_only()')['proven'])
 -> [{'property': 'check_prose_only', 'tool': 'halmos', 'scope': 'symbolic'}]
```

### Suggested fix
Name expressionless stubs with a prefix halmos does not match (e.g. `todo_`), or skip emitting them and report them only in the manifest's descriptive-only list.


**Severity: **high** · Verification: reproduced by executing the module directly (PYTHONPATH=src)**


### 26. [P5 halmos] generate_halmos_tests emits constructor args referencing types the named import never brings in

**File:** `src/audit_core/phases/p5_dynamic_analysis/halmos_harness.py:199`

### Claim
The harness emits only `import {<Contract>} from "<path>";`, but `_deploy_target`/`_ctor_default_value` emit constructor arguments that cast to other user-defined types from that file (`IERC20(address(0))`, `Amount.wrap(0)`), which a named import does not import — a guaranteed `DeclarationError`.

### Failure scenario
Target `contract Vault { constructor(IERC20 _asset) ... }` in a file that also declares `interface IERC20`. The generated setUp is `target = new Vault(IERC20(address(0)));` while the only import is `import {Vault} from "src/Vault.sol";` → solc: `Identifier not found or not unique: IERC20`. HalmosChecks.t.sol never compiles, so halmos emits no `[PASS]`/`[FAIL]` and the whole symbolic lane yields zero verdicts on every constructor-arg target (the common case).

### Evidence
Ran `generate_halmos_tests(...)` on the Vault fixture: emitted
```
import {Vault} from "src/Vault.sol";
...
    function setUp() public {
        // TODO: Vault has a 1-arg constructor ...
        target = new Vault(IERC20(address(0)));
```
and for a file-level `type Amount is uint128;` the drive call emitted `Amount.wrap(0)` with no import of `Amount`.

### Suggested fix
Emit a plain `import "<path>";` (or add every referenced type to the named import list) for the generated harness.


**Severity: **high** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 27. [P5 halmos] halmos [TIMEOUT] and [ERROR] verdicts are ingested as high-severity violations

**File:** `src/audit_core/phases/p5_dynamic_analysis/halmos_harness.py:225`

### Claim
`_HALMOS_FAIL_RE` matches `[FAIL|ERROR|TIMEOUT]` and every match is turned into a violation with `severity: "high"`, conflating "not proven" with "violated".

### Failure scenario
A solver timeout on `check_amm_constant_product` produces `{property: check_amm_constant_product, tool: halmos, severity: high}` in test-results.json, which flows into p6/p7 as a high-severity finding with an empty counterexample.

### Evidence
```
parse_halmos_output('[PASS] a()\n[TIMEOUT] check_amm_constant_product()\n[ERROR] check_lending()')
 -> violations: [{'property':'check_amm_constant_product','severity':'high',...},
                 {'property':'check_lending','severity':'high',...}]
```

### Suggested fix
Split the regex: `[FAIL]` is a violation; `[ERROR]`/`[TIMEOUT]` are inconclusive and should be recorded as such (neither proven nor violated), mirroring the `_INCONCLUSIVE` handling in manual_dynamic_analysis.


**Severity: **high** · Verification: reproduced by executing the module directly (PYTHONPATH=src)**


### 28. [P5 halmos] halmos _symbolic_arg emits Struct(address(0)) for struct params — wrong arity, unqualified nested type

**File:** `src/audit_core/phases/p5_dynamic_analysis/halmos_harness.py:79`

### Claim
`_symbolic_arg` handles uint/address/bool/bytes/enum/UDVT and then delegates to `_default_value`, whose own docstring asserts "Struct params never reach here" — but they do on the halmos path, producing `Order(address(0))` for a 3-member struct nested inside the target contract.

### Failure scenario
Target `contract Book { struct Order {address maker; uint256 price; Side side;} function submit(Order calldata o, Side s, ...) external }`. `_drive_calls` emits `try target.submit(Order(address(0)), Side(0), ...)`: (a) `Order`/`Side` are declared inside `Book` so they must be `Book.Order`/`Book.Side` in the test contract → `Identifier not found`; (b) `Order(address(0))` passes 1 argument to a 3-member struct constructor → `Wrong argument count`. HalmosChecks.t.sol fails to build, so every invariant on that contract is silently unproven.

### Evidence
Ran `extract_entry_points(Book.sol,'Book')` + `generate_halmos_tests(...)`:
```
    function _symbolicActions() internal {
        try target.submit(Order(address(0)), Side(0), Amount.wrap(0), bytes8(svm.createBytes32("submit_p3")), 0) {}
```
invariant_harness.py:123-124 documents the assumption this path violates: "Struct params never reach here: the handler binds them to a zero-initialised memory local (a struct has no inline literal). (#1117)".

### Suggested fix
Mirror the fuzz handler: bind struct params to a zero-initialised memory local declared in `_symbolicActions`, and qualify nested types with the contract name.


**Severity: **high** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 29. [P5 halmos] halmos harness written into repo test/ importing halmos-cheatcodes breaks forge build repo-wide

**File:** `src/audit_core/phases/p5_dynamic_analysis/halmos_harness.py:198`

### Claim
`write_halmos_harness` unconditionally drops `test/audit-core/HalmosChecks.t.sol` — which `import {SymTest} from "halmos-cheatcodes/SymTest.sol"` — into the target repo's compiled Foundry test path, and audit-core never installs that library or a remapping, so every subsequent `forge` invocation in the repo fails to compile.

### Failure scenario
Audit a normal Foundry repo (no `lib/halmos-cheatcodes`). `halmos_check` runs; even with `skip_tools=True` and no halmos binary the file is written (write happens at line 420, before the skip/`which` checks at 425-428). From then on `forge build` fails with `Source "halmos-cheatcodes/SymTest.sol" not found`. `invariant_harness.run_invariants` then runs `forge test --match-path test/audit-core/*` (invariant_harness.py:599) and returns `skippedReason="forge build/setup failed — invariant suite not executed"`, i.e. the Foundry invariant-fuzz campaign — the only campaign that needs no extra binary — is silently lost; `fork_testing`/`gas_dos_testing`'s `forge build` smoke tests and 5A.1 `forge test --json` fail the same way, and the client's own suite is broken until the file is deleted.

### Evidence
Ran: `PYTHONPATH=src python -c "run_halmos(Path('repo'), invariants_data={}, skip_tools=True)"` on a repo containing only src/Vault.sol → result `{"available": false, "ran": false, "skippedReason": "skipped (--skip-tools)", "generatedFiles": ["test/audit-core/HalmosChecks.t.sol"]}` and the file exists on disk with `import {SymTest} from "halmos-cheatcodes/SymTest.sol";`. `grep -rn "halmos-cheatcodes" src/ .claude/ docs/` returns only the two emitters (halmos_harness.py:198, symbolic_poc.py:109) — nothing installs the lib or writes a remapping.

### Suggested fix
Write the harness under the audit output dir (or a path excluded from the forge test path) unless the cheatcode lib/remapping is present; at minimum skip writing when `skip_tools` is set or `halmos` is absent, and record the missing `halmos-cheatcodes` dependency as a skippedReason.


**Severity: **high** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 30. [P5 halmos] halmos/certora/scribble select entry points unscoped, driving methods declared only on a sibling interface

**File:** `src/audit_core/phases/p5_dynamic_analysis/halmos_harness.py:328`

### Claim
`_select_target` in halmos_harness, certora_spec and scribble_instrument calls `extract_entry_points(text)` without the `contract` argument that #1801 added, so functions declared on an interface or a sibling contract in the same file are attributed to the deploy target. The halmos path also skips the #1963 `unscoped_params` filter.

### Failure scenario
`interface IOracle { function pokeOracle(uint256) external; } contract Vault { function deposit(uint256) external {} }` in one file. HalmosChecks.t.sol emits `target.pokeOracle(...)`; the harness fails to compile, so the symbolic run yields zero results while the tool still reports a written scaffold. `_select_target` also over-counts state-changing functions, so it can pick the wrong file as the busiest target.

### Evidence
Compiled the generated HalmosChecks.t.sol on that fixture (real code path, unscoped extraction):
```
TypeError: Member "pokeOracle" not found or not visible after argument-dependent lookup in contract Vault.
 --> test/audit-core/HalmosChecks.t.sol:16:13
```
The same file with scoped extraction compiles clean.

### Suggested fix
Pass the resolved contract: `extract_entry_points(text, _primary_contract(text, Path(path).stem))` in all three `_select_target` implementations, and apply `_driven_entry_points` in `_drive_calls`.


**Severity: **high** · Verification: compiler-verified — the generated Solidity was compiled with solc 0.8.26 (solc-js) against a minimal forge-std stub; a baseline fixture compiles clean, so the error is in the generated code**


### 31. [P5 invariant library] invariant_library._has_getter treats a public mapping/array as a zero-arg getter, emitting an ...

**File:** `src/audit_core/phases/p5_dynamic_analysis/invariant_library.py:77`

### Claim
The public-state-variable branch of `_has_getter` matches `mapping(address => uint256) public queuedShares;`, so the library emits `target.queuedShares()` — a compiler-generated mapping getter requires a key argument.

### Failure scenario
A restaking target with `mapping(address => uint256) public queuedShares;` plus totalUnderlying/totalShares/sharesToUnderlying gets `restaking_withdrawal_queue_nonneg` bound to `target.queuedShares() <= target.totalUnderlying()`. forge build fails, so the entire generated invariant suite never runs. Same exposure for `debt`, `cap`, `line`, `Art`, `supply`.

### Evidence
Compiled the generated suite with solc 0.8.26 (solc-js):
```
TypeError: Wrong argument count for function call: 0 arguments given but expected 1.
 --> test/audit-core/Invariants.t.sol:31:20
```
A baseline vault fixture compiles clean, so this is the generated code, not the harness stub.

### Suggested fix
Reject a declaration whose type is a `mapping(...)` or an array in the public-state-variable branch of `_has_getter` (only a zero-arg callable qualifies), or emit the mapping getter with an argument.


**Severity: **high** · Verification: compiler-verified — the generated Solidity was compiled with solc 0.8.26 (solc-js) against a minimal forge-std stub; a baseline fixture compiles clean, so the error is in the generated code**


### 32. [P5 mutation] mutationScore is computed over only the verdicted mutants — one verdict yields 100%

**File:** `src/audit_core/phases/p5_dynamic_analysis/mutation_testing.py:415`

### Claim
`status` flips to "run" as soon as a single verdict applies and `mutationScore = killed / (killed + survived)` ignores every mutant with no verdict, so a partial or crashed engine run reports perfect test adequacy.

### Failure scenario
A CI adapter crashes after scoring one mutant and leaves `mutation-verdicts.json` = `[{"id":"M0001","status":"killed"}]` for a 40-mutant plan. `run_mutation_testing` returns `status:"run", mutationScore: 1.0, killed: 1, survived: 0, totalMutants: 40`, notes "mutation score 100.0%", and `fold_into_test_results` puts that in `test-results.json.mutationSummary` for p7/p8 — reading as a fully adequate suite when 39/40 mutants were never run. `engineAvailable` was False and `engine` empty: no mutation engine had to exist at all.

### Evidence
$ PYTHONPATH=src python - (temp repo, 30 functions, skip_tools=True)
total mutants planned: 40 status: planned score: None
after ONE killed verdict -> status: run mutationScore: 1.0 killed: 1 survived: 0 totalMutants: 40
notes:  run over 1 file(s): 1 killed, 0 survived, mutation score 100.0%
folded into test-results: {"engine": "", "status": "run", "mutationScore": 1.0, "totalMutants": 40, "killed": 1, "survived": 0, "topSurvivors": []}

### Suggested fix
Record `scoredMutants`/`verdictCoverage` on `MutationResults` and in `summarize_for_test_results`; suppress `mutationScore` below a coverage threshold or define it over `totalMutants`. At minimum the notes must say "scored 1 of 40 mutants".


**Severity: **high** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 33. [P5 scribble] Scribble annotations anchor to the first textual match — an interface decl or a function-local var

**File:** `src/audit_core/phases/p5_dynamic_analysis/scribble_instrument.py:208`

### Claim
`_insert_above` inserts above the *first* regex hit in the whole source with no contract scoping, and `extract_state_vars` also matches function-local declarations, so `#if_succeeds` can land on an interface function (no body) and `#if_updated` on a local variable inside a function body.

### Failure scenario
(1) src/Vault.sol contains `interface IERC20 { function transfer(...) external ...; }` before `contract Vault`; an invariant whose description says "a transfer must never mint" is classified `if_succeeds`/`transfer` and the annotation is inserted above **IERC20.transfer** — a bodyless interface function in a different contract, referencing `totalSupply()` which is not even a member of IERC20. (2) An invariant whose description mentions "shares" is classified `if_updated`/`shares` because `uint256 shares = assets;` inside `deposit()` was extracted as a state variable, and the annotation is inserted *inside the function body*. Scribble cannot instrument either anchor: the property is dropped or `--arm` errors, while `annotationCount` still counts it as armed.

### Evidence
Ran `extract_state_vars(Vault.sol)` → `['asset','totalAssets','balanceOf','_locked','shares','assets']` (`shares`/`assets` are locals). `render_annotated_source` then produced:
```
interface IERC20 {
    /// #if_succeeds {:msg "INV-T"} totalSupply() >= 0;
    function transfer(address to, uint256 amount) external returns (bool);
```
and
```
    function deposit(uint256 assets, address receiver) external returns (uint256) {
        /// #if_updated {:msg "INV-1"} totalAssets() >= 0;
        uint256 shares = assets;
```
tests/test_scribble_instrument.py:97 only asserts two known state vars are present — never that a local is absent.

### Suggested fix
Scope both extraction and insertion to the selected contract's body (`_contract_body`, already available in invariant_harness), and require the `#if_updated` target to be a contract-level declaration.


**Severity: **high** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 34. [P5 scribble] Scribble rewrite turns valid external getter calls into in-contract calls that cannot compile

**File:** `src/audit_core/phases/p5_dynamic_analysis/scribble_instrument.py:76`

### Claim
`_scribble_expression` strips the `target.` handle so `target.balanceOf(x)` becomes `balanceOf(x)` and `target.totalAssets()` becomes `totalAssets()`, but inside the contract a *public state variable* getter is not callable (`balanceOf` is a mapping, `totalAssets` is a uint256), so the armed source never compiles.

### Failure scenario
Any ERC-20-shaped target: the library seed `_augment_with_library` produces `erc20_balance_within_supply` = `target.balanceOf(0xA11CE) + ... <= target.totalSupply()`. The rendered annotation is `/// #invariant {:msg "erc20_balance_within_supply"} balanceOf(address(0xA11CE)) + ... <= totalSupply();`. With `mapping(address => uint256) public balanceOf`, solc rejects `balanceOf(...)` ("Type mapping(address => uint256) is not callable") → `scribble --arm` fails → `ok=false`, yet the artefact still reports `annotationCount: 1` and `fold_into_test_results` writes the note "scribble: 1 annotation(s) on Vault", i.e. an instrumented-property count that was never instrumented.

### Evidence
Ran `run_scribble(Path('repo'), invariants_data={}, skip_tools=True)` on a repo whose src/Vault.sol has `uint256 public totalAssets; mapping(address=>uint256) public balanceOf;`. Result: `annotationCount: 1`, annotation text `/// #invariant {:msg "erc20_balance_within_supply"} balanceOf(address(0xA11CE)) + balanceOf(address(0xB0B)) + balanceOf(address(0xCAFE)) <= totalSupply();`, written to scribble/Vault.sol above `contract Vault`. (Needs solc to settle formally, but calling a public state-variable getter as a function from inside the same contract is a fixed TypeError in every 0.8.x.)

### Suggested fix
Rewrite member access against the declared kind: a public variable becomes the bare name, a public mapping becomes `name[key]`, only real functions stay `name(args)` — the same getter classification invariant_library already computes.


**Severity: **high** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 35. [P5 scribble] scribble writes the annotated copy to scribble/<Contract>.sol, breaking the source's relative imports

**File:** `src/audit_core/phases/p5_dynamic_analysis/scribble_instrument.py:316`

### Claim
`write_annotated_source` always writes to `scribble/<Contract>.sol`, discarding the original file's directory depth, so every relative import in the copied source resolves from the wrong directory.

### Failure scenario
`src/vault/Vault.sol` contains `import "../interfaces/IFoo.sol"`. The copy at `scribble/Vault.sol` resolves that to `<repo>/interfaces/IFoo.sol`, which does not exist, so `scribble --arm` fails to parse the file and no annotation is ever instrumented.

### Evidence
```
run_scribble(repo, skip_tools=True)['generatedFiles'] -> ['scribble/Vault.sol']   # original: src/Vault.sol
```

### Suggested fix
Mirror the source's path under the workspace (`scribble/src/vault/Vault.sol`), or arm the file in place and restore from scribble's `.original` backup.


**Severity: **high** · Verification: reproduced by executing the module directly (PYTHONPATH=src)**


### 36. [P5 sim harness] Posture-B fork validation is a tautology over the engine's own payoffs — always reads as reproduced

**File:** `src/audit_core/phases/p5_dynamic_analysis/sim_harness.py:155`

### Claim
The emitted race bodies assert `assertLe(adversarial, honest)` over compile-time constants copied from the abstract engine, and a strategy is only surfaced when `adversarial - honest > 0` (incentive_simulation.py:690 `if delta <= 0: continue`), so the assertion is guaranteed to fail and `_run_and_validate` records `forkValidation="reproduced", degraded=False` although the harness never deploys or calls the target.

### Failure scenario
Strategy `weird-new-strategy` with honestPayoff 0.4 / adversarialPayoff 0.9 emits `uint256 honest = 4000; uint256 adversarial = 9000; assertLe(adversarial, honest, ...)`. If the harness is discovered by forge (output_dir inside the project's test path, or the auditor follows the emitted `Run: forge test --match-path …` header), forge prints `[FAIL: assertion failed]` → `parse_validation_output` → `reproduced`, `degraded=False`, and render.py:2095 prints "reproduced" (no "(degraded)") in the incentive-sim report — an economic exploit reported as fork-validated on evidence the module generated from itself. The mirror image is also wrong: negative payoffs both floor to 0 in `_scaled`, `assertLe(0,0)` passes, and the strategy is reported `not-reproduced` although the engine surfaced a positive delta.

### Evidence
Ran `_write_sim_harness({'id':'weird-new-strategy','honestPayoff':0.4,'adversarialPayoff':0.9,...})` → body `uint256 honest = 4000; uint256 adversarial = 9000;` + `assertLe(adversarial, honest, ...)`; `parse_validation_output("[FAIL: assertion failed] test_economicRace() (gas: 1)")` → `reproduced`. And `_scaled(-0.5), _scaled(-0.1)` → `0 0`, giving `uint256 honest = 0; uint256 corrupt = 0;` for corruption-budget → assertion passes → `not-reproduced`.

### Suggested fix
Do not assert over the surfaced payoffs — leave the comparison operands as TODO-marked reads from the target and refuse to promote a verdict until the harness actually calls it (or treat an un-wired harness's result as `unknown`/degraded regardless of the forge outcome).


**Severity: **high** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 37. [P5 sim harness] sim-harness and fork harness are written outside the Foundry source tree, so posture-B validation ca...

**File:** `src/audit_core/phases/p5_dynamic_analysis/sim_harness.py:242`

### Claim
Posture C writes `<output>/p5_dynamic_analysis/sim-harnesses/*.t.sol` and posture B then runs `forge test --match-path <that path>`. Foundry only compiles `src`/`test`/`script`, so the file is never discovered. fork_testing writes its harness to the same kind of location.

### Failure scenario
With the default output dir (`<repo>/audit-output/`), the harness path is `audit-output/p5_dynamic_analysis/sim-harnesses/first-mover-exit.t.sol`. `forge test --match-path` matches nothing, so `forkValidation` is structurally always `unknown` with `degraded=True`, regardless of the target. Contrast gen_invariants and two_instance_harness, which correctly write into `<repo>/test/audit-core/`.

### Evidence
```
_write_sim_harness(...) -> 'audit-output/p5_dynamic_analysis/sim-harnesses/first-mover-exit.t.sol'
run_fork_testing(...)['harnessScaffoldPath'] -> '<repo>/audit-output/p5_dynamic_analysis/fork-harness/ForkHarness.t.sol'
```

### Suggested fix
Write runnable harnesses under `<repo>/test/audit-core/` like the other emitters, or add the output dir to the Foundry source path before invoking forge.


**Severity: **high** · Verification: reproduced by executing the module directly (PYTHONPATH=src)**


### 38. [P5 two-instance] MockRelayer.reorder does not reorder: the storage tuple-swap silently overwrites (solc warns)

**File:** `src/audit_core/phases/p5_dynamic_analysis/two_instance_harness.py:91`

### Claim
`(queue[i], queue[j]) = (queue[j], queue[i]);` performs two storage copies with no temporary, so the first assignment clobbers the source of the second and both entries end up equal — the queue is never reordered.

### Failure scenario
The whole point of this scaffold is to let the fuzzer reorder cross-chain messages (the LEND H-20/H-3/H-21 reorder/replay class). `reorder(i, j)` leaves the queue with `queue[i] == queue[j]`, so the reorder attack the harness exists to model can never be exercised, while the manifest reports the adversary mode `reorder` as available.

NOTE: the file does compile — an earlier claim that this was a compile error was wrong.

### Evidence
solc 0.8.26 accepts the file but emits:
```
Warning: This assignment performs two copies to storage. Since storage copies do not first copy to a temporary location, one of them might be overwritten before the second is executed and thus may have unexpected effects.
 --> T.t.sol:28:55
```

### Suggested fix
Swap via an explicit temporary: `XMsg memory tmp = queue[i]; queue[i] = queue[j]; queue[j] = tmp;`


**Severity: **high** · Verification: compiler-verified — the generated Solidity was compiled with solc 0.8.26 (solc-js) against a minimal forge-std stub; a baseline fixture compiles clean, so the error is in the generated code**


### 39. [P5 two-instance] Two-instance scaffold writes vacuously-passing invariant_* into the path p5's own forge run fuzzes

**File:** `src/audit_core/phases/p5_dynamic_analysis/two_instance_harness.py:113`

### Claim
`invariant_conservationAcrossInstances()` and `invariant_noReplayDoubleApply()` have comment-only bodies and are written to `test/audit-core/TwoInstanceCrossChain.t.sol` — exactly the glob `invariant_harness.run_invariants` fuzzes (`forge test --match-path test/audit-core/*`) — so the cross-chain conservation property passes vacuously in the audit's own invariant campaign.

### Failure scenario
A cross-chain target with cross-instance invariants: `two_instance_harness` writes the scaffold (setUp only deploys MockRelayer; both instances stay `address(0)`), then `run_invariants` runs `forge test --match-path test/audit-core/*`; forge reports `[PASS] invariant_conservationAcrossInstances()` for 256 runs, `run_invariants` sets `ok=True` and appends a `method: "invariant-fuzz"` pass run, and coverage_dashboard._scan_tests flags the target invariant-tested — i.e. the LEND H-20/H-3/H-21 class of reorder/replay bugs is recorded as fuzzed-and-clean while nothing was ever checked. The manifest's `notes: "scaffolded != verified"` is contradicted by the artefact it wrote.

### Evidence
Read: `_scaffold_source` emits `function invariant_conservationAcrossInstances() public view { // TODO: … }` with no assertion; `_HARNESS_REL = "test/audit-core/TwoInstanceCrossChain.t.sol"` (line 30) and `invariant_harness.py:526` `_HARNESS_GLOB = "test/audit-core/*"`, run at invariant_harness.py:599. semi_automated_testing.py:533-537 documents the opposite (correct) policy for its own stubs: "an empty body passes vacuously in forge and would be counted as a tested invariant. Revert until implemented."

### Suggested fix
Emit `revert("invariant_… not implemented")` in the scaffold bodies (matching _INVARIANT_FN_TEMPLATE), or name them `todo_*` so forge does not treat them as invariants.


**Severity: **high** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


## Medium (48)


### 40. [P5 5A test prep] ERC-4626 differential scaffold hardcodes address(0) with no setUp and no TODO — every test reverts

**File:** `src/audit_core/phases/p5_dynamic_analysis/automated_test_prep.py:650`

### Claim
`run_differential_scaffold_generation` calls `generate_erc4626_scaffold(target_name)` without addresses, so the scaffold binds `IERC4626 vault = IERC4626(address(0)); IERC20 token = IERC20(address(0));`, has no `setUp`/funding, and carries no TODO marker telling the reviewer to wire it.

### Failure scenario
An ERC-4626 target produces DiffPreviewVsExecution_Vault.t.sol; the first statement of `test_diff_previewDeposit` is `bound(assets, 1, token.balanceOf(address(this)))` — a high-level call to a codeless address(0), which reverts on the extcodesize check. All four preview-vs-execution tests fail with a revert rather than an assertion, so the preview rounding property is never checked; even after substituting a real vault the `bound(x, 1, 0)` on an unfunded test contract reverts with "Max is less than min". Unlike every sibling emitter, nothing in the file marks it as needing wiring.

### Evidence
Ran `generate_erc4626_scaffold('Vault')`:
```
contract DiffPreviewVsExecution_Vault is Test {
    IERC4626 vault = IERC4626(address(0));
    IERC20 token = IERC20(address(0));

    function test_diff_previewDeposit(uint256 assets) public {
        assets = bound(assets, 1, token.balanceOf(address(this)));
```
Call site automated_test_prep.py:972 passes only `target_name`.

### Suggested fix
Emit a `setUp()` that deploys/binds the vault + asset (or `vm.envAddress`), deal the test contract a balance, and TODO-mark the wiring.


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 41. [P5 5A test prep] Titanoboa scaffold uses network mode, not fork mode, while documenting itself as a fork harness

**File:** `src/audit_core/phases/p5_dynamic_analysis/automated_test_prep.py:822`

### Claim
`_BOA_FORK_SCAFFOLD` says "Fork the network at the latest block" and the manifest advertises "fork-state property tests", but it calls `boa.set_network_env(FORK_URL)`, which puts boa in live-network mode; forking is `boa.fork(url)`.

### Failure scenario
An address-only engagement gets boa_fork_scaffold.py. The analyst adds the property test the scaffold invites (e.g. `vault.deposit(...)`) and runs it against the configured RPC: in network mode boa attempts a real transaction (raising for the missing EOA, or broadcasting one if an account is configured) instead of simulating on a local fork, and no state can be manipulated (`boa.env.set_balance`, time travel) as fork mode would allow.

### Evidence
Ran `generate_boa_fork_scaffold([...])`:
```
# Fork the network at the latest block
FORK_URL = os.environ.get("FORK_URL", "")
…
boa.set_network_env(FORK_URL)
```
and DifferentialScaffold records `previewFn="boa.from_etherscan (fork-state load)"`.

### Suggested fix
Emit `boa.fork(FORK_URL)` (optionally with `block_identifier`), keeping `set_network_env` only for an explicitly-requested live mode.


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 42. [P5 5A test prep] automated_test_prep reads topRiskContracts off fingerprint.json, the same wrong-artefact read fixed...

**File:** `src/audit_core/phases/p5_dynamic_analysis/automated_test_prep.py:772`

### Claim
`_extract_erc4626_targets` iterates `fingerprint.get("topRiskContracts")`, but per #1119 that data lives on attack-surface.json under `attackSurface`, not on the fingerprint.

### Failure scenario
The per-contract ERC-4626 branch never fires. Only the top-level `ercsDetected` path runs, so the differential scaffold is named after `fingerprint["category"]` or the literal "Vault" and per-contract vault targets are never scaffolded.

### Evidence
semi_automated_testing.py carries the #1119 comment documenting exactly this for the same field; automated_test_prep was not updated.

### Suggested fix
Thread attack-surface.json into run_differential_scaffold_generation and read `attackSurface`, mirroring the #1119 fix.


**Severity: **medium** · Verification: code inspection — not executed**


### 43. [P5 5A test prep] hardhat compile preamble breaks json.loads: a passing suite reads as 0 tests / status ok

**File:** `src/audit_core/phases/p5_dynamic_analysis/automated_test_prep.py:152`

### Claim
`npx hardhat test --reporter json` prefixes stdout with compile output ("Compiled N Solidity files successfully"), which breaks `json.loads`; the parser returns an empty result and the #1123 compile-failed guard only fires on a non-zero exit, so a fully passing hardhat suite is recorded as `totalTests=0, passed=0, failed=0, status="ok"`.

### Failure scenario
Fresh container, hardhat project, all 7 tests pass. stdout is `Compiled 3 Solidity files successfully (evm target: paris).\n{"stats":{"tests":7,"passes":7,...}}`. `parse_hardhat_test_json` returns all zeros; `result.returncode == 0` so `status` stays "ok". `test-prep.json` records a hardhat project with no tests, and 5B's `existingSuitePassed` is 0 — the coverage/adequacy story is built on a suite the pipeline believes is empty.

### Evidence
PYTHONPATH=src python:
hardhat WITH preamble -> ExistingSuiteResults(framework='hardhat', totalTests=0, passed=0, failed=0, skipped=0, coverage={}, failedTests=[], gasReport={}, status='ok')
hardhat clean -> 7 7 0 ok

### Suggested fix
Extract the JSON document from stdout (scan from the first `{` / last `}` or use a reporter output file), and mark `status` when the framework ran but no JSON could be located.


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 44. [P5 5A test prep] parse_ape_test_json ignores pytest's `errors` bucket, so collection errors read as a clean run

**File:** `src/audit_core/phases/p5_dynamic_analysis/automated_test_prep.py:190`

### Claim
`_count` only extracts `passed`/`failed`/`skipped`; pytest/ape reports collection and fixture failures under `error(s)`, which are neither counted nor surfaced, and because `totalTests > 0` the #1123 non-zero-exit guard does not fire.

### Failure scenario
`ape test -q` prints `=== 1 passed, 3 errors in 4.21s ===` (three test modules failed to import). `parse_ape_test_json` returns `totalTests=1, passed=1, failed=0, skipped=0, status='ok'`, so `test-prep.json` claims the suite ran with zero failures while three quarters of it never executed; 5B's `existingSuiteFailed` is 0.

### Evidence
PYTHONPATH=src python:
ape: 1 total, 1 passed, 0 failed, 0 skipped, status ok
ape2 ('2 failed, 5 passed, 1 xfailed, 1 skipped'): 8 5 2 1

### Suggested fix
Count `errors?` into `failed` (or a new `errored` field) and set `status="compile-failed"`/`"partial"` whenever the errors count is non-zero.


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 45. [P5 5B workspace] --skip-tools fabricates a "configured" fuzz campaign and logs the false "no fuzz tools on PATH"

**File:** `src/audit_core/phases/p5_dynamic_analysis/semi_automated_testing.py:846`

### Claim
Every campaign branch is gated on `not skip_tools and which(...)`, so `skip_tools=True` always falls through to the placeholder branch, which appends `FuzzCampaign(tool="foundry", status="configured")` with no skippedReason (the model has no such field) and logs a diagnosis about PATH that is untrue under --skip-tools.

### Failure scenario
`audit-core test-workspace --skip-tools` on a machine with echidna, medusa and forge all installed writes test-workspace.json containing `fuzzCampaigns: [{tool: "foundry", status: "configured", targets: ["Vault"]}]` and prints "no fuzz tools on PATH". A reviewer reconciling the phase-5 checklist sees a configured Foundry campaign and no skip record, and the placeholder then carries forward into test-results.json where the p8 dashboard marks `Vault` as fuzzed (see the coverage-dashboard finding).

### Evidence
$ PYTHONPATH=src python -c 'configure_fuzz_campaigns(tmp, {"category":"lending"}, hs, output_dir=tmp, skip_tools=True)'
[5B] no fuzz tools on PATH; created placeholder campaign config
[{'tool': 'foundry', 'config': {'seqLen': 100, 'testLimit': 50000}, 'targets': ['Vault'], 'status': 'configured', 'resultsPath': ''}]

### Suggested fix
Separate the skip_tools gate from the which() gate; add `skippedReason` to `FuzzCampaign` and set `status="skipped"` with `runner.SKIP_TOOLS_REASON` (or "<tool> not found on PATH") instead of emitting a configured placeholder.


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 46. [P5 5B workspace] Adversarial rebasing-token mock divides by zero on first transfer and can never hold a balance

**File:** `src/audit_core/phases/p5_dynamic_analysis/semi_automated_testing.py:920`

### Claim
`RebasingToken` has no constructor, no mint and no way to create shares, so `totalShares`/`totalPooledEther` are 0 forever: `transfer` computes `amount * totalShares / totalPooledEther` and reverts with Panic(0x12) on first use, and after a `rebase()` it silently transfers 0 shares.

### Failure scenario
An auditor wires Mock_rebasing.sol (emitted for any target whose ercsDetected contains ERC-20) into a deposit test: `token.transfer(vault, 1e18)` reverts with a division-by-zero panic before the protocol logic is reached. If the test first calls `rebase(1e18)`, `sharesToTransfer = amount * 0 / 1e18 = 0`, so the transfer returns `true` while moving nothing and `balanceOf` stays 0 — the protocol appears to handle a rebasing token correctly because the mock never rebases anything. Either way the rebasing lane produces no signal.

### Evidence
Rendered the template with `_render_mock(_MOCK_TEMPLATES['rebasing'])`: the contract has only `balanceOf/transfer/rebase/approve`; `transfer` body is `uint256 sharesToTransfer = amount * totalShares / totalPooledEther;` with `uint256 public totalShares;` never assigned anywhere in the file. `_detect_relevant_mocks({'ercsDetected':['ERC-20'],…})` → `['fee-on-transfer','rebasing','callback','weird-decimals','stale-oracle']`, so it is emitted on every ERC-20 target.

### Suggested fix
Give the mock a constructor/mint that seeds `totalShares` and `totalPooledEther` (and guard the division), so `rebase()` actually changes balances.


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 47. [P5 5B workspace] Handler scaffold emits an undeclared struct type for tuple ABI params

**File:** `src/audit_core/phases/p5_dynamic_analysis/semi_automated_testing.py:235`

### Claim
`_sol_param` rewrites a `tuple` param to the bare struct name from `internalType` and drops the contract qualifier (`.split(".")[-1]`), but the generated Handler imports only forge-std, so the name is undeclared — the docstring's claim that this makes the type compilable does not hold.

### Failure scenario
An ABI entry `{"name":"submit","inputs":[{"name":"order","type":"tuple","internalType":"struct Book.Order"}]}` yields `function handler_submit(Order calldata order, bytes32[] calldata proof) external { … }` inside `contract Handler_Vault is Test` — `Order` is not declared or imported (and the qualifier `Book.` that would have resolved it was stripped), so Handler_Vault.t.sol fails to compile and the whole 5B.1/5B.1b handler+invariant suite for that contract is unusable.

### Evidence
Ran `generate_handler_scaffold('Vault', abi, invs)` with that ABI entry:
```
contract Handler_Vault is Test {
…
function handler_submit(Order calldata order, bytes32[] calldata proof) external {
```
The only import emitted by `_HANDLER_TEMPLATE` is `import "forge-std/Test.sol";`.

### Suggested fix
Import the target source into the scaffold and keep the `Contract.Struct` qualification (or emit the struct definition alongside).


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 48. [P5 5B workspace] Mock selection reads tokenSurface off fingerprint.json — the reverting-recipient mock is never emitted

**File:** `src/audit_core/phases/p5_dynamic_analysis/semi_automated_testing.py:1214`

### Claim
`_detect_relevant_mocks` reads `fingerprint.get("tokenSurface")`, but `tokenSurface` is a field of `ValueFlow` (value-flow.json), not `Fingerprint`; `run_semi_automated_testing` never receives value-flow at all, so the erc20s/feeOnTransfer/nativeEth branch is permanently dead.

### Failure scenario
A payable protocol that pushes ETH (value-flow reports `tokenSurface.nativeEth = true`). `reverting-recipient` triggers only on the keywords transfer/ETH/native, which can only enter `dep_signals` from that dead branch (dependency `type` values are oracle/dex/lending/proxy/…; ercsDetected values are ERC-20/ERC-721/…). Result: the push-payment DoS mock — the one that catches the classic "recipient reverts and bricks the payout loop" bug — is never emitted for any target, and `adversarialMocks` silently omits it.

### Evidence
`python -c` on the models: `Fingerprint has tokenSurface? False` / `ValueFlow has tokenSurface? True`. `_detect_relevant_mocks({'ercsDetected':['ERC-20'],'dependencies':[{'name':'Chainlink','type':'oracle'},{'name':'Uniswap V2','type':'dex'}]})` → `['fee-on-transfer','rebasing','callback','weird-decimals','stale-oracle']` (no reverting-recipient); injecting `tokenSurface` into the fingerprint dict adds `'reverting-recipient'`. `generate_adversarial_mocks` (line 1245) has no value_flow parameter and the orchestrator (line 1757) passes only `fingerprint`.

### Suggested fix
Thread `value_flow` into `run_semi_automated_testing`/`generate_adversarial_mocks` and read `value_flow["tokenSurface"]`.


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 49. [P5 5B workspace] _compute_coverage_delta skips the _is_percentage guard on the run side, poisoning coverageDelta

**File:** `src/audit_core/phases/p5_dynamic_analysis/semi_automated_testing.py:1656`

### Claim
`aggregate_results` pushes `_parse_coverage_pct(r.coverage)` into `run_coverages` with no `_is_percentage` check (the #1810 guard is applied only inside `_baseline_coverage_pct`), so a `SuiteRun.coverage` string that embeds a count rather than a percentage becomes the `after` value.

### Failure scenario
A generic pre-formatted result file carries `"coverage": "1523 lines"` on one run. With a 5A baseline of 85% line coverage, `aggregatedResults.coverageDelta` becomes `{"before": 85.0, "after": 1523.0, "delta": 1438.0}` in `test-workspace.json` — the report claims the 5C campaign added 1438 percentage points of coverage.

### Evidence
PYTHONPATH=src python:
run coverage '1523 lines' -> 1523.0
delta: {'before': 85.0, 'after': 1523.0, 'delta': 1438.0}
delta with '12/45 branches': {'before': 85.0, 'after': 85.0, 'delta': 0.0}   # 12 read as 12%, floored to the baseline

### Suggested fix
Filter `run_coverages` with `_is_percentage("coverage", pct)` (or clamp to 0-100 and drop out-of-range values) exactly as the baseline path does.


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 50. [P5 5B workspace] stale-oracle mock underflows under Foundry's default block.timestamp = 1

**File:** `src/audit_core/phases/p5_dynamic_analysis/semi_automated_testing.py:1023`

### Claim
`stalePrice(int256,uint256)` computes `updatedAt = block.timestamp - _staleness`, which reverts with Panic(0x11) for any staleness greater than the current timestamp — and Foundry's default `block_timestamp` is 1.

### Failure scenario
A staleness test calls `oracle.stalePrice(2000e8, 2 hours)` without first `vm.warp(...)`: `1 - 7200` underflows and the call reverts, so the test fails at the mock instead of exercising the protocol's staleness check — the exact assertion the mock exists to enable never runs (and a reviewer may read the revert as the protocol correctly rejecting stale data).

### Evidence
Rendered `_MOCK_TEMPLATES['stale-oracle']`: `function stalePrice(int256 _price, uint256 _staleness) external { price = _price; updatedAt = block.timestamp - _staleness; roundId++; }` under `pragma solidity ^0.8.0` (checked arithmetic). The mock ships no `setUp`/warp guidance.

### Suggested fix
Emit `updatedAt = block.timestamp > _staleness ? block.timestamp - _staleness : 0;` (or take an absolute timestamp).


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 51. [P5 5C results] Phase 5 splits the output_dir convention: some tools take the root, others the p5 directory

**File:** `src/audit_core/phases/p5_dynamic_analysis/manual_dynamic_analysis.py:1039`

### Claim
gas_dos, fork_testing, mutation_testing, incentive_simulation and formal_verify receive the audit-output root and append `p5_dynamic_analysis/` themselves; test_prep, test_workspace and test_results are handed the p5 directory directly and treat it as their base (`output_dir.parent / "p4_manual_review"`).

### Failure scenario
A caller or a new tool that follows the wrong convention writes to `<root>/p5_dynamic_analysis/p5_dynamic_analysis/...` or resolves the p4 feedback path to `<root>/p4_manual_review` from the wrong parent, and the write is silently skipped by the `if ...parent.is_dir()` guard.

### Evidence
cli.py `_cmd_gas_dos_test` passes `output_dir=output_dir` (root); `_cmd_test_results` passes `output_dir=p5_dir`.

### Suggested fix
Pick one convention for the phase (root is the majority) and normalise inside each module.


**Severity: **medium** · Verification: reproduced by executing the module directly (PYTHONPATH=src)**


### 52. [P5 5C results] parse_echidna_results never reads Echidna's call sequence: violations ship with an empty counterexample

**File:** `src/audit_core/phases/p5_dynamic_analysis/manual_dynamic_analysis.py:217`

### Claim
The parser looks for the reproducer under `counterexample` / `reproducer`; Echidna's `--format json` test entries carry the failing call sequence under `transactions` (alongside `contract`/`name`/`status`/`error`), so a solved property yields a Violation with `counterexample=""`.

### Failure scenario
Echidna solves `echidna_solvency` and emits `{"tests":[{"contract":"Vault","name":"echidna_solvency","status":"solved","transactions":[{"call":"deposit(1000)"},{"call":"withdraw(1001)"}],"error":null}]}`. `parse_echidna_results` produces `Violation(counterexample='')`, and `update_findings_with_violations` writes `{"id":"DYN-001","title":"echidna_solvency","severity":"undetermined","counterexample":"","dynamicallyConfirmed":true}` — a finding declared dynamically confirmed with no reproducer, contradicting the project's "every reported finding ships with a PoC" contract. (The repo's own test fixtures use a `counterexample` key, so the tests encode the parser's assumption rather than echidna's output; settling the exact key needs an echidna binary.)

### Evidence
PYTHONPATH=src python with an echidna-shaped payload using `transactions`:
run: SuiteRun(method='invariant-fuzz', tool='echidna', property='echidna_solvency', result='fail', counterexample='')
violation counterexample: ''
resulting finding: {"id": "DYN-001", "title": "echidna_solvency", "source": "dynamic", "method": "invariant-fuzz", "tool": "echidna", "severity": "undetermined", "counterexample": "", "dynamicallyConfirmed": true}

### Suggested fix
Add `transactions` (and medusa's `callSequence`) to the counterexample key probe, and refuse to stamp `dynamicallyConfirmed` when no reproducer was captured.


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 53. [P5 5C results] update_untested_invariants appends proven properties into the untested-invariants list

**File:** `src/audit_core/phases/p5_dynamic_analysis/manual_dynamic_analysis.py:732`

### Claim
After removing tested entries, the function appends every newly proven property to the same `invariants` list with `status: "proven"`, so untested-invariants.json contains proven ones.

### Failure scenario
A consumer that counts `len(untested["invariants"])` — the natural reading of the filename — counts proven properties as untested, inverting the metric.

### Evidence
```
untested["invariants"] = remaining   # remaining = kept-untested + proven appended
```

### Suggested fix
Write proven properties to a separate key (or artefact) and keep `invariants` strictly untested.


**Severity: **medium** · Verification: code inspection — not executed**


### 54. [P5 certora] parse_certora_output invents proven properties from any `identifier: STATUS` log line

**File:** `src/audit_core/phases/p5_dynamic_analysis/certora_spec.py:261`

### Claim
`_KV_RE` matches any line of the form `<identifier>[:=] <STATUS>` anywhere in certoraRun's console output, with no cross-check against the rule names in the generated spec, so non-rule log/JSON lines are recorded as proven properties.

### Failure scenario
certoraRun echoes a JSON progress payload containing the line `"status": "VERIFIED"`. `parse_certora_output` returns `proven: ["status"]`, `_to_proven` writes `{"property": "status", "tool": "certora", "scope": "formal"}` into `test-results.json.provenProperties`, and `_to_test_runs` adds a `result: "pass"` formal run. It also makes `recognised` true at run_certora:580, so a run that named no real rule verdict escapes the #1139 "not treating as clean" guard and p8 lists Certora among the tools that proved properties.

### Evidence
$ PYTHONPATH=src python -c "parse_certora_output('Certora Prover, version 7.0\\nJob status: Running\\n\"status\": \"VERIFIED\"\\nrule totalSupplyIntegrity: SUCCESS\\n[VIOLATED] balanceLeSupply')"
certora: {'proven': ['status', 'totalSupplyIntegrity'], 'violations': [{'name': 'balanceLeSupply', 'counterexample': '[VIOLATED] balanceLeSupply'}]}

### Suggested fix
Pass the generated spec's rule/invariant identifiers into `parse_certora_output` and discard any parsed name not in that set (the manifest already carries `invariants`/`_ident(inv.id)`); keep unknown names only as an unparsed-output warning.


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 55. [P5 dynamic] A non-dict upstream artifact crashes six p5 entry points with AttributeError

**File:** `src/audit_core/cli.py:30`

### Claim
`_load_json` is annotated `-> dict` but returns whatever the file decodes to, and the p5 orchestrators call `.get()` on the value without a type guard (`scope.get`, `(fingerprint or {}).get` only guards falsy, `(cross_instance_invariants or {}).get`, `invariant_derivation.get`).

### Failure scenario
`audit-output/p0_scoping/scope.json` is hand-written as a bare list `["src/Vault.sol"]` (a plausible shorthand) or a wrapper tool writes a JSON string. `audit-core mutation-test` aborts with `AttributeError: 'list' object has no attribute 'get'` from `_in_scope_sol_files`; the same input aborts `gas-dos-test`, `fork-test`, `two-instance-harness`, `incentive-sim` and `invariant-discharge`. In the long-running MCP server the tool call raises rather than returning a skippedReason, taking down the phase instead of no-opping.

### Evidence
$ PYTHONPATH=src python -c '<call each entry point with scope/fingerprint/derivation = "not-a-dict" and 123>'
FAIL mutation scope='not-a-dict' AttributeError 'str' object has no attribute 'get'
FAIL gasdos scope='not-a-dict' AttributeError 'str' object has no attribute 'get'
FAIL fork scope='not-a-dict' AttributeError 'str' object has no attribute 'get'
FAIL twoinst cii='not-a-dict' AttributeError 'str' object has no attribute 'get'
FAIL incentive fp='not-a-dict' AttributeError 'str' object has no attribute 'get'
FAIL invdisch='not-a-dict' AttributeError 'str' object has no attribute 'get'
(the same six pass cleanly for None / [] / a well-formed dict)

### Suggested fix
Make `_load_json` return `{}` (with a warning) when the decoded value is not a dict, and/or coerce with `x if isinstance(x, dict) else {}` at each p5 entry point.


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 56. [P5 formal-verify] test-results.json folds are non-idempotent: re-running a formal tool duplicates violations

**File:** `src/audit_core/phases/p5_dynamic_analysis/formal_verify.py:275`

### Claim
`fold_into_test_results` in halmos/certora/scribble/smtchecker/invariant_harness/incentive_simulation all `.extend()` onto the existing lists with no dedupe or per-tool replacement, and `_fold_all` re-reads the on-disk artefact each time, so every re-run appends a fresh copy.

### Failure scenario
An auditor runs `audit-core formal-verify` (or `mcp__audit-core__formal_verify`) three times while tuning invariants. test-results.json ends up with the same halmos violation listed 3x and the same proven property 3x. p7 severity and the p8 coverage dashboard count violations off that artefact, so one symbolic counterexample is reported as three distinct dynamic violations. The sibling folds in the same phase (mutation `mutationSummary`, gas `gasDosSummary`, fork `forkSummary`) assign instead of extend and are idempotent — the inconsistency is internal to p5.

### Evidence
$ PYTHONPATH=src python -c 'for _ in range(3): fv.run_formal_verify(tmp, tools=["halmos"], output_dir=out, skip_tools=True)'
after 3 runs -> testRuns: 3 violations: 3 provenProperties: 3
merged summary counts: {'proven': 1, 'violations': 1, 'toolsRun': 1}   # formal-verification.json dedupes; test-results.json does not

### Suggested fix
Key each tool's contribution (drop existing entries whose `tool` matches before extending) or dedupe on (tool, property, file, line, counterexample) in the fold.


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 57. [P5 fuzz harness] A parameter list with nested parentheses is truncated, producing a call with the wrong arity

**File:** `src/audit_core/phases/p5_dynamic_analysis/invariant_harness.py:727`

### Claim
`_SRC_FUNC_RE` uses `\(([^)]*)\)` for the parameter list, so a function-type parameter (which contains its own parens) ends the match early; the remaining parameters are lost and the handler emits a call with fewer arguments than the function declares.

### Failure scenario
`function exec(function(uint256) external returns (bool) cb, uint256 x) external` is parsed as one parameter of type `"function(uint256"`; the handler emits `try target.exec(0) {} catch {}` -> `TypeError: Wrong argument count for function call: 1 arguments given but expected 2`, failing the whole build.

### Evidence
Ran `PYTHONPATH=src python t3.py`:
  EntryPoint(name='exec', param_types=('function(uint256',), mutability='nonpayable', return_types=('bool',))
  try target.exec(0) {} catch {}

### Suggested fix
Use a paren-balanced scan for the parameter list instead of `[^)]*`, and skip (rather than mis-emit) any entry point whose parameter list cannot be parsed.


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 58. [P5 fuzz harness] Generated Foundry invariant stubs pass vacuously, while the 5B emitter deliberately reverts for tha...

**File:** `src/audit_core/phases/p5_dynamic_analysis/invariant_harness.py:400`

### Claim
`_invariant_function` emits `function invariant_<id>() public view { // TODO }` — an empty body that the Foundry invariant fuzzer counts as a passing invariant. semi_automated_testing's `_INVARIANT_FN_TEMPLATE` emits `revert("... not implemented")` with the comment "an empty body passes vacuously in forge and would be counted as a tested invariant".

### Failure scenario
The suite that is actually written to test/audit-core/ and actually executed by `run_invariants` is the one with the vacuous stubs; the one that reverts is a scaffold under audit-output/. A descriptive-only invariant therefore shows as a passing invariant in the campaign.

### Evidence
Both templates are in-tree and disagree; `invariant_coverage` separates machineChecked/descriptiveOnly correctly, but the emitted Solidity does not.

### Suggested fix
Make the two emitters agree — emit a reverting (or skipped) stub in invariant_harness too, so a descriptive-only invariant cannot register as a pass.


**Severity: **medium** · Verification: code inspection — not executed**


### 59. [P5 fuzz harness] Generated files hardcode `pragma solidity ^0.8.13`, unsatisfiable for targets pinned below 0.8.13

**File:** `src/audit_core/phases/p5_dynamic_analysis/invariant_harness.py:290`

### Claim
generate_handler (line 290) and generate_invariants (line 445) always emit `pragma solidity ^0.8.13;` without consulting the target's own pragma, so a target with an exact or upper-bounded pragma below 0.8.13 makes the compilation-unit version constraint empty.

### Failure scenario
Target `src/Pool.sol` starts `pragma solidity 0.8.10;` (the Aave/Uniswap-style exact pin). Because Invariants.t.sol imports it, solc must pick one version satisfying both `=0.8.10` and `^0.8.13` -> `Error: Source file requires different compiler version`. forge build fails, run_invariants reports skippedReason "forge build/setup failed", and phase 5 hands off a scaffold that can never run on that repo.

### Evidence
Read of invariant_harness.py:288-292 and 443-448 — the pragma is a literal in both templates and the target's pragma is never parsed anywhere in the module (grep for "pragma" in invariant_harness.py returns only the two emitted literals). Settling the exact solc diagnostic needs a compiler; the version-constraint rule is deterministic.

### Suggested fix
Parse the target file's `pragma solidity` and emit a compatible one (reuse it verbatim, or widen to `>=<target_min>` when it is a caret range).


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 60. [P5 fuzz harness] Non-ASCII invariant ids produce an invalid Solidity identifier and an invalid string literal

**File:** `src/audit_core/phases/p5_dynamic_analysis/invariant_harness.py:363`

### Claim
`_ident` sanitises with Python's unicode-aware `\W`, so non-ASCII letters survive into `function invariant_<id>()`, and `_sol_string` escapes only `\`, `"` and whitespace, so non-ASCII text is embedded in a plain double-quoted literal — Solidity allows neither.

### Failure scenario
invariants.json (from a Chinese- or Spanish-language spec, or an LLM-authored p2 run) contains id "总供应量守恒". The suite emits `function invariant_总供应量守恒() public view { assertTrue(target.a() >= target.b(), "总供应量守恒"); }` -> solc `ParserError: Invalid character in identifier` plus `Invalid character in string. If you are trying to use Unicode characters, use a unicode literal.` The whole suite fails to build and no invariant runs.

### Evidence
Ran `PYTHONPATH=src python t6.py`:
  _ident: '总供应量_守恒'
  function invariant_总供应量守恒() public view {
      assertTrue(target.a() >= target.b(), "总供应量守恒");
  }

### Suggested fix
Restrict `_ident` to ASCII (`re.sub(r"[^A-Za-z0-9_]", "_", name)`) and have `_sol_string` \\u-escape or strip non-ASCII (or emit a `unicode"…"` literal).


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 61. [P5 fuzz harness] Signed-integer parameters are never fuzzed — pinned to literal 0 while reported as driven

**File:** `src/audit_core/phases/p5_dynamic_analysis/invariant_harness.py:79`

### Claim
`_is_fuzzable_uint` matches only `uint\d*`, so an `intN` parameter falls through to `_default_value`, which returns the literal `"0"`; the handler then calls the function with a constant 0 forever.

### Failure scenario
A perps/concentrated-liquidity target with `function modifyPosition(int256 delta, uint256 idx) external` gets `try target.modifyPosition(0, p1) {} catch {}`. Every call is a no-op delta, so no position is ever opened or closed and every accounting invariant passes trivially — while write_harness's `functions` list advertises `modifyPosition` as driven and test-results.json records an invariant-fuzz pass.

### Evidence
Ran `PYTHONPATH=src python t6.py` on `contract P { function modifyPosition(int256 delta, uint256 idx) external {} }`:
  function h_modifyPosition(uint256 actorSeed, uint256 p1) public {
      p1 = bound(p1, 0, 1e24);
      try target.modifyPosition(0, p1) {} catch {}
  }
tests/test_invariant_harness.py:245 pins `_default_value("int256") == "0"`, so this is locked in.

### Suggested fix
Add an `intN` branch: emit `intN pI` in the signature and `pI = intN(bound(pI, -1e24, 1e24));` (forge-std has `bound(int256,int256,int256)`), mirroring the uint path.


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 62. [P5 fuzz harness] `--target C` is matched only against _primary_contract, so a non-first contract is unreachable

**File:** `src/audit_core/phases/p5_dynamic_analysis/invariant_harness.py:1031`

### Claim
generate_from_repo filters files with `if target_name and contract != target_name: continue`, where `contract` is the file's single primary contract; a file declaring several contracts can therefore never be selected by any name other than the first one, and without `--target` the first-declared (often a mock/helper) contract silently becomes the fuzz target.

### Failure scenario
`src/Vault.sol` = `contract MockToken { function mint(uint256) external {} } contract Vault { function deposit(uint256) external {} function withdraw(uint256) external {} }`. `gen-invariants --target Vault` returns status "no-target" with no files written (the auditor's explicit target is silently ignored); without `--target` the harness is generated for `MockToken`, so the real Vault is never fuzzed while the manifest looks healthy.

### Evidence
Ran `PYTHONPATH=src python t8.py`:
  target=Vault -> {'contract': '', 'functions': [], 'invariants': [], 'generatedFiles': [], 'scaffoldPath': '', 'status': 'no-target'}
(_primary_contract on that source returns 'MockToken'.)

### Suggested fix
When target_name is given, look it up among all concrete declarations in the file (_DECL_KIND_RE over the file) rather than only the primary, and scope extraction to that contract's body.


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 63. [P5 fuzz harness] payable entry points are driven with zero value, so ETH-flow invariants are unreachable

**File:** `src/audit_core/phases/p5_dynamic_analysis/invariant_harness.py:228`

### Claim
`_handler_function` emits `try target.f(args)` with no `{value: ...}`, even for `payable` entry points, although the suite funds the actor set with `vm.deal(..., 100 ether)`.

### Failure scenario
A payable `deposit()` that reads only `msg.value` is called with 0 value on every fuzz run, so no ETH ever enters the target and any value-conservation or native-balance invariant (including `router_no_leftover_native`) is trivially satisfied.

### Evidence
`mutability` is parsed and stored as `payable`, but is only used to exclude view/pure; nothing consumes it in the call emission.

### Suggested fix
For `payable` entry points, add a bounded fuzzed `uint256 pXValue` and emit `target.f{value: pXValue}(...)`.


**Severity: **medium** · Verification: code inspection — not executed**


### 64. [P5 gas/DoS] _load_curves crashes on a null point and treats a crossing at input size 0 as never crossing

**File:** `src/audit_core/phases/p5_dynamic_analysis/gas_dos_testing.py:356`

### Claim
`GasCurvePoint(inputSize=int(p.get("inputSize", 0)), gasUsed=int(p.get("gasUsed", 0)))` is outside the try/except, so a `null` or non-numeric field raises out of `run_gas_dos_testing`; and `crosses` is initialised to 0, so a curve whose first (size-0) point already exceeds the gate is reported with `crossesLimitAt=0`, which every consumer tests for truthiness.

### Failure scenario
(a) `gas-curves.json` = `{"curves":[{"function":"f","points":[{"inputSize":null,"gasUsed":1}]}]}` → `TypeError: int() argument must be … not 'NoneType'` aborts the whole gas-dos tool instead of degrading. (b) `{"points":[{"inputSize":0,"gasUsed":20000000}]}` with a 30M block limit (gate 15M) → `crossesLimitAt=0`; `run_gas_dos_testing`'s note counts `[s for s in scaling if s.crossesLimitAt]` and reports "0 hotspot(s) cross the gas gate" for a function that always exceeds it.

### Evidence
PYTHONPATH=src python:
curve crossesLimitAt: 0 -> 'crossed' bool: False
malformed gas-curves.json -> TypeError int() argument must be a string, a bytes-like object or a real number, not 'NoneType'

### Suggested fix
Coerce point fields inside a try/except (skip bad points, like `_read_gas_figures` does) and use `crossesLimitAt: int | None = None` so 0 is a real crossing size.


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 65. [P5 gas/DoS] gas_dos flags writes to a `memory` array as "storage-write-in-loop"

**File:** `src/audit_core/phases/p5_dynamic_analysis/gas_dos_testing.py:262`

### Claim
`_STORAGE_WRITE` (`\w+\[[^\]]*\]\s*=(?!=)`) matches any indexed assignment, including writes into a locally allocated `memory` array, and the branch emits a hotspot whose rationale asserts "storage write per iteration".

### Failure scenario
The idiomatic map-over-calldata `uint256[] memory out = new uint256[](xs.length); for (uint256 i = 0; i < xs.length; i++) { out[i] = xs[i] * 2; }` yields `GasHotspot(kind='storage-write-in-loop', severity='medium', growthClass='O(n)-user')`. Because the `_STORAGE_WRITE` branch is an `elif` ahead of the `unbounded-loop` branch, every such pure/view helper is reported as a per-iteration storage cost, inflating the hotspot list that `summarize_for_test_results` feeds to p7/p8.

### Evidence
PYTHONPATH=src python _scan_file on the fixture above:
line= 17 kind=storage-write-in-loop    sev=medium growth=O(n)-user    fn='sums'
      rationale: storage write per iteration; gas scales with the loop bound
      snippet: for (uint256 i = 0; i < xs.length; i++)
(source line 17 is `out[i] = xs[i] * 2;` where `out` is `uint256[] memory`)

### Suggested fix
Resolve the assignment base against the file's state-variable set (`state_arrays`/mappings) before classifying it a storage write; treat locals declared `memory` as non-storage.


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 66. [P5 gas/DoS] gas_dos harness function names are not file-qualified, so two hotspots collide into a duplicate definition

**File:** `src/audit_core/phases/p5_dynamic_analysis/gas_dos_testing.py:319`

### Claim
The generated test name is `test_gasScaling_{function}_{line}`, which omits the file, so two hotspots in different files sharing a function name and line number produce two identically-named functions in one contract.

### Failure scenario
`src/A.sol` and `src/B.sol` each have `distribute()` with an unbounded loop at line 42. GasScaling.t.sol declares `test_gasScaling_distribute_42()` twice and does not compile.

### Evidence
Compiled the emitted GasScaling.t.sol for exactly that hotspot pair:
```
DeclarationError: Function with same name and parameter types defined twice.
 --> test/GasScaling.t.sol:17:5
```

### Suggested fix
Include a sanitised file stem (or the hotspot's `id`, which is already unique) in the emitted function name.


**Severity: **medium** · Verification: compiler-verified — the generated Solidity was compiled with solc 0.8.26 (solc-js) against a minimal forge-std stub; a baseline fixture compiles clean, so the error is in the generated code**


### 67. [P5 gas/DoS] gas_dos reports status "run" when only a gas baseline was recorded and nothing was measured

**File:** `src/audit_core/phases/p5_dynamic_analysis/gas_dos_testing.py:578`

### Claim
`status = "run" if (scaling or regression.status != "none") else "planned"` treats `regression.status == "recorded"` — the first-run case that explicitly makes no comparison — as a completed run.

### Failure scenario
A repo with a gas-snapshot.json but no baseline gets `status: run` in gas-dos.json even though no gas curve was measured and no regression was compared; a consumer reads the DoS lane as executed.

### Evidence
`_gas_regression` returns `status="recorded"` with the note "no committed baseline — recorded N function(s)", and that alone flips the top-level status to `run`.

### Suggested fix
Only treat `scaling` or `regression.status == "compared"` as `run`; `recorded` should stay `planned`.


**Severity: **medium** · Verification: code inspection — not executed**


### 68. [P5 gas/DoS] gas_dos unbounded-growth asserts a public/external growth path it never checked

**File:** `src/audit_core/phases/p5_dynamic_analysis/gas_dos_testing.py:294`

### Claim
`growable` is populated when `pm.group(1) in state_arrays and has_public`, where `has_public` is true if the *file* contains any public/external function — not the function that performs the `.push` — yet the emitted rationale states the array "is grown by a public/external function … an attacker can inflate it to brick iterators".

### Failure scenario
A contract whose only externally reachable function is `function view1() external view returns (uint256)` and whose array is grown solely by `function _enqueue(address u) internal { queue.push(u); }` gets `GasHotspot(kind='unbounded-growth', severity='medium', growthClass='O(n)-user', function='_enqueue')` claiming attacker-controlled growth. The same over-approximation also promotes every loop over that array to `O(n)-user`, raising their severity.

### Evidence
PYTHONPATH=src python _scan_file on the fixture (push only in `internal _enqueue`, only external fn is a `view`):
line= 13 kind=unbounded-growth         sev=medium growth=O(n)-user    fn='_enqueue'
      rationale: 'queue' is grown by a public/external function with no length cap; an attacker can inflate it to brick iterators

### Suggested fix
Require the enclosing function of the `.push` (via `_enclosing_function` + a visibility lookup) to be public/external, or reachable from one; otherwise downgrade the rationale to "grown by an internal path".


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 69. [P5 gas/DoS] gas_dos: crossesLimitAt=0 means both "never crosses" and "crosses at input size 0"

**File:** `src/audit_core/phases/p5_dynamic_analysis/gas_dos_testing.py:363`

### Claim
`crosses` is initialised to 0 and set to `p.inputSize`, so a curve whose smallest measured point (inputSize 0) already exceeds half the block gas limit is indistinguishable from one that never crosses, and the truthiness filter `[s for s in scaling if s.crossesLimitAt]` drops it.

### Failure scenario
A `gas-curves.json` records `distributeAll` burning 29,000,000 gas at inputSize 0 and 29,500,000 at inputSize 10 against a 30M block limit (gate = 15M). `_load_curves` returns `crossesLimitAt = 0`, `run_gas_dos_testing` computes `crossed = []`, and the artefact notes read "harness ran, 0 hotspot(s) cross the gas gate" — a clean gas-DoS verdict for a function already consuming 97% of a block.

### Evidence
$ PYTHONPATH=src python - (_load_curves on the curves above, block_gas_limit=30_000_000)
distributeAll crossesLimitAt = 0
ok crossesLimitAt = 0
run_gas_dos_testing would report crossing curves: []

### Suggested fix
Use `crosses: int | None = None` (or a separate `crossesLimit: bool`) as the sentinel and filter on `is not None`. Separately, the "harness ran" note (gas_dos_testing.py:589) is asserted purely from the presence of the interchange file — same class as the fork-results defect.


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 70. [P5 halmos] Halmos counterexamples are scanned forward, so a violation carries the next property's model

**File:** `src/audit_core/phases/p5_dynamic_analysis/halmos_harness.py:262`

### Claim
`_counterexample(lines, start)` searches the 12 lines *after* a `[FAIL]`, but halmos prints the `Counterexample:` block *before* the verdict line it belongs to, so a violation is stamped with the following test's counterexample and the last violation gets an empty one.

### Failure scenario
halmos output `[FAIL] check_noInflation() (paths: 3)` / `Counterexample:` / `    p_shares_uint256 = 0x02` / `[FAIL] check_solvency() (paths: 5)`. The model belongs to `check_solvency` but is attached to `check_noInflation`, and `check_solvency` gets `counterexample: ""`. Both land in `test-results.json.violations`; the p6 PoC author builds a reproduction for `check_noInflation` from the wrong witness, and `check_solvency` ships with no reproduction data — violating CLAUDE.md's rule that every reported finding carries a demonstration.

### Evidence
$ PYTHONPATH=src python -c "parse_halmos_output(<block above>)"
halmos cross-attribution -> {'proven': [], 'violations': [{'name': 'check_noInflation', 'counterexample': 'p_shares_uint256 = 0x02'}, {'name': 'check_solvency', 'counterexample': ''}]}
With the realistic single-test ordering (Counterexample block, then [FAIL]) the model is lost entirely:
halmos: {'proven': ['check_supplyCap'], 'violations': [{'name': 'check_solvency', 'counterexample': ''}]}  # input contained "p_amount_uint256 = 0x01"
Confirming halmos's exact emit order needs the binary (absent); the cross-attribution above is order-independent — a counterexample between two [FAIL] lines is always bound to the earlier one.

### Suggested fix
Scan backwards from the `[FAIL]` line to the nearest preceding `Counterexample:` block (stopping at the previous verdict line), or buffer the most recent counterexample block and attach it to the next verdict.


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 71. [P5 halmos] halmos symbolic args have no branch for signed integers, so intN parameters are concretised to 0

**File:** `src/audit_core/phases/p5_dynamic_analysis/halmos_harness.py:42`

### Claim
`_symbolic_arg` handles `uint*`, address, bool, bytes and bytesN, but `int`/`intN` falls through to `_default_value`, which returns the literal `0`.

### Failure scenario
A target with `function rebalance(int256 delta)` is symbolically explored only at `delta == 0`, so halmos proves the property for a single concrete input while the result is recorded as a symbolic proof in provenProperties.

### Evidence
`_UINT_RE = re.compile(r"^uint(\d*)$")`; no `_INT_RE` equivalent exists.

### Suggested fix
Add an `int`/`intN` branch using `svm.createInt256`/`svm.createInt(bits, label)`.


**Severity: **medium** · Verification: code inspection — not executed**


### 72. [P5 incentive sim] incentive_simulation status is "run" whenever a fingerprint object exists, even with 0 templates

**File:** `src/audit_core/phases/p5_dynamic_analysis/incentive_simulation.py:723`

### Claim
`status = "run" if fingerprint is not None else "planned"` keys the status on the presence of an upstream artefact object, not on whether the class-22 search evaluated anything, so an empty/mis-shaped fingerprint yields "run" with `templatesEvaluated: 0`.

### Failure scenario
p1 emitted a fingerprint.json that carries no `category` key (e.g. an on-chain-only fingerprint). `_upstream(...) or None` returns the non-empty dict, `protocol_type` is `""`, `_activates` fires for nothing, and incentive-simulation.json records `status: "run", templatesEvaluated: 0, strategies: []`. A reviewer closing the phase reads "the economic search ran and surfaced nothing" — i.e. no class-22 exposure — when in fact no template was even considered.

### Evidence
$ PYTHONPATH=src python -c 'run_incentive_simulation(tmp, fingerprint=[], output_dir=out, skip_tools=True)'
OK   incentive fp=[] {'status': 'run', 'protocolType': 'unknown', 'templatesEvaluated': 0, 'strategies': [], ...}
$ ... fingerprint=None -> {'status': 'planned', 'templatesEvaluated': 0, ...}

### Suggested fix
Derive the status from the search: `"run"` only when `evaluated > 0`, else `"planned"` (or a new `"no-signal"`) with a note naming the missing `category`/marker inputs.


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 73. [P5 invariant derivation] invariant_derivation binds expressions from a source map that includes test/mock files

**File:** `src/audit_core/phases/p5_dynamic_analysis/invariant_derivation.py:226`

### Claim
`source_by_contract` is built over all `sources` with no `_SKIP_PATH_RE` filter, while `extract_facts` skips test/mock/script paths — so a mock contract can shadow the real one when `_expression_for` looks up the source text.

### Failure scenario
`src/Vault.sol` and `test/mocks/Vault.sol` both resolve to the contract name `Vault`; the later entry wins the dict, so the derived invariant's expression is bound against the mock's getters rather than the real target's. `_primary_contract` returning "" for some files also creates an empty-string key.

### Evidence
`extract_facts` applies `_SKIP_PATH_RE`; the `source_by_contract` comprehension in `run_invariant_derivation` does not.

### Suggested fix
Apply the same `_SKIP_PATH_RE` filter when building `source_by_contract`, and drop entries whose contract name is empty.


**Severity: **medium** · Verification: code inspection — not executed**


### 74. [P5 invariant discharge] invariant_discharge stamps a per-invariant `preservation` label from an input-independent CH...

**File:** `src/audit_core/phases/p5_dynamic_analysis/invariant_discharge.py:236`

### Claim
`_monotone_preservation_proven()` discharges a fixed lemma that mentions nothing about the target, yet every contingent `<=`/`>=` candidate is then labelled `preservation="preserved-under-monotone-transition"`.

### Failure scenario
A candidate like `totalBorrows() <= totalSupply()` is emitted with `preservation: preserved-under-monotone-transition` even though nothing verified the protocol's transition relation is monotone. A reader of invariant-discharge.json sees a per-invariant proof claim that was never made.

### Evidence
`_monotone_preservation_proven()` takes no arguments and its query is a constant; it is called once per run and its single boolean gates every verdict's label.

### Suggested fix
Either drop the field, or only set it after actually checking that the invariant's own transition is monotone; at minimum rename it so it cannot read as a proof about this invariant.


**Severity: **medium** · Verification: code inspection — not executed**


### 75. [P5 invariant discharge] invariant_discharge's unbounded-reals abstraction calls real uint256 solvency invariants deg...

**File:** `src/audit_core/phases/p5_dynamic_analysis/invariant_discharge.py:87`

### Claim
`_atom` models every opaque call term as a fresh non-negative **real** with no upper bound and no wraparound/revert semantics, so any invariant whose content is "this subtraction does not underflow" is proved a tautology over ℝ and flagged `degenerate=True`, telling the reviewer and the fuzz lane to discard a genuine property.

### Failure scenario
A derived candidate `totalAssets() >= totalAssets() - fees()` abstracts to `t0 >= t0 - t1` with `t1 >= 0`. `Not(t0 >= t0 - t1)` reduces to `t1 < 0`, unsat under the non-negativity assumption, so `classify` returns "tautology", `InvariantVerdict.degenerate=True`, and the notes count it under "degenerate (trivially true / vacuous) flagged". In Solidity ≥0.8 uint256 arithmetic `totalAssets() - fees()` reverts when fees exceed assets, so the invariant is exactly the fees-≤-assets solvency check. Mirror under-detection: `totalSupply() <= type(uint256).max` becomes contingent because the 2^256 bound is invisible, and text-identity makes `balanceOf(alice)` vs `balanceOf( alice )` two distinct variables so `x == x` reads contingent.

### Evidence
z3 is not installed in this sandbox (`PYTHONPATH=src python -c "import ...invariant_discharge as d; print(d.HAS_Z3)"` → `HAS_Z3 False`), so this is a hand-discharge of the exact formula the module builds: env = {"totalAssets()": t0, "fees()": t1}, nonneg = [t0>=0, t1>=0]; `_to_formula` yields `t0 >= t0 - t1`; `Not(...)` ⇒ `t0 < t0 - t1` ⇒ `0 < -t1` ⇒ `t1 < 0`, contradicting `t1 >= 0` ⇒ unsat ⇒ line 189 returns "tautology". A real z3 build would settle it definitively.

### Suggested fix
Model terms as bit-vectors (or reals constrained to `0 <= t < 2^256`) and treat `a - b` as guarded subtraction (adding the side condition `a >= b`) so a non-underflow invariant classifies contingent. At minimum, never mark an expression containing top-level subtraction `degenerate`.


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 76. [P5 invariant library] Protocol-type classification is textual, so a bare `ERC20`/`ERC4626` token emits getters the t...

**File:** `src/audit_core/phases/p5_dynamic_analysis/invariant_library.py:216`

### Claim
`_is_erc20`/`_is_erc4626` classify on a loose `_has()` textual match (which does not strip comments), but the emission site is not re-gated on the getters actually being callable, so `target.balanceOf(...)`/`target.totalSupply()` are emitted for a contract that has neither.

### Failure scenario
A file whose only occurrence of the token `ERC20` is the comment `// this vault wraps an ERC20 asset` classifies the contract as an ERC20; `erc20_balance_within_supply` is emitted and `forge build` fails, taking the whole suite with it.

NOTE: the loose classifier is load-bearing and must stay — I verified that the common inheritance shape (target inherits ERC4626 from another file, so the body-scoped `_has_getter` sees nothing) compiles clean. Only the emission needs the extra gate.

### Evidence
Compiled the generated suite for a contract whose sole `ERC20` mention is a comment:
```
TypeError: Member "balanceOf" not found or not visible after argument-dependent lookup in contract Wrapper.
 --> test/audit-core/Invariants.t.sol:26:20
```
Control: `contract MyVault is ERC4626` (base in another file) compiles clean, confirming the classifier itself should not be tightened.

### Suggested fix
Keep the loose classifier for routing, but gate the ERC20/ERC4626 emission on `_has_getter(...) or the contract having a base contract` — i.e. only skip the getter check when an inheritance list is present.


**Severity: **medium** · Verification: compiler-verified — the generated Solidity was compiled with solc 0.8.26 (solc-js) against a minimal forge-std stub; a baseline fixture compiles clean, so the error is in the generated code**


### 77. [P5 invariant library] `router_no_leftover_native` is unfalsifiable in the generated suite yet counted as machine-che...

**File:** `src/audit_core/phases/p5_dynamic_analysis/invariant_library.py:426`

### Claim
The router template asserts `address(target).balance == 0`, but nothing in the generated harness can ever give the target ETH — setUp only `vm.deal`s the three actors, and every handler call is `try target.f(args)` with no `{value: …}` — so the assertion is a permanent `0 == 0` that is nevertheless reported in machineChecked / machineCheckedCount.

### Failure scenario
A UniversalRouter-style target: library_invariants emits router_no_leftover_native, the suite runs, the invariant passes on every call, and test-workspace.json / the coverage dashboard report an asserted machine-checked MEV-family invariant. A router that in fact strands ETH (the 31.3 bug the template exists for) is never detected, because the fuzzer never sends the router any ETH. Same vacuity class #1803 fixed for `balanceOf(address(this))`.

### Evidence
Ran `PYTHONPATH=src python t6.py`: library_invariants on `contract Router { function exactInputSingle(uint256 amt, address to) external returns (uint256) {} }` -> [Invariant(id='router_no_leftover_native', expression='address(target).balance == 0')]. Cross-checked invariant_harness._handler_function (line 227-228): the emitted call is `try target.{name}({args})` — there is no `{value:}` branch anywhere in the module, and `_setup_wiring` (line 510) deals only to _ACTORS.

### Suggested fix
Drive payable entry points with a bounded `{value: v}` (and `vm.deal` the handler) before emitting balance-based invariants, or drop the template when no payable entry point exists.


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 78. [P5 invariant library] amm_constant_product is unsound for any pool supporting burn, so it fires as a false violation

**File:** `src/audit_core/phases/p5_dynamic_analysis/invariant_library.py:227`

### Claim
`reserve0() * reserve1() >= kLast()` does not hold across a liquidity burn: removing liquidity lowers k, and in Uniswap-V2 `kLast` is only refreshed when the protocol fee is on.

### Failure scenario
Fuzzing a UniV2-style pair with a burn/withdraw path produces a violation of `amm_constant_product` that is not a bug, consuming triage effort and landing in test-results.json as a real invariant break.

### Evidence
Template emitted for any target exposing reserve0/reserve1/kLast; the assertion is unconditional.

### Suggested fix
Scope the invariant to swap-only handlers, or compare against k recomputed after liquidity changes rather than the stale `kLast` checkpoint.


**Severity: **medium** · Verification: code inspection — not executed**


### 79. [P5 mutation] In-scope filter over-matches (latest/ contains test/) and drops in-scope sources silently

**File:** `src/audit_core/phases/p5_dynamic_analysis/mutation_testing.py:243`

### Claim
`any(seg in rel for seg in ("test/","tests/","lib/","node_modules/","mock"))` is an unanchored, case-sensitive substring test over the whole relative path, so real contract directories whose names merely contain those substrings are excluded while capitalised mock directories are included; the drop is never recorded.

### Failure scenario
A protocol laid out as `src/latest/Vault.sol` (versioned dir), `src/mylib/Math.sol` and `src/protest/Governor.sol` — all in scope. Both `mutation_testing._in_scope_sol_files` and the identical copy in `gas_dos_testing.py:90` return only `src/core/Pool.sol` and, ironically, `src/Mocks/Bad.sol`. `filesAnalyzed` reports 2, the mutation plan and every gas/DoS hotspot for the three dropped files is missing, and nothing in the artefact says they were skipped.

### Evidence
$ PYTHONPATH=src python -c 'print(_in_scope_sol_files(tmp, None))'  # tree: src/latest/Vault.sol src/mylib/Math.sol src/Mocks/Bad.sol src/core/Pool.sol src/protest/Gov.sol
['src/Mocks/Bad.sol', 'src/core/Pool.sol']

### Suggested fix
Match on path components (`rel.split('/')`) case-insensitively against {test, tests, lib, node_modules, mock, mocks}, and record the excluded files (or at least the count) in the artefact.


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 80. [P5 mutation] mutation planner emits phantom mutants inside /* */ blocks that evict real ones under the per-file cap

**File:** `src/audit_core/phases/p5_dynamic_analysis/mutation_testing.py:159`

### Claim
`_strip_noncode` is single-line only and `_SKIP_LINE_RE` only skips lines that *start* with a comment marker, so body lines of a multi-line block comment are mutated as code — including `guard-removal` on a `require(` that does not exist in the compiled contract.

### Failure scenario
A file opens with a commented-out legacy block: `/*` / ` Legacy accounting (disabled):` / ` if (a >= b) { total = total + fee; }` / ` require(x > 0, "bad");` / `*/`. The planner emits 6 mutants (AOR/ROR/BOR on line 3, guard-removal/ROR/BOR on line 4). `_generate_plan` truncates to the *first* `max_per_file` mutants in line order (line 273), so a large header comment block silently evicts real mutants from the plan and inflates `truncatedFiles.dropped`; `mutation-results.json` then reports a "test-adequacy gap" at a comment line.

### Evidence
PYTHONPATH=src python _mutants_for_line over the block above:
line 3: ' if (a >= b) { total = total + fee; }'  ->  AOR + -> - ; ROR >= -> <= ; BOR >= -> >
line 4: ' require(x > 0, "bad");'  ->  guard-removal require(x > 0, "bad"); -> // <removed> ; ROR > -> < ; BOR > -> >=

### Suggested fix
Track block-comment state across lines in `_generate_plan` (pass an in-comment flag into `_mutants_for_line`) so `/* … */` bodies are blanked like inline comments.


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 81. [P5 mutation] mutation_testing invokes the engine with no arguments, discards the outcome, and still reports toolInvo...

**File:** `src/audit_core/phases/p5_dynamic_analysis/mutation_testing.py:394`

### Claim
The campaign command is `[binary, *subcommand]` with no target, config or output path; the result is swallowed by `except Exception: pass`; `tool_invoked` is set regardless.

### Failure scenario
`vertigo run` with no `--network`/target fails immediately. mutation-results.json reports `toolInvoked: true` and `engineAvailable: true` while status stays `planned`, implying a campaign was attempted meaningfully.

### Evidence
```
cmd = [binary, *_ENGINE_SUBCOMMANDS.get(engine, [])]
try: runner.run(cmd, cwd=repo, timeout=1800)
except Exception: pass
tool_invoked = True
```

### Suggested fix
Pass the engine its required arguments (target files, output path) and record the return code / stderr; only set toolInvoked when the process actually started, and surface a failure in notes.


**Severity: **medium** · Verification: code inspection — not executed**


### 82. [P5 smtchecker] smtchecker sets ok=true with zero recognised verdicts, missing the guard halmos and certora both have

**File:** `src/audit_core/phases/p5_dynamic_analysis/smtchecker.py:561`

### Claim
`result["ok"] = not findings` has no "at least one recognised verdict" requirement, unlike run_halmos (#1819) and run_certora (#1139).

### Failure scenario
solc runs with the model checker enabled but emits neither a warning nor a `showProvedSafe` info line (older solc, unsupported option, or all targets skipped). smtcheck reports `ok: true` having discharged nothing, and formal-verification.json shows it as a clean tool.

### Evidence
Code inspection: `run_halmos` and `run_certora` both compute `recognized`/`recognised` and require it before `ok`; `run_smtchecker` does not.

### Suggested fix
Require `bool(findings or proven)` before `ok`, and set a skippedReason when solc ran but produced no parseable verdicts.


**Severity: **medium** · Verification: code inspection — not executed**


### 83. [P5 smtchecker] smtchecker text fallback keyed to `Warning:`/`Error:` but solc emits `Warning (NNNN):`

**File:** `src/audit_core/phases/p5_dynamic_analysis/smtchecker.py:220`

### Claim
`_TEXT_WARNING_RE` (`^(Warning|Error):`) and `_has_solc_error` (`^Error:`) require the severity to be immediately followed by a colon, but solc's CLI formatter prints the error id in parentheses (`Warning (6328): CHC: Assertion violation happens here.` / `Error (6275): Source "…" not found.`), so the whole plain-text path matches nothing for any modern solc.

### Failure scenario
Any solc CLI transcript fed to `parse_smtchecker_output` yields `{"findings": []}` even when it contains a CHC assertion violation with a counterexample; and `_has_solc_error` returns False on a genuine `Error (6275): Source not found`, so the #1118 guard ("SMTChecker never ran → don't report proven") would not fire and `run_smtchecker` would set `ok=True` on a run that never compiled. Reachable whenever solc writes diagnostics to stderr with an empty stdout (`stdout_or_out = proc.stdout or out`, line 541). Confirming solc's exact CLI format needs a solc binary; the legacy no-code form still matches, which is why the tests pass.

### Evidence
PYTHONPATH=src python:
match on modern solc line: False
parse_smtchecker_output -> {'findings': []}
legacy (no code) -> 1 findings
_has_solc_error on modern solc error text: False
_has_solc_error on legacy text: True

### Suggested fix
Relax both regexes to `^(Warning|Error|Info)\s*(?:\((?P<code>\d+)\))?\s*:` and take the code from the parenthesised group.


**Severity: **medium** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 84. [P5 tool registry] tools_report has no entry for vertigo / vertigo-rs / universalmutator / anvil, all invoked by Phase 5

**File:** `src/audit_core/tools_report.py:146`

### Claim
mutation_testing's preferred engines `vertigo-rs`, `vertigo` and `mutate` (universalmutator) have no ToolSpec at all, and `anvil` — which sim_harness's posture-B gate requires alongside forge — has none either.

### Failure scenario
run_mutation_testing's own notes tell the user to "Install vertigo / gambit / universalmutator to score the suite", but none of those appear in `/doctor` or in the p5 checklist, so the instruction is unfollowable through the documented workflow. sim_harness silently never validates because `which("anvil")` fails and anvil is never surfaced as a missing p5 dependency.

### Evidence
`grep -n "vertigo\|universalmutator\|anvil" src/audit_core/tools_report.py` returns nothing.

### Suggested fix
Add ToolSpecs for vertigo/vertigo-rs, universalmutator (binary `mutate`) and anvil, tagged p5, and regenerate the checklists.


**Severity: **medium** · Verification: reproduced by executing the module directly (PYTHONPATH=src)**


### 85. [P5 tool registry] tools_report: `gambit` is tagged p3 only, though mutation_testing (p5) invokes it

**File:** `src/audit_core/tools_report.py:147`

### Claim
`ToolSpec("Gambit", "gambit", "Coverage / mutation", ("p3",))` omits p5, but `mutation_testing._ENGINES` lists gambit as a mutation engine and `_ENGINE_SUBCOMMANDS` gives it a p5 invocation.

### Failure scenario
The p5 checklist omits gambit, so an auditor following the completeness contract never installs a mutation engine and mutation_test silently stays at status `planned`.

### Evidence
`_ENGINES = (("vertigo-rs",...), ("vertigo",...), ("gambit","gambit"), ("mutate","universalmutator"))` in mutation_testing.py.

### Suggested fix
Change the phases tuple to `("p3", "p5")` and regenerate the checklists.


**Severity: **medium** · Verification: reproduced by executing the module directly (PYTHONPATH=src)**


### 86. [P5 tool registry] tools_report: `scribble` is tagged p2 only, so the Phase-5 checklist never lists the binary scribb...

**File:** `src/audit_core/tools_report.py:133`

### Claim
`ToolSpec("Scribble", "scribble", "Formal verification", ("p2",))` omits p5, but `scribble_arm` is a Phase-5 MCP tool that invokes the `scribble` binary.

### Failure scenario
`.claude/skills/p5-dynamic/checklist.md` lists 16 external binaries and `scribble` is not among them, so the phase's completeness contract never prompts the auditor to install it; `/doctor` files it under Phase 2.

### Evidence
checklist.md p5 external binaries: ape, cargo, cargo-fuzz, certoraRun, echidna, forge, fuzz-utils, halmos, invcon-plus, invsol, kani, medusa, slither-prop, snforge, solc, trace2inv — no scribble.

### Suggested fix
Change the phases tuple to `("p2", "p5")` and regenerate the checklists.


**Severity: **medium** · Verification: reproduced by executing the module directly (PYTHONPATH=src)**


### 87. [P5 two-instance] two_instance_harness reports status "scaffolded" when it is not applicable and when skip_tools is s...

**File:** `src/audit_core/phases/p5_dynamic_analysis/two_instance_harness.py:160`

### Claim
Both the no-cross-instance-surface path and the `skip_tools` path return `status="scaffolded"` with an empty `scaffoldPath` and no `skippedReason` field, contradicting the project's graceful-degradation contract.

### Failure scenario
two-instance-harness.json says `scaffolded` on a target with no cross-chain surface (nothing was written) and again under --skip-tools (nothing was written). A consumer cannot distinguish "scaffolded" from "deliberately not scaffolded".

### Evidence
```
run_two_instance_harness(d, cross_instance_invariants={'invariants': []}, message_catalog={})
 -> status='scaffolded'  (notes say 'not applicable')
run_two_instance_harness(d, cross_instance_invariants={...}, skip_tools=True)
 -> status='scaffolded', scaffoldPath='', generatedFiles=[], 'skippedReason' in result = False
```

### Suggested fix
Return `status="not-applicable"` for the no-surface case and `status="skipped"` with a skippedReason under skip_tools.


**Severity: **medium** · Verification: reproduced by executing the module directly (PYTHONPATH=src)**


## Low (18)


### 88. [P5 5A test prep] A timed-out forge/cargo test suite is mislabelled "compile-failed"; 600s default is too low

**File:** `src/audit_core/phases/p5_dynamic_analysis/automated_test_prep.py:405`

### Claim
`runner.run` converts a timeout into rc 124, and the only post-run check is `result.returncode != 0 and results.totalTests == 0` -> `status = "compile-failed"`, so a suite that compiled fine and simply exceeded the timeout is reported as a compilation failure; the foundry/hardhat/ape branches also use the bare 600 s default with no per-framework override.

### Failure scenario
A large protocol's `forge test --json` takes 12 minutes. `runner.run` kills it at 600 s and returns rc 124 with truncated stdout that `parse_forge_test_json` cannot parse -> `totalTests == 0` -> `results.status = "compile-failed"` and the log reads "suite tool exited 124 with no parsed tests -> compile-failed". Phase 5B/5C and the report then attribute a build break to a project whose suite is healthy, and the auditor chases a nonexistent compile error.

### Evidence
runner.run docstring: "On timeout the child is killed and a CompletedProcess with return code 124 ... is returned" (src/audit_core/runner.py:44-55). automated_test_prep.py:405 sets status="compile-failed" on any non-zero rc with 0 parsed tests; the foundry/hardhat/ape branches call `run(cmd, cwd=repo)` with no `timeout=` argument (lines 357, 366, 374) so the 600 s default applies.

### Suggested fix
Distinguish rc 124 (`status="timed-out"` + skippedReason) from other non-zero exits, and pass an explicit, larger timeout for the suite-run branches.


**Severity: **low** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 89. [P5 5B workspace] Soroban SEP-41 mock has no mint path, so every transfer asserts out

**File:** `src/audit_core/phases/p5_dynamic_analysis/semi_automated_testing.py:1092`

### Claim
`MockSep41Token::initialize` only writes `DataKey::TotalSupply` and never credits a balance, and no other function creates one, so `balance()` is 0 for every address and `transfer`'s `assert!(from_bal >= amount)` panics for any non-zero amount.

### Failure scenario
A Soroban audit emits mock-sep41-token.rs (always included — `_detect_soroban_relevant_mocks` force-inserts it). A test initialises the mock with 1_000_000, then calls `transfer(&from, &to, &100)`; `Self::balance(env, from)` returns `unwrap_or(0)` = 0 and the call panics with "insufficient balance", so the adversarial fee-on-transfer variant (`transfer_with_fee`) can never be exercised either.

### Evidence
Rendered `_render_mock(_SOROBAN_MOCK_TEMPLATES['mock-sep41-token'])`: `initialize` sets only TotalSupply; the only writes to `DataKey::Balance` in the template are inside `transfer`/`transfer_with_fee`, both gated behind the same assert.

### Suggested fix
Credit the initial supply to an admin/`from` address in `initialize`, or add a `mint` entry point.


**Severity: **low** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 90. [P5 5B workspace] run_handler_scaffolding runs `fuzz-utils --help` and saves the output as if it were harness generation

**File:** `src/audit_core/phases/p5_dynamic_analysis/semi_automated_testing.py:493`

### Claim
The 'try external tools' block logs "running fuzz-utils for additional harness generation" but executes `fuzz-utils --help` and writes the help text to raw/; the `slither-prop` branch only logs.

### Failure scenario
raw/fuzz-utils-check.txt contains a help screen while the log claims harness generation ran; no additional harness is ever produced.

### Evidence
```
_log("running fuzz-utils for additional harness generation")
result = run(["fuzz-utils", "--help"], cwd=repo, timeout=30)
```

### Suggested fix
Either invoke fuzz-utils/slither-prop for real and ingest their output, or drop the block and record them as not-integrated.


**Severity: **low** · Verification: code inspection — not executed**


### 91. [P5 5C results] 5C re-ingests 5A's own raw cargo dump from raw/, double-counting the existing suite

**File:** `src/audit_core/phases/p5_dynamic_analysis/manual_dynamic_analysis.py:538`

### Claim
5A persists its runner stdout via `save_raw(output_dir, "cargo-test", …)` → `p5_dynamic_analysis/raw/cargo-test.txt`, and 5C's `*.txt` scan (which is not covered by `_SKIP_NAMES`) parses it as a cargo result file, so the project's own unit tests reappear as 5C SuiteRuns.

### Failure scenario
A Soroban repo runs `test-prep` (3 cargo tests pass, recorded in `existingSuiteResults`) then `test-results`. `scan_result_files` finds `raw/cargo-test.txt` and emits three SuiteRuns for `token::tests::test_transfer` etc. Those same tests are now counted in `test-prep.json.existingSuiteResults.passed=3` and in `test-workspace.json.aggregatedResults.totalRuns=3`, and their names enter the 5C `tested` set (removing same-named entries from untested-invariants.json). It also flips `DynamicAnalysisResults.degraded` to False even when no test runner is installed.

### Evidence
PYTHONPATH=src python on a dir containing only `raw/cargo-test.txt` (5A's saved output):
raw/cargo-test.txt cargo 3 ['token::tests::test_transfer', 'token::tests::test_auth', 'token::tests::test_burn']

### Suggested fix
Exclude the `raw/` subdirectory of the output dir from `scan_result_files` (or add the `save_raw` basenames to `_SKIP_EXACT`), since those are upstream tool transcripts already accounted for in `test-prep.json`.


**Severity: **low** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 92. [P5 certora] Dead parameters in certora_spec.generate_certora_conf and two_instance_harness._scaffold_source

**File:** `src/audit_core/phases/p5_dynamic_analysis/certora_spec.py:226`

### Claim
`generate_certora_conf(repo, ...)` never uses `repo`, and `_scaffold_source(target, asserted, invariants)` never uses `asserted`.

### Failure scenario
Both read as if the value affects the output (paths relative to repo; the asserted-invariant list) when it does not, inviting a caller to pass a repo/asserted set and expect different output.

### Evidence
Neither identifier appears in its function body.

### Suggested fix
Drop the parameters, or use them (e.g. derive the conf's relative paths from `repo`).


**Severity: **low** · Verification: code inspection — not executed**


### 93. [P5 dynamic] MCP gas_dos_test drops the gas-regression tolerance and max-hotspots knobs the CLI exposes

**File:** `src/audit_core/mcp_server.py:3248`

### Claim
`_cmd_gas_dos_test` forwards `--gas-regression-tolerance-pct` to `run_gas_dos_testing`, but the MCP `gas_dos_test` tool has no such parameter (nor `max_hotspots`), so an agent-driven run is silently pinned to the 1.0% default.

### Failure scenario
An auditor asks for a stricter 0% gas-regression gate. Via the CLI `gas-dos-test <repo> --gas-regression-tolerance-pct 0` flags every increase; via the MCP tool (the documented way to drive the pipeline from Claude Code) the request is unrepresentable and the run silently uses 1.0%, reporting `regressions=0` for a 0.8% growth.

### Evidence
src/audit_core/cli.py:3812 `gas_regression_tolerance_pct=args.gas_regression_tolerance_pct` vs mcp_server.py:3248-3253 `async def gas_dos_test(repo, output_dir=None, block_gas_limit=30_000_000, skip_tools=False, ctx=None)` — no tolerance/max_hotspots parameter.

### Suggested fix
Add `gas_regression_tolerance_pct: float = 1.0` (and `max_hotspots`) to the MCP tool signature and forward them.


**Severity: **low** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 94. [P5 dynamic] coverage_analysis is a p3-tagged tool but is granted to the Phase-5 mutation-coverage-analyst agent

**File:** `.claude/agents/mutation-coverage-analyst.md:1`

### Claim
The p5 specialist's `tools:` list includes `mcp__audit-core__coverage_analysis`, but that tool is registered under Phase 3 (`p3_automated_triage.coverage_analysis`), so `set_phase("p5")` hides it and the p5 checklist does not list it.

### Failure scenario
The mutation-coverage-analyst is told coverage analysis is part of its lane, but running under the p5 gate the tool is not visible, and the phase checklist it is supposed to reconcile against never mentions it.

### Evidence
mcp_server.py: `async def coverage_analysis(...)` docstring is "Phase 3.3 — Coverage analysis"; the p5 checklist lists 16 MCP tools, not including it.

### Suggested fix
Either tag coverage_analysis for p5 as well, or drop it from the p5 agent's tool list and reference the p3 artefact instead.


**Severity: **low** · Verification: reproduced by executing the module directly (PYTHONPATH=src)**


### 95. [P5 equilibrium] equilibrium reports method="nashpy" although the verdict is always computed by the pure-Python path

**File:** `src/audit_core/phases/p5_dynamic_analysis/equilibrium.py:248`

### Claim
`method="nashpy" if mix is not None else "pure-python"` labels the result by whether nashpy could count mixed equilibria, but the module docstring states the core verdict is always the pure-Python computation and is identical with or without nashpy.

### Failure scenario
A reader of the incentive-sim output attributes the dominance verdict to nashpy when nashpy only annotated `mixed_equilibria_count`.

### Evidence
`solve_game` computes honest_dominant / nash / IESDS before calling `mixed_equilibria`, and never uses `mix` in the verdict.

### Suggested fix
Always report `method="pure-python"` and expose nashpy usage as a separate boolean.


**Severity: **low** · Verification: code inspection — not executed**


### 96. [P5 fork testing] fork_testing / gas_dos run `forge build` on the repo, not on the harness they just generated, but s...

**File:** `src/audit_core/phases/p5_dynamic_analysis/fork_testing.py:237`

### Claim
Both modules invoke `forge build` with the repo as cwd and discard the result. The generated harness lives outside the compiled source paths, so it is not part of that build.

### Failure scenario
`toolInvoked: true` in fork-testing.json / gas-dos.json suggests the harness was exercised; in fact only the target repo was built and the outcome was thrown away. The `_solidity_address` docstring cites this as "the `forge build` smoke test", which it is not.

### Evidence
`runner.run(["forge", "build"], cwd=repo, timeout=600)` inside `try/except Exception: pass`, with the harness written under output_dir.

### Suggested fix
Either compile the generated harness (place it in the source tree first) and record the result, or drop the call and the `toolInvoked` claim.


**Severity: **low** · Verification: code inspection — not executed**


### 97. [P5 formal-verify] formal_verify.TOOLS values are never invoked — the registry is key-order only, so patching it is a...

**File:** `src/audit_core/phases/p5_dynamic_analysis/formal_verify.py:52`

### Claim
`_call_tool` hardcodes the four `run_*` calls; the callables stored in `TOOLS` are never dereferenced. Only `list(TOOLS)`/membership is used, for ordering and filtering. The comment claims late lookup "so tests can monkeypatch each run_* in place", which is true only for module globals, not for `TOOLS`.

### Failure scenario
A maintainer adds a fifth tool to `TOOLS` and it is silently never called (`_call_tool` raises KeyError); or a test patches `TOOLS["halmos"]` and the real halmos still runs.

### Evidence
`TOOLS: dict[str, Callable[..., dict]]` is read only by `_select_tools` (`list(TOOLS)`, `name in wanted`); `_call_tool` dispatches on `if name == ...`.

### Suggested fix
Either dispatch through `TOOLS[name]` with a per-tool argument adapter, or replace the dict values with `None`/a plain tuple so the registry cannot mislead.


**Severity: **low** · Verification: code inspection — not executed**


### 98. [P5 fuzz harness] An invariant in both a category bucket and `invariants` is emitted twice and double-counted

**File:** `src/audit_core/phases/p5_dynamic_analysis/invariant_harness.py:920`

### Claim
invariants_from_artefacts iterates `_INV_CATEGORIES + ["invariants"]` with no cross-bucket de-duplication by id or expression, so the same entry yields two Invariant objects; `_invariant_function` then renames the second to `_2` and invariant_coverage lists the id twice.

### Failure scenario
An invariants.json that carries an aggregate `invariants` list alongside the categorised buckets (a shape the reader explicitly supports) reports total=2, machineCheckedCount=2, machineChecked=['x','x'] for one invariant, and the suite contains `invariant_x` and `invariant_x_2` asserting byte-identical expressions — inflating the coverage dashboard's machine-checked count and wasting the fuzz budget.

### Evidence
Ran `PYTHONPATH=src python t4.py`:
  [Invariant(id='x', expression='target.a() >= target.b()'), Invariant(id='x', expression='target.a() >= target.b()')]
  {'total': 2, 'machineCheckedCount': 2, 'descriptiveOnlyCount': 0, 'machineChecked': ['x', 'x'], 'descriptiveOnly': []}

### Suggested fix
De-duplicate by (id, normalised expression) across all buckets before returning, mirroring the `_augment_with_library` seen_expr/seen_ids logic.


**Severity: **low** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 99. [P5 fuzz harness] The ghost accumulators the handler maintains are never referenced by any generated invariant

**File:** `src/audit_core/phases/p5_dynamic_analysis/invariant_harness.py:303`

### Claim
generate_handler declares and updates `ghost_sumDeposits`/`ghost_sumWithdrawals` "so conservation invariants have something to compare against", but neither invariant_library.library_invariants nor generate_invariants ever emits an expression mentioning them, so the conservation check the comment promises does not exist.

### Failure scenario
A vault target: Handler.sol tracks every successful deposit/withdraw amount, the manifest and coverage report N machine-checked invariants — none of which is a conservation invariant. A protocol that mints shares without receiving assets (the exact bug ghost accumulators exist to catch) passes the campaign clean, and p8 reports the invariant-fuzz tier as covered.

### Evidence
`grep -rn "ghost_sumDeposits|ghost_sumWithdrawals" --include=*.py --include=*.md .` -> only invariant_harness.py (declaration/update), semi_automated_testing.py:114-115 (the separate scaffold), and tests asserting the strings appear. No consumer in invariant_library.py and no reference in generate_invariants.

### Suggested fix
Emit a conservation invariant when a ghost is generated, e.g. `handler.ghost_sumWithdrawals() <= handler.ghost_sumDeposits()` (the Invariants contract already holds `handler`), gated on at least one inflow and one outflow handler existing.


**Severity: **low** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 100. [P5 gas/DoS] Absolute local paths written into gas-dos.json / fork-testing.json harnessScaffoldPath

**File:** `src/audit_core/phases/p5_dynamic_analysis/gas_dos_testing.py:566`

### Claim
`harness_path = str(hpath)` stores the fully-resolved local path (the CLI resolves `repo`/`output_dir` with `.resolve()`), whereas every other p5 harness writer records a repo-relative path (`_HARNESS_REL`, `_CHECK_REL`, `spec_rel`, sim_harness's `relative_to(repo)`).

### Failure scenario
`audit-core gas-dos-test` run from `/home/alice/clients/acme/repo` writes `"harnessScaffoldPath": "/home/alice/clients/acme/repo/audit-output/p5_dynamic_analysis/gas-harness/GasScaling.t.sol"` into gas-dos.json (and fork_testing.py:232 does the same for ForkHarness.t.sol). That artefact feeds p8 report assembly, so the auditor's local directory layout — including the client directory name — leaks into the client-facing report unless the redaction guard happens to catch it, and the path is not portable for the client to act on.

### Evidence
gas_dos_testing.py:562-566: `hdir = output_dir / "p5_dynamic_analysis" / "gas-harness"; hpath = hdir / "GasScaling.t.sol"; hpath.write_text(...); harness_path = str(hpath)`. fork_testing.py:228-232 is identical. Compare two_instance_harness.py:178 (`scaffold_path = _HARNESS_REL`) and sim_harness.py:245-248 (`relative_to(repo)`).

### Suggested fix
Store the path relative to the repo (or to output_dir) as the other p5 writers do.


**Severity: **low** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 101. [P5 halmos] halmos/certora accept output_dir but never save raw output, so "inspect the output" is unactionable

**File:** `src/audit_core/phases/p5_dynamic_analysis/halmos_harness.py:382`

### Claim
`run_halmos` and `run_certora` take `output_dir` purely for interface parity and never call `runner.save_raw`, so the only copy of the tool's stdout/stderr is discarded after parsing — unlike automated_test_prep, which saves every tool run under `raw/`.

### Failure scenario
`halmos` exits 0 emitting output the parser doesn't recognise (a new banner format, a crash message). `run_halmos` sets `skippedReason = "halmos exited 0 but emitted no parseable check verdicts; not treating as clean (inspect the halmos output)"` — but no halmos output was written anywhere, and the process has exited. The auditor cannot inspect anything and must re-run the tool by hand; the same holds for certoraRun, whose console log carries the report URL.

### Evidence
halmos_harness.py:382 declares `output_dir: Path | None = None` and the body of `run_halmos` (lines 395-455) never references `output_dir`; likewise certora_spec.py:517 / run_certora body. Contrast automated_test_prep.py:311, 320, 328 which call `save_raw(output_dir, "forge-coverage", combined)`. smtchecker.py:499-500 at least documents the omission.

### Suggested fix
Call `runner.save_raw(output_dir, "halmos"/"certora", out)` before parsing, and reference the saved path in the skippedReason.


**Severity: **low** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**


### 102. [P5 invariant discharge] invariant_discharge.classify raises NameError when z3 is absent

**File:** `src/audit_core/phases/p5_dynamic_analysis/invariant_discharge.py:169`

### Claim
`classify()` is a module-level public function that references `z3.Solver()` with no `HAS_Z3` guard; only `run_invariant_discharge` checks availability.

### Failure scenario
Any caller or test that imports `classify` directly in an environment without z3 gets `NameError: name 'z3' is not defined` instead of the module's documented graceful degradation.

### Evidence
`try: import z3 ... except ImportError: HAS_Z3 = False`, and `classify` uses `z3.` unconditionally.

### Suggested fix
Guard `classify` on `HAS_Z3` and return a sentinel (e.g. "unavailable"), or raise a typed error.


**Severity: **low** · Verification: code inspection — not executed**


### 103. [P5 mutation] mutation planner emits spurious ROR/BOR mutants from the `=>` in mapping declarations

**File:** `src/audit_core/phases/p5_dynamic_analysis/mutation_testing.py:198`

### Claim
The relational-operator scan runs `code.find(op)` for `>` against any line, so `mapping(address => uint256) public balances;` yields an ROR mutant `>` -> `<` (and a BOR mutant) on a declaration with no comparison in it.

### Failure scenario
Every mapping declaration in the target contributes 2 phantom mutants. With the 40-mutant per-file cap those phantoms evict real mutants from the plan, and the reported plan overstates the DoS/adequacy surface.

### Evidence
`_strip_noncode` blanks strings and comments (#1826) but not the `=>` token; `_ROR` includes `(">", "<")`.

### Suggested fix
Blank `=>` (and `->`) before operator matching, or require the operator not be preceded by `=`.


**Severity: **low** · Verification: code inspection — not executed**


### 104. [P5 smtchecker] smtchecker records "no SMTChecker warning" as the proof note, stale since #1817 made proof positive-s...

**File:** `src/audit_core/phases/p5_dynamic_analysis/smtchecker.py:465`

### Claim
`_to_test_runs` sets `notes: "no SMTChecker warning"` for each proven target, but since #1817 a target is only proven when solc positively reported it safe via `showProvedSafe`; absence of a warning is explicitly no longer the basis.

### Failure scenario
test-results.json states the old, unsound rationale for a proof that was actually derived from a positive signal, misleading anyone auditing the evidence trail.

### Evidence
`proven_targets` returns `[]` when `proved_safe is None`; the note text was not updated with that change.

### Suggested fix
Change the note to reference the positive proved-safe diagnostic.


**Severity: **low** · Verification: code inspection — not executed**


### 105. [P5 two-instance] Two-instance scaffold interpolates invariant expressions into // comments without collapsing newlines

**File:** `src/audit_core/phases/p5_dynamic_analysis/two_instance_harness.py:60`

### Claim
`inv_comment` and `cons_expr` embed artefact-supplied `expression` text directly after `//`, with none of the newline collapsing the sibling emitters apply (certora `_cvl_safe` #1813, scribble `_annotation_text` #1831, sim_harness `_sanitize_target` #1824).

### Failure scenario
A `cross-instance-invariants.json` whose expression was edited/authored with a line break — e.g. `"Σ_i borrows <= Σ_i collateral\n && noReplay"` — produces a scaffold whose second line `&& noReplay` is bare source outside any comment, so TwoInstanceCrossChain.t.sol fails to parse and (because it lands in `test/audit-core/`) breaks `forge build` for the entire repo, taking the Foundry invariant campaign with it.

### Evidence
Ran `_scaffold_source('Target', ['CI-1'], [{'id':'CI-1','family':'conservation','expression':'sum(totalBorrows) <= sum(totalCollateral)\n && noReplay'}])`:
```
// Cross-instance invariants asserted:
    //   [CI-1] conservation: sum(totalBorrows) <= sum(totalCollateral)
 && noReplay
```

### Suggested fix
Collapse whitespace/newline runs in `id`, `family` and `expression` before interpolation, as the other p5 emitters do.


**Severity: **low** · Verification: reported by an automated review lane which ran its own repro; the independent verification stage of that review did not complete (session limit), so this is **unconfirmed** and should be re-checked before fixing**
