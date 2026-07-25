# Phase 4 (manual review) — comprehensive review findings

Branch `claude/phase-4-comprehensive-review-w1cd50`. Companion to the GitHub issues filed from this review (one issue per section).

Method: 12 parallel per-file reviewers (two lenses on each large module) over the complete Phase-4 surface, each claim then put through an adversarial refute-first verifier that had to reproduce the defect by executing the real code, plus a completeness critic that re-enumerated the file set independently and covered the Phase-4 consumers living outside `phases/p4_manual_review/`. **146 raw claims → 6 refuted → 140 confirmed.** Baseline at time of review: 363 Phase-4 tests green.

| Severity | Count |
|---|---|
| high | 11 |
| medium | 53 |
| low | 63 |
| nit | 13 |
| **total** | **140** |

---


## 1. [P4 CLI] 4C handlers re-write the artifact from the typed model, destroying keys manual_findings just persisted

**File:** `src/audit_core/cli.py:5250`

**Severity:** high · **Category:** correctness · **Verification:** reproduced (adversarially verified) · independently re-reproduced in the main review thread

**Claim.** Both the CLI 4C handlers (_cmd_add_finding 5250, _cmd_add_suspicious_site 5273, _cmd_promote_candidate 5295, _cmd_add_untested_invariant 5315) and mcp_server._write_and_return re-serialize the dataclass return value over the file manual_findings._save has already written, so every key outside the dataclass field set is deleted — including p5's dynamicallyConfirmed/dynamicConfirmation tags that p6 consumes, and any top-level key other than findings/notes — and the atomic replace is downgraded to a truncating write_text.

**Evidence.**

```
Reproduced on disk. Seeded audit-output/p4_manual_review/findings.json = {"findings":[{"id":"F-001",...,"lineage":["p3"],"poc":"t.sol"}],"notes":"n","auditor":"alice"}, then `python -m audit_core.cli add-finding . --title T2 --severity low --description d2` (exit 0) leaves:
  toplevel ['findings', 'notes']
  F-001 = {id, lane, status, severity, title, file, line, description, riskCluster, attackObjective, hypothesis, needsPoc, needsFuzz, needsFormal}
lineage / poc / auditor gone. Same via MCP: asyncio.run(mcp_server.add_finding(repo=..., title='T2', ...)) -> toplevel ['findings','notes'], F-001 keys are exactly the 14 Finding dataclass fields.
Code path: manual_findings.add_finding does `rows = _upsert_raw(existing, asdict(entry), idx); _save(path, {**raw, 'findings': rows, ...})` (atomic temp+fsync+os.replace) and returns ManualFindings(findings=_rows_to_models(rows, Finding), ...) whose docstring says "The *persisted* artifact retains the full raw rows (including unknown keys); this typed view necessarily cannot." cli._emit (line 47) then does a plain `path.write_text(json.dumps(data))` of that typed view; mcp_server._write_and_return (line 142) does the same. `python -c "from audit_core.models import Finding; print(sorted(Finding.__dataclass_fields__))"` confirms the 14-field allowlist. Not a theoretical key: p5_dynamic_analysis/manual_dynamic_analysis.py:617-621 writes `finding['dynamicallyConfirmed']=True` and `finding['dynamicConfirmation']={...}` into findings.json, and tests/test_manual_findings.py:458-488 pin unknown-key preservation at the function level (they never go through the CLI/MCP wrapper). `grep -rn 'add-finding|_cmd_add_finding' tests/*.py` -> only an unrelated string in test_reaudit_equivalence.py, so no test covers the handler.
```

**Suggested fix.** Have the add_* functions return (or expose) the raw persisted payload and emit that, or drop the _emit/_write_and_return re-write for these four artifacts entirely (print + optional .md render from the payload on disk). Fix cli.py:5250/5273/5295/5315 and the four mcp_server call sites together.

**Verifier note.** CONFIRMED — could not refute. No guard exists: both entrypoints unconditionally re-serialize the typed view over the file the phase function already persisted, and no test pins the wrapper behaviour.


## 2. [P4 MCP] Phase-4C MCP/CLI wrappers re-write their artifact from the lossy typed view

**File:** `src/audit_core/mcp_server.py:2728`

**Severity:** high · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** The four Phase-4C entrypoints (MCP add_finding/add_suspicious_site/promote_to_exploit_candidate/add_untested_invariant and their cli.py twins) re-serialize the typed model over the file that manual_findings._save just wrote key-preservingly, erasing every non-dataclass key — including the Phase-5 feedback fields (dynamicallyConfirmed, tool, counterexample, method) and blanking p5-written untested-invariant rows to empty records.

**Evidence.**

```
Reproduced. Seeded /tmp/c1/t1b/audit-output/p4_manual_review/findings.json with a p5-style row {"id":"F-001",...,"dynamicallyConfirmed":true,"tool":"echidna","counterexample":"seq...","method":"invariant-fuzz"} then awaited mcp_server.add_finding(...). Result row: {"id":"F-001","lane":"","status":"","severity":"","title":"Reentrancy","file":"V.sol","line":10,"description":"",...} — dynamicallyConfirmed/tool/counterexample/method all gone. Control: calling manual_findings.add_finding directly on the same seed keeps `lineage`/unknown keys and the top-level `phase` key. Untested-invariants case reproduced verbatim: seeding {"invariants":[{"property":"sum(balances)==totalSupply","tool":"echidna","scope":"Vault","status":"proven"}]} and calling MCP add_untested_invariant yields [{"id":"","description":"","category":"","source":""},{"id":"UI-001",...}]. Mechanism: manual_findings._save writes the key-preserving `_upsert_raw` merge, then `_write_and_return(p4/"findings.json", result.to_dict(), ctx)` at mcp_server.py:2728 does path.write_text(json.dumps(data)) with `_rows_to_models`-filtered data. cli.py:5250/5273/5295/5315 do the same through `_emit` (cli.py:47-51, plain write_text). tests/test_manual_findings.py:458/475 exercise only the module function, so they pass.
```

**Suggested fix.** After the module call, read back the file manual_findings._save wrote and pass that raw dict to _write_and_return (or add a _notify_and_return(path, ctx) that renders the .md and sends resource-updated without re-serialising); mirror in the four cli.py _emit calls. Add a regression test that drives the MCP tool (not the module function) and asserts an unknown per-row key survives.

**Verifier note.** Could not refute. No guard exists between _save and _write_and_return; the round-trip is unconditional. The keys destroyed are not hypothetical: manual_dynamic_analysis.update_findings_with_violations (line ~690) writes source/method/tool/counterexample/dynamicallyConfirmed into p4/findings.json and update_untested_invariants writes {property,tool,scope,status} rows into p4/untested-invariants.json (both written back by the p5 feedback loop at manual_dynamic_analysis.py:1035-1062). audit_core/confidence.py:159 reads `dynamicallyConfirmed` as objective corroboration, so the loss propagates into confidence/severity. The `lineage` half of the claim is currently theoretical — no producer in src/ calls lineage.record_transition — but the p5 feedback keys make the defect real today.


## 3. [P4 4C recorders] Upsert overlays all dataclass fields, so a partial re-add wipes description/lane/needsPoc and resets status

**File:** `src/audit_core/phases/p4_manual_review/manual_findings.py:233`

**Severity:** high · **Category:** correctness · **Verification:** reproduced (adversarially verified) · independently re-reproduced in the main review thread

**Claim.** `add_finding` overlays the full `asdict(Finding(...))` onto the matched existing row, so any re-touch of an existing finding silently resets every field the caller did not explicitly supply to its signature default — most damagingly `status` back to "open" and `needsPoc`/`needsFuzz`/`needsFormal` back to False, plus `lane`/`hypothesis`/`riskCluster`. Same pattern in `add_suspicious_site` (l.268), `promote_to_exploit_candidate` (l.300) and `add_untested_invariant` (l.337).

**Evidence.**

```
Reproduced verbatim. Script:
  add_finding(p, title="Reentrancy", file="V.sol", line=10, severity="High", description="full write-up", hypothesis="drain vault", lane="4.1", riskCluster="reentrancy", needsPoc=True, status="confirmed")
  add_finding(p, title="Reentrancy", file="V.sol", line=10, severity="Critical")
Resulting findings.json:
  {"id":"F-001","lane":"","status":"open","severity":"Critical","title":"Reentrancy","file":"V.sol","line":10,"description":"","riskCluster":"","attackObjective":0,"hypothesis":"","needsPoc":false,...}
Code: line 233 is `rows = _upsert_raw(existing, asdict(entry), idx)` — `asdict(Finding(...))` always contains every field, so signature defaults overwrite the stored values. No guard prevents this; no test pins it. `test_add_finding_idempotent_same_site` only asserts the *changed* field is applied, never that omitted ones survive; `test_add_finding_upsert_preserves_unknown_lineage_key` protects only keys that are NOT dataclass fields.
```

**Suggested fix.** Give the optional keyword parameters sentinel defaults (`None`) in `add_finding` and the three sibling functions, build the overlay dict from only the non-`None` values, and pass that to `_upsert_raw`; on the append path fill the remainder from the dataclass defaults as today. The MCP/CLI wrappers must pass `None` rather than `""`/`False`/`"open"` for arguments the caller omitted.

**Verifier note.** CONFIRMED, with one scoping correction: through the shipped surfaces (`mcp__audit-core__add_finding` and `audit-core add-finding`) `title`/`severity`/`description` are required parameters, so the description-wipe in the reviewer's exact repro is not reachable from the agent path. What IS reachable and reproduced is the reset of every optional field: `status` ("confirmed" -> "open"), `lane`, `hypothesis`, `riskCluster`, `attackObjective`, `needsPoc`, `needsFuzz`, `needsFormal` — because the MCP/CLI wrappers supply their own defaults for those. That is still corrupted data reaching p6 (needsPoc drives PoC authoring) and p8 (`status` drives the write-up), so the defect stands at high.


## 4. [P4 review-workspace] _ROUNDING_RE matches the `/` in relative imports and block comments, fabricating rounding sites

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:168`

**Severity:** high · **Category:** false-positive · **Verification:** reproduced (adversarially verified) · independently re-reproduced in the main review thread

**Claim.** `extract_accounting_equations` records any `/` followed by a word char or `(` outside a `//` comment as a suspicious-rounding site, so relative-import paths (`./`, `../`) and slashes inside `/* */` NatSpec bodies fabricate rounding hits — creating an AccountingEquation for contracts with zero arithmetic and, via `_pass3_rounding_propagation`, a bogus `compounding-rounding` risk that escalates the flow's risk from low to medium.

**Evidence.**

```
Attempted refutation via the `//`-slice guard at line 293 and the `(?<![/*])` lookbehind — neither covers `./` or block-comment bodies. Reproduced on a contract with no arithmetic:

  contracts/Governor.sol:
    import "./interfaces/IGovernor.sol";
    import {Ownable} from "../access/Ownable.sol";
    /**
     * @notice Handles proposals and/or vetoes.
     */

  $ python -c "... extract_accounting_equations(Path('.'))"
  Governor [] ['contracts/Governor.sol:4: import "./interfaces/IGovernor.sol";',
               'contracts/Governor.sol:5: import {Ownable} from "../access/Ownable.sol";',
               'contracts/Governor.sol:8:  * @notice Handles proposals and/or vetoes.']

  _ROUNDING_RE.search('import "./interfaces/IVault.sol";') -> <Match span=(9,11) match='/i'>

Downstream, two import-only contracts (Alpha.sol/Beta.sol, bodies `function poke() external {}`) on one chain:
  rounding risks: ["compounding-rounding: ['Alpha', 'Beta'] both have rounding on chain Alpha → Beta"]
  flow risk: medium (escalated from low by _pass3_rounding_propagation:1671)

No test pins this: tests/test_semi_automated_review.py:1894 `test_rounding_ignores_trailing_comment` only pins the trailing-`//` case, and 1880 pins the parenthesised denominator. Nothing covers imports or `/* */` bodies.
```

**Suggested fix.** Blank comment bodies over the whole file text before `splitlines()` (a `_blank_comments` that replaces comment/string characters with spaces so line numbers are preserved), run `_ROUNDING_RE` against the blanked line, and additionally skip `import`/`pragma` lines or extend the lookbehind to reject a `/` preceded by `.`, `"` or `'`.

**Verifier note.** CONFIRMED. The `line.split("//",1)[0]` slice at line 293 removes only line comments; block-comment bodies and string/path content are never removed, and the `(?<![/*])` lookbehind allows a `/` preceded by `.` or a quote. Both claimed constructs match.


## 5. [P4 review-workspace] _contract_files substring match pulls in `I<Name>` interfaces, flipping a conservation violation to "verified"

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:1524`

**Severity:** high · **Category:** false-negative · **Verification:** reproduced (adversarially verified) · independently re-reproduced in the main review thread

**Claim.** `_contract_files`' substring arm attributes `I<Name>.sol` interface files (and `<Name>Factory.sol`) to contract `<Name>`, and `_scan_file_for_transfers` accepts a bodyless interface declaration as a real transfer edge — so a co-located ERC-style interface makes `_pass1_token_flow_conservation`'s highest-signal check report `conservationStatus="verified", risk="low"` where the real answer is `suspicious/high`.

**Evidence.**

```
Checked `_is_excluded_sol` (only excludes test/mock/dep paths) and `test_contract_files_excludes_mock` (pins only the Mock* case). Reproduced:

  Router.sol: `IERC20(t).transfer(p, amount);`
  Pool.sol:   `function credit(uint256 a) external { owed[msg.sender] += a; }`  (no transfers)
  chain contractsCrossed = ["Router","Pool"]

  BEFORE: suspicious high "Transfer at {'Router'} but not all contracts ({'Pool'})"

Then adding `IPool.sol` containing only `interface IPool { function transfer(address to, uint256 amount) external; }`:

  files for Pool: ['IPool.sol', 'Pool.sol']
  AFTER : verified low ''

`_scan_file_for_transfers` (1485) matches the bodyless `function transfer(address to, uint256 amount) external;` line and sets amountTracked=True because the line contains "amount", so `contracts_with_transfers == set(contracts)` and the 1574 branch is skipped.
```

**Suggested fix.** Restrict the substring arm (exact stem match, or an explicit suffix allowlist) and skip stems equal to `I` + contract name; independently make `_scan_file_for_transfers` reject matches on `;`-terminated signatures (reuse `_function_is_bodyless`) so an interface declaration can never produce a TokenFlowEdge.

**Verifier note.** CONFIRMED. `if p.stem.lower() == lc or lc in p.stem.lower()` (1524) makes `IPool.sol` (and `PoolFactory.sol`) count as files of contract `Pool`, and nothing in `_scan_file_for_transfers` requires the transfer call to be inside a body.


## 6. [P4 review-workspace] _contract_files substring match attributes another file's transfers, so a chain containing a transfer-free contract reports conservationStatus="verified"

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:1524`

**Severity:** high · **Category:** false-negative · **Verification:** reproduced (adversarially verified) · independently re-reproduced in the main review thread

**Claim.** `_pass1_token_flow_conservation` credits transfer edges to the queried contract name rather than to the file that produced them, and `_contract_files` matches on substring, so on any chain where one contract name is a substring of another (Vault/VaultFactory, Pool/PoolManager, Token/TokenVault, Bridge/BridgeAdapter) the transfer-free contract is silently marked as having transfers: the flow is reported "verified"/"low" instead of "suspicious"/"high", and the shared file's edges are duplicated into tokenTransfers (inflating has_mint/has_transfer/untracked).

**Evidence.**

```
Reproduced exactly. src/Vault.sol has zero transfer calls; src/VaultFactory.sol has one `IERC20(t).transfer(to, amount)`.
  _contract_files(repo,'Vault') -> ['Vault.sol', 'VaultFactory.sol']
  chain contractsCrossed=['Vault','VaultFactory'] ->
  ['Vault','VaultFactory'] status= verified risk= low note= ''
     VaultFactory transfer src/VaultFactory.sol 4
     VaultFactory transfer src/VaultFactory.sol 4   <-- duplicated edge
So `contracts_with_transfers` == {'Vault','VaultFactory'} (line 1555 adds the *queried* name `cname`, not the producing file's stem), the suspicious rule at line 1574 never fires, and VaultFactory.sol is scanned twice.
```

**Suggested fix.** Attribute by producing file: inside the loop at 1550-1555 use `if edges and fpath.stem.lower() == cname.lower(): contracts_with_transfers.add(cname)`, and dedupe `all_edges` on `(file, line, transferType)`. Independently, make `_contract_files` return exact stem matches when any exist and fall back to substring only when none do.

**Verifier note.** CONFIRMED. Line 1524 is `if p.stem.lower() == lc or lc in p.stem.lower()` — the exact-match arm is redundant, substring always wins, and there is no exact-match preference or per-file attribution. `_is_excluded_sol` only filters test/mock/build paths, so a legitimately-named sibling like VaultFactory.sol is not excluded. The only test on this helper, test_contract_files_excludes_mock (tests/test_semi_automated_review.py:1987), pins the Mock exclusion — nothing pins substring attribution as intended. Severity kept at high: the pass emits an affirmative all-clear string (conservationStatus="verified", risk="low") for exactly the condition it exists to flag, and that verdict is consumed downstream.


## 7. [P4 p5 write-back] Bare-list p4 findings.json crashes `test-results` with an uncaught AttributeError (CLI and MCP)

**File:** `src/audit_core/phases/p5_dynamic_analysis/manual_dynamic_analysis.py:648`

**Severity:** high · **Category:** crash · **Verification:** reproduced (completeness-critic lane; not re-run through the adversarial verifier)

**Claim.** `update_findings_with_violations` assumes `findings` is a dict (`findings.get("findings")`, line 648). Both entrypoints load it with a loader that returns whatever JSON is on disk: `cli._load_json` (cli.py:20) and `mcp_server._load_json_file`. `mcp_server._load_findings` (mcp_server.py:60-84) explicitly documents and supports the *bare list* findings.json shape, so the shape is a sanctioned one inside this codebase — but `_cmd_test_results` (cli.py:3933) and the `test_results` MCP tool (mcp_server.py:3396) pass it straight into `update_findings_with_violations`, which raises. The phase's documented graceful-degradation contract is broken and the whole Phase-5 collection aborts (no test-results.json written at all).

**Evidence.**

```
Verified: `/tmp/p4e3/out/p4_manual_review/findings.json` = `[{"id":"F-001","title":"Reentrancy","severity":"critical"}]` plus one failing echidna result. `python -m audit_core.cli test-results <repo> --output-dir <out>` → `AttributeError: 'list' object has no attribute 'get'` at manual_dynamic_analysis.py:648, traceback to the user, exit non-zero, no artifact written.
```

**Suggested fix.** Normalise at the top of `update_findings_with_violations`: `if isinstance(findings, list): findings = {"findings": findings}` / `if not isinstance(findings, dict): return {"findings": []}` — mirroring `_load_findings`'s tolerance — and guard the caller at line 1036 with `isinstance(findings, dict)`.


## 8. [P4 p5 write-back] p5 write-back destroys all p4 findings when findings.json's `findings` value is not a list

**File:** `src/audit_core/phases/p5_dynamic_analysis/manual_dynamic_analysis.py:1041`

**Severity:** high · **Category:** correctness · **Verification:** reproduced (completeness-critic lane; not re-run through the adversarial verifier) · independently re-reproduced in the main review thread

**Claim.** `run_manual_dynamic_analysis` folds violations back into Phase 4 by calling `update_findings_with_violations(findings, all_violations)` and then `findings_path.write_text(json.dumps(findings, indent=2) + "\n")` onto `p4_manual_review/findings.json`. `update_findings_with_violations` (line 648) does `raw_items = findings.get("findings"); items = raw_items if isinstance(raw_items, list) else []` and unconditionally reassigns `findings["findings"] = items` at line 707. So when the on-disk `findings` value is anything other than a list, the real content is discarded and the truncated result is written back over the auditor's file. The write is a plain `write_text` — it bypasses `manual_findings._save`'s atomic replace AND `manual_findings._refuse_to_overwrite`, the guard that exists in Phase 4 for exactly this corruption class (manual_findings.py:200). No backup is taken and the command exits 0. No slice covered this file's p4 write-back (mcp-wiring only checked *which* p4 files p5 reads). **Precondition:** the on-disk `findings` value must already be a non-list (a hand-edit or a third-party writer); the p4 recorders themselves always write a list, so this does not fire on an untouched pipeline run.

**Evidence.**

```
Verified end-to-end via the real CLI. `/tmp/p4e4/out/p4_manual_review/findings.json` = `{"meta":{"id":"findings"},"findings":{"F-001":{"title":"Reentrancy","severity":"critical"},"F-002":{"title":"Rounding"}},"notes":"reviewer notes"}` plus one echidna result file with a failed property. `python -m audit_core.cli test-results <repo> --output-dir <out>` exits 0 and rewrites findings.json as `{"meta":{...},"findings":[{"id":"DYN-001","title":"p_solvency",...}],"notes":"reviewer notes"}` — both manual findings gone, no backup, no warning.
```

**Suggested fix.** Route the p4 write-back through `manual_findings._save` (atomic replace + `_refuse_to_overwrite` backup) instead of `write_text`, and make `update_findings_with_violations` refuse to reassign `findings["findings"]` when the existing value is a non-empty non-list — raise/degrade rather than overwrite.


## 9. [P4 lane routing] Lane routing substring-matches JSON key names, so three lanes are selected for every target

**File:** `src/audit_core/review_routing.py:59`

**Severity:** high · **Category:** false-positive · **Verification:** reproduced (completeness-critic lane; not re-run through the adversarial verifier)

**Claim.** `blob()` (line 55-57) `json.dumps`es the whole fingerprint and threat-model and lowercases it, then every signal is a bare substring test against that blob. Because `json.dumps` includes key names, declared-but-empty schema fields select lanes: `testScan.formalSpecs` and `specialistModule` both contain "spec" → `signal("spec")` → `lane("spec-conformance")`; `threat-model.json`'s `accessControl` key → `signal("privileged-role")` → `lane("access-control")`; its `externalCalls`/`calls` keys satisfy `"external" in text and "call" in text` → `lane("reentrancy-composition")`. The "why-provenance" the module advertises therefore attributes lane selection to facts that came from empty schema scaffolding, not from the target.

**Evidence.**

```
Verified on the *golden templates*, i.e. a target where nothing was found: `signals_from_fingerprint(json.load(open('src/audit_core/json/p1_fingerprinting/fingerprint.json')))` = `['spec']`; adding the empty golden `threat-model.json` gives `['external-call','privileged-role','spec']` → lanes `['access-control','reentrancy-composition','spec-conformance']`. Substring trace confirms the hits are `"formalspecs": []`, `"specialistmodule": ""`, `"externalcalls": []`, `"accesscontrol": ""`.
```

**Suggested fix.** Build the blob from *values* only (recursively collect strings/lists from the artifacts) rather than `json.dumps` of the whole object, or test each signal against the specific field it means (`fp['ercsDetected']`, `th['trustBoundaries']`, …) instead of a global substring.


## 10. [P4 lane routing] p2->p4 lane routing reads fingerprint keys the real model never emits; `business-logic` lane never fires

**File:** `src/audit_core/review_routing.py:62`

**Severity:** high · **Category:** false-negative · **Verification:** reproduced (completeness-critic lane; not re-run through the adversarial verifier)

**Claim.** `signals_from_fingerprint` gates its `contracts` signal on `fp.get("contracts") or fp.get("contractCount") or ercs`, and builds `ercs` from `fp.get("ercs") or fp.get("standards")`. The real `models.Fingerprint` (models.py:894-931, and the golden `json/p1_fingerprinting/fingerprint.json`) has none of those keys — the contract list lives at `scope.contracts` and the ERC list at `ercsDetected`. `fp.get("usesOracle")` and `fp.get("hasSpec")` likewise do not exist. Consequence: on any real artifact the `contracts` signal never fires, and the rule the ruleset calls "the always-on default lane whenever there is code to review" (`lane("business-logic") :- signal("contracts")`, src/audit_core/logic/rules/review_lanes.dl) can never fire. `tests/test_review_routing.py:49-64` passes only because it hand-writes `{"contracts": [...], "ercs": [...], "usesOracle": True}` — a shape the pipeline never produces. No slice covered this file.

**Evidence.**

```
Verified: `fp = Fingerprint(); fp.scope = Scope(contracts=["Vault.sol","Router.sol"], nsloc=1200, sourceContracts=2); fp.ercsDetected = ["ERC20","ERC4626"]; fp.category="lending"` → `signals_from_fingerprint(fp.to_dict())` = `['erc4626','spec']` (erc4626 only via the substring fallback on "4626"), and `route_from_artifacts(fp.to_dict())` = `['accounting','spec-conformance']` — no `business-logic`. `d.get('contracts')`, `d.get('contractCount')`, `d.get('ercs')`, `d.get('standards')` all return None.
```

**Suggested fix.** Read the real fields: `((fp.get('scope') or {}).get('contracts'))` and `fp.get('ercsDetected')`; drop or alias the non-existent `contracts`/`contractCount`/`ercs`/`standards`/`usesOracle`/`hasSpec` keys; and change the tests to drive `models.Fingerprint().to_dict()` rather than a hand-invented dict.


## 11. [P4 SARIF] SARIF export drops every manually-confirmed finding when p3 produced any static hit

**File:** `src/audit_core/sarif.py:114`

**Severity:** high · **Category:** false-negative · **Verification:** reproduced (completeness-critic lane; not re-run through the adversarial verifier) · independently re-reproduced in the main review thread

**Claim.** `build_sarif` (line 158-162) reads only `p3_automated_triage/static-analysis.json` and `p7_severity_triage/triaged-findings.json`. `p4_manual_review/findings.json` — the only artifact that carries a manual finding's `file`/`line` (as `p8_reporting/automated_report_prep._source_locations` itself documents at line 223-231) — is never read. Worse, the triaged fallback is gated on `if not results and triaged` (line 114), so as soon as static analysis emits a single result the human-confirmed, severity-calibrated findings are omitted entirely. `/sarif` is the CI / GitHub-code-scanning surface, so the output advertised as "the findings" contains only detector noise.

**Evidence.**

```
Verified: an output dir with static-analysis.json containing one `informational` slither `naming-convention` note, p4 findings.json containing `F-001` "Share inflation drains vault" (critical, Vault.sol:88), and triaged-findings.json containing `H-01` (critical, sourceId F-001). `build_sarif(out)` returns exactly one result — the informational naming-convention note. The critical finding appears nowhere in the SARIF.
```

**Suggested fix.** Merge rather than fall back: emit static-analysis results, then emit p7 triaged findings (deduped by id/sourceId), and join each triaged finding to `p4_manual_review/findings.json` on `sourceId == id` to recover its `file`/`line` so manual findings get real SARIF locations.


## 12. [P4 CLI] finding-proposals-apply silently succeeds with zero proposals when --proposals path does not exist

**File:** `src/audit_core/cli.py:4333`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** _cmd_finding_proposals_apply loads its required --proposals file through the optional-artifact helper _load_json, which returns {} without warning for a nonexistent path, so a mistyped/relative-mismatched proposals file is indistinguishable from an empty proposal batch: the command reports success and exits 0 while the agent's entire batch is silently dropped.

**Evidence.**

```
Reproduced. `python -m audit_core.cli finding-proposals-apply . --proposals /tmp/nonexistent-typo.json --output-dir out` prints `[4C-proposals] added 0 proposed finding(s), 0 suspicious site(s); 0 skipped (already confirmed)` plus a zeroed result JSON, exits 0, and creates out/p4_manual_review/{findings.json,finding-proposals-applied.json}. cli.py:4332 uses `_load_json(args.proposals, None, None, 'finding proposals')`, and _load_json (lines 27-33) only warns inside the `if p.exists()` branch — a nonexistent path falls through to `return {}` with no output. `{} or []` then feeds apply_finding_proposals([]). --proposals is required=True (cli.py:8205) with no fallback path, unlike the optional upstream artifacts _load_json is designed for; the established behaviour for a required input path here is _load_input_file (cli.py:113-125), which prints `error: input file not found:` and sys.exit(1).
```

**Suggested fix.** Guard before loading: `if not args.proposals.exists(): sys.exit(f"error: proposals file not found: {args.proposals}")` (or route the required path through _load_input_file semantics); optionally also warn when a non-empty file normalises to zero proposals.

**Verifier note.** CONFIRMED — could not refute; nothing between argparse and apply_finding_proposals checks existence, and no test covers it.


## 13. [P4 CLI] finding-proposals-apply clobbers the accumulated runs[] audit trail written by _append_apply_provenance

**File:** `src/audit_core/cli.py:4335`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** _cmd_finding_proposals_apply (and mcp_server.apply_finding_proposals) overwrite finding-proposals-applied.json with the bare per-run result, stripping the `proposals` list and the accumulated `runs[]` history that _append_apply_provenance just wrote — so the posture-B audit trail of what the agent proposed is never durable. findings.json itself is unaffected.

**Evidence.**

```
Reproduced. Two successive runs with different proposal files:
  run1 -> finding-proposals-applied.json keys ['addedCount','findingsAdded','notes','sitesAdded','skipped'], runs=0
  run2 -> same keys, runs=0
finding_proposals._append_apply_provenance (lines 230-259) builds `payload = {**result, 'proposals': proposals, 'runs': [*prior_runs, this_run]}` and writes it; _cmd_finding_proposals_apply then does `_emit(p4_dir / 'finding-proposals-applied.json', result, ...)` with the bare result dict, overwriting it. mcp_server.py:3760 passes the same bare `result` to _write_and_return. tests/test_finding_proposals.py::test_apply_accumulates_provenance_across_runs (line 273) calls apply_finding_proposals() directly and passes (25 passed), so nothing covers either wrapper.
```

**Suggested fix.** Have apply_finding_proposals return the full appended payload ({**result, 'proposals': ..., 'runs': [...]}) so the echoed write matches what the provenance appender built, or drop the _emit/_write_and_return write for this artifact and only print/render.

**Verifier note.** CONFIRMED — could not refute. The legacy-record migration in _append_apply_provenance partially masks it in memory (it re-adopts the clobbered top-level record as runs[0] on the next run) but that payload is clobbered again, so at rest `runs` is always absent and `proposals` is never persisted.


## 14. [P4 CLI] CLI/MCP re-write findings.json from the lossy typed model, undoing the key-preserving upsert

**File:** `src/audit_core/cli.py:5250`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified) · independently re-reproduced in the main review thread

**Claim.** After `add_finding`/`add_suspicious_site`/`promote_to_exploit_candidate`/`add_untested_invariant` atomically persist the raw artifact (preserving unknown top-level keys such as the scaffolded `meta` block and unknown per-finding keys such as a `lineage` trail), the CLI (`_emit`, cli.py:5250/5273/5295/5315) and MCP (`_write_and_return`, mcp_server.py:2728/2765/2799) immediately overwrite the same path with `result.to_dict()`, a typed projection that carries only the dataclass's own fields — undoing the key-preserving upsert on every call and dropping the atomic-write guarantee on the MCP path.

**Evidence.**

```
Reproduced end-to-end. Seeded /tmp/c1/repo/audit-output/p4_manual_review/findings.json with a `meta` block (exactly what the golden template at src/audit_core/json/p4_manual_review/findings.json ships and `init_output` scaffolds) plus F-001 carrying `"lineage": [{"phase":"p4","event":"confirmed"}]`.

Producer only (`add_finding(p4, title='Second', ...)`):
  AFTER PRODUCER  keys: ['meta', 'findings', 'notes'] | F-001 lineage: [{'phase': 'p4', 'event': 'confirmed'}]
  to_dict keys: ['findings', 'notes']
  to_dict F-001 lineage: None

Full shell (`python -m audit_core.cli add-finding . --title Third --severity low --description x`):
  AFTER CLI keys: ['findings', 'notes']
  F-001 lineage: None
  n findings: 3

Code confirms the mechanism: manual_findings._save writes `{**raw, "findings": rows, "notes": ...}` (raw preserved, `_upsert_raw` overlays onto the raw dict), then returns `ManualFindings(findings=_rows_to_models(rows, Finding), ...)` — and `_rows_to_models`' own docstring says "keeping only each model's own fields … this typed view necessarily cannot [retain unknown keys]". cli.py:5250 then does `_emit(p4/'findings.json', result.to_dict())` (cli.py:47 `_emit` = `path.write_text(json.dumps(data))`), and mcp_server.py:2728 does `_write_and_return(p4/'findings.json', result.to_dict(), ctx)` (mcp_server.py:146 `path.write_text(...)`). Same pattern at cli.py:5273/5295/5315 and mcp_server.py:2765/2799.

Tests confirmed to give false assurance: tests/test_manual_findings.py:458 `test_add_finding_preserves_unknown_lineage_key` and :474 `test_add_finding_upsert_preserves_unknown_lineage_key` both call `add_finding()` and then read the file directly — the shell is never exercised.
```

**Suggested fix.** Have the four recorders return the raw persisted dict alongside the typed model (or read the file back in the shell) and pass that to `_emit`/`_write_and_return`; alternatively drop the second write entirely and have the shell render only the `.md` sibling. Add a shell-level test (invoking the CLI command / MCP tool, not the producer) asserting `meta` and an unknown per-finding key survive.

**Verifier note.** CONFIRMED, but the original severity (high) is inflated. Two mitigating facts the reviewer did not check: (a) no producer in this repo currently attaches a `lineage` trail to p4 findings.json — `grep -rn` shows `audit_core.lineage` is imported only by tests/test_finding_lineage.py, so the lineage scenario is forward-looking, not a live regression; (b) no code reads `meta` from any artifact (`grep -rn '\["meta"\]|get("meta")' src/audit_core/*.py` → no hits), and every declared `Finding` field survives the round-trip intact, so no finding data or severity is corrupted. The defect is real — the shell demonstrably undoes the deliberate #1923/#1924 key-preserving design and silently drops the template `meta` block on the first add-finding of every audit — but it degrades an audit-trail/extensibility guarantee rather than producing a wrong security conclusion. Also worth noting: the MCP path additionally discards `_save`'s atomic temp+fsync+os.replace in favour of a plain `write_text`.


## 15. [P4 confidence] `_origin` never recognises a p4 manual finding — the manual detection prior is unreachable

**File:** `src/audit_core/confidence.py:118`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (completeness-critic lane; not re-run through the adversarial verifier)

**Claim.** `_origin` classifies a finding as `manual` only when `"manual"`, `"p4"` or `"review"` appears in the joined `sourcePhase`/`detectionKind`/`source`/`origin` values. The only `sourcePhase` literals the pipeline ever writes for review-derived findings are `"4C"` (automated_exploit_prep.py:182), `"4.x"` (:214) and `"4S"` (:278), which are carried into `ValidatedFinding.sourcePhase` (semi_automated_validation.py:719) and thence into `compute_confidence` at p7 (automated_severity_prep.py:472). None of them matches. `detectionKind` does not exist anywhere else in the repo. Result: `_DETECTION_BASE_MANUAL` (0.55) is unreachable in production and a human-confirmed p4 finding is scored with the `unknown` base (0.40), with the rationale string literally reading "unknown".

**Evidence.**

```
Verified: `_origin({'sourcePhase':'4C'})` → `'unknown'` (same for `'4.x'`, `'4S'`, `'3.x'`, `'5.x'`; only the never-emitted `'p4'`/`'manual-review'` return `'manual'`). `compute_confidence({'id':'F-001','sourcePhase':'4C','poc':{'file':'','command':''}}, reproduced=False, p5_ran=False)` → `value=0.40`, rationale `['detection=0.40 (unknown, 1 detector(s))', …]`; the same finding with `sourcePhase='manual'` scores 0.55.
```

**Suggested fix.** Match the vocabulary the pipeline actually emits — e.g. normalise `sourcePhase` and treat a leading `4` (or the explicit `4A`/`4C`/`4S`/`4.x` set) as manual and a leading `3` as static — and add a regression test that drives `_origin` with the literals from `automated_exploit_prep.py` rather than hand-written strings.


## 16. [P4 doctor] `audit-core doctor` reports a blocking broken p4->p6 join on a healthy run

**File:** `src/audit_core/doctor.py:70`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (completeness-critic lane; not re-run through the adversarial verifier)

**Claim.** The `exploitation→findings` join asserts that `p6_exploit_development/validated-findings.json`'s `findings[].sourceId` resolves into `p4_manual_review/findings.json`'s `findings[].id`. But the #1965 promotion path in `automated_exploit_prep.py:279` deliberately sets `sourceId=file or function` for candidates ingested from `p4_manual_review/suspicious-sites.json` (marked `sourcePhase="4S"`) — a *different id-space*. Doctor has no notion of that, so when the surviving proven findings all came from suspicious sites while findings.json is non-empty, it reports a 0%-hit-rate "broken join" as RED, which makes the command exit non-zero and gate CI. `tests/test_doctor.py` contains no `4S`/suspicious-site case.

**Evidence.**

```
Verified: p4 findings.json = `{"findings":[{"id":"F-001",…}]}`; p6 validated-findings.json = `{"findings":[{"id":"VF-001","sourceId":"contracts/Vault.sol","sourcePhase":"4S"}]}`. `run_doctor(out)` → `🔴 (1): [id-join] … exploitation→findings: 1 reference(s) via 'sourceId' resolve to none of the 1 p4_manual_review/findings.json id(s) (0% hit rate — broken join)`, redCount=1.
```

**Suggested fix.** Make the join skip records whose `sourcePhase` marks a different id-space (`4S`, `5.x`, `pack-bridge`), or resolve `sourceId` against `p4_manual_review/suspicious-sites.json` (file/function) as a second producer before declaring the join broken.


## 17. [P4 MCP] Terse mode returns an audit:// URI that does not resolve under the shipped .mcp.json config

**File:** `src/audit_core/mcp_server.py:160`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** In terse mode the tool return's `audit://<name>` pointer resolves against the startup `--output-dir` (relative to the server's cwd), not the per-call `repo`/`output_dir` the artifact was written under, so read_artifact returns 'artifact not found' for every audit of a repo outside the server cwd — the default configuration in .mcp.json.

**Evidence.**

```
Reproduced. With mod._resource_root = Path('/home/user/audit-core/audit-output') (what `--output-dir audit-output` in .mcp.json resolves to from the server cwd) and repo='/tmp/c1/target2': the tool wrote /tmp/c1/target2/audit-output/p4_manual_review/findings.json (+ .md), and read_artifact('findings.json') returned {"error": "artifact not found: /home/user/audit-core/audit-output/p4_manual_review/findings.json"}. Code path: main() sets _resource_root = Path(args[i+1]).resolve() (mcp_server.py:5734) while every tool writes under _resolve(repo, output_dir); read_artifact (4796) joins _get_resource_root() with the phase dir. .mcp.json sets AUDIT_CORE_MCP_TERSE=1, and _write_and_return's terse envelope carries resource=audit://<name> plus a rootless artifact fragment. tests/test_mcp_server.py:219-247 only exercise read_artifact with _resource_root manually equal to the write root.
```

**Suggested fix.** Track the last-written root in _write_and_return and have _get_resource_root() prefer it when _resource_root does not contain the path, and/or return an absolute `artifact` path alongside the URI. Add a test where the tool's repo differs from _resource_root and assert the returned resource reads back.

**Verifier note.** Could not refute — the two roots are computed independently and never reconciled. Severity lowered from high to medium: no data is lost or corrupted, the digest counts are correct, the .md/.json are on disk under the repo, and an agent can still read the file directly; what breaks is the advertised terse retrieval path for any target repo that is not the server's cwd.


## 18. [P4 MCP] MCP/CLI wrappers rewrite findings.json from the typed view, discarding the raw rows `_save` preserved

**File:** `src/audit_core/mcp_server.py:2728`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** The four Phase-4C MCP wrappers (`add_finding`, `add_suspicious_site`, `promote_to_exploit_candidate`, `add_untested_invariant`) and their CLI twins re-write the artifact the phase function just persisted, using the typed `to_dict()` view — dropping every unknown top-level key (including the template's `meta`) and every unknown per-finding key, and voiding `_save`'s atomic-replace guarantee by truncating the path in place.

**Evidence.**

```
Reproduced. Seeded audit-output/p4_manual_review/findings.json with a finding carrying `"lineage":[{"phase":"p1"}]` plus top-level `"extraTopLevel":{"a":1}` and `"meta":{"schema":"v1"}`, then `mcp.call_tool("add_finding", {"repo":..., "title":"Other","severity":"Low","description":"x"})`. Post-call file:
  top-level keys = ['findings','notes'] (extraTopLevel and meta gone)
  F-001 = {id, lane, status, severity, title, file, line, description, riskCluster, attackObjective, hypothesis, needsPoc, needsFuzz, needsFormal} — no `lineage` key.
Code path: mcp_server.py:2728 `return await _write_and_return(p4 / "findings.json", result.to_dict(), ctx)`; `_write_and_return` (mcp_server.py:142) body is `path.write_text(json.dumps(data, indent=2) + "\n")`. `ManualFindings.to_dict()` comes from `_rows_to_models`, which keeps only each model's own fields. cli.py `_emit` does the same `path.write_text(...)`. The shipped golden template src/audit_core/json/p4_manual_review/findings.json does carry a top-level `meta` block, which the wrapper drops.
```

**Suggested fix.** Have the four `add_*` helpers return (or expose) the merged raw payload they persisted, and pass that to `_write_and_return`/`_emit`; better, have the wrappers not re-write the JSON at all — render the `.md` sibling and the terse digest from the payload and let `_save`'s atomic write stand.

**Verifier note.** CONFIRMED for the mechanism and for the top-level-key loss. Two corrections that lower the severity from the claimed high: (a) no production code currently writes a per-finding `lineage` trail — `src/audit_core/lineage.py` has zero callers in the package (`grep -rn 'record_transition|from audit_core.lineage' src/` returns nothing), so the concrete provenance loss today is the shipped `meta` block and any hand-added/external enrichment, not a live pipeline trail; (b) `validate.py` compares against the template with `if key in data`, so a dropped `meta` is not itself a validation error. The atomicity point is correct and independent: `_save`'s temp-file+os.replace guarantee is nullified because the wrapper truncates the same path in place immediately afterwards.


## 19. [P4 MCP] MCP test_workspace drops p4 suspicious-sites.json (S4_2 -> S5 fuzz-target edge)

**File:** `src/audit_core/mcp_server.py:2885`

**Severity:** medium · **Category:** api-parity · **Verification:** reproduced (adversarially verified)

**Claim.** The MCP test_workspace tool omits p4_manual_review/suspicious-sites.json from its upstream loads and therefore calls run_semi_automated_testing without suspicious_sites, so unconfirmed Phase-4 sites are never added as 5B.2 fuzz targets — while the CLI twin does add them from identical artifacts.

**Evidence.**

```
Reproduced. Target repo with src/Vault.sol and audit-output/p4_manual_review/suspicious-sites.json = {"sites":[{"file":"src/Vault.sol","function":"withdraw","reason":"r"}]}. `await mcp_server.test_workspace(repo=..., skip_tools=True)` → test-workspace.json fuzzCampaigns = [{"tool":"foundry",...,"targets":[]}]. Same inputs through run_semi_automated_testing(..., suspicious_sites=ss) (what cli.py:3429-3453 passes) → targets: ["src/Vault.sol"]. mcp_server.py:2874-2886 loads fingerprint/test-prep/invariants/threat-model/findings/environment/scope/attack-surface and never suspicious-sites.json; semi_automated_testing.py:731 then iterates an empty set.
```

**Suggested fix.** Add `ss = _upstream(o, "p4_manual_review", "suspicious-sites.json")` and pass `suspicious_sites=ss or None`; better, declare test_workspace in phase_inputs.PHASE_INPUTS and route both entrypoints through load_phase_artifacts so the parity test enforces it.

**Verifier note.** Could not refute. No caller-side compensation exists: run_semi_automated_testing's `suspicious_sites` default is None and the MCP call site omits the kwarg entirely. test_workspace is absent from phase_inputs.PHASE_INPUTS, so tests/test_phase_inputs.py cannot bind the two entrypoints. Severity lowered from high to medium: the loss is fuzz-target coverage on one entrypoint, not corrupted data or a wrong conclusion, and tests/test_semi_automated_testing.py:867-896 confirm the underlying feature works when the argument is passed.


## 20. [P4 MCP] Wrapper overwrites finding-proposals-applied.json, wiping the `runs[]`/`proposals` audit trail

**File:** `src/audit_core/mcp_server.py:3760`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** The `apply_finding_proposals` MCP tool (and the CLI `_cmd_finding_proposals_apply`) re-write finding-proposals-applied.json with the bare `FindingProposalApplyResult`, discarding the `runs[]` accumulation and per-run `proposals` that `_append_apply_provenance` had just written; the legacy-migration branch then caps the surviving trail at the two most recent runs forever.

**Evidence.**

```
Reproduced. Three successive `mcp.call_tool("apply_finding_proposals", {...})` on a fresh repo leave finding-proposals-applied.json with keys ['addedCount','findingsAdded','notes','sitesAdded','skipped'] and `d.get("runs")` == None.
Code: `apply_finding_proposals` ends at finding_proposals.py:364 with `_append_apply_provenance(output_dir, result.to_dict(), proposals_rows)`, which writes `{**result, "proposals": ..., "runs": [*prior_runs, this_run]}`; the MCP wrapper then does `return await _write_and_return(p4 / "finding-proposals-applied.json", result, ctx)` with the bare `FindingProposalApplyResult` dict, which has neither key. cli.py `_cmd_finding_proposals_apply` does the same via `_emit`.
```

**Suggested fix.** Have `_append_apply_provenance` return the payload it wrote (or have `apply_finding_proposals` return it) and pass that to `_write_and_return`/`_emit`, or have the wrappers stop re-writing a path the phase function already owns.

**Verifier note.** CONFIRMED. The reviewer's reading of the follow-on effect is also correct: because the stripped record still carries the `_LEGACY_RUN_FIELDS` (`notes`/`findingsAdded`/`sitesAdded`/`addedCount`), the next run's migration branch at finding_proposals.py:254 treats it as a single legacy run, so the trail can never hold more than the two most recent runs and always loses the per-run `proposals`. `test_apply_accumulates_provenance_across_runs` asserts `len(trail["runs"]) == 2` but calls the phase function directly, so it never exercises the wrapper.


## 21. [P4 review-prep] 2-arg `.transfer(` with a parenthesised first argument matches neither the native nor ERC20 pattern

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:154`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** When the *first* argument of a 2-arg `.transfer(` contains a nested call (`token.transfer(address(this), bal)`, `token.transfer(owner(), amount)`), the ERC20 pattern's `[^)]+` stops at the inner `)` and the native pattern rejects the top-level comma, so no `TransferSite` is emitted at all for an everyday sweep/withdraw idiom.

**Evidence.**

```
Matched each candidate against the live `_TRANSFER_PATTERNS`:

    'token.transfer(address(vault), amount);' -> []
    'token.transfer(getR(), amount);'        -> []
    'token.transfer(address(this), bal);'    -> []
    'token.transfer(owner(), amount);'       -> []
    'token.transfer(msg.sender, getAmount());' -> ['ERC20-transfer']
    'token.transfer(to, amount);'            -> ['ERC20-transfer']
    'payable(a).transfer(amt);'              -> ['native-transfer']

The ERC20 arm (line 154) is `\.transfer\s*\(\s*[^)]+,\s*[^)]+\)` — `[^)]+` cannot cross the inner `)` of the first argument; the native arm (line 148) deliberately refuses a top-level comma. Read `tests/test_review_prep.py:281-307`: `test_native_transfer_nested_paren_arg_handling` asserts only `"native-transfer" not in by_func['a']` for `token.transfer(getR(), amount)` — it never asserts the site is bucketed as `ERC20-transfer`, so the drop is unpinned, not intended.
```

**Suggested fix.** Give the ERC20 arm the same one-level nesting the native arm has, e.g. `\.transfer\s*\(\s*(?:[^,()]|\([^()]*\))+,\s*[^)]+\)`, and add a regression asserting `token.transfer(address(vault), amount)` yields exactly `ERC20-transfer`.

**Verifier note.** Could not refute; reproduced on both the rg and Python paths (the same pattern table drives both). Confirmed the blast radius is limited to the plain 2-arg `.transfer(` split — `.safeTransfer(`, `.transferFrom(`, `.safeTransferFrom(` have no argument constraints and still match.


## 22. [P4 review-prep] ERC20 `transfer()` with a paren'd first argument gets no transfer-site label

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:154`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The two-arg ERC20 pattern's first-argument class `[^)]+` cannot span a nested `)`, so a `.transfer(a, b)` whose first argument contains a call or cast (`address(x)`, `owner()`, `getRecipient()`) matches neither the ERC20 pattern nor the single-arg native pattern and yields zero TransferSite entries on both the rg and Python paths.

**Evidence.**

```
Ran `_scan_transfer_py` on a repo containing `IERC20(token).transfer(address(treasury), amount);`, `token.transfer(owner(), fee);`, `token.transfer(getRecipient(), amount);` and `IERC20(token).transfer(treasury, amount);`. Output was exactly one site: `ok ERC20-transfer IERC20(token).transfer(treasury, amount);`. The other three produced no site of any type. Reason: line 154's first-arg class `[^)]+` cannot cross the nested `)`, and the native pattern at line 148 (`(?:[^,()]|\([^()]*\))+\)`) is blocked by the top-level comma. The rg path shares the same pattern list, so both paths agree in missing it. `test_native_transfer_nested_paren_arg_handling` only asserts case (a) is NOT native-transfer; it never asserts it IS ERC20-transfer, so nothing pins this as intended.
```

**Suggested fix.** Use the same balanced-arg construct as the native pattern, comma-terminated: `\.transfer\s*\(\s*(?:[^,()]|\([^()]*\))+,`, and add a regression test asserting `IERC20(t).transfer(address(v), amt)` yields `ERC20-transfer`.

**Verifier note.** CONFIRMED. Could not refute: no guard, no caller-side fallback, and no test pins the omission as deliberate. Severity lowered from high to medium — this is a missing row in a review-prep aid (transferSites / untracedTransferSites), not a wrong security conclusion, and the enclosing function is still reachable through other detectors.


## 23. [P4 review-prep] Soroban transfer patterns need `token::Client` on the same line; bound-client calls yield zero sites

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:169`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** On Soroban targets, every SEP-41 pattern requires `token::Client` on the same source line, so the idiomatic form (bind the client to a local, then call `client.transfer/burn/mint(...)` on later lines) produces zero `transferSites`, leaving 4A.1's value-flow map and 4B's `untracedTransferSites` empty for a contract that moves value.

**Evidence.**

```
Ran the realistic bound-client shape through `_scan_transfer_rs`:

    pub fn withdraw(env: Env, from: Address, to: Address, amount: i128) {
        let client = token::Client::new(&env, &get_token(&env));
        client.transfer(&from, &to, &amount);
        client.burn(&from, &amount);
        client.mint(&to, &amount);
    }
    -> []   (zero TransferSites)

All six SEP-41 entries in `_RS_TRANSFER_PATTERNS` (lines 169-174) are prefixed `token::Client.*`, and `_scan_transfer_rs` matches line-by-line (line 253/258), so the prefix must be on the same physical line. The only unanchored fallback (line 176) is `\.transfer\(&env\b|\.transfer\(env\b`, which does not match `client.transfer(&from, ...)`. `grep -n 'token::Client' tests/test_review_prep.py` shows every fixture (lines 1176, 1188, 1473) uses the chained single-line form `token::Client::new(&env, &addr).transfer(...)`.
```

**Suggested fix.** Add unanchored call-site patterns mirroring the EVM list (`\.transfer\s*\(\s*&`, `\.transfer_from\s*\(`, `\.burn\s*\(`, `\.burn_from\s*\(`, `\.mint\s*\(`, `\.approve\s*\(`) and drop the non-existent `\.transfer\(&env\b` fallback; optionally pre-scan for `token::Client::new`/`TokenClient::new` bindings to record bound local names for precision.

**Verifier note.** Could not refute. The EVM list at lines 155-164 was explicitly widened to bare `.mint(`/`.burn(` call-sites for this exact reason (#1101 comment); the Rust list never got the same treatment. Impact is bounded to Soroban targets (`_resolve_is_soroban`), which is why I downgraded high→medium — the `balance +=` and `env.invoke_contract` patterns still fire on some contracts, so it is not always a total blackout.


## 24. [P4 review-prep] SEP-41 patterns need `token::Client` on the call's own line, missing the idiomatic two-statement form

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:169`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The SEP-41 transfer/burn/mint/approve patterns require `token::Client` and the call on the same line, so the idiomatic `let client = token::Client::new(...); client.transfer(&from, &to, &amount);` produces no transfer site; the `&env`-prefixed fallback does not cover the real SEP-41 argument order.

**Evidence.**

```
`_scan_transfer_rs` on:
```rust
pub fn deposit(env: Env, from: Address, amount: i128) {
    from.require_auth();
    let client = token::Client::new(&env, &Self::token_id(&env));
    client.transfer(&from, &env.current_contract_address(), &amount);
    env.storage().persistent().set(&from, &amount);
}
```
returned `[]` — no site at all. The `token::Client.*\.transfer\s*\(` family is matched per line, and the line-176 fallback `\.transfer\(&env\b|\.transfer\(env\b` requires the first argument to literally start with `env`, which the SEP-41 signature `transfer(&from, &to, &amount)` never does. The existing tests (`test_detects_sep41_transfer`) only use the single-line `token::Client::new(&env, &a).transfer(...)` form.
```

**Suggested fix.** Track `let <name> = token::Client::new(...)` bindings per file and match `<name>.transfer(`/`.transfer_from(`/etc. on subsequent lines; or, as a cheaper heuristic, match a bare `\.transfer\s*\(\s*&` in any file importing `soroban_sdk::token`.

**Verifier note.** CONFIRMED. This is the primary (only) Soroban transfer path, not a fallback, and the two-statement binding is the idiomatic Rust form, so SEP-41 transfer detection largely does not work on realistic Soroban token code. Severity kept at medium.


## 25. [P4 review-prep] _scan_transfer_rg / _gas_rg (production paths) untested and diverge from the tested fallback on block comments

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:283`

**Severity:** medium · **Category:** test-gap · **Verification:** reproduced (adversarially verified)

**Claim.** The rg fast paths (`_scan_transfer_rg`, `_gas_rg`), which are the default whenever ripgrep is installed, strip only line comments from the matched line, so a call inside a `/* ... */` block comment is emitted as a live transfer/gas site — diverging from the `_strip_sol_comments`-based Python fallback whose comment-suppression is the only behaviour any test pins (#1918).

**Evidence.**

```
rg 14.1.0 is on PATH here, so scan_transfer_sites/scan_gas_patterns take the rg branch (lines 226-229 / the gas equivalent). Reproduced against the real code with real ripgrep:

/tmp/c1/src/T.sol:
  contract T { function f() external { /* token.transferFrom(a, b, c); */ token.safeTransfer(to, amount); } }  (block comment on line 3, live call on line 4)

  RG : [('ERC20-transferFrom', 3), ('ERC20-safeTransfer', 4)]
  PY : [('ERC20-safeTransfer', 4)]

/tmp/c1b/src/G.sol with `/* selfdestruct(payable(msg.sender)); */` on line 3:
  RG : [('selfdestruct', 3)]
  PY : []

Cause is exactly as claimed: `_gas_py`/`_scan_transfer_py` call `_strip_sol_comments(text)` over the whole file (comment says "Blank comments so a commented selfdestruct(/delegatecall( is not reported as a real site ... (#1918)"), while `_scan_transfer_rg` (line 305) and `_gas_rg` (line 1325) only call `_strip_line_comment(snippet)` on the single matched line, which handles `//` but not `/* */`.

Test coverage: `grep -n '_scan_transfer_rg|_gas_rg' tests/test_review_prep.py` finds only `test_gas_rg_error_does_not_drop_silently` (L881), which mocks rc=2 so it returns at `_rg_failed` before the parse loop. Every other transfer/gas test calls `_scan_transfer_py`/`_gas_py` directly or passes `skip_tools=True`. `test_scan_transfer_py_ignores_commented_sites` (L309) and `test_gas_py_ignores_commented_patterns` (L819) pin the correct behaviour only on the branch that does not run in production.
```

**Suggested fix.** Blank block comments before accepting an rg hit (re-read the file once per path and run `_strip_sol_comments`, or index the file's comment spans and drop hits inside them), and add rg-path parity tests that mock `run` to emulate ripgrep output over the existing #1918 comment fixtures, asserting `_scan_transfer_rg`/`_gas_rg` return the same site set as `_scan_transfer_py`/`_gas_py`.

**Verifier note.** CONFIRMED. Not refutable: I ran the public entry points (`scan_transfer_sites`, `scan_gas_patterns`) with real ripgrep and got the false positive. Severity corrected down from high: the artifact is an advisory reviewer work-queue, so the impact is a phantom transfer/gas site (noise + a wasted review item), not a wrong security conclusion, corrupted data, or a crash.


## 26. [P4 review-prep] ripgrep paths strip only `//`, so code inside `/* */` blocks is reported as a real site

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:309`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** On the default ripgrep paths, the per-hit re-check uses `_strip_line_comment`, which removes only `//` comments, so a transfer call or gas/DoS pattern living inside a `/* */` block comment is reported as a real site — diverging from the comment-stripped Python fallback the docstring claims parity with.

**Evidence.**

```
Same file, both paths, with `token.transferFrom(a, b, c);` and `selfdestruct(payable(owner));` inside a `/* ... */` block:
```
py transfer -> []          rg transfer -> [(5, 'ERC20-transferFrom')]
py gas      -> []          rg gas      -> [(6, 'selfdestruct')]
```
`which('rg')` is True in this environment and `skip_tools` defaults to False in `run_automated_review_prep`, so `_scan_transfer_rg`/`_gas_rg` are the default paths. Both re-check via `_strip_line_comment`, whose docstring claims it 'mirror[s] the whole-file comment-stripping the pure-Python paths perform' — it only removes a trailing `//`.
```

**Suggested fix.** Read each hit's file once, run `_strip_sol_comments` over it (offsets are preserved), cache per file, and re-check the stripped line at the reported line number instead of `_strip_line_comment(snippet)`.

**Verifier note.** CONFIRMED. `test_gas_py_ignores_commented_patterns` and `test_scan_transfer_py_ignores_commented_sites` pin the Python path's behaviour only; nothing pins or excuses the rg path. Severity kept at medium — it is the default path and produces fabricated transfer sites and gas findings from dead code.


## 27. [P4 review-prep] _MODIFIER_RE's `[^{]*` spans a `;`-terminated declaration and credits it the next function's modifier

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:410`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `_MODIFIER_RE`'s signature-tail class `[^{]*` does not stop at `;`, so for a `;`-terminated function declaration (abstract/interface member) followed by an implemented function carrying a known modifier, the modifier is attributed to the declaration-only function and — because `finditer` resumes past the match — the genuinely guarded function never appears in `authSurface`'s modifier entries.

**Evidence.**

```
Ran the claimed input through the real `_auth_py`:

    src = '''abstract contract C {
        function pendingReward(address u) external view returns (uint256);
        function setFee(uint256 f) external onlyOwner { fee = f; }
    }'''
    -> [AuthEntry(file='src/C.sol', function='pendingReward', modifiers=['onlyOwner'], stateVarsWritten=[])]

`setFee` is absent from the returned list entirely. `_MODIFIER_RE`'s `\([^)]*\)[^{]*` has no `;` in its excluded set, unlike `_FUNC_SIG_RE` at line 424 which uses `(?P<tail>[^{;]*)(?P<delim>[{;])` and explicitly discards `;` matches at line 739. `tests/test_review_prep.py` (102 tests, all passing) contains no fixture mixing a `;`-terminated declaration with a following guarded function.
```

**Suggested fix.** Change the tail class to `[^{;]*` and require the match to be terminated by `{`, mirroring `_FUNC_SIG_RE`'s `(?P<delim>[{;])` + the `delim != "{"` skip at line 739; better still, derive the modifier entries from `_FUNC_SIG_RE` + `_parse_signature_tail`, which already handle the `;` case correctly.

**Verifier note.** Could not refute the mechanism — reproduced exactly. However the claimed downstream consequence is overstated: I read `semi_automated_review.py:882-887`, which builds `unguardedStateWriters` only from entries with an *empty* `modifiers` list. Unguarded writers are produced independently by `_scan_unguarded_writers`, which uses the `;`-aware `_FUNC_SIG_RE` and is unaffected. So the guard map is wrong in one direction (a fabricated `onlyOwner` on a view declaration, plus the guarded function silently dropped from the modifier list), not "in both directions" — no false missing-access-control finding is injected.


## 28. [P4 review-prep] `_MODIFIER_RE`'s `[^{]*` gap leaks across body-less declarations, fabricating a guard

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:410`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `_MODIFIER_RE`'s `[^{]*` gap is not terminated by `;`, so a body-less declaration (abstract/virtual) absorbs the following function's modifier — reporting the unguarded declaration as `onlyOwner`-guarded and, because `finditer` matches are non-overlapping, erasing the genuinely guarded function from the auth surface.

**Evidence.**

```
`_auth_py` on:
```
abstract contract Base {
    function _authorizeUpgrade(address n) internal virtual;

    function setImplementation(address n) external onlyOwner {
        impl = n;
    }
}
```
returned `[AuthEntry(file='src/B.sol', function='_authorizeUpgrade', modifiers=['onlyOwner'], stateVarsWritten=[])]`. `[^{]` matches `;` and `\n`, so the gap runs from the body-less declaration into the next signature; `finditer` is non-overlapping so `setImplementation`'s own match is consumed, and it also can't reappear via `_scan_unguarded_writers` because its `modifiers` list is non-empty. render.py:1750 renders `modifiers` verbatim into the Auth Surface table.
```

**Suggested fix.** Change the gap to `[^{;]*`, matching `_FUNC_SIG_RE`, so a body-less declaration terminates the match; add a regression test with an abstract `_authorizeUpgrade` declaration followed by an `onlyOwner` function.

**Verifier note.** CONFIRMED. `_FUNC_SIG_RE` (line 424) already excludes `;` from its tail (`[^{;]*`), which shows the exclusion is the intended idiom and its absence here is an oversight, not a pinned behaviour. Severity kept at medium: it both fabricates a guard label and hides the genuinely guarded function, but only on the non-slither fallback path.


## 29. [P4 review-prep] `^\s*`-anchored state-write regex misses `if (c) x = 1;` and one-line `unchecked {}` writes

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:442`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_state_vars_written` matches `_SOL_STATE_WRITE_RE` only at the start of a line, so writes preceded on the same line by a braceless `if (...)`, a one-line `unchecked { ... }`, `} else {`, or a loop header are invisible; a function whose only writes take those forms is dropped from the auth surface entirely, not merely missing one variable.

**Evidence.**

```
`_auth_py` on a contract whose only two external functions are `function setOperator(address o) external { if (o != address(0)) operator = o; }` and `function accrue(uint256 v) external { unchecked { total += v; } }` returned `[]` — both functions absent. Direct `_state_vars_written` probes: `'        if (a) fee = 1;' -> []`, `'        unchecked { rate = r; }' -> []`, `'        unchecked { balances[msg.sender] -= amt; }' -> []`, `'        } else { fee = 1; }' -> []`. `_state_vars_written` uses `.match()` on a pattern that also begins `^\s*`, so a write must be the first token on its line; `_scan_unguarded_writers` only emits an AuthEntry when `written` is non-empty, so the whole function disappears.
```

**Suggested fix.** Split each line on `;`/`{`/`}` and run the anchored pattern on each fragment (or replace the `^\s*` prefix with `(?:^|[;{}])\s*` under `finditer`). Add regression tests for `if (...) x = 1;` and single-line `unchecked { x += v; }`.

**Verifier note.** CONFIRMED. No guard prevents it and no test pins it. Severity lowered from high to medium: `_auth_py` is the fallback used only when slither is unavailable (`extract_auth_surface` prefers `_auth_slither`), and the result is a missing coverage-aid row rather than an asserted 'no unguarded writers' conclusion in a report.


## 30. [P4 review-prep] `_auth_rs` needs the whole Rust `pub fn` param list on one line; rustfmt-wrapped fns are dropped

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:577`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_auth_rs`'s `fn_body_re` requires the closing paren of the parameter list on the same line as `pub fn`, so any rustfmt-wrapped Soroban entry point is skipped entirely — emitted neither as guarded nor as an unguarded storage writer.

**Evidence.**

```
`_auth_rs` on a file with `pub fn set_admin(env: Env, new_admin: Address)` and an identical `pub fn set_admin_wrapped(\n    env: Env,\n    new_admin: Address,\n)` returned `[('set_admin', [], ['DataKey'])]` — the wrapped one is absent (neither guarded nor unguarded-writer). `fn_body_re = r"pub(?:\s+\w+)?\s+fn\s+(\w+)\s*\(([^)]*)\)"` is `.search()`-ed one line at a time, so both parens must be on that line. Also confirmed `re.compile(r"pub(?:\s+\w+)?\s+fn\s+(\w+)\s*\(").search("pub(crate) fn foo(a: u8) {")` -> `None`.
```

**Suggested fix.** Match only the header (`pub(?:\([^)]*\))?\s+fn\s+(\w+)\s*\(`, as `_scan_transfer_rs`'s `fn_re` shape does) to locate the function and use `_rs_fn_end` for the body window, instead of requiring the closing paren on the same line.

**Verifier note.** CONFIRMED. Unlike the `_auth_py` claims this is NOT a fallback path — for a Soroban target `extract_auth_surface` calls `_auth_rs` unconditionally, so a wrapped entry point is invisible to 4A.2 with no second chance. Severity kept at medium; the `pub(crate)`/`pub(super)` half of the claim is cosmetic (non-exported functions are not entry points) and shouldn't drive the fix.


## 31. [P4 review-prep] _function_body is not string-literal-aware, so a brace inside a string mis-attributes state writes

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:674`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_function_body` brace-matches over text whose string literals are still intact, so an unbalanced `{` or `}` inside a Solidity string literal moves the computed end of the function body — truncating it (losing that function's real unguarded state write) or extending it into the next function (crediting a neighbour's write to it, producing a fabricated `unguardedStateWriters` entry in 4B.4).

**Evidence.**

```
False negative reproduced verbatim:

    function pay(address a) external {
        require(a != address(0), "bad } addr");
        owner = a;
    }
    _auth_py(...) -> []   (the unguarded `owner = a` write is lost)

False positive: the claim's one-line fixture does NOT reproduce (`_auth_py` returned only `setOwner`, because `_SOL_STATE_WRITE_RE.match` cannot fire on a line beginning with the token `function`). It does reproduce once the neighbour's body is on its own lines:

    function meta(uint256 id) external returns (string memory) {
        emit Log("{");
        return "x";
    }
    function setOwner(address o) external onlyOwner {
        owner = o;
    }
    -> [AuthEntry(function='setOwner', modifiers=['onlyOwner']),
        AuthEntry(function='meta', modifiers=[], stateVarsWritten=['owner'])]

`_function_body` (lines 677-685) counts every raw `{`/`}` byte; `_strip_sol_comments` is string-literal-aware (lines 101-112) and deliberately leaves literal contents intact, so the braces survive into the brace matcher.
```

**Suggested fix.** Brace-match over a literal-blanked copy of the text (blanking is length-preserving so the returned offsets stay valid), reusing the `"`/`'` + `\\`-escape scanner `_strip_sol_comments` already implements, or fold the same state tracking into `_function_body`'s loop.

**Verifier note.** Mechanism confirmed; the false-positive repro in the claim as written is wrong (its one-line neighbour body cannot match `_SOL_STATE_WRITE_RE`), but an equivalent multi-line shape does reproduce, so the claim survives. Trigger frequency is lower than implied: the common JSON-metadata idiom (`'{"name":"'` ... `'"}'`) balances within one function, and `tokenURI`-style builders are usually `view` and therefore skipped by the `is_view_pure` gate at line 742.


## 32. [P4 review-prep] `_state_vars_written` counts locals and named returns as state writes

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:709`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `_state_vars_written` has no notion of which identifiers are state variables, so assignments to locals and named return values are counted as state writes; the enclosing external non-view function is then emitted with empty `modifiers` and turned unconditionally into an `unguardedStateWriters` entry with fabricated `stateVarsWritten` evidence.

**Evidence.**

```
`_auth_py` on `function quote(uint256 a, uint256 b) external returns (uint256) { uint256 r; r = a * b; uint256[] memory tmp = new uint256[](2); tmp[0] = a; return r; }` returned `[AuthEntry(file='src/D.sol', function='quote', modifiers=[], stateVarsWritten=['r', 'tmp'])]`. Neither is a state variable. semi_automated_review.py:883-887 converts every empty-`modifiers` authSurface entry into an `unguardedStateWriters` row with no further check.
```

**Suggested fix.** Collect the contract's top-level state-variable declarations (contract body minus function bodies) and intersect `_state_vars_written`'s output against that set, dropping identifiers declared locally in the same body.

**Verifier note.** CONFIRMED. The `_SOL_STATE_WRITE_RE` docstring only claims that local *declarations* (`uint x = …`) don't match — a later assignment to an already-declared local, or to a named return, does. No caller filters against a declared-state-variable set. Severity kept at medium: any external non-view function that assigns to a local produces a fabricated unguarded-writer row, which is common enough to flood 4B.4.


## 33. [P4 review-prep] 4A.4 reports two passing upgrade checks when slither is absent

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:951`

**Severity:** medium · **Category:** graceful-degradation · **Verification:** reproduced (adversarially verified)

**Claim.** When slither is not on PATH, `check_upgradeability` silently omits the slither/forge upgrade validators entirely; the surviving `two-step-role-scan` and `graph-analysis-upgrade` checks default to `passed=True` with 'no unsafe ... found' text on empty input, and neither `UpgradeCheck` nor `ReviewPrep.notes` can express 'not run', so review-prep.md renders two green rows for an unvalidated upgradeable target.

**Evidence.**

```
Reproduced with PATH=/nonexistent:
  [4A] completed 2 upgrade checks
  UpgradeCheck(tool='two-step-role-scan', passed=True, findings=['No explicit role transfer mechanism identified in graph analysis traits.'])
  UpgradeCheck(tool='graph-analysis-upgrade', passed=True, findings=['No unsafe graph analysis upgrade boundaries or delegatecall sinks found.'])
Rendered via `_render_review_prep`:
  ## Upgrade Checks (2)
  | two-step-role-scan | Yes | No explicit role transfer mechanism identified... |
  | graph-analysis-upgrade | Yes | No unsafe graph analysis upgrade boundaries or delegatecall sinks found. |
`UpgradeCheck` (models.py:4221) has only `tool/passed/findings` — no skippedReason. `grep -n notes automated_review_prep.py` returns nothing, so `ReviewPrep.notes` is never written. `audit_core.runner.tool_skip_reason` / `tool_envelope` exist (runner.py:81/98) and are unused here. tests/test_review_prep.py:553 `test_check_upgradeability_no_slither` asserts only `len(checks)==2` and the two tool names.
```

**Suggested fix.** Add `skippedReason: str = ""` to `UpgradeCheck` and append `UpgradeCheck(tool='slither-upgrade-patterns', passed=False, skippedReason=tool_skip_reason('slither'))` on the `else` branch; have `_render_review_prep` show 'skipped' rather than a pass/fail cell. Update tests/test_review_prep.py:553 to assert the skip record.

**Verifier note.** Confirmed exactly as described, including the rendered markdown. Downgraded from high: the artifact never claims slither ran, and the two checks that did run report on their own inputs — but with an empty graph-analysis input they both emit reassuring 'no unsafe ... found' prose, which is a genuine graceful-degradation violation against CLAUDE.md's 'every tool no-ops with a skippedReason ... surface it'.


## 34. [P4 review-prep] `forge-storage-layout` check never inspects a layout; it passes whenever `forge build` succeeds

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:1597`

**Severity:** medium · **Category:** docs-drift · **Verification:** reproduced (adversarially verified)

**Claim.** `_forge_storage_layout_check` performs no storage-layout inspection — it runs `forge build` and reports `UpgradeCheck(tool="forge-storage-layout", passed=True)` on any successful build, so a genuine storage-collision between proxy implementations is recorded as a passed layout check; separately, the call site nests `if which("forge")` inside `elif which("slither")`, so on a Foundry repo without slither the check never runs at all.

**Evidence.**

```
Read lines 1597-1621 in full. The docstring is "Run `forge inspect <Contract> storage-layout` to check storage collisions", but the only subprocess is `run(["forge", "build"], cwd=repo, timeout=120)`; there is no `forge inspect`, no layout parsing, no comparison. On success it appends "forge build succeeded, layouts extractable." and returns `UpgradeCheck(tool="forge-storage-layout", passed=True, ...)`. `contracts_dir` (lines 1603-1605) is assigned and never referenced again anywhere in the function. Gating confirmed at lines 951-959: `if is_soroban: ... elif which("slither"): ... if which("forge"): checks.append(_forge_storage_layout_check(repo))` — the forge branch is nested inside the slither `elif`. `grep` over `tests/` finds no test referencing `forge-storage-layout`, so nothing pins the behaviour.
```

**Suggested fix.** Either implement it (enumerate contracts, `forge inspect <C> storage-layout --json`, diff slot/offset/type across the proxy pair, `passed=False` on mismatch) or rename the tool to `forge-build` and stop asserting a layout conclusion. Independently, hoist the `which("forge")` branch out of the `elif which("slither")` arm.

**Verifier note.** Could not refute — settled by reading, no execution needed. Partial mitigation: the emitted `findings` string is honest ("layouts extractable"), so a human reader is not told a diff was performed; the misleading part is the `tool` name plus `passed=True`, which is what a machine consumer keys on.


## 35. [P4 review-prep] _forge_storage_layout_check never inspects a storage layout and is reported as passed for any repo that builds

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:1597`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_forge_storage_layout_check` emits an `UpgradeCheck(tool="forge-storage-layout", passed=<forge build succeeded>)` without ever running `forge inspect ... storage-layout` or comparing layouts, so any upgradeable target that merely compiles gets a green storage-layout check — and no test anywhere reaches the function.

**Evidence.**

```
Body (lines 1597-1621) reads in full: it computes `contracts_dir` and never uses it, then `result = run(["forge", "build"], cwd=repo, timeout=120)` and sets `passed = result.returncode == 0`, appending the literal string "forge build succeeded, layouts extractable." — despite the docstring "Run `forge inspect <Contract> storage-layout` to check storage collisions." and `tool="forge-storage-layout"`. No `forge inspect`, no layout parsing, no diff.

Driven directly with `run` patched to return rc=0:
  UpgradeCheck(tool='forge-storage-layout', passed=True, findings=['forge build succeeded, layouts extractable.'])

Reachability: `check_upgradeability` line 953-959 — `elif which("slither"): ... if which("forge"): checks.append(_forge_storage_layout_check(repo))`.

Test coverage: `grep -rn 'forge_storage_layout|forge-storage-layout' tests/` → no matches at all (only the two source-file hits and a .pyc). Every upgradeability test patches `which` to None or slither-only.
```

**Suggested fix.** Either implement a real check (`forge inspect <Contract> storage-layout` per contract, diffed against the previous implementation) or rename the tool/findings to `forge-build` so it cannot be read as a storage-collision result; pin the choice with a test that patches `which` to report slither+forge and mocks `run` for rc 0 and rc 1. Also delete the unused `contracts_dir` computation.

**Verifier note.** CONFIRMED on both halves (zero tests; the implementation does not do what its tool name says). Severity corrected down from high: the finding string it emits ("layouts extractable") is literally true and does not itself assert "no collisions"; the misreading risk comes from `tool="forge-storage-layout", passed=True`. That is a misleading-signal + untested-code defect, not a demonstrated wrong security conclusion reaching a report.


## 36. [P4 business-logic lane] _strip_comments pairs Rust lifetimes as char literals and deletes code between them

**File:** `src/audit_core/phases/p4_manual_review/business_logic_review.py:212`

**Severity:** medium · **Category:** parsing-soundness · **Verification:** reproduced (adversarially verified)

**Claim.** On Rust/Soroban sources, `_strip_comments`'s single-quote rule treats unpaired lifetime apostrophes (`<'a>`, `&'a T`, `<'info>`) as char-literal delimiters and blanks everything between two of them — deleting guards, emits and braces from the haystack (across file boundaries, since it runs on the joined text) and producing fabricated `unenforced`/high flow-conformance items (or masking real gaps).

**Evidence.**

```
`_strip_comments` on two Soroban-style fns with `<'a>` lifetimes returned `"pub fn withdraw< '' a>(env: &Env, from: &Address, amount: i128) {\n    env.storage().set(&BAL, &amount);\n}\n"` — `withdraw`'s entire body (`require_auth()`, `events().publish(...)`) and `deposit`'s signature were consumed. End-to-end on /tmp/c2 with `flowSpecs=[{'flow':'withdraw','preconditions':['require_auth of the recipient'],'events':['publish WITHDRAW']}]` the lane emitted `status: "unenforced", severity: "high"`, prompt "the code does not enforce the reconstructed flowSpec's preconditions, events" against code that does both.
```

**Suggested fix.** Strip per-file rather than on the joined text, and restrict the char-literal rule to a complete one-character literal (`'(?:\\.|[^'\\])'`) so a bare `'` followed by an identifier (a lifetime) is left alone. Add a test with `<'a>` on two separate functions.

**Verifier note.** Could not refute. Solidity is unaffected (double-quoted strings are stripped first, and Solidity single-quoted strings are genuine literals), but the module advertises Rust: `_gather_source` globs `*.rs`, `_function_body` matches `fn`, `_GUARD_RE` names `require_auth`/`require!`/`ensure!`. `_strip_comments` runs on the *joined* text of all files, so pairing can span file boundaries. No test covers a `'a` lifetime.


## 37. [P4 business-logic lane] _function_body matches an interface declaration and returns an unrelated body

**File:** `src/audit_core/phases/p4_manual_review/business_logic_review.py:304`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_function_body` accepts the first `function <name>`/`fn <name>` match even when it is a body-less interface/abstract declaration, then brace-matches from the next `{` — returning an unrelated enclosing body, so the per-function locality guarantee (#1920) is defeated whenever an interface declares the flow's function, and a completely unguarded/eventless implementation is reported `enforced`/`informational`.

**Evidence.**

```
Unit: `_function_body(_strip_comments(src),'deposit')` on `interface IVault { function deposit(uint256) external; }` + `contract Vault {...}` returned the *whole contract body* (`'\n    function totallyUnrelated() external {\n        require(msg.sender == owner,  "" );\n        emit Deposited(...);\n    }\n    function deposit(...) { totalShares += amount; }\n'`). End-to-end on /tmp/c1 (src/IVault.sol declaring `deposit`, src/Vault.sol whose real `deposit` has no guard and emits nothing, and a `setOwner` that has both), `run_business_logic_review({}, threat_model={'flowSpecs':[{'flow':'deposit','preconditions':['caller is owner'],'events':['Deposited']}]}, repo=Path('/tmp/c1'))` returned `status: "enforced", severity: "informational"`, notes `1 flow(s) checked (0 unenforced)`.
```

**Suggested fix.** Iterate `re.finditer` and accept only a match with a body: for each hit compute `brace = source.find('{', m.end())` and `semi = source.find(';', m.end())`, skipping the match when `semi != -1 and semi < brace`; return `None` if no match has a body. Add a regression test with an `IVault.sol` interface plus an unguarded `Vault.deposit`.

**Verifier note.** Could not refute. `re.search` takes the first `function <name>` hit; an interface/abstract declaration ends in `;`, so `source.find('{', m.end())` walks past it to the next unrelated brace. `_gather_source` concatenates a `sorted(rglob)`, so `src/IVault.sol` reliably precedes `src/Vault.sol` — the normal Solidity layout. `test_business_logic_guard_locality` (tests/test_p4_review_lanes.py:442) pins locality only for a repo with no interface, so nothing pins this. No caller-side guard exists.


## 38. [P4 finding-proposals] finding-proposals-applied.json audit trail (runs, proposals) overwritten by the shell after every apply

**File:** `src/audit_core/phases/p4_manual_review/finding_proposals.py:257`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_append_apply_provenance` writes an accumulating `{**result, proposals, runs}` payload to finding-proposals-applied.json, but both callers (cli.py:4335, mcp_server.py:3760) immediately rewrite the same path with `apply_finding_proposals`'s bare return value, whose model declares neither `runs` nor `proposals` — so the accumulated apply history and the record of what the agent actually proposed are destroyed after every run and never survive on disk.

**Evidence.**

```
Reproduced with three consecutive real CLI applies in /tmp/c2/repo:
  run 1 -> top keys: ['findingsAdded','sitesAdded','skipped','addedCount','notes'] runs len: 0
  run 2 -> top keys: ['findingsAdded','sitesAdded','skipped','addedCount','notes'] runs len: 0
  run 3 -> top keys: ['findingsAdded','sitesAdded','skipped','addedCount','notes'] runs len: 0

`runs` and `proposals` are absent from the on-disk file after every single run. Mechanism confirmed in code: finding_proposals.py:256-257 `payload = {**result, "proposals": proposals, "runs": [*prior_runs, this_run]}` then `applied_path.write_text(...)`; `apply_finding_proposals` returns `result.to_dict()` (finding_proposals.py, end of function) built from `FindingProposalApplyResult`, which declares only findingsAdded/sitesAdded/skipped/addedCount/notes (models.py:4430-4441). cli.py:4335 `_emit(p4_dir / "finding-proposals-applied.json", result, markdown=...)` and mcp_server.py:3760 `_write_and_return(p4 / "finding-proposals-applied.json", result, ctx)` then overwrite the path with that bare result.
```

**Suggested fix.** Return the persisted payload (including `runs`/`proposals`) from `apply_finding_proposals`, add `runs: list = field(default_factory=list)` and `proposals: list = field(default_factory=list)` to `FindingProposalApplyResult`, and drop the redundant shell write (or restrict it to the `.md` sibling). Add a test that runs the CLI/MCP entrypoint three times and asserts `len(runs) == 3` on disk.

**Verifier note.** CONFIRMED — I could not refute it; the on-disk artifact never retains `runs` or `proposals`. The reviewer's stated cap of "2 entries" is slightly off in a way that makes it worse, not better: because the shell strips `runs` entirely, `_append_apply_provenance` on the next run finds no `runs` key and falls through to the `_LEGACY_RUN_FIELDS` migration, so the file transiently holds exactly 2 runs before being stripped back to 0 — the accumulating history the #1924 docstring promises never materialises at all. Severity downgraded from high to medium: this is provenance/audit-trail loss, not corruption of findings.json itself (the merged findings.json is written by a separate `_save` call and is unaffected). The secondary `load_artifact(..., strict=True)` drift the reviewer flagged is essentially moot in practice, since the shell strips the offending keys before anything can read them back.


## 39. [P4 finding-proposals] `apply_finding_proposals` validates nothing per-proposal: blank proposals become findings and re-accumulate

**File:** `src/audit_core/phases/p4_manual_review/finding_proposals.py:293`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `apply_finding_proposals` applies no per-proposal content check inside its loop, so a "nothing found" sentinel arriving as a list element or under a `{"proposals": [...]}` wrapper is materialised as a blank `status="proposed"` finding; because `_match_proposal_index` never matches on empty discriminators, repeated applies of the same sentinel append unboundedly.

**Evidence.**

```
Reproduced exactly:
  apply_finding_proposals({"proposals":[{"lane":"4.1","notes":"lane clean, nothing found"}]}, output_dir=p) -> addedCount 1
  apply_finding_proposals([{"lane":"4.2","notes":"also clean"}], output_dir=p)      -> addedCount 1
  apply_finding_proposals([{"lane":"4.2","notes":"also clean"}], output_dir=p)      -> addedCount 1
findings.json ends with F-001/F-002/F-003, each `title="" file="" line=0 description="" status="proposed"`.
The sentinel guard at l.192-198 is inside `_normalise_proposals` and only fires for a *lone bare dict* (`isinstance(proposals, dict)` and no `"proposals"` key); a list — which is exactly the MCP tool's declared parameter type (`proposals: list`) — bypasses it entirely. `_match_proposal_index` (l.225) requires `(title and e_title == title) or (description and e_desc == description)`, so blank-vs-blank never matches and the third call appends a third row rather than deduping.
```

**Suggested fix.** Move the content test into the per-proposal loop: skip (and record in `skipped` with a reason) any finding proposal with neither `title` nor `description`, and any `kind="suspicious-site"` proposal with no `file`/`function`/`reason`. Add regression cases for the list-wrapped and `{"proposals": [...]}`-wrapped sentinel.

**Verifier note.** CONFIRMED. No downstream filter removes blank findings — p6 `author_proposals`, p7 severity and p8 `manual_report_writing` all read `findings.json` rows as-is. The existing guard `test_apply_ignores_nothing_found_sentinel_dict` genuinely is bypassed by wrapping the identical sentinel in a list, and the MCP tool's signature makes the list form the *default* shape an agent sends.


## 40. [P4 lifecycle lane] p1's 'Uninitialized → Initialized' pseudo-state always yields a bogus high no-exit hazard

**File:** `src/audit_core/phases/p4_manual_review/lifecycle_review.py:131`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** Every target with an `initialize()` gets a deterministic false-positive high: p1's one-way `Uninitialized → Initialized` pseudo-state has an entry and no exit by construction, and the lane classifies it `no-exit`/high, telling the reviewer to look for an exit transition that cannot exist and inflating the lane's high count.

**Evidence.**

```
Real pipeline on `contract V { function initialize(); function pause(); function unpause(); }`: `build_lifecycle` → `[{"state":"Paused",entry:["pause()"],exit:["unpause()"]},{"state":"Uninitialized → Initialized",entry:["initialize()"],exit:[]}]`; `run_lifecycle_review` → LC001 `Uninitialized → Initialized` / `hazard: 'no-exit'` / `severity: 'high'` with the prompt "confirm: a caller/asset that enters this state can always leave it … (no permanent stuck state)", notes "2 lifecycle state(s) to review (1 high)".
```

**Suggested fix.** Treat one-way initialization pseudo-states as terminal — special-case a state name containing `→` (or add an `initializ` stem guarded against the `uninitialized` prefix) so it classifies `terminal-state`/`informational`.

**Verifier note.** Could not refute. `_is_terminal('uninitialized → initialized')` finds no terminal stem, `_classify(entry, [])` therefore returns ('no-exit','high'), and `LIFECYCLE_INIT` fires on essentially every initializable/upgradeable target. No guard or test suppresses it. Combined with the enum-state drop, it is typically the *only* high the lane emits.


## 41. [P4 lifecycle lane] Lifecycle lane discards every enum-derived state

**File:** `src/audit_core/phases/p4_manual_review/lifecycle_review.py:166`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** Because `build_lifecycle` leaves entry/exit empty for enum-derived states, `run_lifecycle_review`'s no-entry/no-exit skip drops 100% of the target's real state machine; only p1's three synthetic states survive, and on an enum-only target the lane writes the factually wrong note "no lifecycle states in the attack surface; nothing to review here" while `lifecycle[]` is non-empty.

**Evidence.**

```
Real producer → real consumer: `_scan_file` on `contract Escrow { enum Status { Created, Funded, Settled } ... }` then `build_lifecycle` gives `[{"state":"Created","entryFunctions":[],"exitFunctions":[],"files":["src/Escrow.sol"]}, {"Funded"...}, {"Settled"...}]`; feeding that into `run_lifecycle_review` returns `{"items": [], "stateCount": 0, "notes": "no lifecycle states in the attack surface; nothing to review here"}`.
```

**Suggested fix.** Emit entry/exit-less states with a distinct hazard (e.g. `no-transitions`) and a prompt to locate the transitions manually, or populate entry/exit for enum states in `build_lifecycle`. Either way add a regression test that pipes `build_lifecycle` output through `run_lifecycle_review`.

**Verifier note.** Could not refute. `build_lifecycle` (fingerprinting_questions.py:1494-1505) constructs enum states as `LifecycleState(state=st_name, files=...)` with entry/exit deliberately empty (#1766), and it is the only producer of `attack-surface.json lifecycle[]` (grep). `run_lifecycle_review`'s `if not entry and not exit_: continue` then drops all of them. `test_lifecycle_state_count_counts_reviewed_only` pins that such an entry is skipped, but only in service of not inflating `stateCount` — it does not pin dropping protocol-derived states, and no test runs p1 output through the lane.


## 42. [P4 4C recorders] `_load` guards only the top-level type — a malformed `findings` value crashes or destroys prior findings

**File:** `src/audit_core/phases/p4_manual_review/manual_findings.py:200`

**Severity:** medium · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** `_load`'s corruption contract stops at the top-level object: a present-but-non-list `findings`/`sites`/`candidates`/`invariants` value bypasses `_refuse_to_overwrite` entirely — `null` raises a bare `TypeError` out of the MCP tool with no backup, and a dict or string is silently shredded into its keys/characters and written back, destroying the prior records.

**Evidence.**

```
All three cases reproduced against `add_finding(p, title="New", severity="Low", description="x")`:
  {"findings": null, "notes":"n"}  -> RAISED TypeError: 'NoneType' object is not iterable; findings.json.corrupt backup NOT created
  {"findings": {"F-001": {...}}}    -> written back as ['F-001', {new finding}] — the prior finding object replaced by its key string; backup NOT created
  {"findings": "oops"}              -> written back as ['o','o','p','s', {new finding}]; backup NOT created
`_load` (l.62-83) only checks `isinstance(data, dict)`; l.200 is `existing = raw.get("findings", [])` with no shape check, and `_upsert_raw` does `rows = list(existing)`. Identical in `add_suspicious_site` (`raw.get("sites")`), `promote_to_exploit_candidate` (`raw.get("candidates")`), `add_untested_invariant` (`raw.get("invariants")`).
```

**Suggested fix.** Add a `_load_rows(raw, key, path, text)` helper that returns `[]` for absent/`None`, returns the value when it is a list, and otherwise routes through `_refuse_to_overwrite(path, text, f"'{key}' is a {type(...).__name__}, not an array")`; have `_load` return the raw text alongside the dict so the backup can still be taken.

**Verifier note.** CONFIRMED — no guard three lines up, no caller-side sanitisation (both the MCP wrapper and the CLI hand the path straight through), and no test covers a malformed inner value; `test_load_top_level_list_refused_not_attributeerror` only covers a top-level list. Severity held at medium rather than raised: reaching these states requires a hand-edited or externally-corrupted artifact, not normal pipeline output.


## 43. [P4 4C recorders] p4 recorders never write a lineage event, so the #1292 traceability trail is always empty

**File:** `src/audit_core/phases/p4_manual_review/manual_findings.py:273`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (completeness-critic lane; not re-run through the adversarial verifier)

**Claim.** `lineage.py` defines the canonical transitions `detected` ("first surfaced by … p4 review") and `promoted` ("advanced to exploit prep / PoC (p4→p6)") and a QA lens (`lineage_anomalies`) meant to close the "findings silently disappear across a boundary" class. `manual_findings.py:150` and `finding_proposals.py:275` both explicitly document that they preserve an unknown per-finding `lineage` trail. But `grep -rn "append_event|make_event|finding_journey|lineage_anomalies|from audit_core.lineage"` over `src/` returns hits only inside `lineage.py` itself — `add_finding` never records `detected` and `promote_to_exploit_candidate` (line 273-305, the literal p4→p6 promotion edge) never records `promoted`. The trail is therefore never populated by any producer, the QA lens can never fire, and `finding_journey` has nothing to narrate in the report.

**Evidence.**

```
Run `add_finding` then `promote_to_exploit_candidate` on any output dir: `findings.json` entries carry no `lineage` key and `exploit-candidates.json` records no transition. `lineage_anomalies(json.load(findings.json)['findings'])` returns `[]` for every run — a finding dropped between p4 and p6 is indistinguishable from one that was never promoted.
```

**Suggested fix.** Call `lineage.append_event(row, "p4_manual_review", "detected")` in `add_finding` for newly-created rows and `append_event(finding_row, "p4_manual_review", "promoted", to_state=<candidate id>)` in `promote_to_exploit_candidate`, and add a test asserting the trail survives the `_save` round-trip.


## 44. [P4 review-workspace] 4B.1/4B.3/4B.7 scan only four hardcoded top-level dirs while 4B.8 uses repo.rglob, so monorepos come back empty

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:60`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The .sol resolver used by 4B.1/4B.3/4B.7 is a fixed four-directory root glob that ignores scope.json's `inScope`, while 4B.8's `_contract_files` and the upstream p1 graph analysis both use `repo.rglob('*.sol')`; on any nested layout (packages/*/contracts, apps/, core/, contracts-v2/) the accounting, MEV and off-chain-actor sections come back empty and indistinguishable from a clean target, while 4B.8 still produces conservation verdicts over the same contracts with no accounting equations to correlate against.

**Evidence.**

```
Reproduced on packages/core/contracts/Vault.sol (a Vault with totalAssets, a keeper, a division and a transfer):
  _sol_dirs(repo) -> []
  extract_accounting_equations(repo) -> []
  detect_mev_surfaces(repo)          -> []
  map_offchain_actors(repo)          -> []
  _contract_files(repo,'Vault',False) -> [.../packages/core/contracts/Vault.sol]   # found
The upstream producer disagrees the same way: p1 graph_analysis._collect_sol_files (graph_analysis.py:1597) is `list(repo.rglob("*.sol"))`, so it will emit crossContractChains for exactly the files 4B.1/3/7 never open.
```

**Suggested fix.** Share one resolver between both halves of the module: resolve from `scope['inScope']` when present (reusing the p0 helper's path-traversal filtering), otherwise `repo.rglob('*.sol')` filtered through `_is_excluded_sol`. Have `_sol_files` and `_contract_files` both call it.

**Verifier note.** CONFIRMED. `_sol_dirs` (line 58-61) is a fixed list ['src','contracts','solidity','protocol'] anchored at the repo root, and `_sol_files` walks only those. The `scope` parameter threaded into extract_accounting_equations / detect_mev_surfaces / map_offchain_actors is consumed solely by `_resolve_is_soroban` (automated_review_prep.py:195-201), which reads `scope['target']['framework']` — `inScope` is never consulted, unlike p0 target_profile._resolve_source_files (target_profile.py:173-198) which does honour it. No test pins the four-directory list.


## 45. [P4 review-workspace] _ROUNDING_RE matches Solidity import paths, producing bogus suspiciousRounding on every file with an import

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:168`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified) · independently re-reproduced in the main review thread

**Claim.** `_ROUNDING_RE` is applied to the pre-`//` code slice without excluding import/pragma directives or string literals, so the `/` in any relative or package import path is recorded as a suspicious-rounding site; every .sol file with an import gets an AccountingEquation, and _pass2/_pass3 then emit fee-truncation / compounding-rounding risks and escalate flow.risk low->medium on evidence that is only import lines.

**Evidence.**

```
Reproduced verbatim. Regex: `_ROUNDING_RE.search('import "./interfaces/IThing.sol";')` -> <re.Match span=(9,11) match='/i'> (the char before `/` is `.`, so the `(?<![/*])` lookbehind passes). End-to-end on src/Token.sol with only two imports + a setter:
  extracted 1 contract -> Token [] ['src/Token.sol:4: import "./interfaces/IThing.sol";', 'src/Token.sol:5: import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";']
Downstream propagation also reproduced — two arithmetic-free contracts Alpha/Bravo, each with one import, on a chain contractsCrossed=['Alpha','Bravo']:
  roundingPropagationRisks: ["compounding-rounding: ['Alpha', 'Bravo'] both have rounding on chain Alpha → Bravo"]
  flow risk: [('medium', 'unverified', ['Alpha: 1 sites', 'Bravo: 1 sites'])]
```

**Suggested fix.** In the 4B.1 line loop, skip directive lines before the rounding test — e.g. `stripped = code.lstrip(); if stripped.startswith(('import','pragma','//')): continue` — and additionally blank out double-quoted string literals in `code` (`re.sub(r'"[^"]*"', '""', code)`) so a path inside a literal can never match. Add a regression test asserting a contract whose only `/` is in imports yields no suspiciousRounding.

**Verifier note.** CONFIRMED. No guard prevents it: line 293 only strips the `//` tail (`code = line.split('//',1)[0]`), which leaves the import path intact, and there is no import/pragma skip and no string-literal stripping. The only tests touching this path are test_rounding_detects_parenthesised_denominator (positive) and test_rounding_ignores_trailing_comment (a `//` tail) — neither pins import lines, so nothing intentionally accepts this. The gate at line 301 is `if acct_hits or rounding_hits`, so an otherwise-empty file still yields an AccountingEquation. Severity corrected high -> medium: this is over-reporting noise plus a fabricated derived risk, not a suppressed detection; the escalation is in the conservative direction and a human reviewer sees the offending line text in the artifact.


## 46. [P4 review-workspace] Fee state-var gate needs an exact `fee`/`reward` name plus an `=`, so 4B.2 fee-stacking never fires

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:282`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The 4B.1 fee tagging requires the whole-word token `fee`/`reward`/… to appear as the declared identifier *and* an `=` on the same line, so camelCase fee variables (`protocolFee`, `swapFee`, `performanceFee`, `feeBps`) and uninitialised declarations (`uint256 public fee;`) are never tagged `role="fee-reward"` — leaving `_pass2_fee_propagation`'s `fee-stacking` and `fee-truncation` detection dead for the common naming conventions.

**Evidence.**

```
_FEE_RE.search('uint256 public protocolFee = 100;') -> None

Per-declaration behaviour:
  `uint256 public fee = 100;`  -> [('fee','fee-reward')]
  `uint256 public fee;`        -> no equation at all
  `uint256 public reward;`     -> no equation at all

Full scenario (Vault: `protocolFee`, `fee`; Router: `swapFee`, `reward`; chain ["Router","Vault"]):
  Router [] / Vault []            # zero fee-reward variables
  feePropagationRisks: []

Existing tests (184 `test_extract_accounting_fee_patterns`, 2103 `test_fee_index_loop_counter_not_tagged`) only use `uint256 public fee = 100;` / `accrued = 0;`, so the uninitialised and camelCase shapes are unpinned.
```

**Suggested fix.** Match the fee keywords case-insensitively as a substring of the *declared identifier* from `_STATE_VAR_TYPE_RE.group(2)` (i.e. `keyword in group(2).lower()`) instead of against the whole line, and drop the `"=" in line` requirement, which `_is_fee_state_var` already makes redundant; add regression cases for `uint256 public protocolFee;` and `uint256 public fee;`.

**Verifier note.** CONFIRMED. Line 282 compounds three conditions: `\b`-anchored `_FEE_RE` (so `protocolFee`/`swapFee`/`feeBps` never match), `"=" in line`, and `_is_fee_state_var`'s exact `group(2) == name` check. Realistically named or uninitialised fee state vars are never tagged `fee-reward`.


## 47. [P4 review-workspace] 4B.1 reads accounting vars and `shareEquation` out of NatSpec, so a doc comment becomes the implementation

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:297`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `extract_accounting_equations` applies `_ACCOUNTING_RE` and `_SHARE_EQUATION_RE` to raw lines with no comment stripping, so a NatSpec/`//` comment yields `AccountingVar` entries and — because `shareEquation` takes the first match in file order and NatSpec precedes the code — a doc comment warning against a formula is recorded as the contract's share equation while the real implementation is never captured.

**Evidence.**

```
Reproduced on the claimed Vault (NatSpec warning "never compute shares as assets * totalSupply / totalAssets", implementation `assets.mulDiv(totalSupply() + 1, totalAssets() + 1)`):

  Vault | shareEq= 'totalSupply / totalAssets' | vars= [('totalSupply','totalSupply',''), ('convertToShares','sharePrice','uint256'), ('totalSupply','totalSupply','')]

The mulDiv implementation has no `*`/`/` between two accounting names so `_SHARE_EQUATION_RE` never matches it — the only shareEquation captured is the text from the warning comment.

Registry (comment-only mention):
  Registry | shareEq= '' | vars= [('totalAssets','totalAssets','')]

Note the claim's Registry detail is imprecise: `_ACCOUNTING_RE.search` returns only the first match per line, so one `AccountingVar` is produced, not the two listed. The defect (an accounting var mined out of a comment) holds.
```

**Suggested fix.** Blank `//` and `/* … */` content (preserving line count) before the loop and run `_ACCOUNTING_RE`, `_FEE_RE` and `_SHARE_EQUATION_RE` against the blanked text — the same helper needed for claims 1, 4 and 10; add a test asserting a NatSpec-only mention of `totalSupply / totalAssets` yields neither an `AccountingVar` nor a `shareEquation`.

**Verifier note.** CONFIRMED for the core defect. Unlike the rounding branch (293), the `_ACCOUNTING_RE` (272) and `_SHARE_EQUATION_RE` (297) branches run against the raw line with no comment stripping, and `shareEquation` takes `share_equations[0]` (312) — the first match in file order, which is the preceding NatSpec.


## 48. [P4 review-workspace] Soroban crate name is `parts[-2]`, always "src" in a Cargo workspace, so all crates collapse into one

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:369`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** Both `_extract_rs_accounting` (369) and `generate_fuzz_scaffolds` (929) derive the Soroban crate name as the file's parent directory, which is always `src`, so every crate in a workspace collapses into one bucket: accounting variables and rounding sites from all crates merge into a single equation named `src`, and only the first crate gets a fuzz scaffold (the rest silently get none). Because `eq.contract == 'src'` never matches a name in `contractsCrossed`, passes 2-5 of 4B.8 are inert on Soroban targets.

**Evidence.**

```
Reproduced on a standard workspace layout `contracts/{vault,token,oracle}/src/lib.rs`, each with `pub fn deposit(env: Env, amount: i128)` and a `total_supply` division:

  _extract_rs_accounting  -> equations: [('src', 9, 3)]      # ONE equation, contract == 'src'
  generate_fuzz_scaffolds -> scaffolds: [('src', 'proptest')] # ONE scaffold for three crates

Both sites compute `crate_name = rs.parts[-2]` (369 and 929) and dedupe on it (`crates_seen`, 929-931; `per_crate.setdefault`, 394). Existing test tests/test_semi_automated_review.py:1178 `test_emits_scaffold_per_crate` writes a single `src/lib.rs` at the repo root and only asserts `scaffold.contract != ""`, so it passes without pinning per-crate behaviour.
```

**Suggested fix.** Add a shared helper that walks up to the nearest ancestor containing `Cargo.toml` and uses that directory's name (falling back to stripping a trailing `src`/`bin`/`tests` segment, then to `parts[-2]`), use it at both 369 and 929, and rewrite `test_emits_scaffold_per_crate` to use `contracts/<name>/src/lib.rs` with two crates.

**Verifier note.** CONFIRMED. `parts[-2]` is the immediate parent directory, which is `src` for every crate in any conventional Cargo/Soroban layout; the three crates merge into a single `AccountingEquation(contract='src')` and only one fuzz scaffold is emitted.


## 49. [P4 review-workspace] Soroban crate name taken as parts[-2] collapses every workspace crate into one bucket named "src"

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:369`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** Both the Soroban accounting extractor and the Soroban fuzz-scaffold generator derive the crate name as the immediate parent directory, which is `src` for the standard `contracts/<crate>/src/*.rs` layout; every crate in a workspace collapses into one bucket named "src", so exactly one fuzz scaffold is emitted for the whole workspace and all crates' accounting variables merge into a single AccountingEquation whose name matches no contract in `contractsCrossed` — zeroing out fee, rounding, invariant-link and callback-hazard detection for Soroban targets.

**Evidence.**

```
Reproduced on the canonical Soroban workspace layout contracts/{token,vault,pool}/src/lib.rs (each with a Cargo.toml and pub fn entry points):
  generate_fuzz_scaffolds(...) -> [('src','proptest')]            # 1 scaffold for 3 crates
  extract_accounting_equations(...) -> [('src', ['deposit','total_supply','total_assets','amount', ... x3 files merged])]
  analyze_cross_contract_accounting(chain contractsCrossed=['token','vault'], hasCallback=True)
     -> invLinks: 0  cb: 0  fee: []  round: []
```

**Suggested fix.** Resolve the crate as the nearest ancestor directory containing a Cargo.toml, falling back to the first parent whose name is not in {src, bin, tests, examples}. Factor it into one helper used by both call sites, and add a multi-crate workspace fixture to TestGenerateFuzzScaffoldsSoroban and the Rust accounting tests.

**Verifier note.** CONFIRMED at both sites (line 369 in _extract_rs_accounting and line 928 in generate_fuzz_scaffolds): `crate_name = parts[-2]`, which is literally 'src' for `<crate>/src/lib.rs`. `crates_seen` (929) then dedupes on 'src' and drops every crate after the first, contradicting the docstring "Emit one scaffold per Rust crate". The merged AccountingEquation(contract='src') can never match a real crate name in `chain.contractsCrossed`, so passes 2-5 all no-op. TestGenerateFuzzScaffoldsSoroban::test_emits_scaffold_per_crate (tests:1178) uses a flat `src/lib.rs` and only asserts `scaffold.contract != ""`, so it pins nothing about multi-crate correctness. Severity corrected high -> medium: the failure mode is silent absence of results in one non-EVM path, not an affirmative wrong verdict.


## 50. [P4 review-workspace] prepare_diff_targets is the one unguarded null sink: vendoredDeps: null raises TypeError and aborts the whole 4B run

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:465`

**Severity:** medium · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** `prepare_diff_targets` reads `(provenance or {}).get('vendoredDeps', [])`, which returns a stored `None` unchanged; a provenance.json carrying `"vendoredDeps": null` raises TypeError at line 467 and, because 4B.2 runs second in the orchestrator, aborts run_semi_automated_review before any review-workspace.json is written — the only null-hardening gap left in the module.

**Evidence.**

```
Reproduced:
  prepare_diff_targets(d, provenance={'vendoredDeps': None})
  File ".../semi_automated_review.py", line 467, in prepare_diff_targets
    for dep in vendored:
  TypeError: 'NoneType' object is not iterable
  run_semi_automated_review(d, provenance={'vendoredDeps': None}, skip_tools=True, output_dir=...) -> TypeError, aborts after 4B.1; artifact written? False
```

**Suggested fix.** `for dep in _as_list((provenance or {}).get('vendoredDeps')):` and extend test_run_semi_automated_review_survives_null_upstream with `provenance={'vendoredDeps': None}`.

**Verifier note.** CONFIRMED, and it is genuinely the odd one out: every other upstream read in the module uses `_as_list(...)` or the `or []` idiom (lines 1148, 1182, 1312, 1903, and all of aggregate_coverage_gaps / _infer_relevant_objectives), while line 465 uses `dict.get(k, [])`, whose default only applies when the key is *absent*. The module's own `_as_list` docstring (line 121) states this null shape is routine, and the golden src/audit_core/json/p0_scoping/provenance.json ships `"diffSummary": null` inside a vendoredDep, so nulls in this artifact are an established shape. test_run_semi_automated_review_survives_null_upstream (tests:1852) threads nulls through invariants / phase3_synthesis / graph_analysis but never provenance. Severity kept at medium, not high: the dataclass producer defaults vendoredDeps to [], so the null requires a hand-edited or agent-authored provenance.json rather than arriving from the normal pipeline.


## 51. [P4 review-workspace] MEV scan matches signatures inside `/* */` blocks, reporting commented-out dead code as a live swap

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:686`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `detect_mev_surfaces` runs `_FUNC_SIG_RE`/`_MEV_FUNC_RE` against raw lines, so a value-moving function commented out inside a `/* … */` block is reported as an unprotected MEV surface (`missingProtection="both"`) even though it is not in the compiled contract.

**Evidence.**

```
Reproduced verbatim on the claimed input (a `/* ... */` block containing a commented-out `function oldSwap(uint256 amt) external { pool.exchange(amt); }`, followed by a fully protected `swap(amt, minOut, deadline)`):

  $ python -c "... detect_mev_surfaces(Path('.'))"
  [4B] found 1 MEV surfaces
  4 oldSwap both True src/Router.sol

The real `swap()` is correctly not reported, so the entire MEV output for this file is against code that does not exist. `_strip_comments` (543) is applied only to the already-sliced extent at line 696, after `_FUNC_SIG_RE`/`_MEV_FUNC_RE` have run on the raw line (686/702); `_function_is_bodyless` (584) strips comments per-line without DOTALL so the commented-out `{` still reads as a body.
```

**Suggested fix.** Blank `//` and `/* … */` content across the whole file (preserving newlines so line numbers stay accurate) before the per-line loop, and drive `_FUNC_SIG_RE`, `_MEV_FUNC_RE`, `_function_extent` and `_function_is_bodyless` off the blanked text.

**Verifier note.** CONFIRMED. Comment stripping happens after signature acceptance, so a function declaration inside a block comment is treated as a real declaration.


## 52. [P4 review-workspace] detect_mev_surfaces matches function signatures inside comments, inventing MEV surfaces for functions that do not exist

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:686`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** 4B.3 tests the raw source line for a function signature before any comment stripping, so a commented-out function definition or a NatSpec sentence containing `function name(` is reported as an unprotected MEV surface at a line that contains no code — and `_function_is_bodyless` cannot filter it because it strips `//` markers and then finds the next real function's `{`.

**Evidence.**

```
Reproduced both shapes. Commented-out code:
  contract Pool { // function withdrawAll(address to) external onlyOwner { ... } ; function ping() ... }
  -> [MevSurface(function='withdrawAll', file='src/Pool.sol', line=3, missingProtection='both', isValueChanging=True)]
NatSpec prose:
  /// @dev Calls function swapExactTokensForTokens() on the pool and
  -> [MevSurface(function='swapExactTokensForTokens', file='src/Pool.sol', line=3, missingProtection='both', isValueChanging=True)]
(line numbers differ from the claim by one only because of a leading blank line in my fixture).
```

**Suggested fix.** Skip lines whose pre-`//` slice contains no `function` keyword, and track block-comment state across the line loop (a naive `_strip_comments(text).splitlines()` will not work here — its `/*...*/` removal is DOTALL and destroys line numbering, so replace block-comment bodies with blank lines instead if you go that route).

**Verifier note.** CONFIRMED. `_strip_comments` is applied only to the function *extent* used for the slippage/deadline check (line 696); the surface-detection matches `_FUNC_SIG_RE.search(line)` (686) and `_MEV_FUNC_RE.search(line)` (702) run against the raw line. `_function_is_bodyless` does not rescue it: it strips `//` from each line (line 594) and then scans forward until it finds a `{`, which is the next *real* declaration, so it returns False. The three bodyless-interface tests (tests:1910-1932) and test_mev_swapowner_not_flagged pin unrelated cases; nothing pins commented-out functions as intended surfaces.


## 53. [P4 review-workspace] MEV scan flags view/pure getters: all eight ERC-4626 preview*/max* functions reported as unprotected

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:702`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `detect_mev_surfaces` never checks state mutability, so the eight ERC-4626-mandated `view` getters (`maxDeposit`/`previewDeposit`/`maxMint`/`previewMint`/`maxWithdraw`/`previewWithdraw`/`maxRedeem`/`previewRedeem`) — and any `view` getter whose name contains a value verb — are reported as MEV surfaces missing slippage and deadline protection, which is meaningless for a function that moves no value.

**Evidence.**

```
Searched `detect_mev_surfaces` (646-738) for any mutability gate — there is none; the only skips are Soroban (660), non-swap name/cast (704), bodyless declaration (710) and both-protections-present (716). Reproduced on a view-only ERC-4626 getter set plus `depositCap()`:

  [4B] found 9 MEV surfaces
  2 maxDeposit both True / 3 previewDeposit both True / 4 maxMint both True /
  5 previewMint both True / 6 maxWithdraw both True / 7 previewWithdraw both True /
  8 maxRedeem both True / 9 previewRedeem both True / 10 depositCap both True

No test pins view functions as flaggable (all MEV tests at 335-511 and 1910-1966 use state-changing functions).
```

**Suggested fix.** After computing the window, extract the signature text up to the first `{`/`;` and `continue` when it contains `\bview\b` or `\bpure\b`; add a regression test asserting `detect_mev_surfaces` returns `[]` for a view-only ERC-4626 getter set.

**Verifier note.** CONFIRMED. `_MEV_FUNC_RE` is name-only and case-insensitive; a `public view` ERC-4626 getter matches and is emitted with `missingProtection="both"`, `isValueChanging=True` (the no-value_flow fallback at 726, which is the CLI default).


## 54. [P4 review-workspace] _pass4_invariant_linking builds only (i<j) pairs, so asymmetric invariants depend on chain order

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:1696`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_pass4_invariant_linking` enumerates each contract pair in a single orientation (the order graph-analysis happened to list them in `contractsCrossed`), but three of the six `_INVARIANT_PAIRS` relations are asymmetric, so whether a link such as `totalSupply derived-from totalAssets` is surfaced depends on traversal order rather than on the code — the core share-price invariant between a share token and an asset vault is silently absent when the vault is listed first.

**Evidence.**

```
Reproduced with Vault holding `totalAssets` and Strategy holding `totalSupply`, same equations, only the chain order changed:
  ['Vault','Strategy']  -> []
  ['Strategy','Vault']  -> [('Strategy','Vault','totalSupply','totalAssets','derived-from')]
```

**Suggested fix.** Add both orientations at 1696-1698 (`chain_pairs.add((contracts[i], contracts[j])); chain_pairs.add((contracts[j], contracts[i]))`); the existing `ca != cb` guard and the relationship-aware dedup already handle the rest.

**Verifier note.** CONFIRMED. Lines 1696-1698 add only `(contracts[i], contracts[j])` for `i < j`, while `_INVARIANT_PAIRS` (1435-1442) contains three asymmetric relations — ('totalSupply','totalAssets','derived-from'), ('totalAssets','balanceOf','must-not-exceed'), ('balance','total_supply','must-not-exceed') — and the match at 1709-1712 tests `pa` against `va`/`role_a` and `pb` against `vb`/`role_b` positionally with no reversed attempt. The dedup at 1727-1736 already keys on the relationship, so adding the reverse orientation would not collapse distinct links. No test covers ordering here.


## 55. [P4 review-workspace] Pass-5 emits one callback hazard per duplicate accounting-var occurrence

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:1754`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_pass5_callback_hazards` indexes accounting variables as a per-contract *list* that contains one entry per matching source line, so it emits N byte-identical `CallbackAccountingHazard` records for a variable mentioned on N lines (206 hazards for 6 distinct ones in a minimal repro), and nothing dedups them before they reach `review-workspace.json`.

**Evidence.**

```
Confirmed line 1754 is `contract_acct_vars.setdefault(eq.contract, []).append(v.name)` and `extract_accounting_equations` (line 271-289) appends one AccountingVar per *matching source line*. Isolated repro (two contracts Alpha/Beta, no substring collision, 100 lines each mentioning totalSupply/totalAssets/balanceOf inside an `onFlashLoan` body):
  vars per contract: [('Alpha', 103, 3), ('Beta', 103, 3)]   # 103 AccountingVars, 3 distinct names
  hazards 206 unique 6
With the reviewer's 120-file tree: `hazards: 288  unique: 6`. No dedup downstream — `_pass5_callback_hazards` result is assigned straight to `CrossContractAccountingReport.callbackHazards` (line 1982/1994), grep for `callbackHazards` shows only those three sites.
```

**Suggested fix.** Build the index distinct — `contract_acct_vars.setdefault(eq.contract, {})[v.name] = None` (or a set) — and iterate the distinct names; optionally also dedup emitted hazards on `(tuple(chain), contract, staleVariable)` before returning. Severity is medium not high: the extra records are exact duplicates, so no downstream phase draws a *wrong* conclusion — the cost is artifact bloat and reviewer noise.

**Verifier note.** Confirmed, but the reviewer's 1115x / 20.1 MB figure conflates two causes: the per-line AccountingVar duplication (measured 34x here) and the `_contract_files` substring over-match (claim 4). The list-vs-set defect alone is real and reproduces in isolation.


## 56. [P4 surface-sweep] `receive()` and `fallback()` are never enumerated — `_FUNC_SIG_RE` requires the `function` keyword

**File:** `src/audit_core/phases/p4_manual_review/surface_sweep.py:33`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_FUNC_SIG_RE` requires the `function` keyword, so Solidity >=0.6 `receive()` / `fallback()` entrypoints are never yielded by `_func_bodies` and can never appear in `surface-sweep.json`, silently lowering `entrypointCount` and omitting proxy fallbacks and payable receive hooks from the completeness map.

**Evidence.**

```
Reproduced. /tmp/sc/repo4/src/F.sol contains only `receive() external payable { balance[msg.sender] += msg.value; (bool ok,) = owner.call(""); require(ok); }` and `fallback() external payable { (bool ok,) = msg.sender.call{value: address(this).balance}(""); balance[msg.sender] = 0; require(ok); }`. `run_surface_sweep` output:
  [4-surface-sweep] no external/public entrypoints with security-relevant consequences found
  entrypointCount 0, entrypoints []
`_FUNC_SIG_RE = re.compile(r"\bfunction\s+(\w+)\s*\(([^)]*)\)([^{;]*)", re.DOTALL)` requires the literal `function` keyword, which Solidity >=0.6 forbids on receive/fallback, so `_func_bodies` never yields them.
```

**Suggested fix.** Make the keyword optional with a fixed-name alternative — match `\bfunction\s+(\w+)\s*\(` OR `\b(receive|fallback)\s*\(` — and treat a matched `receive`/`fallback` as `visibility="external"` even when the tail's `external` token is absent. Add a regression test with a proxy-style `fallback()`.

**Verifier note.** CONFIRMED, no guard or fallback path anywhere. Severity corrected down from high to medium: this is a coverage hole in a deterministic review-completeness map, not a wrong security conclusion or a crash — the fallback simply never appears, and a reviewer following the p4 checklist still reads the contract. It is nevertheless a genuine omission of the single most security-relevant permissionless value-receiving entrypoint class (proxy fallbacks included).


## 57. [P4 surface-sweep] surface_sweep never enumerates receive()/fallback() entrypoints

**File:** `src/audit_core/phases/p4_manual_review/surface_sweep.py:33`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_FUNC_SIG_RE` matches only `function`-keyword declarations, so Solidity's `receive()` and `fallback()` — both unconditionally attacker-reachable — are never yielded by `_func_bodies` and never appear in surface-sweep.json, and no fixture covers them.

**Evidence.**

```
`_FUNC_SIG_RE = re.compile(r"\bfunction\s+(\w+)\s*\(([^)]*)\)([^{;]*)", re.DOTALL)` requires the literal `function` keyword, and `_func_bodies` iterates only that pattern, so `receive()`/`fallback()` are never yielded.

Reproduced end-to-end via the public `run_surface_sweep` on /tmp/ss/src/Second.sol containing `receive() external payable { balance[msg.sender] += msg.value; }` and `fallback() external payable { (bool ok,) = owner.call(msg.data); require(ok); }`:

  guarded  vis=external attacker=True  priv=False
  setOwner vis=public   attacker=True  priv=False
  sweepIt  vis=external attacker=True  priv=False
  onlyGuard vis=external attacker=False priv=True

`receive` and `fallback` are absent — despite one being a state write and the other a low-level external call on attacker-supplied `msg.data`. tests/test_surface_sweep.py (89 lines, read in full) contains no `receive`/`fallback` fixture.
```

**Suggested fix.** Add a second pattern (or extend the alternation) for `\b(receive|fallback)\s*\(\s*\)([^{;]*)`, yield them with an empty param list, and treat them as attacker-controlled despite `pnames == []` (line 180's `bool(pnames) and not privileged` must special-case them, since calldata/msg.value is the attacker input). Add fixtures for both.

**Verifier note.** CONFIRMED. I checked whether some caller or a second pattern picks them up — there is none; `_func_bodies` is the only source of entrypoints. Severity kept at medium rather than high: surface-sweep emits a review-completeness map, not findings, so the consequence is under-enumeration in an advisory artifact — which is nevertheless the exact failure mode (#1968) the pass was written to close.


## 58. [P4 surface-sweep] Typed interface calls (`IFoo(x).bar()`) are not a consequence kind, so most external calls are invisible

**File:** `src/audit_core/phases/p4_manual_review/surface_sweep.py:51`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_CONSEQUENCES`' `external-call` pattern matches only low-level `.call(`/`.call{`/`.staticcall(`, so ordinary typed external calls (`IStrategy(t).harvest(...)`, `router.swap(...)`) produce no consequence — collapsing `multiConsequence`/`multiConsequenceCount` to False/0 for entrypoints whose second consequence is a typed call, and dropping entirely any entrypoint whose only sink is one.

**Evidence.**

```
Reproduced on /tmp/sc/repo3 with the reviewer's exact contract. Output:
  poke ['state-write'] multi: False
  harvestAll ['value-transfer'] multi: False
  entrypointCount 2  multiConsequenceCount 0
  notes: "2 entrypoint(s) with security-relevant consequences; 0 have >1 distinct consequence ..."
`_CONSEQUENCES["external-call"]` is `re.compile(r"\.call\s*\(|\.call\s*\{|\.staticcall\s*\(")` — `IStrategy(t).harvest(amt)` matches nothing. (`IERC20(strategy).transfer(...)` only registers because `.transfer(` is in the value-transfer pattern.) tests/test_surface_sweep.py's fixture uses `target.call(extraData)`, i.e. only the low-level form, so nothing pins typed-call detection.
```

**Suggested fix.** Add a typed-call pattern to `_CONSEQUENCES`, e.g. `\b[A-Z]\w*\s*\(\s*[^)]*\)\s*\.\s*\w+\s*\(` for the `IFoo(x).bar(` form plus a receiver-qualified `\b\w+\s*\.\s*\w+\s*\(` excluding `msg.`/`abi.`/`block.`/`tx.`/`super.`/`this.`, and add a regression case with a typed-call-only entrypoint.

**Verifier note.** CONFIRMED as a false negative, but the claim overstates one consequence. It asserts the gap "deletes entrypoints from the map entirely"; in the reviewer's own repro `poke` IS listed (via its `strategy = t` state write). Entrypoint deletion via `if not cons: continue` (l.178) only happens when a function's *only* sink is a typed call. The real and reproduced harm is the collapse of `multiConsequence` to False and `multiConsequenceCount` to 0 — the sweep tells the reviewer there is nothing left to enumerate on exactly the arbitrary-callee surface the module exists to surface.


## 59. [P4 surface-sweep] `SurfaceConsequence.line` is 0-based body-relative while `EntrypointSweep.line` is a 1-based file line

**File:** `src/audit_core/phases/p4_manual_review/surface_sweep.py:124`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_consequences` emits `SurfaceConsequence.line` as a 0-based offset relative to the function body, while the sibling `EntrypointSweep.line` is a 1-based absolute file line and no field name, comment or note marks the difference — so any consumer reading `consequences[].line` as a file location lands in unrelated code.

**Evidence.**

```
Reproduced on /tmp/sc/repo10 with `function setFee(...)` starting at file line 20 (verified by printing the numbered file):
  setFee declLine 20
      value-transfer line 3 | .transfer(newFee);
      state-write   line 2 | fee = newFee;
True file lines are 23 and 22. Lines 2 and 3 of the file are `pragma solidity ^0.8.0;` and a blank line.
Code: l.124/l.133 `line = body.count("\n", 0, m.start())` — body-relative, no `+1`. The enclosing `EntrypointSweep.line` uses `_line_of(text, pos)`, whose docstring in _solparse.py:15 reads "1-based line number of byte offset *pos* within *text*". models.py:4457 declares `line: int = 0` with no unit comment; nothing in the artifact or docs distinguishes the two.
```

**Suggested fix.** Pass the body's absolute start offset into `_consequences` and emit `_line_of(text, body_start + m.start())`, matching every other Phase-3/4 producer. If a body-relative offset is genuinely wanted, put it in a separately named field and document it in models.py.

**Verifier note.** CONFIRMED — two different, undocumented coordinate systems in sibling fields of the same record. One mitigating fact I checked: `render.py` has no `surface-sweep` renderer (`grep 'surface[-_]sweep' src/audit_core/render.py` is empty), so the only consumer is an agent reading the JSON — which is precisely the consumer most likely to treat `consequences[].line` as a file location and open the wrong code. Severity held at medium.


## 60. [P4 surface-sweep] SurfaceConsequence.line is a 0-based body offset while sibling EntrypointSweep.line is a 1-based file line

**File:** `src/audit_core/phases/p4_manual_review/surface_sweep.py:124`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** In surface-sweep.json, `entrypoints[].line` is a 1-based absolute file line while `entrypoints[].consequences[].line` is a 0-based offset relative to the function body's opening brace; the two identically-named, adjacent fields use different coordinate systems with no documentation, so joining `file` + `consequences[].line` yields a wrong source location.

**Evidence.**

```
Reproduced on a 12-line Vault.sol where `withdraw` is declared on file line 7, `balance[msg.sender] -= amt;` is on line 8 and the `.call{value: amt}` is on line 9. `run_surface_sweep` emitted:
  {"contract":"Vault","function":"withdraw","file":"src/V.sol","line":7, ...,
   "consequences":[{"kind":"value-transfer","line":2,...},{"kind":"external-call","line":2,...},{"kind":"state-write","line":1,"snippet":"balance[msg.sender] -= amt;",...}]}

Mechanism: surface_sweep.py:124 and :133 compute `line = body.count("\n", 0, m.start())` where `body` is the text from the function's opening brace (a 0-based, body-relative newline count), whereas the sibling `EntrypointSweep.line` at surface_sweep.py:185 uses `_line_of(text, pos)` = `text.count("\n", 0, pos) + 1` (frontend.py:191-192 / _solparse.line_of), a 1-based absolute file line. models.py:4456-4459 declares `SurfaceConsequence.line: int = 0` with no unit comment; models.py:4462-4476 declares `EntrypointSweep.file`/`line` adjacently.
```

**Suggested fix.** Pass the entrypoint's absolute line (or the brace offset) into `_consequences` and emit `entry_line + body_relative_offset`, so both `line` fields mean the same thing; failing that, rename the field to `bodyLineOffset` and document the base in models.py. Add a regression test pinning a known consequence to its true file line.

**Verifier note.** CONFIRMED — I could not find any adjustment at the call site, in the model, or in a consumer. Nothing normalises the two fields, and there is no docstring or comment distinguishing them. I kept medium rather than downgrading because surface-sweep.json's entire declared purpose (#1968) is enumerating consequence *sites* for a reviewer/agent to visit, and the field that names those sites is silently in a different coordinate system from the `file` it sits next to — joining them navigates to the wrong line (here, line 2 = `pragma solidity ^0.8.0;`). Mitigating: there is currently no automated downstream consumer of this field, so nothing propagates a wrong conclusion into a later phase.


## 61. [P4 p5 write-back] update_untested_invariants matches on a 'property' key Phase 4 never writes

**File:** `src/audit_core/phases/p5_dynamic_analysis/manual_dynamic_analysis.py:728`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** update_untested_invariants discriminates on `property` (or `id`), neither of which matches the `description` field that the sole Phase-4 producer add_untested_invariant writes, so a Phase-4-recorded invariant that Phase 5 subsequently proves is never removed from untested-invariants.json.

**Evidence.**

```
Reproduced end to end with the real producer: manual_findings.add_untested_invariant(p4, description='totalSupply == sum(balances)', category='accounting') writes {'id':'UI-001','description':'totalSupply == sum(balances)','category':'accounting','source':''}; update_untested_invariants(that, {'totalSupply == sum(balances)'}, []) returns the identical list — nothing removed. The predicate is `(it.get("property","") or it.get("id","")).strip().lower() not in tested_lower` (line 728) and UntestedInvariant has no `property` field, so it falls through to the synthetic UI-00N id which can never equal an invariant string.
```

**Suggested fix.** Use `(it.get("property") or it.get("description") or "")` as the text discriminator, keeping `id` for explicit-id matching, and add a test that pipes manual_findings.add_untested_invariant output into update_untested_invariants.

**Verifier note.** Could not refute. No caller normalises description→property: manual_dynamic_analysis.py:1046-1062 passes the deserialized p4 artifact straight in and writes the result back to p4_manual_review/untested-invariants.json. tests/test_manual_dynamic_analysis.py:525-553/1323 only use hand-built {'property': ...} rows, a shape only p5's own appended proven-property rows have — so the tests do not pin the p4 producer's shape. Kept at medium: the effect is a stale 'untested' listing in p8/report, not a wrong vulnerability verdict.


## 62. [P4 render] _render_review_workspace drops 5 of 9 fields — a populated workspace renders as a near-empty stub

**File:** `src/audit_core/render.py:1792`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_render_review_workspace` renders only 4 of `ReviewWorkspace`'s 8 content fields and only 5 of `CoverageGapAgg`'s 6 keys, so a fully populated review-workspace.json — including the entire embedded `crossContractAccounting` report, the attack checklist, fuzz scaffolds, off-chain actors and `coverageGaps.synthesisBlindSpots` — renders to a document containing nothing but a title and an empty Coverage Gaps heading.

**Evidence.**

```
Reproduced. `ReviewWorkspace` declares ['accountingEquations','diffTargets','mevSurfaces','coverageGaps','fuzzScaffolds','attackChecklist','offChainActors','crossContractAccounting','notes']; `_render_review_workspace` (render.py:1792-1838) handles only the first four, and its coverage-gaps key tuple is hardcoded to ('untestedRiskClusters','untracedTransferSites','zeroCoverageFunctions','unresolvedSuspicious','unguardedStateWriters') while `CoverageGapAgg` also declares 'synthesisBlindSpots'.

Rendering a fully populated workspace:
  RENDER: '# Review Workspace\n\n\n## Coverage Gaps\n\n'
  FUZZSCAFF-X False / ATTACKOBJ-X False / OFFCHAIN-X False / BLINDSPOT-X False / FLOW-X False / HAZ-X False / XCHAIN-RISK False

All seven probe tokens are absent; the only output is an empty `## Coverage Gaps` heading. The dropped fields are genuinely produced: semi_automated_review.py:2082 `ws.fuzzScaffolds = generate_fuzz_scaffolds(...)`, :2088 `ws.attackChecklist = ...`, :2097 `ws.offChainActors = ...`, :2103 `ws.crossContractAccounting = analyze_cross_contract_accounting(...)`, and :832 `gaps.synthesisBlindSpots.append(rc)`. `CrossContractAccountingReport` alone carries flows/invariantLinks/callbackHazards/feePropagationRisks/roundingPropagationRisks/crossChainMessageRisks/suspiciousFlows — an entire embedded report with no rendered representation.
```

**Suggested fix.** Add sections for `fuzzScaffolds`, `attackChecklist`, `offChainActors` and `crossContractAccounting` (flows / invariantLinks / callbackHazards / the three propagation-risk lists / suspiciousFlows), add 'synthesisBlindSpots' to the coverage-gaps key tuple at render.py:1830, and add a render test asserting a probe token from each new section appears.

**Verifier note.** CONFIRMED. I looked for a second renderer or a `.md` written elsewhere and found none — render.py:1792 is the sole `review-workspace.json` entry in `_RENDERERS`. The reviewer's quoted output ('# Review Workspace\n') is marginally wrong (an empty `## Coverage Gaps` heading is also emitted, which is arguably worse — it advertises a section and shows nothing), but the substance holds. Severity medium is fair: the JSON retains everything, so no downstream phase is misled, but the human-facing markdown deliverable silently omits the majority of the analysis including the 12-objective attack checklist that `prepare_finding_proposal_tasks` treats as half the review work-queue.


## 63. [P4 lane routing] The Datalog review-lane router (p2->p4) is dead code — no CLI, MCP, or phase module calls it

**File:** `src/audit_core/review_routing.py:96`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (completeness-critic lane; not re-run through the adversarial verifier)

**Claim.** `review_routing.py` is documented as the auditable p2→p4 lane-selection mechanism and its ruleset (`src/audit_core/logic/rules/review_lanes.dl`) emits exactly the nine lanes `.claude/agents/manual-reviewer.md` fans out to. But `grep -rn "review_routing|route_from_artifacts|route_lanes|signals_from_fingerprint"` over the whole repo returns hits only in `review_routing.py` itself and `tests/test_review_routing.py`. Nothing in `cli.py`, `mcp_server.py`, `phase_inputs.py`, `mcp_phases.py`, any `phases/` module, `.claude/skills/p4-review/`, or `.claude/commands/review.md` invokes it, and no artifact records a `LaneDecision`. The lane fan-out in production remains procedural prose in the agent file, so the auditable/why-provenance property the module exists to provide is never realised — and the two defects above went unnoticed because only synthetic tests exercise it.

**Evidence.**

```
Run any audit: no `LaneDecision` ever reaches an artifact, no p4 tool consumes `route_from_artifacts`, and the routing rules are never evaluated. The module's 100% green test suite gives false assurance that lane routing is exercised.
```

**Suggested fix.** Either wire it (e.g. have `review_prep` or a new p4 tool call `route_from_artifacts(fingerprint, threat_model)` and record the decisions + `because` provenance in `review-prep.json`, with `.claude/agents/manual-reviewer.md` reading them), or delete it and its ruleset so the repo does not carry an unexercised routing engine.


## 64. [P4 tests] phase3-synthesis branches of aggregate_coverage_gaps and _infer_relevant_objectives are unprotected by tests

**File:** `tests/test_semi_automated_review.py:521`

**Severity:** medium · **Category:** test-gap · **Verification:** reproduced (adversarially verified)

**Claim.** The `if syn:` (phase3-synthesis) branches of `aggregate_coverage_gaps` and `_infer_relevant_objectives` — the production path when `phase3-synthesis.json` exists — have no test that exercises their loop bodies; gutting either leaves the entire 13,395-test suite green.

**Evidence.**

```
Mutation experiment on the real tree: inserted `syn = {}` as the first statement inside `if syn:` in `aggregate_coverage_gaps` (semi_automated_review.py:805) and replaced the `for entry in _as_list(syn.get("reviewPriorityQueue")):` loop in `_infer_relevant_objectives` (line ~1084) with `for entry in []:`.

  python -m pytest tests/test_semi_automated_review.py tests/test_review_prep.py tests/test_surface_sweep.py -q  →  249 passed
  python -m pytest -q --ignore=tests/test_pragma_precision.py --ignore=tests/test_property_solparse.py  →  13395 passed, 32 skipped in 79.99s

(The two ignores are unrelated: `hypothesis` is not installed in this container.)

Inspection confirms the mechanism: the three tests that do pass `phase3_synthesis` to `aggregate_coverage_gaps` (tests L1802, L1841, L1863) pass all-null values (`{"reviewPriorityQueue": None, "uncoveredRiskClusters": None, "unvalidatedHypotheses": None}`) so the label-building and blind-spot bodies never iterate; `test_infer_objectives_null_custody_findings` (L1835) enters `_infer_relevant_objectives`'s synthesis branch only via `custodyLeadCrossRef`, again with null queue/hypotheses. The branch is the production path — mcp_server.py loads `p3_automated_triage/phase3-synthesis.json` and threads it through `review_workspace`.
```

**Suggested fix.** Add tests passing a realistic `phase3_synthesis` (a `reviewPriorityQueue` entry with and without `boostReasons`, non-empty `uncoveredRiskClusters`, `unvalidatedHypotheses` with `riskCluster`/`hypothesis`) and assert the concrete `unresolvedSuspicious` labels (e.g. `"Vault.withdraw [onlyOwner]"`), `untestedRiskClusters` and `synthesisBlindSpots` contents, plus a `generate_attack_checklist` test whose objective relevance comes from `reviewPriorityQueue[].accessControl`/`boostReasons`.

**Verifier note.** CONFIRMED. I looked specifically for a test that would refute it (tests do exist that pass `phase3_synthesis`), but they are #1919 null-robustness tests whose fixtures make every synthesis loop body unreachable. Severity corrected down from high: nothing is currently wrong in production — this is an unprotected branch, not a defect, so it cannot be high under the "wrong security conclusion / crash / corrupted data" bar.


## 65. [P4 agent surface] p4 skill/command say "eight lanes" and omit spec-conformance-reviewer, so that lane never runs

**File:** `.claude/skills/p4-review/SKILL.md:23`

**Severity:** low · **Category:** docs-drift · **Verification:** reproduced (adversarially verified)

**Claim.** `.claude/skills/p4-review/SKILL.md:23,28-31`, `.claude/commands/review.md:14` and `CLAUDE.md:93` state "eight" p4 lane specialists and enumerate only eight, contradicting `.claude/agents/manual-reviewer.md:34-44`, which defines nine (including `spec-conformance-reviewer`) and mandates it whenever `expected-policies.json` has content.

**Evidence.**

```
`.claude/agents/manual-reviewer.md:34-44` lists NINE lanes, ending `- spec-conformance-reviewer — implementation vs the reconstructed intended policy (expected-policies.json)` and its Completeness paragraph: "`spec-conformance-reviewer` applies whenever `expected-policies.json` reconstructed any policy". `.claude/skills/p4-review/SKILL.md:23` says "fans out to its eight lane specialists" and its `## Completeness` (lines 28-31) enumerates 8 lanes; `.claude/commands/review.md:14` names the same 8; `CLAUDE.md:93` "fans out to eight review-lane specialists". `.claude/agents/spec-conformance-reviewer.md` exists (added in 5694dba together with surface_sweep) and `expected_policies` is a live p2 tool writing `p2_threat_modeling/expected-policies.json`. So the count discrepancy is objectively real.
```

**Suggested fix.** Change "eight" to "nine" and add `spec-conformance` (trigger: `expected-policies.json` reconstructed any policy) to the lane enumerations in `.claude/skills/p4-review/SKILL.md`, `.claude/commands/review.md:14`, and `CLAUDE.md:93`, so every agent-facing enumeration matches `manual-reviewer.md`'s Specialists list.

**Verifier note.** PARTIALLY REFUTED. The count/enumeration drift is real and verifiable, but the stated failure — "spec-conformance-reviewer is never spawned" — is not established. Both SKILL.md step 5 and review.md step 4 delegate the fan-out to the `manual-reviewer` lead, and the lead's own file (which is what is loaded when the lead is spawned) enumerates nine lanes and explicitly mandates spec-conformance whenever expected-policies.json has content. The dispatch decision is made from the lead's `## Specialists` section, not from the skill's prose count. Nothing in the code or agent config makes the lane unrunnable, so this is documentation inconsistency, not a review false-negative; severity high is inflated.


## 66. [P4 docs] `surface_sweep` missing from every p4 doc table; mcp-reference states p4 count 11 vs live 12

**File:** `docs/mcp-reference.md:257`

**Severity:** low · **Category:** docs-drift · **Verification:** reproduced (adversarially verified)

**Claim.** The generated reference docs are stale for p4: `docs/mcp-reference.md:257` states "(11)" and lists 11 tools where the live registry has 12, and `surface_sweep`/`surface-sweep`/`SurfaceSweep` is absent from `docs/mcp-reference.md`, `docs/cli-reference.md`, `docs/phases.md` and `docs/artifacts.md`.

**Evidence.**

```
Live introspection via the generator's own `collect_mcp()`: `total tools 212`, `p4 count 12`, list ends with `surface_sweep | Phase 4 — Enumerate every downstream consequence of each attacker-controlled / p...`. The generated extract writes `## `p4` (12)` and `### `SurfaceSweep`` and `### `surface-sweep` (aliases: ssw)`. In the committed docs: `docs/mcp-reference.md:257` reads "### `p4` — Manual review (11)" with an 11-row table and no `surface_sweep`; `grep -rn 'surface_sweep|surface-sweep|SurfaceSweep' docs/` returns only an unrelated `docs/reporting.md` hit; `docs/cli-reference.md:207-219` has no `surface-sweep`/`ssw` row; `docs/phases.md` p4 table/Produces list omits it.
```

**Suggested fix.** Re-run `PYTHONPATH=src python .claude/skills/sync-references/generate_references.py` and fold the p4 rows from the extracts into `docs/mcp-reference.md` (heading 11→12 plus the `surface_sweep` row), `docs/cli-reference.md` (`surface-sweep` | `ssw`), `docs/phases.md` p4 table + Produces, and `docs/artifacts.md` (`SurfaceSweep`).

**Verifier note.** CONFIRMED as drift, failure scenario REFUTED. The counts and missing rows are exactly as claimed. But the claimed consequence — an agent skipping `surface_sweep` because the docs don't corroborate the checklist — is contradicted by `.claude/commands/audit.md:25`, which states "**That checklist is the surface you run against**" and relegates `docs/phases.md` to corroboration; `.claude/skills/p4-review/SKILL.md:16` independently names `surface_sweep` in the Run steps. The "missing golden sample" sub-claim is refuted as a defect: golden templates under `src/audit_core/json/` exist for only a subset of artifacts (expected-policies.json, correlation.json, graph-analysis.json and ~30 others also have none), so its absence is the norm, not a p4-specific gap.


## 67. [P4 CLI] review-prep tracebacks on a corrupt/truncated upstream artifact instead of degrading

**File:** `src/audit_core/cli.py:5050`

**Severity:** low · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** _cmd_review_prep is the only Phase-4 CLI handler that reads its seven upstream artifacts with an unguarded json.load, so a malformed/truncated upstream artifact aborts the command with an uncaught JSONDecodeError while the identical MCP tool degrades to {} and completes — a graceful-degradation and CLI/MCP parity gap.

**Evidence.**

```
Reproduced. With `{bad json` in out/p1_fingerprinting/fingerprint.json:
  $ python -m audit_core.cli review-prep . --skip-tools --output-dir out
  json.decoder.JSONDecodeError: Expecting property name enclosed in double quotes: line 1 column 2 (char 1)  (exit 1, out/p4_manual_review not created)
Same corrupt file through the MCP twin: `asyncio.run(mcp_server.review_prep(repo='.', output_dir='out', skip_tools=True))` completes and writes ['review-prep.json','review-prep.md']. cli.py:5048-5067 is seven bare `if <p>.exists(): with open(<p>) as f: json.load(f)` blocks with no try; every sibling handler uses _load_json (cli.py:20-33) which catches JSONDecodeError/OSError and warns; mcp_server.review_prep uses _upstream -> _load_json_file (mcp_server.py:47-57) which swallows both.
```

**Suggested fix.** Replace the seven exists/open/json.load blocks with `x = _load_json(None, <path>, None, '<name>.json') or None`, matching every other handler in cli.py.

**Verifier note.** CONFIRMED — could not refute; no guard upstream and no test pins the raising behaviour. Severity lowered: the failure is loud and recoverable (fix or delete the artifact), causes no data loss or wrong security conclusion, and requires an already-corrupt upstream file.


## 68. [P4 CLI] review-prep / review-workspace (and the 4C collectors) can never write their .md sibling from the CLI

**File:** `src/audit_core/cli.py:8560`

**Severity:** low · **Category:** api-parity · **Verification:** reproduced (adversarially verified)

**Claim.** review-prep, review-workspace and the four 4C collectors have registered renderers and produce a .md via the MCP path, but their CLI parsers expose no --markdown flag (the handlers' getattr defaults to False), so the CLI can never emit review-prep.md / review-workspace.md / findings.md / suspicious-sites.md / exploit-candidates.md / untested-invariants.md.

**Evidence.**

```
Reproduced. `python -m audit_core.cli review-prep . --skip-tools --markdown` -> `audit-core: error: unrecognized arguments: --markdown`; run without the flag, audit-output/p4_manual_review contains only review-prep.json. The MCP twin on the same repo produced ['review-prep.json','review-prep.md'] (mcp_server._write_and_return renders unconditionally). p_rwp (cli.py:8550-8564) and p_rws (8583-8608) define no --markdown, while _cmd_review_prep:5080 and _cmd_review_workspace:5219 read `getattr(args, 'markdown', False)` -> always False. p_af (add-finding, 8666+) has no --markdown either and _cmd_add_finding calls _emit with no markdown kwarg. Renderers do exist: `from audit_core.render import _RENDERERS` shows True for review-prep.json, review-workspace.json, findings.json, suspicious-sites.json, exploit-candidates.json, untested-invariants.json.
```

**Suggested fix.** Add `--markdown` (action="store_true") to p_rwp, p_rws and the four 4C parsers and pass markdown=getattr(args,'markdown',False) in the collectors — or, together with the fix for finding [1], always render the .md from the persisted payload the way _write_and_return does.

**Verifier note.** CONFIRMED — could not refute. Severity is low: the JSON artifact is written correctly in both paths; only the rendered .md sibling is unreachable from the CLI.


## 69. [P4 schema] Scaffolded blank placeholder row persists in p4 recorder artifacts and renders in findings.md

**File:** `src/audit_core/json/p4_manual_review/findings.json:8`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (completeness-critic lane; not re-run through the adversarial verifier)

**Claim.** The blank-element convention in the golden templates is repo-wide, but every other phase's producer *overwrites* its artifact, so the placeholder disappears on first run. The Phase-4C recorders (`add_finding`, `add_suspicious_site`, `promote_to_exploit_candidate`) are the only producers that *load and append* to the scaffolded file (`manual_findings._load` → `_upsert_raw` → `_save({**raw, "findings": rows})`), and nothing filters the all-blank template row. After `audit-core init` the placeholder is therefore permanent in `findings.json`, `suspicious-sites.json` and `exploit-candidates.json`. No slice covered `init.py`'s interaction with the p4 recorders.

**Evidence.**

```
Verified: `init_output(out)` then `add_finding(p4, lane="access-control", title="Missing onlyOwner on setFee", severity="high", file="Vault.sol", line=10, status="confirmed")` leaves findings.json with two rows, the first being the all-empty template row. `render("findings.json", data)` emits a table row `|  |  |  |  | 0 |  |  |` and a detail section `###  — ` / `**Severity:**  | **Lane:**  | **Status:** ` above the real finding — a phantom empty finding in the reviewer-facing markdown.
```

**Suggested fix.** In `manual_findings._load` (or `_upsert_raw`), drop rows in which every value is falsy before appending — i.e. treat the scaffolded all-blank element as the placeholder it is — or have `init_output` scaffold the 4C recorder artifacts with empty lists like `untested-invariants.json` already does.


## 70. [P4 schema] Golden review-workspace.json omits synthesisBlindSpots and crossChainMessageRisks; renderer omits four top-level sections

**File:** `src/audit_core/json/p4_manual_review/review-workspace.json:41`

**Severity:** low · **Category:** docs-drift · **Verification:** reproduced (adversarially verified)

**Claim.** The golden template src/audit_core/json/p4_manual_review/review-workspace.json is missing `coverageGaps.synthesisBlindSpots` and `crossContractAccounting.crossChainMessageRisks` even though both are declared on the models and written by this module, and `_render_review_workspace` neither renders `synthesisBlindSpots` nor emits any section for fuzzScaffolds / attackChecklist / offChainActors / crossContractAccounting — so those results never reach the scaffolded template or the human-readable .md.

**Evidence.**

```
Verified against the live models:
  golden coverageGaps keys: ['untestedRiskClusters','untracedTransferSites','zeroCoverageFunctions','unresolvedSuspicious','unguardedStateWriters']
  fields(CoverageGapAgg) - golden -> {'synthesisBlindSpots'}
  fields(CrossContractAccountingReport) - golden -> {'crossChainMessageRisks'}
  fields(ReviewWorkspace) - golden -> set()   (top level is complete)
Both omitted fields are written by this module (gaps.synthesisBlindSpots at line 832; crossChainMessageRisks=cc_msg_risks at line 1997). render.py:_render_review_workspace (1792-1840) iterates the hardcoded tuple ('untestedRiskClusters','untracedTransferSites','zeroCoverageFunctions','unresolvedSuspicious','unguardedStateWriters') and has no branch for fuzzScaffolds, attackChecklist, offChainActors or crossContractAccounting.
```

**Suggested fix.** Add `"synthesisBlindSpots": []` and `"crossChainMessageRisks": []` to the golden, extend the coverage-gaps key tuple in render.py:1831-1833, add renderer sections for the four unrendered top-level lists, and strengthen test_golden_artifact_loads_with_zero_field_miss to also assert no model field is absent from the golden.

**Verifier note.** CONFIRMED. tests/test_artifact_io.py:220 test_golden_artifact_loads_with_zero_field_miss checks the golden->model direction (unknown_keys == []), which is blind to a model field missing from the golden, so nothing catches this. Severity low: the omission affects the scaffold template and the rendered .md, not the produced JSON, which does carry both fields.


## 71. [P4 schema] Golden review-workspace.json misses synthesisBlindSpots and crossChainMessageRisks that the producer emits

**File:** `src/audit_core/json/p4_manual_review/review-workspace.json:50`

**Severity:** low · **Category:** docs-drift · **Verification:** reproduced (adversarially verified)

**Claim.** The golden src/audit_core/json/p4_manual_review/review-workspace.json omits `coverageGaps.synthesisBlindSpots` and `crossContractAccounting.crossChainMessageRisks`, both of which the producer really emits, so `init_output` scaffolds an incomplete canonical shape and `validate._check_template_shapes` — which type-checks only keys present in the template — can never type-check those two fields.

**Evidence.**

```
Ran `schema_report` for all nine p4 goldens against their models:
  review-workspace.json missing= ['coverageGaps.synthesisBlindSpots','crossContractAccounting.crossChainMessageRisks'] unknown= []
  untested-invariants.json missing= ['invariants.category','invariants.description','invariants.id','invariants.source'] unknown= ['meta']
  (all seven others: missing= [])

Both fields are really produced: semi_automated_review.py:832 `gaps.synthesisBlindSpots.append(rc)` and :1997 `crossChainMessageRisks=cc_msg_risks`. The guard hole is exactly as described — tests/test_init.py:229-255 `test_template_keys_match_model` asserts `tmpl_keys - model_keys == set()` recursively but only `_model_top_keys(cls) - set(tmpl_data.keys()) == set()` for the reverse direction (top-level only), and tests/test_artifact_io.py:236 asserts only `rep.unknown_keys == []`, never `rep.missing_keys`.
```

**Suggested fix.** Add `"synthesisBlindSpots": []` to `coverageGaps` and `"crossChainMessageRisks": []` to `crossContractAccounting` in the golden, and extend `tests/test_init.test_template_keys_match_model` to assert `_model_keys_recursive(cls) - tmpl_keys == set()` for nested paths, not just top-level.

**Verifier note.** CONFIRMED — reproduced exactly, and I verified neither test can catch it. Severity downgraded from medium to low: this is scaffolding/documentation drift with a hypothetical validation consequence (a producer emitting `synthesisBlindSpots` as a string would slip through `_check_template_shapes`, which only iterates the *template's* keys at validate.py:129), not an actual wrong or lost value in any real run — the producer emits both fields correctly and `from_dict` supplies model defaults for the missing template keys.


## 72. [P4 MCP] MCP apply_finding_proposals types proposals as list, so the #1924 bare-dict tolerance is unreachable from MCP

**File:** `src/audit_core/mcp_server.py:3734`

**Severity:** low · **Category:** api-parity · **Verification:** reproduced (adversarially verified)

**Claim.** The MCP `apply_finding_proposals` tool declares `proposals: list`, so pydantic rejects the bare-dict and `{"proposals": [...]}` shapes with a ToolError before `_normalise_proposals` runs; the #1924 tolerance is reachable only via the CLI/direct-call path, and there is no MCP- or CLI-level test for either finding-proposals command.

**Evidence.**

```
Reproduced against the real server object:

  inputSchema.properties.proposals → {"items": {}, "title": "Proposals", "type": "array"}

  bare proposal dict  → ToolError: 1 validation error ... proposals: Input should be a valid list [type=list_type]
  {"proposals": [...]} → ToolError: 1 validation error ... proposals: Input should be a valid list
  bare list           → OK, findingsAdded F-001

`_normalise_proposals` (finding_proposals.py:192-201) does accept all three shapes, and tests L263/L287 pin the bare-dict and sentinel cases at the function level.

Refuting context the claim omits: the tolerance is NOT dead code — the CLI path reaches it. `_cmd_finding_proposals_apply` (cli.py:4322-4334) does `proposals = _load_json(args.proposals, ...)` and passes the parsed JSON straight through, so a `--proposals` file containing `{"proposals": [...]}` or a lone proposal object is handled exactly as #1924 intended.
```

**Suggested fix.** Widen the MCP parameter to `proposals: list | dict` so `_normalise_proposals` can do its job, and add MCP-level tests (mirroring `test_add_finding_mcp_tool`) for all three accepted shapes plus the nothing-found sentinel, plus CLI tests for `finding-proposals-prepare`/`-apply`.

**Verifier note.** PARTIALLY REFUTED, so severity drops from medium to low. The MCP rejection is real and reproducible, but (a) the tool's own docstring says "*proposals* is a list of objects", so a compliant agent passes a list; (b) the failure is a loud, self-describing ToolError, not the silent drop the #1924 fix was written to prevent; and (c) the tolerance is live on the CLI path, so it is not unreachable overall.


## 73. [P4 MCP] apply_finding_proposals overwrites finding-proposals-applied.json, wiping runs[]

**File:** `src/audit_core/mcp_server.py:3760`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** Both apply_finding_proposals entrypoints re-write finding-proposals-applied.json with the bare FindingProposalApplyResult after _append_apply_provenance has written the accumulating payload, so the `proposals` payload and the `runs[]` audit trail added by #1924 never survive either entrypoint.

**Evidence.**

```
Reproduced. Two successive `await mcp_server.apply_finding_proposals(repo=..., proposals=[...])` calls leave top-level keys ['addedCount','findingsAdded','notes','sitesAdded','skipped'] and runs length 0. Control, calling finding_proposals.apply_finding_proposals twice directly: keys ['addedCount','findingsAdded','notes','proposals','runs','sitesAdded','skipped'], runs length 2. Mechanism: _append_apply_provenance (finding_proposals.py:230-259) writes {**result, 'proposals':…, 'runs': [*prior, this]}, then apply_finding_proposals returns the bare result.to_dict() (line 364) which mcp_server.py:3759-3761 hands to _write_and_return; cli.py:4335 does the same via _emit.
```

**Suggested fix.** Read back p4/finding-proposals-applied.json after _apply_fp and pass that dict to _write_and_return (same for cli.py:4335), or have apply_finding_proposals return the provenance payload it wrote. Add a test asserting two successive applies leave len(runs) == 2.

**Verifier note.** Could not refute. Severity lowered from medium to low: nothing downstream consumes this artifact (grep for 'finding-proposals-applied' shows only the two writers, the artifact-registry entry, and render.py), so the loss is confined to human-readable provenance, and the per-run findings themselves are intact in findings.json.


## 74. [P4 MCP] Phase-9 p4-findings fallback is content-based in MCP, presence-based in the CLI

**File:** `src/audit_core/mcp_server.py:4337`

**Severity:** low · **Category:** api-parity · **Verification:** reproduced (adversarially verified)

**Claim.** The three Phase-9 MCP tools fall back to p7 triaged-findings when p4 findings.json is present-but-empty, while the CLI twins fall back only when the p4 file is absent, so the same audit-output yields different remediation verdicts depending on entrypoint.

**Evidence.**

```
Reproduced. With p4_manual_review/findings.json = {"findings": [], "notes": ""} and p7_severity_triage/triaged-findings.json = {"findings":[{"id":"F-1","title":"real bug"}]}: cli._load_json(None, p4/findings.json, p7/triaged-findings.json, ...) → {'findings': [], 'notes': ''} (it returns the first *existing* path, cli.py:27-33); the MCP idiom `f = _upstream(...p4...); if not f.get('findings'): f = _upstream(...p7...)` → {'findings': [{'id':'F-1',...}]}. Present in all three p9 MCP tools (4336-4338, 4422-4424, 4461-4463) vs cli.py 5341-5344/5466-5468/5516-5518. The empty-but-present state is reachable: finding_proposals.apply_finding_proposals([], output_dir=p4) unconditionally writes {"findings": [], "notes": ""} (verified).
```

**Suggested fix.** Share one rule: add a _load_findings_with_fallback(output_dir) used by both entrypoints (content-based is the better semantic), or declare the p7 fallback in phase_inputs so the parity test binds them.

**Verifier note.** Could not refute the divergence. Severity lowered from medium to low: it requires the fairly narrow state of a present-but-empty p4 findings.json alongside a populated p7 artifact, and the degraded side (CLI) fails safe — it verifies nothing rather than asserting a wrong result. phase_inputs.PHASE_INPUTS['remediation_check'] declares only the p4 artifact, so the parity test genuinely cannot see this.


## 75. [P4 MCP] set_phase silently accepts an unknown selector and hides the tool surface

**File:** `src/audit_core/mcp_server.py:5674`

**Severity:** low · **Category:** robustness · **Verification:** reproduced (adversarially verified)

**Claim.** set_phase performs no validation of its selector, so a typo or a plausible-but-wrong group id (e.g. 'p4-review', 'P4', '4') silently collapses the visible surface to the 13 always-on core tools while the call reports success.

**Evidence.**

```
Reproduced: set_phase('p4') → {'activeGroups': ['p4'], 'visibleToolCount': 25}; set_phase('P4') / set_phase('p4-review') / set_phase('4') → visibleToolCount 13 with activeGroups ['P4'] / ['p4-review'] / ['4'] and no error. set_phase('all') restores 212. parse_phase_selector (mcp_phases.py:114-125) only splits on commas/whitespace and returns the tokens; active_tool_names keeps only matching groups plus ALWAYS_ON_GROUPS.
```

**Suggested fix.** Intersect the parsed tokens with set(_GROUP_MAP.values()) | ALWAYS_ON_GROUPS; on an unknown token return {'error': ..., 'knownGroups': [...]} (or at least an 'unknownGroups' field) and leave _active_groups unchanged; case-normalise pN selectors.

**Verifier note.** Could not refute — there is no validation anywhere between set_phase and the gating filter. Kept at the claimed low: the response does surface activeGroups and visibleToolCount (13 vs 25 is visible in the same payload), nothing is lost persistently, and set_phase('all') recovers instantly; no artifact or finding is affected.


## 76. [P4 async-composition lane] Async lane's reentrancy rule is unreachable on real p1 output

**File:** `src/audit_core/phases/p4_manual_review/async_composition_review.py:27`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_classify`'s keyword rules are matched against p1's six fixed group labels, so the `reentrancy`/high rule can never fire in the real pipeline and four of the six labels (`bridge-message`, `governance-proposal`, `vesting-cliff`, `two-step-ownership`) fall through to the generic ordering/medium/unknown default with boilerplate invariant text — identical output for every bridge/governance protocol.

**Evidence.**

```
`_classify` over p1's six fixed labels: withdrawal-queue→('double-claim','claim','high'), bridge-message→('ordering','unknown','medium'), epoch-settlement→('double-claim','claim','high'), governance-proposal / vesting-cliff / two-step-ownership→('ordering','unknown','medium'). End-to-end on a LayerZero-style `lzReceive` + `requestWithdraw`/`claimWithdraw` contract, `build_async_boundaries` → `run_async_composition_review` produced AC002 `{site:'bridge-message', hazard:'ordering', lifecyclePhase:'unknown', severity:'medium'}` with the canned default invariant.
```

**Suggested fix.** Either have `build_async_boundaries` carry the matched identifiers (an `evidence`/`matches` list) and classify on those, or add the six p1 labels explicitly to `_HAZARD_RULES`. Add a test feeding real `build_async_boundaries` output through the lane.

**Verifier note.** Could not refute the mechanics: `build_async_boundaries` (fingerprinting_questions.py:2249) emits only the six group labels, none of which contains a rule-1 keyword, and grep confirms it is the only producer of `asyncBoundaries`. Severity corrected down: the boundary and its files are still listed for review, so this is a hazard-labelling/prioritisation degradation (rules written for a richer pattern format), not a missed site; whether `bridge-message` *should* be reentrancy/high rather than ordering is partly an opinion.


## 77. [P4 review-prep] Solidity discovery has no test/mock/node_modules exclusion and is silently empty outside four fixed dirs

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:47`

**Severity:** low · **Category:** convention · **Verification:** reproduced (adversarially verified)

**Claim.** The `.sol` walkers driven by `_sol_dirs` apply no test/mock/node_modules segment exclusion, so `contracts/test/mocks/*.sol` fixtures are scanned and produce mock transfer sites and mock unguarded writers in `review-prep.json`; and when none of the four candidate directories exist (e.g. `packages/*/contracts/`), 4A.1/4A.2/4A.5 all return `[]` with no `skippedReason` distinguishing "no sources found" from "clean scan".

**Evidence.**

```
Both halves executed against the real functions:

  (1) Hardhat layout `contracts/test/mocks/MockToken.sol` ->
      scan_transfer_sites(...) = [TransferSite(file='contracts/test/mocks/MockToken.sol', line=1, function='f', transferType='ERC20-safeTransfer', ...)]
  (2) Monorepo layout `packages/core/contracts/Vault.sol` ->
      _sol_dirs(repo) = []; scan_transfer_sites = []; extract_auth_surface = [] (no skippedReason, no distinguishing log)

The Rust sibling `_rs_source_files` (53-59) does exclude `target`/`test`/`tests`; I confirmed the cited comparators exclude by path segment: `standard_static_analyzers.py:1338` (`{"test","lib","node_modules"} & set(parts)`), `mutation_testing.py:243` (`test/ tests/ lib/ node_modules/ mock`), `fork_delta.py:649` (`_SKIP_DIRS = {"lib","node_modules","out",".git","test","tests","mocks"}`).
```

**Suggested fix.** Apply a shared segment-based exclusion (`{"test","tests","mocks","lib","node_modules","out","cache","script"}` over `p.relative_to(repo).parts`) in the `.sol` walkers, matching `standard_static_analyzers.py:1338`; fall back to a repo-wide `rglob("*.sol")` with the same exclusions when no candidate dir exists, and record a reason when the file set is empty.

**Verifier note.** Could not refute the behaviour. Severity downgraded medium→low and I note the framing is partly a convention argument: restricting to `src/contracts/solidity/protocol` is a repo-wide convention (`fork_delta.gather_sources` scans only `src/` and `contracts/` too), so the monorepo blindness is shared, not p4-specific. The genuinely p4-specific gap is the missing test/mock segment exclusion, which the three cited modules all apply and p4 does not.


## 78. [P4 review-prep] `_strip_line_comment` is not string aware and truncates at a `//` inside a URL literal

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:133`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_strip_line_comment` locates `//` without skipping string literals, so on the default rg paths a line containing a URL literal has everything after `https://` discarded before the pattern re-check, silently dropping genuine transfer/gas hits later on that line.

**Evidence.**

```
`_strip_line_comment('        emit URI("https://api.x/"); selfdestruct(payable(o));')` -> `'        emit URI("https:'`. The `selfdestruct(` is discarded before the rg-path re-check at lines 309 / 1325, so a genuine hit after a URL literal is dropped. `line.find("//")` has no literal handling, unlike `_strip_sol_comments` used by the Python paths.
```

**Suggested fix.** Make `_strip_line_comment` skip `"`/`'` literals (with `\\` escape handling), or drop it in favour of re-checking the `_strip_sol_comments`-processed source line (which also fixes the block-comment false positive in claim 5).

**Verifier note.** CONFIRMED. Same root cause as claim 5 (the rg-path re-check is a weaker comment stripper than the Python path's) but the opposite direction — a false negative rather than a false positive. Severity kept at low: it needs a `//`-containing string literal on the same line as a pattern hit.


## 79. [P4 review-prep] transferSites/gasPatterns ordering is nondeterministic across runs when ripgrep is installed

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:303`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_scan_transfer_rg` and `_gas_rg` append results in ripgrep's unordered parallel-walk emission order (no `--sort path`), and nothing downstream sorts, so `review-prep.json`'s `transferSites`/`gasPatterns` arrays are ordered nondeterministically across runs on any tree large enough for rg to parallelise — and differ from the deterministic ordering the pure-Python fallbacks produce.

**Evidence.**

```
Reproduced with the repo's real `_scan_transfer_rg` on ripgrep 14.1.0 against a 600-file / 30-subdir tree — 8 consecutive invocations, md5 of the ordered (file,line,type) sequence:

    0 63e1dfe591188de6f7026be618bbd435 600
    1 0bda245eb38de09711026b00fc9872bb 600
    ... 2879cad16d902c955497450533aa3cab 600
    distinct: 8

Every run returned the same 600 sites in a different order. The `rg` invocations at lines 292-297 and 1307-1312 pass no `--sort`; `_dedup_sites` (397-405) is order-preserving; `grep -n sort` over the module shows sorting only on the Python-fallback globs (368, 768, 1347) and the unrelated `decorated.sort` at 1464.
```

**Suggested fix.** Pass `--sort path` to both `rg` invocations, or sort before returning: `sites.sort(key=lambda s: (s.file, s.line, s.transferType))` in `_scan_transfer_rg` and `(file, line, pattern)` in `_gas_rg`, matching the Python fallbacks.

**Verifier note.** Could not refute — reproduced directly. Severity downgraded medium→low: the *set* of findings is identical every run (all 8 runs returned exactly 600 sites); only the ordering churns. No security conclusion changes, and no downstream consumer I could find slices `transferSites` by index. The remaining harm is diff noise between runs and the rg-present/rg-absent ordering divergence.


## 80. [P4 review-prep] ripgrep output order is non-deterministic, so review-prep.json differs on every run

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:303`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_scan_transfer_rg` (line 303) and `_gas_rg` (line 1318) consume ripgrep's multi-threaded stdout without `--sort` and never sort the resulting lists, so `review-prep.json` emits the same transfer/gas sites in a different order on every run — and in a different order again when `rg` is absent and the sorted pure-Python fallback runs.

**Evidence.**

```
Reproduced on a 120-file tree with rg on PATH:
  transfer distinct orders: 6 (of 6 runs), n sites 120
  same as set: True
  first3 run0 [('src/C48.sol',13,...),('src/C21.sol',13,...),('src/C49.sol',13,...)]
  first3 run5 [('src/C58.sol',13,...),('src/C43.sol',13,...),('src/C90.sol',13,...)]
  gas distinct orders: 6
Also confirmed rg vs pure-Python fallback disagree on order: `_scan_transfer_rg` first3 [C58,C90,C43] vs `_scan_transfer_py` first3 [C0,C1,C10]; `equal order: False  same set: True`. `rg` is invoked without `--sort` (line 291-296) and neither `_dedup_sites` nor `_resolve_functions` sorts. docs/architecture.md:18 does state "the same inputs and installed tools give the same artifacts".
```

**Suggested fix.** Sort before returning: `_resolve_functions(_dedup_sites(sorted(sites, key=lambda s: (s.file, s.line, s.transferType))), repo)` in `_scan_transfer_rg`, and sort `_gas_rg` results by `(file, line, pattern)`. This also makes the rg and Python paths agree.

**Verifier note.** Confirmed mechanically. Downgraded because the *content* is provably identical as a set on every run (`sorted(a)==sorted(b)` -> True) — no finding appears, disappears, or changes. The impact is diff churn in a re-audit/golden-JSON comparison, not a wrong security result.


## 81. [P4 review-prep] Python scan paths number lines with splitlines(), diverging from the "\n" numbering rg uses

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:377`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** Six line-numbering loops still use `str.splitlines()`, which additionally breaks on \f, \v, \x1c-\x1e, \x85 and U+2028/2029, so any source containing one of those bytes makes every subsequently reported `TransferSite.line` / `GasPattern.line` off by one relative to real (and ripgrep's) numbering — meaning the same file yields different line numbers depending on whether `rg` is installed.

**Evidence.**

```
Reproduced the exact divergence:

    src = 'contract T {\n\x0c\n    function f() external { token.safeTransfer(to, amt); }\n}\n'
    _scan_transfer_py -> TransferSite(file='src/T.sol', line=4, ...)
    src.split('\n') index of the safeTransfer line -> 3
    rg -n safeTransfer /tmp/T.sol -> '3:    function f() external { token.safeTransfer(to, amt); }'

Confirmed the six cited call sites still use `text.splitlines()`: 377 (`_scan_transfer_py`), 1359 (`_gas_py`), 253 (`_scan_transfer_rs`), 1289 (`_gas_rs`), 589 (`_auth_rs`), 992 (`_wasm_upgrade_check`) — while `_resolve_functions` was explicitly changed to `.split("\n")` with the #1918 rationale at lines 327-331.
```

**Suggested fix.** Replace `text.splitlines()` with `text.split("\n")` at lines 253, 377, 589, 992, 1289 and 1359, matching the fix already applied in `_resolve_functions` (line 331).

**Verifier note.** Could not refute; reproduced with a 1-line offset against both the real line and rg's numbering. Severity stays low as claimed — it needs a form-feed/vertical-tab/NEL/U+2028 byte in the source, which is rare in Solidity, and it only shifts reported line numbers.


## 82. [P4 review-prep] Python scan paths use `splitlines()` for line numbering, disagreeing with rg and the real file

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:377`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_scan_transfer_py` and `_gas_py` number lines with `str.splitlines()`, which splits on form feed / vertical tab / U+2028 etc., so on sources containing those bytes every subsequent finding's `line` is shifted relative to the real file and to the rg path — the same defect already fixed in `_resolve_functions`.

**Evidence.**

```
On a file whose line 2 contains a form feed inside a string literal (`string s = "page\x0cbreak";`), with `selfdestruct(payable(owner));` on real line 4: `_gas_py -> [(5, 'selfdestruct')]` while `_gas_rg -> [(4, 'selfdestruct')]`. `_scan_transfer_py` (line 377) and `_gas_py` (line 1359) both use `text.splitlines()`, which breaks on `\x0b\x0c\x1c-\x1e\x85  `; `_resolve_functions` (line 331) was explicitly changed to `.split("\n")` for exactly this reason and `test_resolve_functions_aligns_on_newline_not_formfeed` pins that fix — but only for that function.
```

**Suggested fix.** Use `text.split("\n")` in `_scan_transfer_py` and `_gas_py` (and for consistency `_scan_transfer_rs`/`_gas_rs`/`_auth_rs`/`_wasm_upgrade_check`), matching the fix at line 331, and extend the existing form-feed regression test to cover them.

**Verifier note.** CONFIRMED, including the inconsistency with the already-applied fix at line 331. Severity kept at low: it requires an exotic byte in the source, and the effect is an off-by-N line locator rather than a missed or fabricated finding.


## 83. [P4 review-prep] `_MODIFIER_RE` records only the LAST modifier: `onlyOwner whenNotPaused` becomes `whenNotPaused`

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:411`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** When a function carries more than one recognised modifier, `_MODIFIER_RE` emits only the last one (`onlyOwner whenNotPaused` -> `['whenNotPaused']`), so the AuthEntry's modifier list is incomplete; the function is still correctly counted as guarded.

**Evidence.**

```
`_MODIFIER_RE.findall("function pause() external onlyOwner whenNotPaused { p = true; }")` -> `[('pause', 'whenNotPaused')]`. End to end, `_auth_py` on that contract returns `[AuthEntry(file='src/P.sol', function='pause', modifiers=['whenNotPaused'], stateVarsWritten=[])]`. Greedy `[^{]*` backtracks to the rightmost alternation hit, and the single non-overlapping match consumes the rest of the tail so no second entry follows.
```

**Suggested fix.** Capture the whole signature tail once (as `_FUNC_SIG_RE` does) and `re.findall` all access-control tokens from it, emitting one AuthEntry per function with the complete modifier list.

**Verifier note.** CONFIRMED as behaviour, but the reviewer overstates the consequence. Severity lowered from medium to low: the entry still has a non-empty `modifiers` list, so semi_automated_review.py:883-887 does NOT flag the function as an unguarded state writer — the only loss is which modifier is named in the rendered table. No test pins multi-modifier handling.


## 84. [P4 review-prep] `_FUNC_SIG_RE` requires the `function` keyword, so `receive()`/`fallback()` are never scanned

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:423`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_FUNC_SIG_RE` matches only `function`-keyword declarations, so `receive()` and `fallback()` bodies are never inspected by `_scan_unguarded_writers` and their state writes never appear in the auth surface.

**Evidence.**

```
`_auth_py` on a contract whose only members are `receive() external payable { fee = msg.value; }` and `fallback() external payable { cap = 1; }` returned `[]`. `_FUNC_SIG_RE` starts with `function\s+(?P<name>\w+)`, and `_scan_unguarded_writers` iterates only its matches, so bodies of `receive`/`fallback`/`constructor` are never inspected.
```

**Suggested fix.** Extend the pattern to `(?:function\s+(?P<name>\w+)|(?P<special>receive|fallback))\s*\(`, treating `receive`/`fallback` as implicitly external when parsing the signature tail; leave `constructor` out to avoid noise.

**Verifier note.** CONFIRMED. Severity lowered from low-medium to low: `receive`/`fallback` are unguarded by construction and their 'unguarded state write' is normally intended deposit accounting, so the omitted rows are low-signal; `constructor` is not externally reachable post-deployment and would be noise if included.


## 85. [P4 review-prep] Per-line `_RS_STATE_WRITE_RE` misses rustfmt-wrapped `env.storage().instance().set(...)` chains

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:468`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_rs_state_vars_written` applies `_RS_STATE_WRITE_RE` line by line, so a rustfmt-wrapped storage chain matches nothing; a `pub fn` whose only writes are wrapped chains registers zero state writes and is classified as a read-only getter and dropped from the auth surface.

**Evidence.**

```
`_auth_rs` on a file with a wrapped chain (`env.storage()\n    .instance()\n    .set(&DataKey::Admin, &new_admin);`) and an inline equivalent returned `[('set_admin_inline', [], ['DataKey'])]` only. Per-line probes: `'        .set(&DataKey::Admin, &new_admin);' -> False`, `'        .instance()' -> False`, `'    env.storage()' -> False`. `_rs_state_vars_written` iterates `for line in window`, so no alternative can span the newline; with `state_vars == []` and no `require_auth`, `_auth_rs` deliberately skips the function as a getter (line 615).
```

**Suggested fix.** Run `_RS_STATE_WRITE_RE` over `"\n".join(window)` (its `\s*` around the `.` separators already spans newlines) and derive the write target from the joined match, instead of scanning line by line.

**Verifier note.** CONFIRMED. Severity lowered from medium to low: it requires the function's writes to be *exclusively* wrapped chains, and the typical `env.storage().instance().set(&DataKey::Admin, &v);` (58 chars) fits well inside rustfmt's width, so wrapping only occurs with longer key/value expressions.


## 86. [P4 review-prep] _auth_rs skips any `pub fn` whose signature wraps across lines, dropping it from the auth surface

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:577`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_auth_rs` requires the entire `pub fn name(params)` header to sit on one physical line, so a rustfmt-wrapped signature is never matched; the function is skipped, `i += 1` walks into its body, and it is emitted neither as guarded nor as an unguarded state writer. `pub(crate) fn` is likewise unmatchable by the `pub(?:\s+\w+)?` alternation.

**Evidence.**

```
Ran the claimed input through `_auth_rs`:

    pub fn set_admin(
        env: Env,
        new_admin: Address,
    ) {
        env.storage().instance().set(&DataKey::Admin, &new_admin);
    }
    pub fn burn(env: Env, from: Address, amount: i128) { from.require_auth(); env.storage().persistent().set(&from, &amount); }

    -> AuthEntry(file='src/lib.rs', function='burn', modifiers=['require_auth'], stateVarsWritten=['from'])

Only `burn`. `set_admin` — an unguarded storage write — is absent. Cause: `fn_body_re` (line 577) requires the full `pub fn name(params)` header including the closing paren, and it is searched against a single line (`m = fn_body_re.search(lines[i])`, line 592). Also confirmed `re.compile(r'pub(?:\s+\w+)?\s+fn\s+(\w+)\s*\(([^)]*)\)').search('pub(crate) fn foo(a: u32) {')` -> False. `grep -rn '_RS_PUB_FN_RE' src/` returns only its definition at line 453 — it is genuinely dead, so there is no fallback.
```

**Suggested fix.** Locate the name with `pub(?:\s*\([^)]*\))?\s+fn\s+(\w+)\s*\(` and find the body brace separately (as `_wasm_upgrade_check`'s any-visibility `fn_re` at line 977 does), matching against the joined remainder rather than one line; either use `_RS_PUB_FN_RE` or delete it.

**Verifier note.** Could not refute. Severity downgraded medium→low: this is a Soroban-only false negative in a *hint list* (authSurface), it drops individual functions rather than the whole surface, and it requires a signature wide enough for rustfmt to wrap — Soroban contract fns are typically short enough to fit one line.


## 87. [P4 review-prep] `_function_body` brace matching is not string-literal aware

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:674`

**Severity:** low · **Category:** parsing-soundness · **Verification:** reproduced (adversarially verified)

**Claim.** `_function_body` counts raw `{`/`}` with no string-literal awareness, unlike the deliberately literal-aware `_strip_sol_comments`, so an unbalanced brace inside a string literal either truncates a function body (hiding its state writes) or extends it past its closing brace (attributing a later function's writes to it).

**Evidence.**

```
`_auth_py` on a contract with `emit Log("closing brace } in message"); fee = id;` in `report()` and `emit Log("opening brace { here"); owner = msg.sender;` in `open()`, followed by an `onlyOwner` `later()` returned `[('later', ['onlyOwner'], []), ('open', [], ['owner', 'pause'])]`. `report` (a genuine unguarded writer of `fee`) is missing because its body terminates at the `}` inside the literal, and `open` is credited with `pause`, which is written by the guarded `later`. `_strip_sol_comments` blanks comments but deliberately preserves string literals, so `_function_body`'s raw `{`/`}` counting sees them.
```

**Suggested fix.** Run the brace counter over a string-blanked copy of the text (blanking is already offset-preserving in `_strip_sol_comments`), or make `_function_body` skip `"`/`'` literals with the same `\\` escape handling.

**Verifier note.** CONFIRMED, and more reachable than the reviewer's examples suggest — on-chain JSON/SVG metadata code (`abi.encodePacked('{"name": "', ...)`) contains unbalanced braces in literals routinely. Severity kept at low: it requires the stray brace to sit inside the candidate external non-view unguarded function itself (metadata builders are usually `view`, which is skipped before `_function_body` is called).


## 88. [P4 review-prep] _state_vars_written counts local-variable assignments as state writes, flagging pure helpers as unguarded

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:709`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `_SOL_STATE_WRITE_RE` cannot distinguish a state-variable write from a reassignment/compound-assignment of an already-declared local, so an external non-view modifier-free function that only accumulates into a local (`total += amts[i]`) is emitted as an empty-`modifiers` AuthEntry and surfaces in 4B.4's `unguardedStateWriters` as a missing-access-control candidate.

**Evidence.**

```
Reproduced the claimed fixture against the real `_auth_py`:

    function quote(uint256[] calldata amts) external returns (uint256) {
        uint256 total;
        for (uint256 i; i < amts.length; ++i) {
            total += amts[i];
        }
        return total;
    }
    -> [AuthEntry(file='src/Q.sol', function='quote', modifiers=[], stateVarsWritten=['total'])]

`quote` touches no storage. The docstring at lines 437-441 argues a local *declaration* carries a type word that the leading-identifier classes cannot span — true, and `test_sol_tuple_declaration_not_flagged_as_write` pins only that case — but a *re*assignment of an already-declared local has no type word and matches `(?P<name>\w+)...\s*(?:<<=|>>=|[-+*/%|&^]?=(?!=)|\+\+|--)` identically to a storage write.
```

**Suggested fix.** Before returning, subtract identifiers declared with a type inside the same body (and the function's parameters) from `written`; ideally collect the contract's top-level state-variable declarations and count only writes whose base identifier is one of them and is not shadowed by a local.

**Verifier note.** Could not refute the mechanism. Severity downgraded medium→low: the emitting path `_scan_unguarded_writers` (738-751) already gates on external/public AND non-view/pure AND modifier-free, so the *pure* false positive requires a non-view external function that writes only locals and no storage (a router/batcher that only makes external calls). A function that legitimately writes storage would be listed anyway; the local merely pollutes `stateVarsWritten`. The function is also documented "best-effort".


## 89. [P4 review-prep] 4A.3 CVE scan returns [] identically for 'no scanner installed' and 'no vulnerabilities'

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:804`

**Severity:** low · **Category:** graceful-degradation · **Verification:** reproduced (adversarially verified)

**Claim.** `scan_dependency_cves` returns an empty list both when no CVE scanner is installed and when the dependency tree is genuinely clean, and neither `ReviewPrep.cveScan`, `ReviewPrep.notes`, nor `_render_review_prep` can distinguish the two — so the dependency lane cannot be reconciled as 'skipped'.

**Evidence.**

```
Reproduced with PATH=/nonexistent and a package.json declaring lodash 4.17.4:
  [4A] found 0 CVE findings
  cve result: []
Each scanner is gated on `which(...)`; `ReviewPrep.cveScan` (models.py:4239) is a bare `list[CveFinding]`; `grep -n notes automated_review_prep.py` -> no hits, so `ReviewPrep.notes` is never populated; `_render_review_prep` output above shows no CVE section at all for an empty list. `runner.tool_skip_reason`/`tool_envelope` exist and are unused in p4.
```

**Suggested fix.** Record the skip explicitly — populate `ReviewPrep.notes` (or a new `cveScanSkipped: list[str]`) from `tool_skip_reason('osv-scanner')` / `('npm')` / `('cargo-audit')`, and render 'skipped: <reason>' so an empty section is distinguishable from a clean one.

**Verifier note.** Confirmed. Downgraded from medium: unlike claim 3 nothing false-reassuring is *rendered* (the section is simply absent), so the failure mode is an ambiguous empty field during the phase-4 run/N-A/skipped reconciliation rather than a stated clean verdict.


## 90. [P4 review-prep] _npm_audit is untested and iterates a possibly-null `via` without a guard

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:825`

**Severity:** low · **Category:** test-gap · **Verification:** reproduced (adversarially verified)

**Claim.** `_npm_audit` has no test at all (unlike `_osv_scan` and `_cargo_audit`) and uses `info.get("via", [])`, which yields None for a present-but-null `via` and raises TypeError out of `scan_dependency_cves` — the same null-coalescing hardening its siblings received was never applied.

**Evidence.**

```
`grep -rn 'npm_audit' tests/test_review_prep.py` → no match; the siblings are tested (`_osv_scan` at L525/L539, `_cargo_audit` at L1343/L1362). `_npm_audit` is reached from `scan_dependency_cves` line 809-811 whenever package.json exists and npm is on PATH, and `scan_dependency_cves` is called unguarded at line 1569 of `run_automated_review_prep`.

The null-`via` behaviour reproduces with `run` patched:
  {"vulnerabilities": {"lodash": {"range": "<4.17.21", "severity": "high", "via": null}}}
    → RAISED TypeError 'NoneType' object is not iterable
  {"vulnerabilities": {"lodash": {..., "via": ["other-pkg"]}}}
    → [] (string entries degrade cleanly — the `isinstance(via, dict)` filter handles them)

Compare `_osv_scan`, which coalesces with `(v.get(...) or {})`; `_npm_audit` uses `info.get("via", [])`, which returns None (not the default) for a present-but-null key.
```

**Suggested fix.** Change to `info.get("via") or []` and add `_npm_audit` tests mirroring the `_osv_scan`/`_cargo_audit` pattern: a realistic `npm audit --json` payload asserting package/severity/cve/source, a `"via": null` case, a `"via": ["string-ref"]` case, and a malformed-JSON case asserting `[]`.

**Verifier note.** PARTIALLY REFUTED on impact, so severity drops from medium to low. The TypeError only triggers on a shape I could not establish npm actually emits — npm's audit v2 report defines `via` as an array, and the string-entry case the claim also worries about already degrades cleanly to `[]`. What is solidly real is the test gap: `_npm_audit` has zero tests while both siblings have them, and the `.get(key, default)`-vs-null hardening applied to `_osv_scan` was never applied here.


## 91. [P4 review-prep] `push-over-pull-payout` needs `for` and `.transfer(` on one line

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:1201`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The `push-over-pull-payout` label only fires when the loop body is written on the loop-header line, so idiomatic multi-line push-payment loops are reported (if at all) under the generic `unbounded-loop-over-length` label rather than the specific push-over-pull one.

**Evidence.**

```
`_gas_py` on a contract with both a normally formatted loop and a one-liner reported `push-over-pull-payout` only for the one-liner (line 9). But re-running with only the multi-line loop shows it is still reported, under a different label: `4 unbounded-loop-over-length | for (uint256 i = 0; i < users.length; i++) {`.
```

**Suggested fix.** Track loop-header lines and flag `.transfer(`/`.send(` occurring inside the brace-matched loop body, or run this single pattern over the comment-stripped whole file with a bounded `re.DOTALL` window.

**Verifier note.** PARTIALLY REFUTED. The pattern is indeed per-line and never fires on an idiomatic multi-line loop, but the reviewer's claim that 'the classic push-payment DoS is never reported' is wrong: the `unbounded-loop-over-length` pattern (line 1195) fires on the same loop header whenever the bound is a `.length`. Severity lowered from medium to low — the finding is surfaced, only under a less specific label, and is missed entirely only when the loop bound is a cached variable.


## 92. [P4 review-prep] `storage-array-delete` pattern matches no valid Solidity `delete` statement (dead detector)

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:1204`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `\bdelete\b.*\[\s*\]` requires a literal empty `[]` after `delete` on the same line, a form no valid Solidity `delete` statement produces, so the `storage-array-delete` gas/DoS heuristic never fires on real code.

**Evidence.**

```
Probed the literal pattern `\bdelete\b.*\[\s*\]`:
```
'delete users;'                                -> False
'delete balances[msg.sender];'                 -> False
'delete arr[i];'                               -> False
'for (uint i; i < a.length; i++) delete a[i];' -> False
'uint256[] storage a = arr; delete a;'         -> False
'delete uint256[] x;'                          -> True   (not valid Solidity)
```
The pattern requires an empty bracket pair after `delete` on the same line, which no real `delete` statement produces.
```

**Suggested fix.** Match the real forms, e.g. `\bdelete\s+[A-Za-z_]\w*(?:\[[^\]]*\])?\s*;`, optionally cross-checking the identifier against a `[]`-typed state variable if the intent is specifically array clearing.

**Verifier note.** CONFIRMED — the detector is effectively dead. Severity lowered from medium to low: nothing downstream asserts 'no storage-array-delete issues found'; the cost is one non-functional heuristic among fifteen, not a wrong conclusion. (A contrived line like `delete a; uint256[] memory b;` would match, so it is not literally unmatchable, just never matched by real `delete` usage.)


## 93. [P4 review-prep] _two_step_role_check ignores `repo` and returns passed=True when graph-analysis.json is absent

**File:** `src/audit_core/phases/p4_manual_review/automated_review_prep.py:1648`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_two_step_role_check` derives its verdict solely from `graph_analysis`, so when `graph-analysis.json` is missing or empty (run before graph-analysis, or a non-EVM target) `entries` is `[]` and the check returns `passed=True` — reporting an inconclusive result as a cleared check — while the `repo` parameter it is handed is never used for a source-level fallback.

**Evidence.**

```
Executed against the real function:

    _two_step_role_check(Path('/tmp'), {}) ->
      UpgradeCheck(tool='two-step-role-scan', passed=True,
                   findings=['No explicit role transfer mechanism identified in graph analysis traits.'])

`repo` appears only in the signature — it is referenced nowhere in the body (lines 1648-1687); the only input read is `(ga.get("traitAnalysis") or {}).get("authGraph", {}).get("entries") or []`. `check_upgradeability` appends it unconditionally at line 962, so it is always in `upgradeChecks`. The malformed-artifact sub-claim also reproduces:

    _two_step_role_check(Path('/tmp'), {'traitAnalysis': {'authGraph': 'oops'}})   -> AttributeError: 'str' object has no attribute 'get'
    _graph_analysis_upgrade_check({'callGraph': {'externalCalls': ['bad']}})       -> AttributeError: 'str' object has no attribute 'get'
```

**Suggested fix.** When `entries` is empty, return `passed=False` with an explicit "graph-analysis.json unavailable — two-step role check not performed" finding (or a skippedReason), and/or use the already-passed `repo` to regex the Solidity sources for `transferOwnership`/`acceptOwnership` pairs; guard the nested `.get` chain with `isinstance` checks.

**Verifier note.** Could not refute. Nuance that limits severity: `test_two_step_role_ignores_unrelated_transfer` (tests/test_review_prep.py:687) pins `passed is True` for the "no role-transfer mechanism found" branch when entries ARE present, so `passed=True` is the intended semantics for that branch — the defect is only that the artifact-missing case is indistinguishable from it. The findings string does disclose that nothing was identified, so a human reader is not actively misled; only a consumer keying on `passed` is. The AttributeError path requires an externally malformed `graph-analysis.json`, which audit-core itself writes schema-shaped.


## 94. [P4 business-logic lane] _norm_sev raises AttributeError on a non-string severity

**File:** `src/audit_core/phases/p4_manual_review/business_logic_review.py:36`

**Severity:** low · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** `_norm_sev`'s `(sev or "").strip()` short-circuits to a truthy non-string, so a hand-edited/LLM-authored `severity` of a non-string type in `recon.specDrift[]` or `threat-model.specDriftFindings[]` raises AttributeError and aborts the lane instead of degrading — breaking the module's graceful-degradation contract.

**Evidence.**

```
`run_business_logic_review({}, recon={'specDrift':[{'claim':'x','actual':'y','severity':3}]})` → `AttributeError: 'int' object has no attribute 'strip'`; `run_business_logic_review({}, threat_model={'specDriftFindings':[{'expected':'x','severity':['high']}]})` → `AttributeError: 'list' object has no attribute 'strip'`.
```

**Suggested fix.** `s = str(sev or "").strip().lower()`, plus a regression test passing `severity` as an int and as a list.

**Verifier note.** Reproduced; `_cmd_business_logic_review` (cli.py:5129-5152) has no try/except, so the subcommand aborts with a traceback and writes no artifact. Severity corrected down because every in-repo producer is typed `severity: str` (`SpecDriftFinding`, recon `specDrift`), so this needs a hand-edited or LLM-authored artifact — the module's other #1920 hardening covers container-shape malformation, not per-field types.


## 95. [P4 business-logic lane] flowSpec conformance re-scans the whole repo per spec token

**File:** `src/audit_core/phases/p4_manual_review/business_logic_review.py:327`

**Severity:** low · **Category:** perf · **Verification:** reproduced (adversarially verified)

**Claim.** `_item_found` runs a fresh `re.search` over a multi-megabyte whole-source haystack for every signal token of every spec item whose flow name doesn't resolve to a function body, and `_gather_source` has no size cap — measured 13.2 s for the real 12-flow catalog on a 17.8 MB tree, bounded but unnecessarily slow and memory-hungry.

**Evidence.**

```
Line 327 confirmed: `return any(re.search(rf"\b{re.escape(t)}\b", haystack) for t in toks)`. Measured on a 500-file / 17.8 MB Solidity tree: `_gather_source` 0.39 s producing a 17,791,779-char string; synthetic non-matching flow names -> 10 flows 6.25 s, 20 flows 10.69 s, 40 flows 19.41 s (linear). BUT the pipeline's flow count is bounded: `_FLOW_SPECS` is a 12-entry dict (evm) / `_SOROBAN_FLOW_SPECS` 10 entries, deduped by key in `_match_flow_specs`, so 'depositFlow'/'200 flowSpecs' is unreachable. Real catalog run: `real catalog on 17.8MB: 13.22 s  12 items`. Also most catalog names ('deposit','withdraw','redeem','borrow','repay','upgrade','transfer','mint','burn','approve') DO match `function <name>(`, so `_function_body` succeeds and the small-body haystack is used; only 'reward claim','governance execute','bridge receive','emergency pause','flash loan','cross-contract invoke' fall back to whole-source.
```

**Suggested fix.** Precompute `_signal_tokens(source)` / `_signal_tokens(guards)` / `_signal_tokens(emits)` once and make `_item_found` a set-membership test; add a per-file and total size cap to `_gather_source`.

**Verifier note.** The O(flows x items x tokens x repo_bytes) mechanism is real and the scaling reproduces, but the reviewer's headline scenario is refuted: flowSpecs come from a fixed 12/10-entry template catalog deduped by key, so '200 reconstructed flowSpecs -> ~6 minutes' cannot occur through the pipeline, and the reviewer's own claim that reconstructed names 'normally do not' match a function is wrong for 10 of the 12 EVM templates.


## 96. [P4 lifecycle lane] _TERMINAL_STATE_RE never matches compound state names

**File:** `src/audit_core/phases/p4_manual_review/lifecycle_review.py:42`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `_is_terminal` regex-searches the lowercased name with `\b`-anchored stems, so compound state names (`PositionClosed`, `VaultSettled`, `POSITION_CLOSED`) fail the terminal check and are forced to `no-exit`/high — currently only reachable via a hand-supplied attack-surface.json, but a latent inflation source and asymmetric with the anchor-free `_IN_PROGRESS_RE`.

**Evidence.**

```
`_is_terminal(name, False)`: Closed→True, Settled→True, but PositionClosed→False, VaultSettled→False, LoanLiquidated→False, OrderCancelled→False, AuctionEnded→False, POSITION_CLOSED→False, position_closed→False, Position_Closed→False. `run_lifecycle_review({'lifecycle':[{'state':'PositionClosed','entryFunctions':['closePosition'],'exitFunctions':[]}]})` → `hazard: 'no-exit', severity: 'high'`.
```

**Suggested fix.** Tokenise with the existing `_words(name)` (which already handles camelCase and all-caps runs) and stem-match each token, instead of regex-searching the lowercased string. Extend `test_lifecycle_terminal_state_not_high` with `PositionClosed` / `POSITION_CLOSED` / `VaultSettled`.

**Verifier note.** The regex behaviour is confirmed (`name.lower()` destroys the camelCase boundary and `_` is a word character, so `\b` only matches at string start). Severity corrected down sharply because the scenario is not reachable through the pipeline today: the only producer, `build_lifecycle`, emits either enum states with empty entry/exit (dropped by the line-166 guard) or the three fixed names `Paused` / `Uninitialized → Initialized` / `Emergency/Migration`. It requires a hand-authored `--attack-surface`, and would only become pipeline-reachable if the enum-state drop is fixed.


## 97. [P4 lifecycle lane] LifecycleReviewItem drops the upstream `files`, so a hazard carries no location

**File:** `src/audit_core/phases/p4_manual_review/lifecycle_review.py:171`

**Severity:** low · **Category:** traceability · **Verification:** reproduced (adversarially verified)

**Claim.** `run_lifecycle_review` discards the `files` list that `build_lifecycle` populates for every state (added by #1766), and `LifecycleReviewItem` has no field for it — so lifecycle hazards ship without a file pointer, unlike the sibling async lane which carries and renders `files`.

**Evidence.**

```
`models.LifecycleReviewItem` (models.py:2562-2572) has no `files` field and `run_lifecycle_review` never reads `s.get("files")`; the emitted items in my /tmp/c7 pipeline run contain no file key even though `build_lifecycle` returned `files: ["src/V.sol"]` for both states. By contrast `AsyncReviewItem` carries `files` and `_render_async_composition` prints a Files column, while `_render_lifecycle_review` has none.
```

**Suggested fix.** Add `files: list[str] = field(default_factory=list)` to `LifecycleReviewItem` and the `lifecycle-review.json` golden template, populate it via `_as_str_list(s.get("files"))`, and add a Files column to `_render_lifecycle_review`.

**Verifier note.** Could not refute; it is a straightforward data-loss/inconsistency between two lanes in the same phase. Kept low: the information is recoverable from `attack-surface.json`, and the item still names the state and its entry/exit functions, so the reviewer is not left with nothing.


## 98. [P4 4C recorders] `_next_id` reuses a deleted finding's id, re-pointing stale downstream references at a different bug

**File:** `src/audit_core/phases/p4_manual_review/manual_findings.py:112`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_next_id` derives the next sequence number solely from the ids currently present, so deleting the highest-numbered finding by hand causes the next `add_finding` to reissue that id, silently re-pointing any `exploit-candidates.json` / `triaged-findings.json` / report reference at an unrelated bug instead of leaving a detectably dangling reference.

**Evidence.**

```
Reproduced: added F-001/F-002/F-003, `promote_to_exploit_candidate(findingId="F-003", title="C", attackPath="x")`, removed the F-003 row from findings.json, then `add_finding(title="D", ...)`. Result:
  findings: [('F-001','A'), ('F-002','B'), ('F-003','D')]
  exploit-candidates.json: [{'findingId': 'F-003', 'title': 'C', 'attackPath': 'x', ...}]
`_next_id` (l.118-128) computes `max(existing numeric suffixes) + 1` from the *current* rows only; nothing persists a high-water mark.
```

**Suggested fix.** Persist a monotonic high-water mark in the artifact (a top-level `"nextFindingSeq"` carried forward by `_save`) and seed `_next_id` from `max(high_water, observed_max)` so an id is never reissued after a deletion.

**Verifier note.** CONFIRMED as behaviour, but severity corrected from medium to low. No tool in the package deletes a finding — the deletion step in the repro is a manual JSON edit, so this is not reachable through the pipeline itself. The consequence described (a stale `findingId` silently resolving to an unrelated finding rather than dangling) is real but requires that out-of-band edit.


## 99. [P4 4C recorders] An explicit `finding_id` matching nothing falls through to the site match and renames an existing finding

**File:** `src/audit_core/phases/p4_manual_review/manual_findings.py:208`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** When `finding_id` is supplied but matches no existing record, `add_finding` still falls through to the `(file, line, title)` site match and overlays the caller's id onto the matched pre-existing finding, silently renaming it and orphaning any `exploit-candidates.json.findingId` / p7 / p8 reference keyed to the old id.

**Evidence.**

```
Reproduced:
  add_finding(p, title="Reentrancy", file="V.sol", line=10, severity="High", description="orig")  # -> F-001
  add_finding(p, finding_id="F-999", title="Reentrancy", file="V.sol", line=10, severity="High", description="second")
findings.json now holds exactly one record with "id": "F-999"; F-001 is gone.
Code: l.204 `idx = _match_index(existing, ("id",), (finding_id,)) if finding_id else None` leaves `idx` None when the id is unknown; l.208-209 then runs the site match unconditionally on `(file, line, title)`; l.210-214 sets `fid = finding_id` (first branch of the `or` chain); `_upsert_raw` overlays `id` onto the matched row.
```

**Suggested fix.** When `finding_id` is supplied, do not fall through to the site match: either upsert on the id alone (appending a new record when the id is unknown), or record/raise a conflict when the requested id differs from the id of the record already at that site.

**Verifier note.** CONFIRMED mechanically — I could not find a guard, and no test covers an explicit-but-unknown id colliding with an existing site (`test_add_finding_explicit_id_upserts` only re-uses a known id). Severity corrected down from medium to low: it requires an agent to invent a finding id for a site that already has a differently-id'd finding, and the record's content is preserved (only its handle changes), so downstream joins dangle rather than resolving to wrong data — and `validate`'s id-join check can catch a dangling reference.


## 100. [P4 4C recorders] add_finding with a new explicit finding_id at an existing site rewrites that finding's ID

**File:** `src/audit_core/phases/p4_manual_review/manual_findings.py:208`

**Severity:** low · **Category:** test-gap · **Verification:** reproduced (adversarially verified)

**Claim.** When `finding_id` is supplied but matches no existing record, `add_finding` still falls through to the `(file, line, title)` site match and overwrites the matched record's `id` with the caller's id — so a prior finding's identifier silently disappears, breaking any cross-phase reference (exploit-candidates `findingId`, severity decisions) to it. Neither semantics is pinned by a test.

**Evidence.**

```
Reproduced exactly:

  add_finding(p, title='Reentrancy', file='V.sol', line=10, severity='Low',  description='first')
    → [{'id': 'F-001', ... 'severity': 'Low', 'description': 'first'}]
  add_finding(p, title='Reentrancy', file='V.sol', line=10, severity='High', description='second', finding_id='F-042')
    → [{'id': 'F-042', ... 'severity': 'High', 'description': 'second'}]

One record, id F-042; F-001 is gone. Mechanism is as described: `idx = _match_index(existing, ("id",), (finding_id,))` returns None (no F-042), then the `(file, line, title)` site match at line 208-209 finds row 0, and `fid = finding_id or ...` prefers the caller's explicit id over the matched row's id. tests/test_manual_findings.py covers `finding_id`-matches-existing and site-match-without-id, but not the cross case (no `F-abc` / `_next_id` ValueError test either — only `test_next_id_tolerates_null_id_and_non_dict_entries` at L432).
```

**Suggested fix.** Decide and pin the semantics: either skip the site match when an explicit `finding_id` was given and did not match (append as a new record), or keep the matched record's existing `id` and overlay only the other fields. Add the cross-case test plus the missing `_next_id` non-numeric-suffix edge.

**Verifier note.** CONFIRMED as behaviour, severity corrected down from medium to low. This is arguably the intended upsert semantics — the docstring at line 200 says "an explicit finding_id, or the same (file, line, title) site, updates the existing record in place", and treating one site as one finding is defensible. The harm scenario requires a caller to supply a *new, non-existent* id for a site that already has a different id, which is an unusual call pattern; and the failure is a stale cross-phase reference, not corrupted finding content.


## 101. [P4 review-workspace] extract_accounting_equations scans comment text, so NatSpec prose becomes AccountingVar entries

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:272`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** 4B.1 matches `_ACCOUNTING_RE` and `_SHARE_EQUATION_RE` against raw source lines with no comment stripping (block comments are never handled anywhere in 4B.1), so NatSpec prose naming totalAssets/totalSupply/balanceOf creates AccountingVar entries for a contract that declares none — and those fabricated variables then feed `_pass4_invariant_linking` and `_pass5_callback_hazards`. Separately, only the first accounting term per line is captured, so `amount * totalSupply / totalAssets` records totalSupply and drops totalAssets.

**Evidence.**

```
Reproduced on a contract that declares neither variable:
  /** @notice totalAssets() is not implemented here; see Vault.sol.
   *  @dev totalSupply is tracked by the token contract. */
  contract Doc { uint256 public x; }
  -> Doc [('totalAssets','totalAssets'), ('totalSupply','totalSupply')]
Secondary claim also reproduced: `_ACCOUNTING_RE.finditer('uint256 shares = amount * totalSupply / totalAssets;')` yields ['totalSupply','totalAssets'], but line 272-274 uses `.search()` and records only the first.
```

**Suggested fix.** Run the 4B.1 loop over a comment-blanked copy of the text that preserves line numbering (replace `//` tails with empty strings and block-comment bodies with equal-length blank lines rather than using `_strip_comments`, whose DOTALL `/*...*/` removal collapses lines), and switch line 272-274 to `_ACCOUNTING_RE.finditer(line)` so every term on a line is captured.

**Verifier note.** CONFIRMED. The 4B.1 line loop tests the raw `line`; `_strip_comments` (543) is defined in this module but never called from 4B.1, and the `line.split('//',1)[0]` slice at 293 is used only for the rounding test, so neither `//` nor `/* */` comment text is excluded from the accounting or share-equation scans. Severity kept at low: unlike the import-path issue (#1), this needs a contract that *documents* those exact ERC-4626 identifiers without owning them (an interface, router or doc stub), and the fabricated variables only feed the heuristic invariant-linking / callback-hazard passes rather than any status verdict.


## 102. [P4 review-workspace] Rust rounding scan lacks the Solidity path's `//` code-slice guard, so trailing comments false-positive

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:387`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `_extract_rs_accounting` runs `_RS_ROUNDING_RE` against the whole raw line and only skips full-line `//` comments, so an inline trailing comment or a `/* … */` comment containing a division produces a fabricated `suspiciousRounding` entry — and an `AccountingEquation` for a crate that has none, which then feeds `_pass3_rounding_propagation`.

**Evidence.**

```
Reproduced:

  src/lib.rs: `pub fn poke(env: Env) { let flag = true; // uses a / b; }`
  -> src ['src/lib.rs:2: let flag = true; // uses a / b;'] , variables []

  src/lib.rs: `let n = 1; /* ratio a / b; */` and `let p = env.foo(); // see docs/api;`
  -> src ['src/lib.rs:2: let n = 1; /* ratio a / b; */',
          'src/lib.rs:3: let p = env.foo(); // see docs/api;']

Line 387 searches the raw `line` and only guards `line.strip().startswith("//")`; the Solidity branch at 293 uses `line.split("//",1)[0]`, a divergence pinned as intended on the Solidity side by tests/test_semi_automated_review.py:1894.
```

**Suggested fix.** Mirror the Solidity path: strip `/* … */` from the file text first, then search `line.split("//", 1)[0]`, dropping the now-redundant `startswith("//")` guard; add the `.rs` counterpart of `test_rounding_ignores_trailing_comment`.

**Verifier note.** CONFIRMED. The Rust branch never slices the pre-comment code, so a trailing `//` or an inline `/* … */` containing a division registers as a suspicious-rounding site, and since the equation is created from `rounding_hits` alone (393) it manufactures an accounting equation for a crate with no arithmetic.


## 103. [P4 review-workspace] _function_extent counts braces inside string literals, truncating the extent and faking missingProtection

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:572`

**Severity:** low · **Category:** parsing-soundness · **Verification:** reproduced (adversarially verified)

**Claim.** `_function_extent` counts `{`/`}` characters with no string-literal or comment awareness, so a brace inside a string literal in a function body either truncates the extent — hiding the function's own slippage/deadline guards and producing a false `missingProtection="both"` — or extends it into the next function, letting a neighbour's guards mask a real finding.

**Evidence.**

```
Reproduced verbatim:

  contract Router { function withdraw(uint256 amt) external {
      emit Note("closing brace: }");
      uint256 minOut = quote(amt);
      require(out >= minOut, "slippage");
      require(block.timestamp <= deadline, "expired"); } }

  _function_extent(lines, 1) ->
    '    function withdraw(uint256 amt) external {\n        emit Note("closing brace: }");'
  detect_mev_surfaces -> [('withdraw', 'both')]

The extent stops at the string-literal `}` (depth hits 0 at 572/575), so the in-body `minOut` and `deadline` guards are never seen.
```

**Suggested fix.** Blank string literals and comments (a small scanner tracking `"`/`'` and `//`/`/* */` state, replacing their contents with spaces) before counting braces, and add a regression test with a `}` inside a revert/emit string plus in-body `minOut`/`deadline` guards asserting no surface is reported.

**Verifier note.** CONFIRMED, but the trigger is uncommon in practice: it needs an unbalanced brace inside a string literal in the function body. `_strip_comments` is applied only after the slice (696), so it cannot help either.


## 104. [P4 review-workspace] aggregate_coverage_gaps silently drops a suspicious finding whose title is present-but-null

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:845`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** In the raw-triage fallback of `aggregate_coverage_gaps`, a suspicious entry carrying `"title": null` yields `None` from the chained `dict.get` defaults, fails the `isinstance(raw_label, str)` guard, and is dropped from `unresolvedSuspicious` entirely rather than falling back to its `detector` — silently under-reporting unresolved leads, including the highest-confidence one after the sort.

**Evidence.**

```
Reproduced:
  aggregate_coverage_gaps(triage={'suspicious':[{'title': None, 'detector':'reentrancy-scan', 'confidence':0.9}]})
    -> unresolvedSuspicious == []
  aggregate_coverage_gaps(triage={'suspicious':[{'detector':'reentrancy-scan'}]})
    -> unresolvedSuspicious == ['reentrancy-scan']
```

**Suggested fix.** `raw_label = _as_str(item.get('title')) or _as_str(item.get('detector')) or str(item)` and drop the now-redundant isinstance guard.

**Verifier note.** CONFIRMED. `item.get('title', item.get('detector', str(item)))` only falls back when the key is *absent*; a stored `None` is returned, the `isinstance(raw_label, str)` guard at 846 rejects it, and the item is dropped with no counter or note. This is the same present-but-null class the module added `_as_str` for (line 136-146), and the sort at 839-843 runs first so the dropped item may well be the highest-confidence one. Severity low is correct: only the raw-triage fallback branch is affected (the synthesis branch already uses `_as_str`), and it needs a triage.json that serialises an unset title as null.


## 105. [P4 review-workspace] No degradation signal: absent slither and missing upstream artifacts both yield a silently-empty workspace

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:939`

**Severity:** low · **Category:** convention · **Verification:** reproduced (adversarially verified)

**Claim.** Phase 4B never populates the `notes` field that both `ReviewWorkspace` and `CrossContractAccountingReport` declare: when slither is absent (line 939) or every upstream artifact is missing, the module writes an all-empty review-workspace.json with `notes: ""`, indistinguishable from "analysed and clean", despite `runner.tool_skip_reason`/`SKIP_TOOLS_REASON` existing for precisely this.

**Evidence.**

```
With `which` patched to None (slither absent) and no upstream artifacts at all:
  {'acc': 0, 'diff': 0, 'mev': 0, 'fuzz': 0, 'checklist': 0, 'actors': 0, 'notes': ''}
  crossContractAccounting.notes: ''
The fields exist and are unused: fields(ReviewWorkspace) includes 'notes', fields(CrossContractAccountingReport) includes 'notes', and `grep -n notes semi_automated_review.py` matches only AttackChecklistItem.notes at line 1203 and a docstring word — neither model's `notes` is ever assigned. `runner.tool_skip_reason` (runner.py:81-95) exists as the repo-wide helper for exactly this, and neither the CLI (cli.py:5195) nor the MCP wrapper (mcp_server.py:2573) fills it in afterwards.
```

**Suggested fix.** Accumulate degradation reasons into `ws.notes` and `report.notes`: `tool_skip_reason('slither', skip_tools=skip_tools)` when the EVM fuzz path is skipped, plus one entry per upstream argument that arrived as None (graph_analysis, attack_surface, threat_model, phase3_synthesis, coverage_analysis, review_prep).

**Verifier note.** CONFIRMED as a real gap against the repo's stated contract ("every tool no-ops with a skippedReason when its binary is absent — surface it"). Line 939 gates the EVM fuzz path on `which('slither')` and returns [] with no record. Severity corrected medium -> low: this is a missing-observability convention violation rather than a wrong result — the artifact's emptiness is accurate, it just carries no explanation.


## 106. [P4 review-workspace] Declared scaffold/stub fields are never populated while the module docstring promises slither-prop/diffusc scaffolds

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:943`

**Severity:** low · **Category:** docs-drift · **Verification:** reproduced (adversarially verified)

**Claim.** Four declared fields consumed by the artifact contract are never written by this module: FuzzScaffold.scaffoldPath, DiffTarget.diffuscScaffold, AccountingEquation.propertyStubs (which render.py:1800 reads) and TokenFlowEdge.function (hardcoded "" at 1477/1489/1499, losing each transfer's call site) — so the module docstring's promise of diffusc / slither-prop scaffolds is unbacked and every peer phase that emits scaffolds sets scaffoldPath while 4B does not.

**Evidence.**

```
`grep -n 'scaffoldPath|diffuscScaffold|propertyStubs'` over semi_automated_review.py returns nothing — none of the three is ever assigned, though all three are declared: fields(FuzzScaffold) = ['contract','tool','scaffoldPath','invariantsCovered']; fields(DiffTarget) includes 'diffuscScaffold'; fields(AccountingEquation) includes 'propertyStubs'. `grep -n 'function=""'` returns lines 1477, 1489, 1499 — every TokenFlowEdge is constructed with an empty function. By contrast `scaffoldPath=` is assigned in p5 automated_test_prep.py, p5 semi_automated_testing.py, p5 two_instance_harness.py and p6 semi_automated_validation.py. render.py:1800 reads `eq.get('propertyStubs', [])` and therefore always prints nothing.
```

**Suggested fix.** Either emit real artifacts (write per-contract slither-prop/proptest stubs under audit-output/p4_manual_review/scaffolds/ and set scaffoldPath; populate TokenFlowEdge.function from the enclosing function using a `_function_extent`-style scan), or correct the module docstring and mark the unused fields reserved so the renderer and downstream consumers stop reading them.

**Verifier note.** CONFIRMED as stated, factually. Severity kept at low and the finding narrowed to what is verifiable: the always-empty `TokenFlowEdge.function` is a genuine data-completeness gap (the call site of every transfer edge is lost), while the three unset scaffold fields are defaulted-empty optionals whose only concrete harm is that the module docstring (lines 6, 9-10) advertises diffusc and slither-prop *scaffolds* that are never produced. The broader "nothing here is compilable" remark is an observation about scope, not a defect.


## 107. [P4 review-workspace] Off-chain `operator` lookbehind misses `address indexed operator`, so every ERC-721 yields bogus actors

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:1224`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The `(?<!address )(?:operator|executor|resolver)` pattern has no word boundaries and only one fixed-width lookbehind, so on a stock ERC-721 the `address indexed operator` event param, the `_operatorApprovals` mapping declaration and index expressions, and prose comments each produce an `operator` off-chain actor carrying the privileged-control-plane trust assumption — wrong for a user-delegated NFT approval, and duplicated per occurrence.

**Evidence.**

```
Reproduced on a stock ERC-721 fragment (ApprovalForAll event, `_operatorApprovals` mapping, setApprovalForAll, isApprovedForAll, a prose comment):

  [4B] found 5 off-chain actor references
  operator | src/NFT.sol 2   (event ... address indexed operator ...)
  operator | src/NFT.sol 3   (mapping declaration `_operatorApprovals`)
  operator | src/NFT.sol 5   (_operatorApprovals[msg.sender][operator] = approved;)
  operator | src/NFT.sol 8   (return _operatorApprovals[owner][operator];)
  operator | src/NFT.sol 11  (// the caller must be owner or approved operator)

Only the line-4 `address operator` parameter is suppressed. tests/test_semi_automated_review.py:2076 pins exactly that one shape (`function onERC721Received(address operator, ...)`), nothing more.
```

**Suggested fix.** Key the pattern on a control site rather than any occurrence — `\b(?:only)?(?:operator|executor|resolver)\b` for modifiers plus `msg\.sender\s*==\s*\w*operator` / `operator\s*=` for comparison/assignment — exclude declaration lines where the identifier follows a type token with optional `indexed`/`memory`/`calldata`/visibility in between, and strip comments first.

**Verifier note.** CONFIRMED, though the impact is advisory rather than a security conclusion. The single fixed-width `(?<!address )` lookbehind cannot cover `address indexed operator`, `_operatorApprovals`, or a prose comment, and `map_offchain_actors` scans raw lines.


## 108. [P4 review-workspace] Off-chain `operator` lookbehind misses `address indexed operator`, flagging every ERC-721/1155

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:1224`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The `operator|executor|resolver` off-chain-actor pattern uses a fixed-width `(?<!address )` lookbehind and no word boundaries, so the canonical `event ApprovalForAll(address indexed owner, address indexed operator, bool approved)`, the `_operatorApprovals` storage mapping, and `@param operator` NatSpec all match — every ERC-721/1155 target gets fabricated `operator` OffChainActorEntry rows carrying the "privileged control-plane actor; bound/timelock setters" trust assumption.

**Evidence.**

```
Regex behaviour reproduced:
  True  event ApprovalForAll(address indexed owner, address indexed operator, bool approved);
  True  mapping(address => mapping(address => bool)) private _operatorApprovals;
  True  /// @param operator the address which called safeTransferFrom
  False function setApprovalForAll(address operator, bool approved) external;   (intended suppression)
End-to-end on a file containing all four lines: map_offchain_actors -> 3 entries, all role='operator', anchored on the @param NatSpec line, the ApprovalForAll event and the _operatorApprovals mapping.
```

**Suggested fix.** Anchor and broaden the exclusion: `(?<!address )(?<!indexed )\b(?:operator|executor|resolver)\b`, plus a guard skipping lines whose code slice starts with `event`/`error` or is comment-only. Add the indexed-event line to the negative half of test_offchain_operator_require_detected_not_param.

**Verifier note.** CONFIRMED. The lookbehind `(?<!address )` is a fixed-width literal that only suppresses the exact `address operator` adjacency; the canonical ERC-721/1155 event inserts `indexed` between them, and `_operatorApprovals` is matched as a bare substring (the pattern has no `\b` anchors). map_offchain_actors also never strips comments, so `@param operator` matches too. test_offchain_operator_require_detected_not_param (tests:2076-2097) pins only the un-indexed `onERC721Received(address operator, ...)` param shape as excluded, so the indexed-event shape is untested — the code comment at line 1222-1223 claiming it "drops only the ERC-721/1155 address operator param shape" is inaccurate. Severity corrected medium -> low: the result is extra advisory entries in offChainActors with the matched source line quoted, not a suppressed detection or an escalated risk.


## 109. [P4 review-workspace] _contract_files substring match attributes unrelated contracts' transfers to a chain

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:1524`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified) · independently re-reproduced in the main review thread

**Claim.** The intentional `lc in p.stem.lower()` substring branch has no boundary condition, so any sibling whose stem contains a chain contract's name (Vault/VaultFactory, Pool/PoolManager) has its transfer edges credited to that contract — inflating `tokenTransfers` and potentially flipping `conservationStatus` for the chain; each call also re-walks the tree with a fresh `repo.rglob(ext)`.

**Evidence.**

```
Line 1524 confirmed: `if p.stem.lower() == lc or lc in p.stem.lower():`. Reproduced: `_contract_files(repo,'C1',False)` -> 31 files ['C1','C10','C100','C101','C102',...] on a 120-file tree. Those files are then handed to `_scan_file_for_transfers` and their edges credited to 'C1' plus 'C1' added to `contracts_with_transfers` (lines 1547-1552). However the substring branch is *explicitly intentional* — the docstring says the exclusion list exists 'so a MockVault.sol isn't picked up as an implementation of Vault by the substring match' — and tests/test_semi_automated_review.py:1987 `test_contract_files_excludes_mock` pins only the mock case, not the general precision boundary.
```

**Suggested fix.** Keep the recall but bound it: accept `p.stem.lower() == lc` or a suffix-restricted match such as `re.fullmatch(rf'{re.escape(lc)}(impl|v\d+|base|upgradeable)?', p.stem.lower())`, and hoist the `repo.rglob(ext)` listing into one cached index shared by pass 1 and pass 5.

**Verifier note.** Over-matching reproduced, but this is a deliberate recall-biased heuristic that the code documents and a test partially pins; the reproduction also leans on a synthetic C1/C10/C100 naming scheme that maximises the collision. Downgraded to low: the affected artifact (`CrossContractAccountingFlow`) is heuristic review guidance, not a finding.


## 110. [P4 review-workspace] contract_rounding assignment (not merge) drops a same-stem contract's rounding sites

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:1659`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_pass3_rounding_propagation` (1659) and `_pass2_fee_propagation` (1637) index rounding sites by `eq.contract`, which is the file *stem*, using assignment rather than merge — so when two in-scope files share a stem (contracts/v1/Vault.sol and contracts/v2/Vault.sol, deliberately kept as separate equations by #1919) only the last file's sites survive and `roundingSites` undercounts the chain's rounding surface.

**Evidence.**

```
Reproduced:
  eqs = [AccountingEquation('Vault', suspiciousRounding=['v1/Vault.sol:10: a/b']),
         AccountingEquation('Vault', suspiciousRounding=['v2/Vault.sol:20: c/d']),
         AccountingEquation('Router', suspiciousRounding=['src/Router.sol:5: e/f'])]
  _pass3_rounding_propagation(flows, eqs)
  risks: ["compounding-rounding: ['Vault','Router'] both have rounding on chain Vault → Router"]
  flows[0].roundingSites: ['Vault: 1 sites', 'Router: 1 sites']    # Vault should be 2
The two-equation precondition is real: test_same_stem_contracts_not_merged (tests:1999-2007) asserts `len(eqs) == 2` for src/v1/Vault.sol + src/v2/Vault.sol, and both carry contract='Vault' because line 307 sets `AccountingEquation(contract=sol.stem)` while only the dict key is the relative path.
```

**Suggested fix.** Use `contract_rounding.setdefault(eq.contract, []).extend(eq.suspiciousRounding)` in both passes, and hoist `_pass2`'s `contract_rounding` construction (1634-1637) out of the per-flow loop where it is currently rebuilt on every iteration.

**Verifier note.** CONFIRMED. Lines 1637 and 1659 both use plain assignment `contract_rounding[eq.contract] = eq.suspiciousRounding`, so the last equation with a given stem wins. Severity low is correct: the compounding-rounding risk still fires, only the site count is understated, and the trigger requires two in-scope files sharing a stem.


## 111. [P4 review-workspace] invariantLinks ordering is nondeterministic because chain_pairs is an unordered set of string tuples

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:1700`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** Three sites in this module emit set-iteration order into the artifact: `_pass4_invariant_linking` iterates the `chain_pairs` set (so `invariantLinks` order varies with PYTHONHASHSEED), `_pass1_token_flow_conservation` interpolates raw sets into `flow.note`, and `_contract_files` walks `repo.rglob` unsorted — so two runs over an unchanged repo produce a byte-different review-workspace.json with identical content.

**Evidence.**

```
Same 5-contract chain, five PYTHONHASHSEED values, five different orderings:
  seed=1 [('Alpha','Charlie','must-equal'), ('Bravo','Echo','must-equal'), ('Bravo','Charlie','derived-from'), ...]
  seed=2 [('Bravo','Echo',...), ('Alpha','Charlie',...), ('Alpha','Delta',...), ...]
  seed=3 [('Bravo','Charlie',...), ('Charlie','Delta',...), ('Alpha','Charlie',...), ...]
  seed=4 [('Alpha','Delta',...), ('Bravo','Charlie',...), ('Bravo','Echo',...), ...]
  seed=5 [('Alpha','Delta',...), ('Charlie','Delta',...), ('Alpha','Charlie',...), ...]
The note instance also reproduces across seeds:
  "Transfer at {'Alpha', 'Charlie', 'Bravo', 'Delta'} but not all contracts ({'Echo'})"
  "Transfer at {'Bravo', 'Charlie', 'Alpha', 'Delta'} but not all contracts ({'Echo'})"
```

**Suggested fix.** `for ca, cb in sorted(chain_pairs):` at 1700; format the note with `sorted(contracts_with_transfers)` / `sorted(set(contracts) - contracts_with_transfers)` at 1577-1580; and `for p in sorted(repo.rglob(ext)):` at 1516.

**Verifier note.** CONFIRMED for all three instances. Line 1691-1700 iterates `chain_pairs: set[tuple[str,str]]` directly; lines 1577-1580 interpolate raw `set` objects into the human-readable note; and `_contract_files` (1516) iterates `repo.rglob(ext)` unsorted while `_sol_files` (104) and `_rs_source_files` (111) both sort. `_pass6` at line 1840 uses `for c in sorted(uncovered)`, which does confirm the intended convention. Severity corrected medium -> low: only ordering changes, never content — no finding is added, dropped or mis-severitied; the impact is byte-level artifact churn in `/remediate` / reaudit_delta diffs.


## 112. [P4 review-workspace] invariantLinks order depends on set iteration, so review-workspace.json is not reproducible

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:1700`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_pass4_invariant_linking` iterates the `chain_pairs` set directly, so the order of `CrossContractInvariantLink` entries (and hence the `invariantLinks` array bytes) varies with CPython's per-process string-hash randomization.

**Evidence.**

```
Line 1700 confirmed: `for ca, cb in chain_pairs:` over `chain_pairs: set[tuple[str, str]]`. Reproduced across hash seeds with Alpha/Beta/Gamma equations and one chain crossing all three:
  seed 1 [('Alpha','Beta'),('Alpha','Beta'),('Alpha','Beta'),('Alpha','Gamma')]
  seed 2 [('Alpha','Gamma'),('Alpha','Gamma'),('Alpha','Gamma'),('Beta','Gamma')]
  seed 3 [('Beta','Gamma'),('Beta','Gamma'),('Beta','Gamma'),('Alpha','Gamma')]
  seed 5 [('Alpha','Gamma'),...]  seed 7 [('Beta','Gamma'),...]
The first-seen-order dedup at the end of the function preserves whatever order the set yielded.
```

**Suggested fix.** `for ca, cb in sorted(chain_pairs):`, and sort `vars_a.items()` / `vars_b.items()` if the caller's insertion order isn't guaranteed.

**Verifier note.** Confirmed. Downgraded to low for the same reason as claim 2: the link *set* is identical every run, so no analytic conclusion changes — only the serialized ordering of `invariantLinks` in review-workspace.json churns.


## 113. [P4 review-workspace] _pass5_callback_hazards emits one duplicate hazard per source occurrence of a variable

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:1754`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_pass5_callback_hazards` builds its per-contract variable index without deduplication from `eq.variables`, which holds one entry per matching source line, so a single logical hazard is emitted once per (matching file x variable occurrence): a vault reading `totalAssets` on N lines yields N byte-identical CallbackAccountingHazard records and an N-times-inflated headline count in the phase log. `_pass2_fee_propagation` duplicates the same way in `flow.feePoints`.

**Evidence.**

```
Reproduced on a Vault.sol mentioning totalAssets on 4 lines with an onFlashLoan callback, chain ['Vault','Strategy'] hasCallback=True:
  vars: [('Vault', ['totalAssets','totalAssets','totalAssets','totalAssets'])]
  callbackHazards: 4  ->  Vault totalAssets high  (x4, byte-identical)
The sibling case in _pass2 also reproduces: three fee-reward vars named 'fee' on Vault yield flow.feePoints == ['Vault: fee, fee, fee', 'Router: fee'].
```

**Suggested fix.** Build the index over `dict.fromkeys(...)` to dedupe while preserving first-seen order, in both `_pass5` (line 1751-1754) and `_pass2` (1614-1618), and dedupe the returned hazards on `(callbackPoint, staleVariable, contract)`.

**Verifier note.** CONFIRMED. `contract_acct_vars.setdefault(eq.contract, []).append(v.name)` (1754) has no dedup, and 4B.1 appends one AccountingVar per matching *line* (275-280), so the `for var in acct_vars` loop at 1782 fires once per occurrence per file. `_log` at 2004 reports `len(cb_hazards)` verbatim, so the headline count is inflated by the same factor. No test pins hazard multiplicity. Severity corrected medium -> low: the records are exact duplicates carrying no new information — inflated counts and redundant work items, not a wrong or missed finding. (Note the claim's example says risk='medium'; with hasCallback=True the duplicates are risk='high' — immaterial to the defect.)


## 114. [P4 surface-sweep] The `privileged` heuristic misfires both ways: per-user checks read privileged, custom-error guards unguarded

**File:** `src/audit_core/phases/p4_manual_review/surface_sweep.py:65`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The `privileged` heuristic mis-ranks in both directions: `_ACCESS_CHECK_RE`'s `require(msg.sender` alternative matches per-record ownership checks such as `require(msg.sender == positions[id].owner)` (marking a permissionless entrypoint privileged and demoting it out of rank 0), while neither pattern covers the 0.8.4+ `if (msg.sender != owner) revert X();` form nor non-`only*` auth modifiers such as Solmate's `requiresAuth` (marking genuinely gated entrypoints `attackerControlled: true`).

**Evidence.**

```
Both directions reproduced.
(a) /tmp/sc/repo11 `function withdraw(uint256 id, address to) external { require(msg.sender == positions[id].owner, "not yours"); ... }` ->
    withdraw priv True atk False  kinds ['external-call','state-write','value-transfer']
(b) /tmp/sc/repo10 `function setFee(uint256 newFee) external { if (msg.sender != owner) revert NotOwner(); ... }` -> setFee priv False atk True
    /tmp/sc/repo11 `function sweep(address to) external requiresAuth { ... }`               -> sweep  priv False atk True
Code: l.65-71 `_ACCESS_CHECK_RE` matches `require\s*\(\s*msg\.sender` (which a per-record ownership check satisfies) but has no `if (...) revert` alternative; `_MODIFIER_ACCESS_RE` matches only `only[A-Z]\w+` / `onlyRole(`. l.172-180 feed both into `privileged` and `attackerControlled`, which l.196-202 use as the primary ranking key.
```

**Suggested fix.** Add `if\s*\(\s*(?:msg\.sender|_msgSender\(\))\s*[!=]=` followed by `revert` to the guard patterns and add the common auth-modifier names (`requiresAuth`, `auth`, `restricted`, `authorized`, `onlyBy`) to `_MODIFIER_ACCESS_RE`; for the per-caller case, require the compared operand to be a bare/global authority rather than an indexed field (`x[...].owner`), or emit `privileged` as a tri-state (global / per-caller / none) so the ranking can distinguish them.

**Verifier note.** CONFIRMED in both directions — I could not refute either. Severity corrected from medium to low: `privileged`/`attackerControlled` only reorder the entrypoint list and set an advisory flag; every affected entrypoint is still enumerated with its full consequence list, and the artifact is explicitly a review-completeness map rather than a findings producer. This is heuristic imprecision in a regex-based ranker, not a wrong security conclusion.


## 115. [P4 surface-sweep] surface_sweep marks non-`only*` auth modifiers (requiresAuth / auth / restricted) attacker-controlled and ranks them first

**File:** `src/audit_core/phases/p4_manual_review/surface_sweep.py:69`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** Privilege detection recognises only `only[A-Z]*`/`onlyRole(` modifiers, so Solmate `requiresAuth`, DSAuth `auth`, and project-local lowercase guards yield `privileged=False, attackerControlled=True`, promoting admin-only entrypoints to the top of the surface-sweep ranking; no test covers a non-`only*` guard or the `public` visibility branch.

**Evidence.**

```
`_MODIFIER_ACCESS_RE = re.compile(r"\bonly[A-Z]\w+\b|\bonlyRole\s*\(")` over the signature tail, plus `_ACCESS_CHECK_RE` over the body. A modifier-guarded body has no inline `require(msg.sender`, so nothing rescues a modifier that isn't `only`+capital.

Reproduced via `run_surface_sweep` on /tmp/ss/src/Second.sol:
  setOwner (public requiresAuth)   → attackerControlled=True, privileged=False
  sweepIt  (external restricted)   → attackerControlled=True, privileged=False
  guarded  (external auth)         → attackerControlled=True, privileged=False
  onlyGuard(external onlyOwner)    → attackerControlled=False, privileged=True   ← only this one is classified correctly

The sort key (lines 196-202) ranks `attackerControlled` above non-attacker entrypoints, so these admin functions sort above genuinely permissionless ones. `python -m coverage run ... tests/test_surface_sweep.py` also confirms line 169 (`visibility == "public"`) is never executed by the suite: `104 stmts, 6 miss, 94%, Missing: 84, 101, 127, 136, 162, 169`.
```

**Suggested fix.** Broaden `_MODIFIER_ACCESS_RE` with the common auth-modifier vocabulary (`requiresAuth`, `auth`, `restricted`, `gated`, `onlyRole(...)`) and/or resolve the named modifier's own body for an access check; add tests asserting `privileged is True` / `attackerControlled is False` for `requiresAuth` and a lowercase custom guard, plus a `public`-visibility fixture.

**Verifier note.** CONFIRMED as behaviour; severity corrected down from medium to low. This is a known-shape heuristic limitation, not a data defect: the entrypoints are still enumerated with their full consequence list, only their `privileged`/`attackerControlled` labels and their rank position are wrong. The reviewer's harm claim ("inverting the review order") costs reviewer attention, nothing more — and audit-core's own docs frame these regexes as heuristics.


## 116. [P4 surface-sweep] `_param_names` returns the type for an unnamed parameter, putting `address`/`uint256` in `params`

**File:** `src/audit_core/phases/p4_manual_review/surface_sweep.py:106`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_param_names` takes the last whitespace-separated token as the parameter name, so an unnamed parameter (`function f(address, uint256)`) contributes its *type* to `params`, presenting `address`/`uint256` to the reviewer as if they were the entrypoint's attacker-controlled variable names.

**Evidence.**

```
Reproduced: `function noNames(address, uint256) external { balance[msg.sender] = 0; payable(msg.sender).transfer(1); }` yields `noNames ... params ['address', 'uint256']`.
Code l.113-115: `name = part.split()[-1]` then `if name.isidentifier()` — for a bare type the last (only) token is the type, and `"address".isidentifier()` is True, so it is accepted.
```

**Suggested fix.** Skip or placeholder a token that is the only token in its part, or that matches `^(address|bool|string|bytes\d*|u?int\d*)(\[\])*$` — emitting e.g. `"<unnamed#0>"` so the parameter still counts toward `attacker_controlled` without masquerading as a name.

**Verifier note.** CONFIRMED. Severity held at low: the downstream use of `pnames` is `attacker_controlled = bool(pnames) and not privileged`, and an unnamed parameter genuinely IS an attacker-controlled input, so the boolean stays correct — the defect is confined to the `params` array shown to the reviewer, where a type name is presented as a variable name.


## 117. [P4 surface-sweep] SurfaceConsequence.line is body-relative while EntrypointSweep.line is absolute

**File:** `src/audit_core/phases/p4_manual_review/surface_sweep.py:124`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `SurfaceConsequence.line` is a 0-based offset from the function body's opening brace while `EntrypointSweep.line` in the same record is a 1-based absolute file line; both are named `line`, models.py documents neither, and no test asserts a consequence line value.

**Evidence.**

```
`_consequences` computes `line = body.count("\n", 0, m.start())` (lines 124 and 133) — a 0-based count of newlines from the opening brace — while `EntrypointSweep.line` is `_line_of(text, pos)` (line 185), a 1-based absolute file line. models.py:4456-4460 declares `SurfaceConsequence.line: int = 0` with no note distinguishing it from `EntrypointSweep.line` (models.py:4468).

Reproduced on /tmp/ss2/src/First.sol (contract on line 1, `function setFee` on line 3, `fee = f;` on line 4):
  entrypoint line = 3   (absolute, correct)
  consequence   = {"kind": "state-write", "line": 1, "snippet": "fee = f;", ...}
(actual absolute line of that statement is 4)

tests/test_surface_sweep.py (read in full) asserts only `c["kind"]`; no test asserts any `consequence["line"]`, so neither interpretation is pinned.
```

**Suggested fix.** Thread the body's absolute start offset into `_consequences` and emit `_line_of(text, body_start + m.start())` so both fields are absolute 1-based file lines (also fixing the dedup key, which currently dedups by body-relative line); or rename the field to `bodyOffsetLine` and document it in models.py. Either way add a test asserting the exact line for a known fixture.

**Verifier note.** CONFIRMED, severity low as filed. I checked for a caller that rebases the offset — there is none; `run_surface_sweep` stores `cons` verbatim. The practical harm is bounded: surface-sweep.json is a review-completeness map and no p5/p6 consumer currently reads it (it has no renderer and no validate entry), so the mis-locator misleads a human reader rather than corrupting a downstream phase.


## 118. [P4 surface-sweep] SurfaceConsequence.line is a 0-based body offset, not a file line

**File:** `src/audit_core/phases/p4_manual_review/surface_sweep.py:124`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_consequences` emits `SurfaceConsequence.line` as a 0-based newline count relative to the function body, while the sibling `EntrypointSweep.line` in the same record is a 1-based file line — two coordinate systems under one undocumented field name, so a reviewer following a consequence line lands on unrelated source.

**Evidence.**

```
Lines 124 and 133 confirmed: `line = body.count("\n", 0, m.start())` where `body` starts at the opening brace, while `EntrypointSweep.line` uses `_line_of(text, pos)`. Reproduced with the reviewer's exact fixture (src/V.sol, contract at line 3, `function pull` at line 6, `balance[msg.sender] += amt;` at file line 7, transferFrom at 8, `.call("")` at 9):
  entrypoint "line": 6
  consequences: value-transfer line 2, external-call line 3, state-write line 1
models.py:4456-4460 `SurfaceConsequence` has a bare `line: int = 0` with no doc comment; tests/test_surface_sweep.py asserts only on kind/flags, so nothing pins the values.
```

**Suggested fix.** Pass the entrypoint's brace offset into `_consequences` and emit `_line_of(text, brace_offset + m.start())`; document the field in models.py.

**Verifier note.** Confirmed exactly, including the reproduced numbers. Downgraded to low: `surface-sweep.json` has no downstream consumer (grep shows only cli/mcp/tests reference it), so the cost is a reviewer jumping to the wrong line in a guidance map, not corrupted data reaching a later phase.


## 119. [P4 surface-sweep] surface-sweep.json is outside the p4 data contract: no golden template, no validator, no renderer, no docs

**File:** `src/audit_core/phases/p4_manual_review/surface_sweep.py:220`

**Severity:** low · **Category:** docs-drift · **Verification:** reproduced (adversarially verified)

**Claim.** surface-sweep.json is registered as a first-class p4 artifact (mcp_server.py:4726) and produced by both the CLI and MCP, but it is the only registered p4 artifact with no `render._RENDERERS` entry (so no `.md` sibling is ever written), and it also has no golden template under src/audit_core/json/p4_manual_review/ (so `validate._check_template_shapes` never shape-checks it and `init_output` never scaffolds it) and no `docs/artifacts.md` section.

**Evidence.**

```
Verified all four points programmatically. Cross-referencing the MCP artifact map against `render._RENDERERS` and the golden template directory:
  p4 artifacts in map: ['review-prep.json','surface-sweep.json','review-workspace.json','async-composition.json','lifecycle-review.json','business-logic-review.json','findings.json','suspicious-sites.json','exploit-candidates.json','untested-invariants.json','finding-proposal-tasks.json','finding-proposals-applied.json']
  without renderer: ['surface-sweep.json']
  without golden:   ['surface-sweep.json','finding-proposal-tasks.json','finding-proposals-applied.json']
`render('surface-sweep.json', {'entrypoints':[{'function':'f'}]})` returns `''`, so `_emit`/`_write_and_return` never write a `.md` sibling. `grep -rn 'surface-sweep|SurfaceSweep' docs/artifacts.md` → no hits. validate.py:106-129 iterates `templates/<phase>/*.json` only, so an artifact with no golden is never shape-checked; I confirmed by running `validate_audit_output` on an init'd tree (see claim 8) that only templated files are counted.
```

**Suggested fix.** Add `src/audit_core/json/p4_manual_review/surface-sweep.json` mirroring `SurfaceSweep`, register it in `tests/test_init._TEMPLATE_MODEL_MAP`, add `_render_surface_sweep` plus its `_RENDERERS` entry and the name in `tests/test_render.py`'s expected set, and add the `SurfaceSweep` section to `docs/artifacts.md`.

**Verifier note.** CONFIRMED on the facts, with one correction to the framing and a severity downgrade to low. The reviewer implies surface-sweep is uniquely outside the contract; in fact it is uniquely missing a *renderer*, but two other registered p4 artifacts (finding-proposal-tasks.json, finding-proposals-applied.json) also ship no golden template, so "no golden" is an existing repo pattern rather than a one-off violation. This is a completeness/consistency gap in ancillary tooling — no wrong output, no crash, no data loss — hence low, not medium.


## 120. [P4 render] _render_review_prep never renders synthesisLeads — the review work queue is absent from review-prep.md

**File:** `src/audit_core/render.py:1737`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_render_review_prep` renders 5 of `ReviewPrep`'s 6 content fields, omitting `synthesisLeads` — so the risk-ordered entry-point review queue produced by the 4A.6 synthesis bridge never appears in the human-facing review-prep.md, even though it is present in the JSON.

**Evidence.**

```
Reproduced:
  PREP RENDER: '# Review Prep\n\n'
for `render('review-prep.json', ReviewPrep(synthesisLeads=[{'entryPoint':'Vault.withdraw','finalPriority':9,'riskCluster':'accounting'}]).to_dict())`.

`ReviewPrep` fields are ['transferSites','authSurface','cveScan','upgradeChecks','gasPatterns','synthesisLeads','notes']; `_render_review_prep` (render.py:1737-1789) handles the first five then goes straight to `_notes(d)`. The field is really populated — automated_review_prep.py:1585 `prep.synthesisLeads = _extract_synthesis_leads(...)` — and is consumed programmatically at finding_proposals.py:118 `leads = review_prep.get("synthesisLeads")`.
```

**Suggested fix.** Add a `Synthesis Leads` table (entryPoint, finalPriority, riskCluster, forkChanged, boostReasons) sorted by `finalPriority` descending and capped at ~50 rows, plus a render test.

**Verifier note.** CONFIRMED, severity downgraded from medium to low. The omission is real and reproducible, but the impact is narrower than claimed: the primary consumer of `synthesisLeads` is `prepare_finding_proposal_tasks`, which reads the JSON (finding_proposals.py:118) and is entirely unaffected; only a human reading the rendered markdown loses the queue. This is one missing field in a convenience rendering, not lost or corrupted data.


## 121. [P4 render] Three p4 lane renderers raise TypeError on `items: null`, a value validate.py declares legal

**File:** `src/audit_core/render.py:2951`

**Severity:** low · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** `_render_async_composition`, `_render_lifecycle_review` and `_render_business_logic_review` use `d.get("items", [])` without an `or []` fallback and then call `len(items)`, so a JSON-null `items` — a value `validate._compatible` explicitly accepts as an unfilled placeholder — raises TypeError; the same unguarded pattern exists in four non-p4 renderers.

**Evidence.**

```
Reproduced:
  async-composition.json TypeError object of type 'NoneType' has no len()
  lifecycle-review.json  TypeError object of type 'NoneType' has no len()
  business-logic-review.json TypeError object of type 'NoneType' has no len()
for `render(name, {'items': None})`. Cause: `items = d.get("items", [])` then `len(items)` at render.py:2952/2973/2991 with no `or []`. `validate._compatible` (validate.py:80) documents null as an always-allowed unfilled placeholder, so validate does green-light `{"items": null}`.

I also swept every renderer with a handful of common list keys set to None: 7 renderers crash the same way — provenance.json (notes), async-composition.json, lifecycle-review.json, business-logic-review.json, validated-findings.json, severity-prep.json, triaged-findings.json.
```

**Suggested fix.** Use `items = d.get("items") or []` in all three (and in the four sibling renderers with the same pattern), and extend `TestAllRenderersWithEmptyData` with a `{key: None}` parametrisation covering every renderer's list-valued keys.

**Verifier note.** CONFIRMED but materially narrower than framed. Two corrections: (1) this is a repo-wide pattern, not a p4-specific lapse — 4 renderers outside p4 crash identically on a null list; (2) the cited "repo convention" is thinner than claimed: tests/test_render.py:793 `test_malformed_input_never_crashes` is parametrised for `remediation.json` only, and `TestAllRenderersWithEmptyData` (tests/test_render.py:803) exercises `{}` alone, never `{key: None}`. As the reviewer concedes, no producer can emit this — every producer builds `items` from a list — so it is reachable only via a hand-edited or externally supplied artifact. Low, and arguably a nit.


## 122. [P4 render] _render_business_logic_review drops reviewerPrompt

**File:** `src/audit_core/render.py:2990`

**Severity:** low · **Category:** rendering-gap · **Verification:** reproduced (adversarially verified)

**Claim.** `_render_business_logic_review` emits only the table and omits the `## Reviewer prompts` section its two sibling lane renderers emit, so the code-side of every spec drift (`actual`) and the missing-layer list of every `unenforced` flow never reach the human-facing `business-logic-review.md`.

**Evidence.**

```
`render('business-logic-review.json', run_business_logic_review({}, recon={'specDrift':[{'claim':'vesting is linear','actual':'implements a cliff','location':'Vesting.sol:44','severity':'high'}]}))` produced only `| BL001 | high | drift | spec-drift | vesting is linear | Vesting.sol:44 |` plus notes; `'cliff' in md` → False. `_render_async_composition` (2951) and `_render_lifecycle_review` (2972) both append a `## Reviewer prompts` section.
```

**Suggested fix.** Mirror the siblings: after the table, `parts.append(_h2("Reviewer prompts"))` and one bullet per item, before `_notes(d)`.

**Verifier note.** Could not refute. For this lane the prompt is not redundant with the table: `_drift_items`/`_threat_drift_items` put the code-side (`actual`) only in `reviewerPrompt`, and `_flow_items` puts the list of missing layers only there. Severity is low — the data is intact in the JSON, only the rendered markdown is lossy.


## 123. [P4 render] surface-sweep.json has no renderer, so `--markdown` silently produces nothing

**File:** `src/audit_core/render.py:3910`

**Severity:** low · **Category:** docs-drift · **Verification:** reproduced (adversarially verified)

**Claim.** `render.py`'s registry has no entry for `surface-sweep.json` (nor for eight other emitted artifacts), so `audit-core surface-sweep --markdown` accepts the flag, exits 0, and writes only the JSON with no warning.

**Evidence.**

```
Reproduced end-to-end:
  python -m audit_core.cli surface-sweep /tmp/ss2 --output-dir /tmp/ssout --markdown  → exit 0
  ls /tmp/ssout/p4_manual_review/  → surface-sweep.json   (no .md)
  render('surface-sweep.json', {...})  → ''

The p4 block of the renderer registry (render.py ~3908-3917) lists review-prep/review-workspace/async-composition/lifecycle-review/business-logic-review/findings/suspicious-sites/exploit-candidates/untested-invariants and no surface-sweep entry. `src/audit_core/json/p4_manual_review/` likewise has 9 golden samples and none for surface-sweep.

Important correction: this is NOT surface-sweep-specific. Cross-referencing every `_emit(<dir> / "<name>.json", ...)` in cli.py against the registry keys yields nine artifacts with no renderer: cross-instance-invariants.json, expected-policies.json, formal-verification.json, message-catalog.json, refutation-tasks.json, refutations.json, surface-sweep.json, two-instance-harness.json, value-flow-completeness.json.
```

**Suggested fix.** Either add `_render_surface_sweep` (+ the golden sample under src/audit_core/json/p4_manual_review/) or make `_emit` warn when `markdown=True` and `render()` returns an empty string. Add a repo-wide test asserting every artifact filename `_emit`ted with a `--markdown` flag has a registry entry — that would surface all nine at once.

**Verifier note.** CONFIRMED as behaviour but the framing is imprecise: presented as a surface-sweep defect, it is actually a repo-wide pattern affecting nine artifacts across several phases. Severity corrected down from medium to low — the flag is a silent no-op producing a missing convenience file; no data is wrong, no phase is blocked.


## 124. [P4 tools-report] p4 checklist claims 3 external binaries; review_prep also invokes forge and npm, untagged for p4

**File:** `src/audit_core/tools_report.py:99`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `tools_report.TOOLS` under-reports p4's external dependencies: `forge` (invoked by `automated_review_prep.py:958` for the storage-layout upgrade check) omits `"p4"` from its phase tuple at `tools_report.py:99`, and `npm` (invoked by the p4 CVE lane at `automated_review_prep.py:810`) has no `ToolSpec` at all — so the generated p4 checklist says 3 binaries, `/doctor` doesn't list forge under Phase 4, and a missing forge drops the storage-layout check with no `skippedReason`.

**Evidence.**

```
Registry: `[t.name for t in TOOLS if 'p4' in t.phases]` → ['Slither','cargo-audit','osv-scanner']; `forge` phases → ('p1','p3','p5','p6'); `any(t.binary=='npm' for t in TOOLS)` → False. Call sites in p4: `automated_review_prep.py:958` `if which("forge"): checks.append(_forge_storage_layout_check(repo))` (which shells `forge build`/`forge inspect`), and `:810` `if (repo / "package.json").exists() and which("npm"): findings.extend(_npm_audit(repo))`. Reproduced the silent drop with `check_upgradeability(fingerprint={'upgradeModel':'uups'})`:
  forge present: ['slither-check-upgradeability', 'forge-storage-layout', 'two-step-role', 'graph-analysis']
  forge absent : ['slither-check-upgradeability', 'two-step-role', 'graph-analysis']
No `skippedReason` entry is emitted for the missing forge check. `.claude/skills/p4-review/checklist.md:22` therefore reads "## External binaries this phase invokes (3)". No test pins forge's phase tuple (`tests/test_tools_report.py` only asserts uniqueness, known phases, and that forge carries an install hint).
```

**Suggested fix.** Add `"p4"` to the forge `ToolSpec` phase tuple at `tools_report.py:99`, register a `ToolSpec` for `npm` covering the phases whose CVE lanes shell out to `npm audit`, re-run `.claude/skills/_generate_phase_checklists.py`, and emit an `UpgradeCheck` with a `skippedReason` naming forge in the `else` branch at `automated_review_prep.py:958`.

**Verifier note.** CONFIRMED (registry mapping is objectively incomplete and the degradation is silent), but severity is inflated. In practice Phase 0's pre-flight installs the whole toolchain (`scripts/install-audit-toolchains.sh`) rather than only the binaries a single phase's checklist names, and forge is already required by p1/p3/p5/p6, so the contrived "install exactly these 3" scenario is unlikely. Real impact is limited to the per-phase grouping in `/doctor`/`tools_report`, the generated p4 checklist count, and one missing `skippedReason`.


## 125. [P4 validate] _check_invariants has no element-level check for any p4 artifact; the findings ledger is accepted corrupt

**File:** `src/audit_core/validate.py:142`

**Severity:** low · **Category:** test-gap · **Verification:** reproduced (adversarially verified)

**Claim.** `validate._check_invariants` implements element-level checks for p0/p1/p2/p6 artifacts but none for any p4_manual_review artifact, and `_check_findings_invariants` — which does enforce object-ness/required-keys/valid-severity — is wired only into the pack subtree path, so a p4 findings.json whose `findings` array contains strings, nulls or entries with an invalid severity passes `audit-core validate` with zero errors.

**Evidence.**

```
Reproduced. `init_output` into a temp dir, then overwrote p4_manual_review/findings.json with `{"findings": ["F-001", null, {"id": 3, "severity": "CRITICAL!!"}], "notes": ""}` and ran `validate_audit_output`:
  valid: None errors: 0 warnings: 0
  p4 issues: []

`_check_invariants` (validate.py:142-244) covers threat-model.topBugClasses, scope.chains[].addresses, fork-delta.forks/changedHunks/reviewOrder, checklist.items[].severity/sites/counts and p6 validated-findings[].poc — nothing under p4_manual_review. `_check_findings_invariants` (validate.py:302), which does enforce object-ness, required keys and `severity ∈ _VALID_SEVERITIES`, is only wired into `_check_pack` (validate.py:296) for pack subtrees. `_check_template_shapes` compares the template's `findings` (an array of one blank object) to the actual only at the `_category` level, so element types are never inspected.
```

**Suggested fix.** Add a p4 block to `_check_invariants` (or reuse `_check_findings_invariants` with a p4-appropriate required-key set): `findings[i]` must be an object with a string `id`, a `severity` in `_VALID_SEVERITIES`, and a numeric `line`; likewise `suspicious-sites.json` `sites[i]` and `exploit-candidates.json` `candidates[i]`. Separately consider whether `_VALID_SEVERITIES` should include `critical`.

**Verifier note.** CONFIRMED — I could not find any guard. Severity stays low: this is a missing check rather than an active defect, the reviewer's downstream-crash story is hypothetical (a corrupt findings.json can only arise from hand editing or an out-of-band writer; `manual_findings._load` already refuses to overwrite a non-object top level and `_match_index`/`_next_id`/`_upsert_raw` all skip non-dict rows), and one of the reviewer's own suggested rules is worth noting as a separate latent issue: `_VALID_SEVERITIES` at validate.py:245 is `{high, medium, low, info}` and contains no `critical`.


## 126. [P4 tests] Vacuous `assert isinstance(x, list)` tests leave the Soroban accounting dispatch and pass-6 wiring unprotected

**File:** `tests/test_semi_automated_review.py:1136`

**Severity:** low · **Category:** test-gap · **Verification:** reproduced (adversarially verified)

**Claim.** Several Soroban/cross-chain tests assert only `isinstance(result, list)`, which holds for the dataclass default, so the Soroban dispatch in `extract_accounting_equations` and the `code_scan`→`_pass6_cross_chain_message_accounting` wiring can both be stubbed out with the entire 13,395-test suite still green.

**Evidence.**

```
Read all the cited tests. Mutation on the real tree: (a) inserted `return []` as the first statement of the `if is_soroban:` branch of `extract_accounting_equations` (semi_automated_review.py:246); (b) replaced the `_pass6_cross_chain_message_accounting(flows, equations, code_scan or {})` call (line ~1985) with `cc_msg_risks = []`.

  python -m pytest tests/test_semi_automated_review.py -q  →  140 passed
  python -m pytest -q --ignore=tests/test_pragma_precision.py --ignore=tests/test_property_solparse.py  →  13395 passed, 32 skipped in 79.20s

Mutations reverted (`git checkout`), `git status --porcelain` empty.

One correction to the claim: `_extract_rs_accounting` itself is not unprotected — its sibling test immediately above L1136 asserts `any(v.name == "total_supply" for v in eq.variables)`. What the isinstance assertions fail to protect is the *dispatch/wiring* (`_resolve_is_soroban` → Soroban branch of `extract_accounting_equations`) and the `code_scan`→pass-6 wiring.
```

**Suggested fix.** Replace the isinstance assertions with content assertions: for the Soroban dispatch tests assert a named variable from the fixture is present (e.g. `total_supply`); for `test_evm_path_unchanged` assert the specific `.sol`-derived variable/role; for `test_code_scan_wired_into_accounting` assert the `missing-peer-check` bugCandidate surfaces in `report.crossChainMessageRisks`; drop or strengthen `test_detects_rounding_pattern`.

**Verifier note.** CONFIRMED by mutation, with the scope narrowed. Severity corrected down from medium to low: this is test quality only — no production defect exists today, the mutations were synthetic, and the most valuable sub-assertion the reviewer proposes (`total_supply`) is already made by an adjacent test.


## 127. [P4 tests] surface_sweep: no CLI, MCP, markdown or validate test; six source lines uncovered

**File:** `tests/test_surface_sweep.py:89`

**Severity:** low · **Category:** test-gap · **Verification:** reproduced (adversarially verified)

**Claim.** tests/test_surface_sweep.py exercises one fixture through `run_surface_sweep` only — no CLI test, no `--markdown` test, no `validate` test, no MCP-level test — leaving surface_sweep.py lines 84, 101, 127, 136, 162 and 169 (including the whole `public`-visibility branch) unexecuted.

**Evidence.**

```
`python -m coverage run --source=audit_core.phases.p4_manual_review.surface_sweep -m pytest tests/test_surface_sweep.py -q` → 7 passed; report:
  src/audit_core/phases/p4_manual_review/surface_sweep.py  104 stmts  6 miss  94%  Missing: 84, 101, 127, 136, 162, 169

That matches the claimed uncovered set exactly (bodyless declaration skip, `_contract_at` break, both per-line dedup `continue`s, non-str source, and the `public` visibility branch). All 7 tests use the single `_VAULT` fixture (file read in full, 89 lines). No `test_cli_*` and no `test_artefact_passes_validate`, whereas tests/test_async_composition.py has both (L89, L112). tests/test_mcp_server.py's only mention of `surface_sweep` is L120, an entry in the registered-tool-name list — a registration assertion, not a functional test.
```

**Suggested fix.** Add: a `public`-visibility fixture; a two-contract file asserting `contract` attribution; an interface fixture (`function swap(address,uint256) external;`) asserting it is not an entrypoint; a fixture with two same-kind and two different-kind consequences on one line to pin the dedup key; `test_cli_surface_sweep` mirroring `test_cli_async_composition`; and `test_artefact_passes_validate`.

**Verifier note.** CONFIRMED as a coverage/parity gap; severity corrected down from medium to low. The "89 test lines for 223 source lines" framing is a style metric, not a defect, and 94% statement coverage is not itself alarming; the substantive part is the missing CLI/validate parity with sibling p4 lanes and the untested `public` branch (which claim 5 already shows misbehaves).


## 128. [P4 agent surface] Generated checklist truncates prepare_finding_proposals' description mid-parenthesis

**File:** `.claude/skills/p4-review/checklist.md:16`

**Severity:** nit · **Category:** docs-drift · **Verification:** reproduced (adversarially verified)

**Claim.** `_first_line()` takes only the first physical line of a docstring, so the two-line summary at `mcp_server.py:3704-3705` renders in `.claude/skills/p4-review/checklist.md:16` as a bullet ending in a dangling "(MCP".

**Evidence.**

```
`.claude/skills/p4-review/checklist.md:16` reads: "- [ ] `prepare_finding_proposals` — Phase 4C — prepare finding-proposal tasks from the review work-queue (MCP". Root cause confirmed: `src/audit_core/mcp_server.py:3704-3705` wraps the summary — `"""Phase 4C — prepare finding-proposal tasks from the review work-queue (MCP` / `    prepare step).` — and `_first_line()` (`generate_references.py:174-178`) returns only the first non-blank physical line. Live introspection shows the same truncation in the collected description. `tests/test_phase_checklists.py` passes (the file matches generator output byte-for-byte), so nothing is broken.
```

**Suggested fix.** Reflow the `prepare_finding_proposals` docstring summary at `mcp_server.py:3704` onto one line (or make `_first_line()` join the leading paragraph up to the first sentence terminator), then re-run `.claude/skills/_generate_phase_checklists.py`.

**Verifier note.** CONFIRMED and reproduced, and the claim is already self-scoped as cosmetic. The MCP tool's own registered description carries the full docstring, so no agent loses information about what the tool does; only the checklist bullet reads oddly.


## 129. [P4 docs] mcp-reference states 199 tools twice while the same file and the live registry say 212

**File:** `docs/mcp-reference.md:3`

**Severity:** nit · **Category:** docs-drift · **Verification:** reproduced (adversarially verified)

**Claim.** `docs/mcp-reference.md:3` and `:48` state 199 MCP tools while line 31 and the live registry say 212, and the drift checker's regexes (`generate_references.py:312-319`) don't cover the "N `mcp__audit-core__*` tools" / "N-tool surface" phrasings, so the staleness passes `tests/test_readme_counts.py`.

**Evidence.**

```
`grep -rn 199 docs/mcp-reference.md` → line 3 "The exhaustive catalog of the **199 `mcp__audit-core__*` tools**" and line 48 "| `set_phase(\"all\")` | Restore the full 199-tool surface |"; line 31 of the same file says "212 tools is far more than any one phase needs". Live introspection reports 212 tools. Running the generator's drift check prints `OK docs/mcp-reference.md: 'N MCP tools' = 212` and "→ no drift: every stated count matches the live surface", because the patterns at `generate_references.py:312-319` only match "N MCP tools"/"N CLI subcommands". `python -m pytest tests/test_readme_counts.py tests/test_phase_checklists.py -q` → 10 passed.
```

**Suggested fix.** Change both `199` occurrences to `212` and extend the count patterns in `generate_references.py` to also match ``(\d+)\s+`mcp__audit-core__\*` tools`` and `(\d+)-tool surface`.

**Verifier note.** CONFIRMED and reproduced: two stale counts coexist with the correct one in the same document, and both the drift checker and the count tests are blind to those phrasings. Impact is purely cosmetic/confusing prose — no tool selection or gating reads these numbers — so nit rather than low.


## 130. [P4 docs] Reference docs hard-code "eight review lanes" and omit spec-conformance-reviewer

**File:** `docs/phases/p4-manual-review.md:68`

**Severity:** nit · **Category:** docs-drift · **Verification:** reproduced (adversarially verified)

**Claim.** The reference docs (`docs/phases/p4-manual-review.md:51,68,145-154,228`, `docs/phases.md:313-318`, `docs/subagents.md:84,89,90-98`) all state eight p4 review lanes and give `spec-conformance-reviewer` no row anywhere, contradicting `.claude/agents/manual-reviewer.md`.

**Evidence.**

```
`grep -rn spec-conformance-reviewer docs/` returns nothing (exit 1). `docs/phases/p4-manual-review.md:51,68,228` say "eight lanes"; its subagent table at :145-154 lists the lead + 8 lanes. `docs/phases.md:313` "fans out **in parallel** to eight lane specialists" + the same 8 names. `docs/subagents.md:84` "across eight bug-class lanes", `:89` "fans out the 8 lanes", and its p4 table (:90-98) has 8 lane rows. `.claude/agents/spec-conformance-reviewer.md` exists with a full brief and least-privilege `tools:` line.
```

**Suggested fix.** Add a `spec-conformance-reviewer` row (tools: the four finding recorders + `business_logic_review`; input `p2_threat_modeling/expected-policies.json`) to the p4 tables in `docs/subagents.md` and `docs/phases/p4-manual-review.md`, add it to `docs/phases.md:313-318`, and change every "eight lanes/specialists" to nine; optionally add a test asserting the docs tables match `manual-reviewer.md`'s Specialists list.

**Verifier note.** CONFIRMED as documentation drift, but it is the same single defect as claim [1] viewed from the docs side rather than an independent issue, and it has no runtime effect: the fan-out is driven by `.claude/agents/manual-reviewer.md`'s Specialists list, which is correct and lists nine. Reported at nit severity to avoid double-counting.


## 131. [P4 CLI] review-workspace CLI reads --fingerprint/--graph-analysis/--code-scan flags its parser never defines

**File:** `src/audit_core/cli.py:5184`

**Severity:** nit · **Category:** dead-code · **Verification:** reproduced (adversarially verified)

**Claim.** _cmd_review_workspace reads three override slots (fingerprint, graph_analysis, code_scan) that its argparse parser never defines, so they are permanently None — dead wiring, plus a CLI/MCP asymmetry where only MCP can override the fingerprint payload.

**Evidence.**

```
cli.py 5184-5186 use getattr(args, 'graph_analysis'/'fingerprint'/'code_scan', None); the p_rws parser (8589-8607) defines only --review-prep/--value-flow/--invariants/--threat-model/--attack-surface/--triage/--actors/--provenance/--target-profile/--coverage-analysis. Executed `python -m audit_core.cli review-workspace <repo> --fingerprint /tmp/x.json` → 'audit-core: error: unrecognized arguments: --fingerprint /tmp/x.json'. MCP review_workspace (2554) and review_prep (2488) do expose a `fingerprint: dict | None` override.
```

**Suggested fix.** Either drop the three dead getattr entries, or add --fingerprint/--graph-analysis/--code-scan to p_rws (and --fingerprint to p_rwp) so the wiring is live.

**Verifier note.** The dead getattr slots are real, but the impact is overstated, so severity drops to nit: the three overrides simply stay None and load_phase_artifacts resolves the artifacts from their declared default paths, which is correct behaviour — nothing misroutes. The 'Soroban path silently takes the EVM branch' scenario needs a fingerprint.json that is stale or outside the output dir, and --output-dir already covers the latter. No repo contract requires override-flag parity (phase_inputs enforces artifact-set parity only).


## 132. [P4 CLI] surface-sweep --markdown is a permanently no-op flag: surface-sweep.json has no registered renderer

**File:** `src/audit_core/cli.py:8576`

**Severity:** nit · **Category:** docs-drift · **Verification:** reproduced (adversarially verified)

**Claim.** p_ssw exposes --markdown and _cmd_surface_sweep forwards it, but surface-sweep.json has no entry in render._RENDERERS (deliberately, per the pinned expected set in test_render.py), so the flag can never produce output and the user gets no indication it was ignored.

**Evidence.**

```
Reproduced. `python -m audit_core.cli surface-sweep . --skip-tools --markdown` exits 0 and writes only audit-output/p4_manual_review/surface-sweep.json; no .md, no warning. `'surface-sweep.json' in audit_core.render._RENDERERS` -> False, and tests/test_render.py::test_all_artifacts_have_renderers compares against an explicit `expected` set that omits it. cli._emit skips the write when render() returns "". The artifact is registered in the MCP artifact table (mcp_server.py:4726).
```

**Suggested fix.** Drop --markdown from p_ssw (and the markdown= argument from _cmd_surface_sweep), or add a _render_surface_sweep renderer plus the matching entry in test_render.py's expected set.

**Verifier note.** CONFIRMED as accurate, but downgraded to a nit: it is a cosmetic dead flag with no correctness, data or security consequence, and the renderer's absence is deliberately pinned by an existing test.


## 133. [P4 schema] Golden untested-invariants.json ships an empty array and documents none of UntestedInvariant's fields

**File:** `src/audit_core/json/p4_manual_review/untested-invariants.json:9`

**Severity:** nit · **Category:** docs-drift · **Verification:** reproduced (adversarially verified)

**Claim.** Unlike its three sibling p4 recorder goldens, src/audit_core/json/p4_manual_review/untested-invariants.json ships `"invariants": []` with no blank element, so the scaffolded/canonical file documents none of `UntestedInvariant`'s four fields (id, description, category, source).

**Evidence.**

```
Reproduced: `schema_report(golden, UntestedInvariants)` → missing_keys = ['invariants.category','invariants.description','invariants.id','invariants.source'], the only p4 golden besides review-workspace.json with any missing keys. The file's `invariants` value is literally `[]` (line 9), whereas the three sibling recorder goldens each ship one blank element documenting the element schema (e.g. findings.json ships a full blank `Finding` object). tests/test_artifact_io.py:236 asserts only `rep.unknown_keys == []`, so nothing catches the omission.
```

**Suggested fix.** Add one blank element `{"id": "", "description": "", "category": "", "source": ""}` to the `invariants` array to match the sibling recorder templates, and consider asserting `rep.missing_keys == []` in `test_golden_artifact_loads_with_zero_field_miss`.

**Verifier note.** CONFIRMED on the facts but downgraded from low to nit. This is purely a documentation-by-example inconsistency: the model `UntestedInvariant` is the authoritative schema, `from_dict` and `add_untested_invariant` both work correctly against an empty array, `validate` accepts it, and no code path behaves differently. The consequence is limited to a human or integrator reading the scaffolded file to infer the element shape.


## 134. [P4 schema] Documented hazard/phase enums omit values the p4 lanes emit

**File:** `src/audit_core/models.py:2569`

**Severity:** nit · **Category:** docs-drift · **Verification:** reproduced (adversarially verified)

**Claim.** The `hazard` enum comment in `models.LifecycleReviewItem` and the `lifecycle-review.json` golden template omit the `terminal-state` value the lane emits, and the `lifecyclePhase` enum comment/template do not mention that `_phase_fallback` may substitute an upstream lifecycle state name.

**Evidence.**

```
models.py:2569 `# no-exit | unreachable-state | transition-guard` and `src/audit_core/json/p4_manual_review/lifecycle-review.json` `"hazard": "no-exit | unreachable-state | transition-guard"` both omit `terminal-state`, which `_classify` returns (lifecycle_review.py:130) and `test_lifecycle_terminal_state_not_high` asserts. models.py:2545 and the async golden template document `lifecyclePhase` as `request | pending | claim | settle | callback | unknown`, but `_phase_fallback` substitutes an upstream state name — `test_phase_fallback_is_relation_gated` asserts `lifecyclePhase == "ACTIVE"` (tests/test_async_composition.py:211).
```

**Suggested fix.** Add `terminal-state` to the hazard comment and the golden template; reword the `lifecyclePhase` comment to note a named upstream lifecycle state may replace `unknown`.

**Verifier note.** Facts confirmed. Downgraded to nit: `validate.py::_compatible` compares only JSON type categories, so these `a | b | c` strings are pure documentation and no validation or consumer in-tree switches on them — the impact is limited to a future consumer written against the comment.


## 135. [P4 async-composition lane] The `threat_model` parameter of the async lane is dead

**File:** `src/audit_core/phases/p4_manual_review/async_composition_review.py:154`

**Severity:** nit · **Category:** docs-drift · **Verification:** reproduced (adversarially verified)

**Claim.** The module docstring states the lane turns Phase-1 *and* Phase-2 (message-lifecycle / OApp-misuse) signals into a review lane, but no p4 code reads either p2 artifact and the accepted `threat_model` argument is never used — the header overstates the lane's inputs.

**Evidence.**

```
`run_async_composition_review`'s body (lines 161-219) never references `threat_model`; it is loaded and passed by cli.py and mcp_server.py. `grep -rn "message-lifecycle\|oapp-integration-misuse" src/audit_core --include=*.py` shows producers in p2 plus render/manifest registrations and one comment at async_composition_review.py:7 — no p4 consumer.
```

**Suggested fix.** Correct the module docstring to say the lane derives from `attack-surface.json` alone (noting p2 folding as future work), or actually consume `message-lifecycle.json` / `oapp-integration-misuse.json`.

**Verifier note.** Facts confirmed, but downgraded to a nit: the *function* docstring is already honest ("accepted for future context but the lane is derived from the attack surface"), so the only inaccuracy is the module header implying the Phase-2 message-lifecycle / OApp-misuse signals feed this lane. A forward-compatible unused parameter is a design choice, not a defect.


## 136. [P4 review-workspace] Flow conservation note interpolates raw set reprs

**File:** `src/audit_core/phases/p4_manual_review/semi_automated_review.py:1577`

**Severity:** nit · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** The 'suspicious' conservation note interpolates two raw `set` objects, so `review-workspace.json` and the rendered markdown carry Python set-literal syntax whose element order varies per interpreter process.

**Evidence.**

```
Lines 1577-1580 confirmed: `f"Transfer at {contracts_with_transfers} but not all " f"contracts ({set(contracts) - contracts_with_transfers})"` — both operands are `set` objects. Reproduced with chain contractsCrossed=['C0','C1','Nope']:
  seed 1: "Transfer at {'C0'} but not all contracts ({'Nope', 'C1'})"
  seed 2: "Transfer at {'C0'} but not all contracts ({'Nope', 'C1'})"
  seed 3: "Transfer at {'C0'} but not all contracts ({'C1', 'Nope'})"
  seed 5/7: "... ({'C1', 'Nope'})"
```

**Suggested fix.** `f"Transfer at {', '.join(sorted(contracts_with_transfers))} but not all contracts ({', '.join(sorted(set(contracts) - contracts_with_transfers))})"`.

**Verifier note.** Confirmed — both the Python-container syntax leaking into reviewer-facing prose and the hash-seed-dependent element order. This is the smallest of the three determinism claims; downgraded to nit since it is one string in one note field with no analytic effect.


## 137. [P4 surface-sweep] `access-check` is documented as a consequence kind in three places but is never emitted

**File:** `src/audit_core/phases/p4_manual_review/surface_sweep.py:40`

**Severity:** nit · **Category:** docs-drift · **Verification:** reproduced (adversarially verified)

**Claim.** `access-check` is listed as a `SurfaceConsequence.kind` in the module docstring, the MCP tool docstring and the models.py field comment, but `_consequences` never emits it — `_ACCESS_CHECK_RE` feeds only the `privileged` boolean.

**Evidence.**

```
Verified in code and at runtime. models.py:4457 `kind: str = ""       # external-call | value-transfer | mint-burn | delegatecall | selfdestruct | state-write | access-check`; the module docstring (l.13) and the MCP tool docstring (mcp_server.py:2530-2532) list "access checks" too. `_CONSEQUENCES` (l.40-53) defines only five kinds and `_consequences` adds only `state-write`; `_ACCESS_CHECK_RE` is referenced solely at l.173 for the boolean `privileged`. Runtime check on /tmp/sc/repo11 (which includes an `onlyOwner`-style guarded and a `require(msg.sender...)` guarded function): `[c["kind"] for e in r["entrypoints"] for c in e["consequences"] if c["kind"]=="access-check"]` -> [].
```

**Suggested fix.** Either emit an `access-check` consequence per matched guard site (with its line and snippet, which is genuinely useful in a completeness map) or remove `access-check` from the module docstring, the MCP tool docstring and the `SurfaceConsequence.kind` comment.

**Verifier note.** CONFIRMED, and I could not find any path that emits it. Severity dropped to nit: this is purely a documentation/enum mismatch — no output is wrong, and the `privileged` boolean already conveys the information a consumer would want. The only real cost is that a consumer filtering on `kind == "access-check"` cannot distinguish "no guard" from "kind never produced".


## 138. [P4 surface-sweep] `run_surface_sweep` accepts `scope` and never reads it, so `--scope` / scope.json has no effect

**File:** `src/audit_core/phases/p4_manual_review/surface_sweep.py:148`

**Severity:** nit · **Category:** docs-drift · **Verification:** reproduced (adversarially verified)

**Claim.** `run_surface_sweep` declares `scope` (and `skip_tools`) but never reads them, so the `--scope` flag and the p0 scope.json the MCP wrapper loads are silently ignored — the file set always comes from `gather_sources`, which hardcodes `src/` and `contracts/`.

**Evidence.**

```
`grep -n scope src/audit_core/phases/p4_manual_review/surface_sweep.py` returns exactly one line: `148:    scope: dict | None = None,` — the body never references it. Both callers load it: cli.py:5004 `scope = _load_json(args.scope, output_dir / "p0_scoping" / "scope.json", None, "scope.json")` and mcp_server.py:2542 `scope=_upstream(o, "p0_scoping", "scope.json") or None`. `gather_sources` (fork_delta.py:652-660) hardcodes `for d in ("src", "contracts")`.
```

**Suggested fix.** Either filter `sources` against the in-scope contract list when a scope is supplied (using the same accessors `automated_review_prep` uses) and record the applied filter in `notes`, or drop the parameter and the `--scope` flag and note in the docstring that the sweep is unfiltered by design.

**Verifier note.** CONFIRMED factually, but severity dropped from low to nit and the framing corrected. The sibling `skip_tools` parameter is *also* accepted and unused in the same signature, which shows the parameter list is deliberate boilerplate for signature uniformity across phase producers rather than a broken feature; the CLI `--scope` flag carries no help text promising filtering, and no doc claims surface-sweep is scope-filtered. So this is a dead parameter / unadvertised no-op, not a defect that produces wrong output.


## 139. [P4 surface-sweep] surface-sweep.json is the only p4 artifact with no renderer

**File:** `src/audit_core/phases/p4_manual_review/surface_sweep.py:222`

**Severity:** nit · **Category:** docs-drift · **Verification:** reproduced (adversarially verified)

**Claim.** `surface-sweep.json` is not registered in `render._RENDERERS`, so `audit-core surface-sweep --markdown` silently produces no `.md` sibling (and the artifact is written twice — once by `run_surface_sweep(output_dir=...)`, once by `_emit`).

**Evidence.**

```
Programmatic check against the live registries:
  p4 artifacts: 12
  p4 missing renderer: ['surface-sweep.json']
  all missing: 13 ['value-flow-completeness.json','expected-policies.json','message-catalog.json','cross-instance-invariants.json','p3-visualizations.json','surface-sweep.json','two-instance-harness.json','refutation-tasks.json','refutations.json','remediation-review.json','monitoring.json','scope-conflicts.json','scope-signoff.json']
cli.py:8576 does register `--markdown` for `surface-sweep`, and `_emit` (cli.py:47-55) writes nothing when `_render_md` returns "" for an unregistered name. `run_surface_sweep(output_dir=p4_dir)` writes the JSON at surface_sweep.py:222 and `_emit` writes it again at cli.py:5018.
```

**Suggested fix.** Add `_render_surface_sweep` (entrypoint table + per-entrypoint consequence list, multi-consequence first) and register `"surface-sweep.json"` in `_RENDERERS`; drop the `output_dir=p4_dir` argument in `_cmd_surface_sweep` so `_emit` is the single writer. The other 12 unrendered artifacts deserve the same treatment if this is to be a real convention.

**Verifier note.** The renderer gap and the silent `--markdown` no-op are confirmed, and 'only p4 artifact' is literally accurate. But the framing as a convention violation is refuted: 13 artifacts across phases 1/2/3/4/6/9/10 have no renderer, so this is a common, shared state rather than a p4-specific deviation. The redaction sub-claim is also refuted — `_emit` writes every artifact's JSON unredacted (`path.write_text(json.dumps(data, indent=2))`), so `_redact` only ever applied to markdown for every artifact, not just this one.


## 140. [P4 coverage dashboard] Coverage dashboard scans review-workspace for accessControlMatrix, a key ReviewWorkspace never writes

**File:** `src/audit_core/phases/p8_reporting/coverage_dashboard.py:139`

**Severity:** nit · **Category:** dead-code · **Verification:** reproduced (adversarially verified)

**Claim.** The `('accessControlMatrix','contract','access-control')` lane tuple in _scan_review is dead wiring — no producer ever emits that key — so the access-control lane tag can never appear in coverage.json; the wider claim that diffTargets/fuzzScaffolds coverage is lost is a design choice, and the suggested diffTargets mapping would not work as written.

**Evidence.**

```
`accessControlMatrix` occurs exactly once in the tree (this line; the only other hit is the compiled .pyc). models.ReviewWorkspace (models.py:4377-4388) has accountingEquations/diffTargets/mevSurfaces/coverageGaps/fuzzScaffolds/attackChecklist/offChainActors/crossContractAccounting/notes. Executed: build_coverage_dashboard(review_workspace={'accessControlMatrix':[{'contract':'Vault'}]}) does tag reviewLanes ['access-control'], proving the branch works but is unreachable from real data.
```

**Suggested fix.** Delete the dead tuple, or (if an access-control coverage signal is wanted) add ('fuzzScaffolds','contract','fuzz-scaffold') — FuzzScaffold does carry `contract` — and derive diff coverage from DiffTarget.modifiedFiles rather than a non-existent `file` key.

**Verifier note.** Partially refuted. The dead tuple is real, but the claimed false-negative impact is not: DiffTarget's fields are ['reference','modifiedFiles','addedLines','removedLines','diffuscScaffold'] — it has no `file`/`contract` key, so the proposed fix ('diffTargets','file','diff') would not work either, and build_coverage_dashboard(review_workspace=ReviewWorkspace(diffTargets=[...], fuzzScaffolds=[...]).to_dict()) returns contracts=[] rather than a Vault.sol row with manuallyReviewed:false. Whether a diff *target* or a fuzz *scaffold* constitutes 'a reviewer opened this contract' is a design judgement, not a defect. tests/test_coverage_dashboard.py:112-132 pin the three live lanes as intended.
