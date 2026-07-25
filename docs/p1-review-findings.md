# Phase 1 (`p1_fingerprinting`) — comprehensive review findings

Every one of the 29 files in `src/audit_core/phases/p1_fingerprinting/` was read end to end,
plus the p1 CLI/MCP registration surface, the artifact-shape contracts, the docs/skills/agents
surface, and the phase's test coverage.

**Method.** 26 review units → independent adversarial verification of every finding →
completeness critic. 53 agents; 412 raw findings, 8 refuted at verification, 404 upheld
(many downgraded in severity by the verifier), plus 3 orchestration-layer defects from the
completeness critic — **407 findings** below.

**Baselines, all green before the review:** `ruff check` clean · `mypy` clean (29 files) ·
full suite 13412 passed / 32 skipped · p1 statement coverage 84%. Every finding here is
invisible to that tooling.

Findings marked **independently re-reproduced in the main review thread** were re-executed
outside the subagent that raised them.


| Severity | Count |
|---|--:|
| critical | 2 |
| high | 34 |
| medium | 152 |
| low | 183 |
| info | 36 |
| **total** | **407** |


## Findings per file

| File | crit | high | med | low | info | total |
|---|--:|--:|--:|--:|--:|--:|
| `src/audit_core/phases/p1_fingerprinting/graph_analysis.py` | 2 | 8 | 10 | 2 | 1 | 23 |
| `src/audit_core/phases/p1_fingerprinting/erc_compliance.py` | 0 | 4 | 9 | 4 | 4 | 21 |
| `src/audit_core/phases/p1_fingerprinting/value_flow_scan.py` | 0 | 2 | 8 | 10 | 1 | 21 |
| `src/audit_core/phases/p1_fingerprinting/fingerprinting_questions.py` | 0 | 0 | 10 | 8 | 2 | 20 |
| `src/audit_core/phases/p1_fingerprinting/source_level_arch_viz.py` | 0 | 1 | 8 | 7 | 3 | 19 |
| `src/audit_core/phases/p1_fingerprinting/surface_scan.py` | 0 | 1 | 11 | 6 | 1 | 19 |
| `src/audit_core/phases/p1_fingerprinting/control_plane_scan.py` | 0 | 0 | 9 | 8 | 1 | 18 |
| `src/audit_core/phases/p1_fingerprinting/environment_setup.py` | 0 | 0 | 7 | 11 | 0 | 18 |
| `src/audit_core/phases/p1_fingerprinting/selector_fingerprint.py` | 0 | 4 | 5 | 9 | 0 | 18 |
| `src/audit_core/phases/p1_fingerprinting/storage_layout_viz.py` | 0 | 0 | 3 | 11 | 2 | 16 |
| `src/audit_core/phases/p1_fingerprinting/fork_delta.py` | 0 | 3 | 6 | 4 | 1 | 14 |
| `src/audit_core/phases/p1_fingerprinting/similarity_fingerprint.py` | 0 | 1 | 4 | 7 | 2 | 14 |
| `src/audit_core/phases/p1_fingerprinting/structural_fingerprint.py` | 0 | 2 | 4 | 6 | 2 | 14 |
| `src/audit_core/phases/p1_fingerprinting/abi_fingerprint.py` | 0 | 1 | 5 | 5 | 2 | 13 |
| `src/audit_core/phases/p1_fingerprinting/dependency_scan.py` | 0 | 0 | 4 | 7 | 2 | 13 |
| `src/audit_core/render.py` | 0 | 0 | 9 | 3 | 1 | 13 |
| `src/audit_core/phases/p1_fingerprinting/composability_detectors.py` | 0 | 1 | 3 | 7 | 1 | 12 |
| `src/audit_core/phases/p1_fingerprinting/test_scan.py` | 0 | 0 | 3 | 9 | 0 | 12 |
| `src/audit_core/phases/p1_fingerprinting/integration_version_packs.py` | 0 | 1 | 6 | 3 | 0 | 10 |
| `src/audit_core/phases/p1_fingerprinting/value_flow_completeness.py` | 0 | 0 | 4 | 6 | 0 | 10 |
| `src/audit_core/phases/p1_fingerprinting/bytecode_arch_viz.py` | 0 | 0 | 1 | 8 | 0 | 9 |
| `src/audit_core/phases/p1_fingerprinting/forge_coverage.py` | 0 | 0 | 2 | 5 | 0 | 7 |
| `src/audit_core/phases/p1_fingerprinting/zk_provenance.py` | 0 | 0 | 4 | 3 | 0 | 7 |
| `src/audit_core/phases/p1_fingerprinting/doc_recon.py` | 0 | 0 | 0 | 5 | 1 | 6 |
| `src/audit_core/phases/p1_fingerprinting/metadata_fingerprint.py` | 0 | 1 | 1 | 3 | 1 | 6 |
| `src/audit_core/cli.py` | 0 | 1 | 1 | 3 | 0 | 5 |
| `src/audit_core/mcp_server.py` | 0 | 0 | 3 | 2 | 0 | 5 |
| `src/audit_core/phases/p1_fingerprinting/skeleton.py` | 0 | 0 | 1 | 4 | 0 | 5 |
| `src/audit_core/phases/p1_fingerprinting/graph_datalog.py` | 0 | 1 | 1 | 2 | 0 | 4 |
| `docs/phases/p1-fingerprinting.md` | 0 | 0 | 2 | 1 | 0 | 3 |
| `src/audit_core/phases/p1_fingerprinting/hardhat_coverage.py` | 0 | 0 | 2 | 1 | 0 | 3 |
| `.claude/skills/p1-fingerprint/checklist.md` | 0 | 0 | 0 | 1 | 1 | 2 |
| `docs/mcp-reference.md` | 0 | 0 | 1 | 1 | 0 | 2 |
| `src/audit_core/phases/p1_fingerprinting/negative_space_rules.py` | 0 | 0 | 0 | 1 | 1 | 2 |
| `tests/test_abi_fingerprint.py` | 0 | 0 | 1 | 1 | 0 | 2 |
| `tests/test_composability_detectors.py` | 0 | 1 | 0 | 1 | 0 | 2 |
| `.claude/agents/value-flow-analyst.md` | 0 | 0 | 0 | 0 | 1 | 1 |
| `docs/cli-reference.md` | 0 | 0 | 1 | 0 | 0 | 1 |
| `docs/phases.md` | 0 | 0 | 1 | 0 | 0 | 1 |
| `src/audit_core/json/p1_fingerprinting/actors.json` | 0 | 0 | 0 | 1 | 0 | 1 |
| `src/audit_core/json/p1_fingerprinting/attack-surface.json` | 0 | 0 | 0 | 0 | 1 | 1 |
| `src/audit_core/json/p1_fingerprinting/value-flow.json` | 0 | 0 | 0 | 0 | 1 | 1 |
| `src/audit_core/models.py` | 0 | 0 | 1 | 0 | 0 | 1 |
| `src/audit_core/phase_inputs.py` | 0 | 0 | 0 | 0 | 1 | 1 |
| `src/audit_core/phases/p2_threat_modeling/review_planning.py` | 0 | 0 | 0 | 1 | 0 | 1 |
| `src/audit_core/phases/p3_automated_triage/fp_classification.py` | 0 | 0 | 0 | 1 | 0 | 1 |
| `src/audit_core/run_pipeline.py` | 0 | 1 | 0 | 0 | 0 | 1 |
| `src/audit_core/runner.py` | 0 | 0 | 0 | 1 | 0 | 1 |
| `src/audit_core/validate.py` | 0 | 0 | 1 | 0 | 0 | 1 |
| `tests/test_doc_recon.py` | 0 | 0 | 0 | 0 | 1 | 1 |
| `tests/test_hardhat_coverage.py` | 0 | 0 | 0 | 1 | 0 | 1 |
| `tests/test_metadata_fingerprint.py` | 0 | 0 | 0 | 1 | 0 | 1 |
| `tests/test_new_features.py` | 0 | 0 | 0 | 1 | 0 | 1 |
| `tests/test_selector_fingerprint.py` | 0 | 0 | 0 | 0 | 1 | 1 |
| `tests/test_structural_fingerprint.py` | 0 | 0 | 0 | 1 | 0 | 1 |

---


## 1. [P1 graph-analysis] Read-only-reentrancy detector cannot see any function carrying a custom modifier (incl. nonReentrant)

**File:** `src/audit_core/phases/p1_fingerprinting/graph_analysis.py:1555`

**Severity:** critical · **Category:** false-negative · **Verification:** reproduced (adversarially verified) · independently re-reproduced in the main review thread

**Claim.** `_RE_FUNC_DECL` only accepts a fixed alternation of built-in qualifiers between `)` and `{`, so any function with a user-defined modifier is never parsed, and the read-only-reentrancy scan therefore cannot fire on the canonical `nonReentrant`-guarded mutator + unguarded view pattern.

**Failure scenario.** A vault with `function convertToAssets(uint256) external view {...}` and `function withdraw(uint256 shares) external nonReentrant { totalShares -= shares; msg.sender.call{value:amt}(""); totalAssets -= amt; }` produces `readOnlyReentrancy == []`. Deleting the word `nonReentrant` from the same file makes the identical code produce a `risk='critical'` entry — i.e. adding the guard that *creates* the read-only-reentrancy exposure is exactly what silences the detector.

**Evidence.**

```
Executed. `_RE_FUNC_DECL.finditer(src)` over a contract with `totalSupply() external view` and `withdraw(uint256) external nonReentrant` returns only `['totalSupply']`. Running `_scan_read_only_reentrancy(Path('ro'))` on the two-function Vault above printed `[]`; after `sed 's/ nonReentrant//'` the same scan printed `ReadOnlyReentrancyEntry(viewFunction='Vault.convertToAssets', ..., risk='critical')`. The regex body is `r"\bfunction\s+(\w+)\s*\(([^)]*)\)\s+((?:(?:external|public|internal|private|view|pure|payable|virtual|override|returns\s*\([^)]*\))\s*)+)\{"` — `nonReentrant`/`onlyOwner`/`whenNotPaused` are not in the alternation, and the module itself acknowledges this at line 1953 ("_RE_FUNC_DECL_RELAXED ... handles custom modifiers which _RE_FUNC_DECL doesn't capture").
```

**Suggested fix.** Use `_RE_FUNC_DECL_RELAXED` (or a `[^{;]*` qualifier tail) in `_parse_contract_functions` and derive `is_view`/`is_public` by token search over the captured qualifier string, so modifier-bearing functions are parsed.


## 2. [P1 graph-analysis] State-write regex cannot match indexed writes (`balances[x] = y`), hiding all mapping/array mutations

**File:** `src/audit_core/phases/p1_fingerprinting/graph_analysis.py:1562`

**Severity:** critical · **Category:** false-negative · **Verification:** reproduced (adversarially verified) · independently re-reproduced in the main review thread

**Claim.** `_RE_STATE_WRITE` requires `identifier [ws] =`, so the dominant Solidity accounting mutation form `mapping[key] = value` / `array[i] += v` never registers as a state write, blanking both `_dirty_state_at` and the read-only-reentrancy before/after-call slot sets.

**Failure scenario.** `function withdraw() external { balances[msg.sender] -= amt; token.transfer(msg.sender, amt); }` — the hook-inventory entry for `token.transfer(...)` reports `dirtyState=[]` and therefore `risk='medium'`/`'high'` instead of `'critical'`, and a `balanceOf` view reading `balances` yields no read-only-reentrancy entry because `balances` never appears in `state_writes_before`/`state_writes_after`.

**Evidence.**

```
Executed. `[m.group(1) for m in _RE_STATE_WRITE.finditer('balances[msg.sender] -= amount;')]` → `[]`; same for `'balances[to] = 1;'` and `'arr[i] = 2;'`; `'totalSupply += amount;'` → `['totalSupply']`. `_dirty_state_at(['balances[msg.sender] -= amt;', 'hook();'], 1, {'balances'})` → `[]`.
```

**Suggested fix.** Match an optional index/member suffix before the assignment operator, e.g. `\b(\w+)\s*(?:\[[^\]]*\]|\.\w+)*\s*(?:=(?!=)|[-+*/%|&^]=)`, and take group 1 as the base state variable.


## 3. [P1 CLI/MCP parity] `surface-scan` writes `fingerprint.json` wholesale, zeroing eight keys merged by other p1 tools

**File:** `src/audit_core/cli.py:819`

**Severity:** high · **Category:** correctness · **Verification:** reproduced (adversarially verified) · independently re-reproduced in the main review thread

**Claim.** Seven p1 commands read-modify-write `fingerprint.json`; `_cmd_surface_scan` instead emits a fresh `Fingerprint`, whose `to_dict()` re-emits `dependencies`, `testScan`, `metadataFingerprints`, `selectorFingerprints`, `abiFingerprints`, `structuralFingerprints`, `similarityFingerprints` and `ercComplianceDiff` as populated empty defaults — not missing keys, but positive zero-values.

**Failure scenario.** Reproduced end to end: `audit-core test-scan demo --output-dir out --skip-tools` writes `testScan.testCount = 2`; a subsequent `audit-core surface-scan demo --output-dir out --skip-tools` rewrites it to `testCount = 0`. `testCoverage.linePercent/branchPercent` reset to 0.0 likewise. Phase 2 `review_planning.py` and `render.py` then read these as ground truth and report a fully-tested protocol as having zero tests and no adversarial testing. Two live triggers: any re-run of surface_scan after the phase has progressed, and the documented parallel fan-out (`fingerprint-analyst.md:31` fans out to specialists; `fork-lineage-analyst.md:6` grants `surface_scan`), where the non-atomic unlocked read-modify-write is a classic lost update.

**Evidence.**

```
Reproduced in the main review thread on a synthetic Foundry repo:
  step 1 (test-scan)    -> testScan: {"testCount": 2, ...}
  step 2 (surface-scan) -> testScan: {"testCount": 0, ...}
Compare cli.py:819-821 (`_emit(out_path, fp.to_dict(), ...)`) with the merge pattern at cli.py:1108-1116 (and 1165, 1216, 1276, 1338, 1397, 1449).
```

**Suggested fix.** Make `_cmd_surface_scan` use the same read-modify-write as its seven siblings: load the existing `fingerprint.json`, overlay only the keys surface_scan owns, and re-emit. Separately, give `_emit` an atomic write (`os.replace` from a temp file) so concurrent p1 specialists cannot lose each other's updates.


## 4. [P1 abi-fingerprint] Every build artefact under out/ becomes an AbiFingerprint — scope and vendor directories are never filtered

**File:** `src/audit_core/phases/p1_fingerprinting/abi_fingerprint.py:656`

**Severity:** high · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `run_abi_fingerprint` receives `scope` but never consults `scope.inScope` / `scope.outOfScope` (nor skips vendor paths), so forge/hardhat artefacts compiled from `lib/`, `node_modules/`, `test/` and forge-std cheatcodes each emit their own `AbiFingerprint`, polluting `fingerprint.abiFingerprints[]` and every downstream consumer.

**Failure scenario.** A Foundry repo with `scope = {"inScope": ["src/Vault.sol"], "outOfScope": ["lib/**"]}` and an `out/` containing `Vault.sol/Vault.json`, `Vm.sol/Vm.json` (forge-std cheatcodes) and `Ownable.sol/Ownable.json` (OpenZeppelin). All three are turned into AbiFingerprints. `p2_threat_modeling/review_planning._extract_entry_points` (line 137) then emits a review entry point for every non-view function of every one of them — including the forge-std cheatcode `prank` — so the Phase-2 review queue is dominated by dependency and test-helper functions. On a real repo `out/` holds hundreds-to-thousands of artefacts, so `fingerprint.json` grows by that many full `recoveredABI` blocks.

**Evidence.**

```
Executed (synthetic out/ tree, skip_tools=True):
fingerprints emitted: ['out/Ownable.sol/Ownable.json', 'out/Vault.sol/Vault.json', 'out/Vm.sol/Vm.json']
p2 entry points: ['transferOwnership', 'deposit', 'prank']

Every other p1 module that walks the tree filters: composability_detectors.py:65, control_plane_scan.py:1133, dependency_scan.py:802 read `scope.get("inScope")`/`outOfScope`; skeleton.py:38 and source_level_arch_viz.py:71 carry `_SKIP_DIRS`. abi_fingerprint.py has neither.
```

**Suggested fix.** Map each artefact back to its source path (Foundry artefacts carry `metadata.settings.compilationTarget`, Hardhat artefacts carry `sourceName`) and drop artefacts whose source path is outOfScope / not covered by a narrowed inScope, plus a `_SKIP_DIRS`-style guard for `lib`, `node_modules`, `test`, `script`, `mocks`.


## 5. [P1 composability-scan] Read-only-reentrancy scope filter matches the contract NAME as a substring of a scope path — one out-of-scope entry zeroes the whole detector

**File:** `src/audit_core/phases/p1_fingerprinting/composability_detectors.py:233`

**Severity:** high · **Category:** false-negative · **Verification:** reproduced (adversarially verified) · independently re-reproduced in the main review thread

**Claim.** `_covers` falls back to `contract == s or contract in s`, so an `outOfScope` entry whose *path* merely contains the in-scope contract's name (mocks, interfaces, mirrors) excludes every finding for that contract, and symmetrically an `inScope` entry pulls in findings from files that are not under it.

**Failure scenario.** Repo has in-scope `src/Pool.sol` (contract `Pool`) with 4 detected read-only-reentrancy surfaces. scope.json declares `outOfScope: ["test/mocks/MockPool.sol"]` (an extremely common declaration). `_covers("test/mocks/MockPool.sol")` -> `"Pool" in "test/mocks/MockPool.sol"` -> True -> all 4 findings are dropped and `read-only-reentrancy.json` reports `total: 0`. The same happens for `outOfScope: ["src/interfaces/IPoolHelper.sol"]`. In the other direction, `inScope: ["src/Pool.sol"]` keeps a finding whose `sourceFile` is `periphery/Pool.sol`, i.e. a file the scope never included.

**Evidence.**

```
Ran (proof executed) on a repo with src/Pool.sol: `baseline: 4  with unrelated out-of-scope mock ({'outOfScope': ['test/mocks/MockPool.sol']}): 0  with unrelated iface ({'inScope':['src/'],'outOfScope':['src/interfaces/IPoolHelper.sol']}): 0`. Over-inclusion proof: monkeypatched entry with `sourceFile='periphery/Pool.sol'` and `inScope=['src/Pool.sol']` -> `kept despite being outside inScope path: ['periphery/Pool.sol']`.
```

**Suggested fix.** Now that `ReadOnlyReentrancyEntry.sourceFile` exists, decide on the path alone when it is populated (`src.startswith(s)`), and only fall back to the name test when `sourceFile` is empty — and then require an exact match or a path-component match (`Path(s).stem == contract`), never a bare `in`.


## 6. [P1 erc-compliance] ERC-721 contracts are misdetected as ERC-20 and get false "does not return bool (USDT-style)" failures

**File:** `src/audit_core/phases/p1_fingerprinting/erc_compliance.py:30`

**Severity:** high · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The ERC-20 pattern set fires on `balanceOf` + `approve` alone, which every ERC-721 also has, so NFT contracts are classified ERC-20 and their (correctly) void-returning `transferFrom`/`approve` are reported as USDT-style deviations.

**Failure scenario.** A plain ERC-721 (`balanceOf`, `ownerOf`, `approve(address,uint256)`, `transferFrom`, `safeTransferFrom`, `supportsInterface`, the three ERC-721 events) is scanned. `detect_standards` returns `['ERC-20', 'ERC-721']` because `\bbalanceOf\b` and `\bapprove\b` both hit (2 >= _MIN_MATCHES_FOR_STANDARD). `_check_erc20_conformance` then emits `ERC20-RETBOOL-TRANSFERFROM` = fail/medium and `ERC20-RETBOOL-APPROVE` = fail/medium with detail "transferFrom does not return bool (USDT-style) — SafeERC20 reverts", and `build_erc_conformance('ERC-20', …)` reports conformant=False with missingSelectors ['totalSupply','transfer','allowance'] and missingEvents ['Transfer','Approval'] — every ERC-721 in the repo produces two bogus failures plus a bogus non-conformance record.

**Evidence.**

```
Executed (python3, editable install):
` ` `
detected: ['ERC-20', 'ERC-721']
  erc20 pat \btotalSupply\b False
  erc20 pat \bbalanceOf\b True
  erc20 pat \btransfer\b.*\baddress\b.*\buint False
  erc20 pat \bapprove\b True
  erc20 pat \ballowance\b False
 CHECK ERC20-RETBOOL-TRANSFERFROM fail medium | transferFrom does not return bool (USDT-style) — S
 CHECK ERC20-RETBOOL-APPROVE fail medium | approve does not return bool (USDT-style) — SafeER
 conformance ERC-20: False ['totalSupply', 'transfer', 'allowance'] ['transferFrom does not return bool…', 'approve does not return bool…']
` ` `
The same run also showed a non-token `StakingRewards` (public `totalSupply` var + `balanceOf` view) detected as ERC-20 with all 6 selectors and both events reported missing.
```

**Suggested fix.** Require a discriminating ERC-20 signal (e.g. `allowance(address,address)` or `transfer(address,uint256)`) before claiming ERC-20, and suppress ERC-20 when ERC-721/ERC-1155 is also detected for the same file (ERC-721 `approve`/`transferFrom` are void by spec). At minimum, gate `_ERC20_BOOL_FUNCTIONS` on the function's actual arity/param types rather than on the bare name.


## 7. [P1 erc-compliance] detect_standards' 2-distinct-pattern threshold misses the most common (inheritance-based) ERC-721/1155/4626 contracts entirely

**File:** `src/audit_core/phases/p1_fingerprinting/erc_compliance.py:64`

**Severity:** high · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `hits` counts distinct *patterns*, not occurrences, so an OpenZeppelin-style token that only names the standard (`import ERC721.sol` + `contract X is ERC721`) scores 1 and the whole ERC lane — checks and conformance — is skipped for it.

**Failure scenario.** The canonical OZ NFT `contract MyNFT is ERC721, Ownable { constructor() ERC721("MyNFT","NFT") {} function mint(address to) external onlyOwner { _safeMint(to, nextId++); } }` never writes `ownerOf` or `safeTransferFrom` in its own file, so only the `\bERC721\b` pattern matches (twice, but counted once) → `detect_standards` returns `[]` → no ERC-721 checks, no `ercConformance[]` entry, and the contract does not appear in `detectedStandards`. Same for `contract G is ERC1155 { … _mint(…) }` and `contract V is ERC4626 { constructor(IERC20 a) ERC4626(a) … }` — the ERC-4626 rounding/inflation lane never runs on the most common vault shape.

**Evidence.**

```
Executed:
` ` `
== 3. typical OZ NFT not detected as ERC-721 ==
  detected: []
== 3b. typical OZ ERC1155 / ERC4626 ==
  1155: []
  4626: []
` ` `
(The repo's own test fixture `_ERC721_INHERITED` is only fed to `build_erc_conformance` directly, so this gap is not covered by tests.)
```

**Suggested fix.** Treat a base-contract/import mention of the standard as sufficient on its own (e.g. `contract X is ERC721…` / `import ".../ERC721.sol"` → weight 2), or count occurrences of the standard-name pattern rather than distinct patterns.


## 8. [P1 erc-compliance] ERC2612-NONCE-01 emits a false critical on prefix-increment (`++nonces[o]`) and explicit-assignment nonce bumps

**File:** `src/audit_core/phases/p1_fingerprinting/erc_compliance.py:209`

**Severity:** high · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The nonce-increment regex only accepts postfix `nonces[..]++` / `+= 1` / `_useNonce`, so the equally common `unchecked { ++nonces[owner]; }` and `nonces[owner] = nonces[owner] + 1;` spellings are reported as "No nonce increment detected — replay risk" at severity critical.

**Failure scenario.** A correct permit implementation using the gas-optimised prefix form:
```solidity
function permit(address owner, …, uint256 deadline, …) external {
    require(block.timestamp <= deadline, "EXPIRED");
    unchecked { ++nonces[owner]; }
}
```
produces `ERC2612-NONCE-01` status=fail severity=critical — a fabricated critical replay finding in the p1 artifact that later phases consume.

**Evidence.**

```
Executed:
` ` `
== 4. ERC-2612 prefix increment => false critical ==
  ERC2612-NONCE-01 fail sev='critical'
  ERC2612-DEADLINE-01 pass sev=''
  ERC2612-CHAINID-01 pass sev=''
` ` `
The test suite only pins the `+= 1` form (`test_erc2612_nonce_plus_equals_one_accepted`), so this is untested.
```

**Suggested fix.** Extend the alternation: `r"\+\+\s*nonces?\[|nonces?\[[^\]]*\]\s*(?:\+\+|\+=\s*1)|nonces?\[[^\]]*\]\s*=\s*[^;]*\+\s*1|_useNonce"`.


## 9. [P1 erc-compliance] `_is_mixin_base` strips "upgradeable" before lookup, making the "uupsupgradeable" entry unreachable — UUPS-only contracts falsely excuse every missing selector

**File:** `src/audit_core/phases/p1_fingerprinting/erc_compliance.py:501`

**Severity:** high · **Category:** correctness · **Verification:** reproduced (adversarially verified) · independently re-reproduced in the main review thread

**Claim.** `name.lower().removesuffix("upgradeable")` turns "UUPSUpgradeable" into "uups", which is not in `_KNOWN_MIXIN_BASES` (the set contains the un-stripped "uupsupgradeable"), so UUPSUpgradeable is classified as a real interface base and `_inherits_base` returns True.

**Failure scenario.** `contract MyToken is Initializable, UUPSUpgradeable { uint256 public totalSupply; function balanceOf(address a) external view returns (uint256) { return 0; } }` is detected as ERC-20. `_inherits_base` sees UUPSUpgradeable as a non-mixin base, so `build_erc_conformance` takes the inheritance branch and returns conformant=True, missingSelectors=[], missingEvents=[] — the contract has no `transfer`, no `approve`, no `allowance`, no `Transfer`/`Approval` events, yet is reported fully conformant. This is precisely the regression `test_inheriting_only_a_mixin_does_not_excuse_missing_interface` was written to prevent; it only covers `Ownable`.

**Evidence.**

```
Executed:
` ` `
== 1. mixin: UUPSUpgradeable ==
  Ownable                  mixin=True
  OwnableUpgradeable       mixin=True
  UUPSUpgradeable          mixin=False   <-- dead set entry
  ERC165Upgradeable        mixin=True
== 2. UUPS-only token conformance ==
  detected: ['ERC-20']
  conformant: True missing: [] | inherits base contract(s); missing selectors/events likely p…
` ` `
```

**Suggested fix.** Check both forms: `n = name.lower(); return n in _KNOWN_MIXIN_BASES or n.removesuffix("upgradeable") in _KNOWN_MIXIN_BASES`. (Add "uups" to the set as well.)


## 10. [P1 fork-delta] Risk tags are computed from the 200-char-truncated snippet, so any injected function >200 chars gets zero risk tags

**File:** `src/audit_core/phases/p1_fingerprinting/fork_delta.py:480`

**Severity:** high · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_snippet` truncates the hunk text to 200 characters and `score_hunk` derives the risk tags from that truncated snippet, so a value-moving / auth-changing line that appears past character 200 of a hunk is invisible to the ranking.

**Failure scenario.** Inject a realistic 7-line `emergencyWithdraw(address token, address to, uint amount) external` (two `require`s, a balance decrement, then `IERC20(token).transfer(to, amount);`) into the vendored `UniswapV2ERC20` and also rename the token symbol. `run_fork_delta` scores the injected backdoor **1.0 with riskTags `[]`** (the `.transfer(` sits past char 200 of the joined snippet) while the cosmetic symbol rename scores 3.0 and becomes `reviewOrder[0]`. The module's headline contract — "the single highest-risk change to read first is at the top" (docstring line 620) — is inverted for exactly the case it exists for.

**Evidence.**

```
Executed:
` ` `
BASE = base_source('uniswap-v2-core','1.0.0','UniswapV2ERC20')
inject = "    function emergencyWithdraw(address token, address to, uint amount) external {\n"
         "        require(amount > 0, 'UniswapV2: ZERO');\n"
         "        require(to != address(0), 'UniswapV2: ZERO_ADDRESS');\n"
         "        uint bal = balanceOf[msg.sender];\n"
         "        require(bal >= amount, 'UniswapV2: INSUFFICIENT');\n"
         "        balanceOf[msg.sender] = bal - amount;\n"
         "        IERC20(token).transfer(to, amount);\n    }\n\n"
fork = BASE.replace('    function _mint(...', inject + '    function _mint(...')
fork = fork.replace("symbol = 'UNI-V2'", "symbol = 'UNI-V2-FORK'")
art = run_fork_delta([('src/Token.sol', fork)])
` ` `
Output:
` ` `
3.0 modified-logic ['math'] 10 "string public constant symbol = 'UNI-V2-FORK';"
1.0 added []          38 '} function emergencyWithdraw(address token, address to, uint amount) external { '
reviewOrder[0] = src/Token.sol:10-10
` ` `
A minimal repro also confirms it: a hunk of 6 filler `uint256 tmpN = compute(...) + offsetN;` lines followed by `token.transfer(attacker, address(this).balance);` yields `tags=('math',)` / `score=3.0` — the `value` tag is lost because `_snippet` cut at 200 chars.
```

**Suggested fix.** Keep the full hunk text for analysis and truncate only for display: give `ForkHunk` the untruncated text (or have `diff_sources` compute `risk_tags` on the full joined block and store the tags on the hunk), and apply `text[:200]` solely when emitting `snippet` in `to_dict`.


## 11. [P1 fork-delta] `replace` hunks take their snippet from the fork side only, so commenting out a check yields an empty snippet and no risk tags

**File:** `src/audit_core/phases/p1_fingerprinting/fork_delta.py:515`

**Severity:** high · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** For a `replace` opcode the snippet is built from `fork_orig[j1:j2]` alone; when the fork side of the hunk is a comment (the removed code commented out), `_snippet` strips it to `""`, so the hunk carries no snippet, no risk tags, and only the base kind weight.

**Failure scenario.** The archetypal fork backdoor — commenting out an authorization check — is ranked last and rendered blank. Base: `require(msg.sender == owner, "not owner");` Fork: `// require(msg.sender == owner, "not owner");`. `diff_sources` returns one `modified-logic` hunk with `snippet=''`, `riskTags=[]`, `score=1.0`, i.e. below an unrelated import-path rewrite (3.0, see the `math` finding). The auditor reading `fork-delta.md` sees a location with no risk tags and nothing indicating an `auth` check was neutralised.

**Evidence.**

```
Executed:
` ` `
base = 'contract C {\n    function withdraw(uint256 a) external {\n        require(msg.sender == owner, "not owner");\n        token.transfer(msg.sender, a);\n    }\n}\n'
fork = same with the require line prefixed by '// '
for h in diff_sources(base, fork, 'C.sol'): print(h.kind, h.start_line, repr(h.snippet), score_hunk(h))
` ` `
Output:
` ` `
modified-logic 3 3 '' (1.0, ())
` ` `
Contrast with `tag == 'delete'` (line 511) which correctly uses `base_orig[i1:i2]`, so an outright *deleted* require does get its `auth` tag. Only the commented-out form is blind.
```

**Suggested fix.** For `replace`, build the snippet (and compute risk tags) from both sides — e.g. `_snippet(base_orig[i1:i2] + fork_orig[j1:j2])`, or tag on `max(risk of base block, risk of fork block)` — so removed-by-comment logic is still scored on what disappeared.


## 12. [P1 fork-delta] `math` risk pattern `[-+*/%]` fires on hyphens in string literals and slashes in import paths, ranking cosmetic hunks above real logic changes

**File:** `src/audit_core/phases/p1_fingerprinting/fork_delta.py:540`

**Severity:** high · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The `math` detector is a bare character class over `-+*/%` applied to raw source text, so any hunk containing a hyphenated string constant or an import path gets +2.0 `math` weight, outranking genuine logic changes that contain no operator character.

**Failure scenario.** Two of the most common cosmetic deltas in a fork both score 3.0 while a real logic change scores 1.0:
- import-path rewrite: `import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";` → `('math',)`, score 3.0 (the `/` in the path)
- token rename: `string public constant symbol = 'UNI-V2-FORK';` → `('math',)`, score 3.0 (the `-` inside the string literal)
- genuine changed check: `if (shares > maxShares) revert TooMany();` → `()`, score 1.0
`rank_hunks` therefore puts the import rewrite first. In the end-to-end repro (see the truncation finding) the symbol rename becomes `reviewOrder[0]` ahead of an injected withdrawal function.

**Evidence.**

```
Executed:
` ` `
risk_tags("string public constant symbol = 'UNI-V2-FORK';")  -> ('math',)
risk_tags('import "@openzeppelin/contracts/access/Ownable.sol";') -> ('math',)
score_hunk(ForkHunk(..., 'modified-logic', 'import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";')) -> (3.0, ('math',))
score_hunk(ForkHunk(..., 'modified-logic', 'if (shares > maxShares) revert TooMany();'))       -> (1.0, ())
rank_hunks([logic, imp])[0] is the import hunk.
` ` `
The existing test `test_risk_tags_ignores_line_comment` only checks that a trailing `//` comment is stripped; nothing pins string literals or import lines.
```

**Suggested fix.** Blank string literals (and skip `import`/`pragma` lines) before matching, and require the operator to be in an assignment/arithmetic context — e.g. `[-+*/%]=?\s*\w` bounded by identifiers, or drop the bare character class in favour of `\w\s*[-+*/%]\s*\w`, `muldiv`, `unchecked`, `.add(` etc.


## 13. [P1 graph-analysis] _xref_entry_points reads a nonexistent `attackSurface[].functions` key — every entry point becomes a high-severity gap

**File:** `src/audit_core/phases/p1_fingerprinting/graph_analysis.py:1338`

**Severity:** high · **Category:** contract-break · **Verification:** reproduced (adversarially verified) · independently re-reproduced in the main review thread

**Claim.** `AttackSurfaceEntry` is `{target, priority, rationale}`; there is no `functions` field, so `surface_funcs` is always empty, making every call-graph entry point an `EntryPointGap(severity='high')`, `covered` always 0 and `stale` always empty.

**Failure scenario.** attack-surface.json = `{"attackSurface":[{"target":"src/Vault.sol","priority":"high","rationale":"…"}]}` with a call graph having 6 entry points produces 6 gaps each labelled `severity='high'`, `covered/total = 0/6`, and `summary.highCount` inflated by 6 — a fabricated "attack surface not documented" verdict on every run.

**Evidence.**

```
Executed `cross_reference(...)` with that artifact; output `entryPointGaps: [('Vault.caller0','high') … ('Vault.caller5','high')]`, `covered/total: 0 6`. Model confirmed at models.py:1240-1243 and template `src/audit_core/json/p1_fingerprinting/attack-surface.json` (`{"target":"","priority":"","rationale":""}`).
```

**Suggested fix.** Match on `entry['target']` (a file path — compare basename stems against `_contract_of(ep)`), or drop the gap/stale computation until the attack-surface artifact actually carries function names.


## 14. [P1 graph-analysis] _xref_external_calls reads `actors[].contracts`, which the Actor model does not define — every external call stays 'unknown'

**File:** `src/audit_core/phases/p1_fingerprinting/graph_analysis.py:1378`

**Severity:** high · **Category:** contract-break · **Verification:** reproduced (adversarially verified) · independently re-reproduced in the main review thread

**Claim.** `Actor` is `{name, trustLevel, powers, instant, timelocked, timelockDelay, type}`; `actor.get("contracts", [])` is therefore always empty, `contract_to_actor` stays empty, and every `ExternalCallTrust` gets `resolvedActor=''`, `trustLevel='unknown'`, note='no matching actor in actors.json'.

**Failure scenario.** actors.json declares a trusted actor for `Chainlink` and the graph contains `Vault.getPrice -> Chainlink.latestRoundData`; the entry is still emitted with trustLevel 'unknown' and counted in `summary.unknownExternals`/`mediumCount`, so trust resolution never distinguishes a vetted oracle from an arbitrary callee.

**Evidence.**

```
Model at models.py:945-952 and template src/audit_core/json/p1_fingerprinting/actors.json — no `contracts` key in either. Confirmed by execution: in the `cross_reference` run above every external call carried trustLevel 'unknown' and `unknownExternals` equalled the external-call count.
```

**Suggested fix.** Resolve the actor by matching `_contract_of(ext.toFunction)` against `actor['name']` and against the contract names mentioned in `actor['powers']`, or add a `contracts` field to `Actor` and populate it in the p1 actors producer.


## 15. [P1 graph-analysis] _xref_value_cycles reads `value_flow['flows']`, a key value-flow.json never has — valueCycles/criticalCount are always 0

**File:** `src/audit_core/phases/p1_fingerprinting/graph_analysis.py:1405`

**Severity:** high · **Category:** false-negative · **Verification:** reproduced (adversarially verified) · independently re-reproduced in the main review thread

**Claim.** `ValueFlow` has no `flows` field, so `flow_functions` is always empty, no `ValueCycle` is ever produced, and `summary.criticalCount = summary.valueCycles` is hardcoded to 0 for every audit.

**Failure scenario.** A call graph containing the cycle `Vault.hot ↔ Vault.deposit` together with a fully-populated value-flow.json yields `crossReferences.valueCycles == []` and `summary.criticalCount == 0` — the one "critical" signal this cross-reference exists to raise can never fire.

**Evidence.**

```
Executed `cross_reference` with a graph containing that 2-node SCC; output `valueCycles: []`, `summary(... valueCycles=0, criticalCount=0)`. `ValueFlow` fields listed at models.py:1132-1147 and the template `src/audit_core/json/p1_fingerprinting/value-flow.json` keys are `['valueCustody','feeExtractionPoints','accountingModel','tokenSurface','mevExposure','roundingStrategy','economicParams','oracleRisks','returnValueAssumptions','tokenCompatibilityMatrix','approvalExposure','permit2Usage','signatureSemantics']` — no `flows`.
```

**Suggested fix.** Overlay the keys that exist (`valueCustody.direct`, `feeExtractionPoints`, `tokenSurface`) via basename-stem matching against the cycle's contracts, or take the value-flow functions from `value-flow-completeness.json` which does carry inflow/outflow function names.


## 16. [P1 graph-analysis] _xref_fan_in_auth looks for `authModel` on fingerprint.json (it lives in actors.json, and is a string) — all high-fan-in functions flagged unprotected

**File:** `src/audit_core/phases/p1_fingerprinting/graph_analysis.py:1434`

**Severity:** high · **Category:** false-positive · **Verification:** reproduced (adversarially verified) · independently re-reproduced in the main review thread

**Claim.** `Fingerprint` has no `authModel` field (it is `Actors.authModel`, a plain string such as "ownable"), so `fingerprint.get("authModel", {})` is always `{}` and `protected` is always empty; every function with fanIn ≥ 5 is reported as `hasAccessControl=False`. Even wired to the right artifact the string branch returns `[]`, so the check is all-or-nothing broken.

**Failure scenario.** `Vault.hot` is called by 7 functions and carries `onlyOwner`; with the real fingerprint.json it is emitted as `UnprotectedHighFanIn(function='Vault.hot', fanIn=7, hasAccessControl=False, note='called from 7 functions without access control')` and counted into `summary.mediumCount`.

**Evidence.**

```
Executed `cross_reference` with `fingerprint={'upgradeModel':'', 'protocol':'x'}` and a 7-caller node → `unprotectedHighFanIn: [('Vault.hot', 7)]`. Fingerprint model at models.py:900+ and template key list (`['protocol','category','chains','scope','compiler','upgradeModel','ercsDetected',…]`) contain no `authModel`; `Actors.authModel: str` at models.py:959, read as a string everywhere else (e.g. p2/trust_boundaries.py:325).
```

**Suggested fix.** Take the auth signal from actors.json (`missingAuthFunctions`, `authModel`) or from the p1 control-plane scan's per-function modifier map, and pass that artifact into `cross_reference` instead of `fingerprint`.


## 17. [P1 graph-analysis] cfgHotspots / deadCodeHotspots / CFG enrichment are gated on a `".-"` substring no producer ever emits

**File:** `src/audit_core/phases/p1_fingerprinting/graph_analysis.py:2756`

**Severity:** high · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `analyze_cfg_hotspots`, `analyze_dead_code_hotspots` and `find_external_call_cycles`'s CFG lookup all skip any fact whose `function` lacks `".-"`, but CFG keys are the DOT digraph name or the artifact path (`evm-cfg-0x….dot`, `ghidra-cfg-0x….dot`, `cfg.dot`) — none contain `".-"` — so all three analyses are permanently empty.

**Failure scenario.** A bytecode CFG at `visualizations/evm-cfg-0xabc.dot` with 12 blocks, 2 back-edges, 6 blocks unreachable from the entry produces `cfgFacts=[CfgFact(function='evm-cfg-0xabc.dot', loops=2, unreachableBlocks=6, cyclomaticComplexity=6)]` but `cfgHotspots=[]` and `deadCodeHotspots=[]`, so the downstream p3 keys `cfgHotspotsWithTriage` / `deadCodeSecurityContext` are always empty.

**Evidence.**

```
Executed. Wrote that exact DOT under `out/visualizations/evm-cfg-0xabc.dot`, ran `run_graph_analysis`; logs show `CFG hotspots: 0`, `dead-code hotspots: 0` while `cfgFacts` carried CC=6 / 6 unreachable. Producer filenames confirmed at bytecode_arch_viz.py:127,268 (`evm-cfg-{address}.dot`, `ghidra-cfg-{address}.dot`); `grep -rn 'cfg/\.'` over the whole repo matches only the docstring at graph_analysis.py:2731, i.e. nothing produces the expected `cfg/.-` shape.
```

**Suggested fix.** Drop the `".-"` gate (or replace it with a check that the fact actually came from a per-function CFG, e.g. a flag set at parse time in `run_graph_analysis`), and make `_clean_cfg_name` tolerate the real `<tool>-<address>.dot` / digraph-name forms.


## 18. [P1 graph-analysis] Call-graph contract hint is derived from the artifact filename, mislabeling every intra-contract call as external

**File:** `src/audit_core/phases/p1_fingerprinting/graph_analysis.py:3051`

**Severity:** high · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `hint = Path(rel_path).name.split(".")[0]` uses the *diagram file* stem (e.g. `solgraph/src_Vault.dot` → `src_Vault`, `slither-call-graph.dot` → `slither-call-graph`) as the contract name for dotless nodes, so the synthesized contract never matches `scope_contracts` and every edge in the graph is emitted as an out-of-scope external call.

**Failure scenario.** scope.json `inScope: ["src/Vault.sol"]` (→ scope_contracts={'Vault'}) plus a solgraph artifact at `solgraph/src_Vault.dot` containing `deposit -> _mint; _mint -> _update` yields `externalCalls=[('src_Vault.deposit','src_Vault._mint'), ('src_Vault._mint','src_Vault._update')]` and `unknownExternals=2` — two purely internal calls reported as untrusted external calls.

**Evidence.**

```
Executed `run_graph_analysis` with exactly that input; output was `externalCalls: [('src_Vault.deposit', 'src_Vault._mint'), ('src_Vault._mint', 'src_Vault._update')]`, `summary=CrossReferenceSummary(entryPointGaps=1, unknownExternals=2, ...)`. The filename shape is fixed by `_rel_out_stem()` in source_level_arch_viz.py:97 (`src/v1/Vault.sol` → `src_v1_Vault`), so the hint can never equal a contract name for solgraph, and is a constant tool name for slither/surya.
```

**Suggested fix.** Derive the hint from the entry's `scope` field (the source path, e.g. `src/Vault.sol` → `Vault`) rather than the output filename, and fall back to no hint when the stem is not a plausible contract name.


## 19. [P1 graph-analysis] _label_matches takes the file *extension* as the stem — custody overlap is a false positive for file labels and a false negative for contract labels

**File:** `src/audit_core/phases/p1_fingerprinting/graph_analysis.py:3441`

**Severity:** high · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `label.split(".")[-1]` on a path yields `"sol"`, so any `.sol` label matches any `.sol` candidate (`inCustody=True` for every hook in every file), while a bare contract name (`Vault`) never matches a custody path (`src/Vault.sol`), so `custodyNodes`/`inCustody` are always empty in the cycle and fan-in helpers.

**Failure scenario.** value-flow `valueCustody.direct = ["src/Vault.sol"]`. (a) `find_hook_custody_risks` on a hook in `src/Token.sol` (unrelated contract) sets `inCustody=True` and sorts it to the top of the priority list. (b) `score_external_call_cycles` on a cycle over `Vault.deposit`/`Vault.withdraw` yields `custodyNodes=[]`, `involvesCustody=False` — the single strongest reentrancy signal is dropped.

**Evidence.**

```
Executed: `_label_matches("src/Token.sol", {"src/Vault.sol"})` → `True`; `_label_matches("Vault", {"src/Vault.sol"})` → `False`. Custody labels are file paths — see `_build_value_custody` in value_flow_scan.py:1799-1812 which appends `r.path` (and `f"{r.path} (bridge custody: …)"`).
```

**Suggested fix.** Strip the directory and the source extension on both sides (`_basename_stem`) before comparing, and drop the `endswith` fallbacks which are what produce the cross-file collisions.


## 20. [P1 graph-analysis] Triage cross-reference keys on the file *extension* (`f.split('.')[-1]` == 'sol'), so no graph finding ever correlates with triage

**File:** `src/audit_core/phases/p1_fingerprinting/graph_analysis.py:3480`

**Severity:** high · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** Five helpers build `triage_by_contract` (and one contract key) with `x.split(".")[-1].lower()`, which for a path like `src/Vault.sol` yields `"sol"`, not `"vault"`. Matching then compares `"sol"` against contract names, so `triageFindings`/`triageDetectors`/`corroborationCount` are empty for every entry.

**Failure scenario.** A confirmed lead `{"detector":"reentrancy-eth","file":"src/Vault.sol"}` plus a hotspot `{"contract":"Vault","riskTier":"critical"}`: `t_stem='sol'`, `c_stem='vault'`; `'sol' == 'vault'`, `'sol' in 'vault'`, `'vault' in 'sol'` are all False, so `phase3-synthesis.json.cfgHotspotsWithTriage` reports `confirmedLeadsCount: 0` for a hotspot that is in fact corroborated.

**Evidence.**

```
Executed: `"src/Vault.sol".split(".")[-1].lower()` → `'sol'`. The same bug at lines 3655 (`find_ro_reentrancy_with_triage`), 3807/3818 (`correlate_taint_flows_with_triage`), 3877 (`find_dead_code_in_security_context`). The repo already has the correct helper: `_basename_stem()` in p3_automated_triage/cross_referencing.py:273 (`path.split("/")[-1]` then strip `\.(sol|rs|vy|…)$`).
```

**Suggested fix.** Reuse `_basename_stem` / `_file_ref_matches` from `audit_core.phases.p3_automated_triage.cross_referencing` instead of the hand-rolled `split('.')[-1]`, and replace the substring `in` matching with stem equality.


## 21. [P1 graph-datalog] find_diamonds (production) runs a superlinear Datalog join — 57 s on a 222-contract inheritance graph, no size cap

**File:** `src/audit_core/phases/p1_fingerprinting/graph_datalog.py:66`

**Severity:** high · **Category:** performance · **Verification:** reproduced (adversarially verified)

**Claim.** `diamond_pairs` evaluates `graph.dl`'s 4-literal `diamond` join with no indexing, and it is the only implementation behind the production `graph_analysis.find_diamonds`, which is called on an uncapped whole-project inheritance graph.

**Failure scenario.** `run_graph_analysis` parses the slither/surya `inheritance-graph.dot` for the whole project (all imported OpenZeppelin/solmate contracts included) into `all_inheritance_edges` with no node/edge cap (graph_analysis.py:3068-3083), then calls `extract_inheritance_facts` -> `find_diamonds` (graph_analysis.py:813, 605) -> `find_diamonds_datalog` -> `diamond_pairs`. I measured, on an OZ-shaped lattice (20 base contracts in a chain + N app contracts each inheriting 4 bases): 72 contracts/237 edges = 4.32 s, 122/437 = 14.81 s, 222/837 = 57.00 s — ~4x per 2x size. A mid-size real target (300-800 contracts once OZ/solmate are pulled in) therefore burns minutes-to-tens-of-minutes inside p1 fingerprinting, with no timeout, no cap and no `skippedReason`.

**Evidence.**

```
RAN (scratchpad/bench5.py):
` ` `
contracts=  72 edges= 237 diamonds=   191 time=    4.32s
contracts= 122 edges= 437 diamonds=   330 time=   14.81s
contracts= 222 edges= 837 diamonds=   637 time=   57.00s
` ` `
Attribution, RAN with `_Evaluator._derive` / `_unify` monkeypatched (scratchpad/attrib.py, 122-contract case):
` ` `
full graph.dl             14.80s |up|=1274 |reachable|=1152 |diamond|=330
derive calls per rule head: {'reachable': 6, 'in_cycle': 5, 'up': 7, 'diamond': 11}  total _unify: 33242638
` ` `
The cost is structural: `diamond(D,A) :- edge(P1,D), edge(P2,D), ne(P1,P2), up(P1,A), up(P2,A).` (logic/rules/graph.dl:37). `_Evaluator._derive` (logic/datalog.py:450-477) has no index — every literal linearly scans the full fact set — and `ne` is a `_BUILTIN_PREDS` constraint only evaluated at `i == len(pos)` (datalog.py:451-460), i.e. *after* the whole 4-way join, so the P1==P2 diagonal is fully expanded. Worse, every predicate in `graph.dl` lands in stratum 0, so the semi-naive loop re-fires the `diamond` join on every `up` delta — 11 full derivations above. `graph_analysis.py` has no size guard (`grep -n 'MAX_\|_LIMIT\|len(adj) >' ` returns nothing relevant).
```

**Suggested fix.** Do the shared-ancestor decision in Python: build `anc: dict[str, set[str]]` by one reverse BFS/DFS per node, then for each descendant intersect the ancestor sets of each unordered parent pair — O(V*anc + sum_D indeg(D)^2 * anc). Keep `graph.dl`'s `diamond` rule as the spec and equivalence-test the Python version against it on the small fixtures (the pattern the module docstring already claims). Failing that, cap the graph (e.g. >200 nodes) and emit a `skippedReason` instead of silently taking minutes.


## 22. [P1 integration-packs-scan] integration packs: modifier-based guards can never be seen, so correctly-gated v4 hooks/callbacks are reported critical/high

**File:** `src/audit_core/phases/p1_fingerprinting/integration_version_packs.py:214`

**Severity:** high · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `_enclosing_function_body` returns the text starting at the body's `{`, which excludes the function's modifier list — so the `onlyPoolManager` / `onlyMorpho` guard alternatives can never match and idiomatically-gated callbacks are flagged as unauthorized.

**Failure scenario.** A Uniswap-v4 hook that gates every entrypoint with the canonical `onlyPoolManager` modifier (`function beforeSwap(...) external onlyPoolManager returns (...) { ... }`, `function unlockCallback(bytes calldata data) external onlyPoolManager returns (bytes memory) { ... }`) is reported as `unlockCallback without PoolManager authorization` risk=critical, guardFound=false, and `hook entrypoint without PoolManager authorization` risk=high. The `onlyPoolManager`/`onlyMorpho` alternatives in the guard regexes at lines 83, 91 and 147 are dead: those tokens can only appear in the signature, which the scoped body excludes.

**Evidence.**

```
Executed a temp repo with `contract MyHook is BaseHook { modifier onlyPoolManager(){ require(msg.sender == address(poolManager), "not pm"); _; } function beforeSwap(...) external onlyPoolManager returns (...) { return (...); } function unlockCallback(bytes calldata data) external onlyPoolManager returns (bytes memory) { return data; } }` →

    src/H.sol 19 critical False | unlockCallback without PoolManager authorization
    src/H.sol 11 high     False | hook entrypoint without PoolManager authorization

Also `_enclosing_function_body('function f() external onlyPoolManager {\n  x();\n}\n', 0)` returns `'{\n  x();\n}'` — the modifier is outside the returned span.
```

**Suggested fix.** Return the signature *and* body (`text[start:i+1]`) from `_enclosing_function_body`, or search the guard regex over `text[start:brace]` (header) in addition to the body.


## 23. [P1 metadata-fingerprint] metadata_fingerprint never fetches bytecode: `environment["rpcEndpoints"]` does not exist on the Environment artefact

**File:** `src/audit_core/phases/p1_fingerprinting/metadata_fingerprint.py:395`

**Severity:** high · **Category:** false-negative · **Verification:** reproduced (adversarially verified) · independently re-reproduced in the main review thread

**Claim.** The on-chain path is gated on `default_rpc`, which is read from `environment["rpcEndpoints"]` — a key the `Environment` model and `environment.json` template never contain — so `cast code` is never invoked and the CBOR footer is never decoded for any on-chain target.

**Failure scenario.** scope.json = {"chains":[{"chainId":1,"rpcUrl":"https://eth.llamarpc.com","addresses":{"vault":"0x1234...5678"}}]}, environment.json = the real p1 artefact (which has no `rpcEndpoints` key), `cast` installed. Expected: runtime bytecode fetched, CBOR footer decoded, `compilerVersion`/`metadataHash`/`metadataHashType` populated. Actual: `default_rpc == ""` → `if has_cast and default_rpc:` is False → `cast` is never spawned → the emitted `ContractMetadataFingerprint` is `compilerVersion='', metadataHash='', metadataHashType='', cbor=CborMetadata()`, i.e. indistinguishable from "this contract has no metadata footer" (a real security signal: metadata stripped / `bytecodeHash: none`). The entire documented "Bytecode-only path: decode CBOR metadata footer" of the module is unreachable in a real pipeline run.

**Evidence.**

```
Ran (proof executed):
` ` `
env = json.load(open('src/audit_core/json/p1_fingerprinting/environment.json'))
print('has rpcEndpoints:', 'rpcEndpoints' in env)   # -> False
scope = {"chains":[{"chainId":1,"rpcUrl":"https://eth.llamarpc.com",
                    "addresses":{"vault":"0x1234567890abcdef1234567890abcdef12345678"}}]}
with patch.object(M,"which",return_value=True), patch.object(M,"run",fake_run):
    fps = M.run_metadata_fingerprint(Path('.'), scope, env)
` ` `
output: `subprocesses invoked: ['curl']`  (no `cast`), and
`fp: ContractMetadataFingerprint(address='0x1234...', chainId=1, compilerVersion='', metadataHash='', cbor=CborMetadata(...all empty...))`.

This is the exact bug already fixed in the sibling module: `src/audit_core/phases/p1_fingerprinting/abi_fingerprint.py:565` — "environment["rpcEndpoints"] key — never populated on the Environment model — is kept only as a backward-compatible fallback. (#1796)" — abi_fingerprint reads `scope.chains[].rpcUrl` instead; metadata_fingerprint was never updated. `grep -rn rpcEndpoints src/ tests/` shows no writer anywhere. No test covers the non-`skip_tools` path in tests/test_metadata_fingerprint.py (every orchestration test passes `skip_tools=True`), which is why this is unpinned.
```

**Suggested fix.** Mirror abi_fingerprint (#1796): have `_extract_addresses` carry `rpc_url = chain.get("rpcUrl", "") or ""` per entry, and use `rpc_url = entry.get("rpcUrl") or default_rpc` at line 417.


## 24. [P1 selector-fingerprint] Every Solidity interface file yields three HIGH-risk "does not return bool" false positives

**File:** `src/audit_core/phases/p1_fingerprinting/selector_fingerprint.py:359`

**Severity:** high · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `_RE_FUNC_DECL` requires a `{` body, so `_has_return_bool` is structurally unable to return True for an interface/abstract declaration (`… external returns (bool);`), while the guards at lines 517/530/543 only test for `function transfer(`; a perfectly compliant `IERC20.sol` is reported as three HIGH ERC-20 violations.

**Failure scenario.** A repo with `src/interfaces/IERC20.sol` containing the canonical OZ interface. `_detect_ercs_in_source` matches `ierc20` -> ERC-20; `_check_erc20` sees `function transfer(`/`transferFrom(`/`approve(`; `_has_return_bool` finds no `_RE_FUNC_DECL` match (the decl ends in `;`, never `{`) and returns False -> three `risk="high"` diffs: "transfer(address,uint256) does not return bool" etc. On a real engagement every interface directory manufactures high-severity noise.

**Evidence.**

```
Executed: wrote the standard `interface IERC20 { function totalSupply() external view returns (uint256); … function transfer(address to, uint256 amount) external returns (bool); … }` to `<tmp>/src/IERC20.sol` and ran `scan_erc_compliance_diff(tmp, {})`. Output:
` ` `
high | transfer(address,uint256) | does not return bool
high | transferFrom(address,address,uint256) | does not return bool
high | approve(address,uint256) | does not return bool
has_return_bool transfer: False
` ` `
```

**Suggested fix.** Add a second pattern that accepts `…)\s*([^{;]*?);` for bodiless declarations and have `_has_return_bool` consider both; or skip `_check_erc20`'s return-bool rules entirely when the enclosing construct is an `interface`/`abstract contract` (or when `_extract_function_body` returns None for that function).


## 25. [P1 selector-fingerprint] `_extract_function_body` returns only the first overload — HIGH false positive on the canonical delegating `safeTransferFrom`, and later overloads are never analysed

**File:** `src/audit_core/phases/p1_fingerprinting/selector_fingerprint.py:482`

**Severity:** high · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The loop returns on the first `_RE_FUNC_DECL` match whose name equals `func_name`, so for Solidity's ubiquitous overloads (`safeTransferFrom`, `deposit`, `withdraw`, `permit`) only one body is ever inspected — producing HIGH false positives on the delegating overload and silently skipping the overload that actually contains the logic.

**Failure scenario.** The standard NFT shape `function safeTransferFrom(address,address,uint256) public { safeTransferFrom(from,to,id,""); }` followed by `function safeTransferFrom(address,address,uint256,bytes memory) public { … require(_checkOnERC721Received(...)); emit Transfer(...); }`. `_check_erc721` inspects only the 3-arg body, finds no `onERC721Received` and no `emit Transfer`, and emits HIGH "does not call onERC721Received" plus MEDIUM "does not emit Transfer event" on a correct contract. Symmetrically, a vault with a safe `deposit(uint256)` and an unchecked `deposit(uint256,address)` has the second overload never examined.

**Evidence.**

```
Executed `_check_erc721("MyNFT.sol", NFT)` on the two-overload contract described above (the 4-arg overload contains `_checkOnERC721Received` and `emit Transfer`):
` ` `
high   | safeTransferFrom(address,address,uint256) | does not call onERC721Received
medium | safeTransferFrom | does not emit Transfer event
` ` `
Note `_check_erc721`'s receiver check (line 936-946) also lacks the `\bsuper\.` / delegation escape hatch that the event checks at line 981 have.
```

**Suggested fix.** Add `_extract_function_bodies(src, name) -> list[str]` returning every overload and have the checkers test the concatenation (or `any(...)`) rather than the first match; at minimum, add a delegation escape for a body that recursively calls the same function name.


## 26. [P1 selector-fingerprint] ERC-7540 request-authorization check can never fire on a spec-compliant vault

**File:** `src/audit_core/phases/p1_fingerprinting/selector_fingerprint.py:1141`

**Severity:** high · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `has_operator` matches `setOperator`/`isOperator` anywhere in the file and unconditionally suppresses the per-function authorization check; since EIP-7540 *mandates* `setOperator`/`isOperator`, every real async vault suppresses the detector regardless of whether `requestDeposit` actually authorizes the caller.

**Failure scenario.** An EIP-7540 vault implements the required `setOperator(address,bool)`/`isOperator` mapping but its `requestDeposit(uint256 assets, address controller, address owner)` performs no owner/operator check at all (`_pending[controller] += assets;`) — the exact bug the check describes ("anyone can open or front-run another controller's async request", risk=high). `has_operator` is True because `setOperator` exists elsewhere in the file, so `if not has_operator and not gates_owner` is False and nothing is reported.

**Evidence.**

```
Executed `_check_erc7540("AsyncVault.sol", V)` where V has `function setOperator(address op, bool ok) external {...}`, `mapping(address=>mapping(address=>bool)) public isOperator;`, `pendingDepositRequest`, and a `requestDeposit` body containing only `_pending[controller] += assets;`:
` ` `
findings: []
` ` `
The pinned test `tests/test_selector_fingerprint.py::TestCheckErc7540::test_missing_auth_and_pending` only passes because its `ERC7540_BAD_SOL` fixture omits `setOperator` — i.e. it is not spec-shaped.
```

**Suggested fix.** Drop `has_operator` from the suppression condition (or reduce it to "the file has an operator model, so accept `isOperator`/`_checkOperator` *inside the function body*"): the gate should be `if not gates_owner:` alone, since `gates_owner` already accepts `isOperator`/`_checkOperator` in the body.


## 27. [P1 selector-fingerprint] Upstream `ercsDetected` is unioned into every file, cross-contaminating unrelated contracts with other ERCs' rules

**File:** `src/audit_core/phases/p1_fingerprinting/selector_fingerprint.py:1348`

**Severity:** high · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `file_ercs = _detect_ercs_in_source(src) | upstream_ercs` applies the repo-wide ERC set to every single .sol file, so one ERC-4626 vault (or the near-universal ERC-20 hit from surface_scan) causes every other contract in the repo to be judged against that standard.

**Failure scenario.** surface_scan's `ERC_PATTERNS["ERC-4626"]` fires on any file merely mentioning `totalAssets`, so fingerprint.json carries `ercsDetected:["ERC-4626"]`. Then a plain staking contract `contract Staking { function deposit(uint256 amount) external { staked[msg.sender]+=amount; emit Staked(...); } }` is run through `_check_erc4626` and reported as HIGH "no first-depositor / inflation attack protection" plus two more. Likewise `ERC_PATTERNS["ERC-20"]` fires on the word `transfer` anywhere, so an internal `library SafeTransferLib { function transfer(address token, address to, uint256 amount) internal }` is reported HIGH "transfer(address,uint256) does not return bool".

**Evidence.**

```
Executed both cases.
Case A — `scan_erc_compliance_diff(tmp, {"ercsDetected": ["ERC-4626"]})` over the staking contract above:
` ` `
low    | ERC-4626 | deposit | no revert conditions found
medium | ERC-4626 | deposit | does not emit Deposit event
high   | ERC-4626 | deposit(uint256,address) | no first-depositor / inflation attack protection
` ` `
Case B — `scan_erc_compliance_diff(tmp, {"ercsDetected": ["ERC-20"]})` over SafeTransferLib:
` ` `
high   | ERC-20 | transfer(address,uint256) | does not return bool
medium | ERC-20 | transfer | does not emit Transfer event
` ` `
Upstream breadth confirmed in `src/audit_core/phases/p1_fingerprinting/surface_scan.py:78-97` (`ERC-20` = `totalSupply|balanceOf|transfer\b|approve\b|allowance|transferFrom`, IGNORECASE, matched per-file over the whole repo).
```

**Suggested fix.** Use `upstream_ercs` only as a hint that widens which checkers are *eligible*, and gate each checker on per-file evidence (`_detect_ercs_in_source(src)`), e.g. `file_ercs = _detect_ercs_in_source(src) & (upstream_ercs | _detect_ercs_in_source(src))` — i.e. drop the union, or require the file itself to name/inherit the standard before applying its rules.


## 28. [P1 similarity-fingerprint] On-chain similarity layer is dead: reads environment["rpcEndpoints"], a key no producer ever writes

**File:** `src/audit_core/phases/p1_fingerprinting/similarity_fingerprint.py:676`

**Severity:** high · **Category:** false-negative · **Verification:** reproduced (adversarially verified) · independently re-reproduced in the main review thread

**Claim.** `default_rpc` is sourced only from `environment["rpcEndpoints"]`, which the `Environment` model and `environment.json` template do not contain, so `if has_cast and default_rpc:` is never true and the entire on-chain sub-layer (bytecode fetch, clone comparison, Sourcify, Etherscan, source-write-to-disk, diffyscan) never executes.

**Failure scenario.** scope.json declares `chains: [{chainId: 1, rpcUrl: "https://…", addresses: {vault: "0x…"}}]`, `cast` is on PATH, and environment.json is the one produced by `environment-setup`. Expected: `bytecodeHash`, `codeSize`, exact/normalised clone match, Sourcify/Etherscan lookup. Actual: the emitted SimilarityFingerprint has `bytecodeHash=""`, `codeSize=0`, `source="local-comparison"` and no external lookup ever runs — every address-based audit silently gets a selector-only verdict.

**Evidence.**

```
Executed:
` ` `
$ printf '#!/bin/sh\necho 0x6080...\n' > fakebin/cast; chmod +x fakebin/cast
$ PATH=$PWD/fakebin:$PATH python3 -c "...run_similarity_fingerprint(repo, scope={'chains':[{'chainId':1,'rpcUrl':'https://eth.example','addresses':{'vault':'0x…01'}}]}, fingerprint={}, environment=<the shipped environment.json>)"
[1.3.5] processing vault (chain 1)
address 0x…01 bytecodeHash '' codeSize 0 source local-comparison
` ` `
And:
` ` `
$ python3 -c "import dataclasses; from audit_core.models import Environment; print([f.name for f in dataclasses.fields(Environment)])"
['framework','compilerVersions','optimizer','viaIR','buildSuccess','buildWarnings','testResults','coverage','chainChecks','notes']   # no rpcEndpoints
` ` `
The sibling module already documents this: `abi_fingerprint.py:564` — "RPC comes from scope.chains[].rpcUrl …; the legacy environment[\"rpcEndpoints\"] key — never populated on the Environment model — is kept only as a backward-compatible fallback. (#1796)". `similarity_fingerprint` never got that fix.
```

**Suggested fix.** Mirror `abi_fingerprint._extract_addresses`: carry `chain.get("rpcUrl", "")` into each address entry and use `entry.get("rpcUrl") or default_rpc` at line 767.


## 29. [P1 source-level-arch-viz] Soroban visualization entries record paths relative to output_dir, but graph_analysis resolves them relative to output_dir/visualizations — every Soroban graph is dropped downstream

**File:** `src/audit_core/phases/p1_fingerprinting/source_level_arch_viz.py:727`

**Severity:** high · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** The Soroban branch writes `path=str(out_path.relative_to(output_dir))` (yielding `visualizations/soroban-call-graph.mmd`) while the Solidity branch writes paths relative to `viz_dir` (`sol2uml-class.svg`); the only consumer, Phase 1.7.5 `graph_analysis`, joins `output_dir/"visualizations"` + `path`, so the Soroban entries resolve to a doubled `visualizations/visualizations/...` and are never parsed.

**Failure scenario.** Audit a Soroban repo (`environment.framework = "soroban"`) with `src/pool.rs` containing `OracleClient::new(&e,&a)` and `src/oracle.rs`. `source_level_arch_viz` writes `<out>/p1_fingerprinting/visualizations/soroban-call-graph.mmd` and records `path="visualizations/soroban-call-graph.mmd"`. `graph_analysis` then looks for `<out>/p1_fingerprinting/visualizations/visualizations/soroban-call-graph.mmd`, logs `call graph not found`, records 0 parsed graphs, and the whole Soroban architecture analysis (cross-contract edges, orphan/entry-point detection) silently produces nothing.

**Evidence.**

```
Ran end-to-end (scratchpad/t1.py, `_run_soroban_arch_viz` + `run_graph_analysis` on a real temp repo):
` ` `
entries: [{'tool': 'source-parse', ..., 'path': 'visualizations/soroban-call-graph.mmd'}]
on disk: ['visualizations/soroban-call-graph.mmd']
[1.7.5] call graph not found: visualizations/soroban-call-graph.mmd
parsedGraphs: []
` ` `
Consumer (graph_analysis.py:3024,3033): `viz_dir = output_dir / "visualizations"` … `path = viz_dir / rel_path`. The Solidity runners are called as `run_sol2uml_class(repo, source_root, viz_dir)` (line 830) so their `out_file.relative_to(output_dir)` (line 138) is relative to `viz_dir` and resolves correctly — only the Soroban entries (lines 727, 740, 760) are wrong. Note `tests/test_source_level_arch_viz.py:600` actively pins the wrong convention (`assert cargo[0].path == "visualizations/cargo-call-stack.dot"`), and `p3_automated_triage/viz_arch_extraction.py:124,143,175` repeats it.
```

**Suggested fix.** Make the Soroban entries relative to `viz_dir` (`str(out_path.relative_to(viz_dir))`) exactly like the Solidity runners, and update the test at tests/test_source_level_arch_viz.py:600 plus the p3.1.4 Soroban helpers to the same convention.


## 30. [P1 structural-fingerprint] On-chain bytecode path is dead code: environment["rpcEndpoints"] is never populated (sibling module fixed under #1796, this one wasn't)

**File:** `src/audit_core/phases/p1_fingerprinting/structural_fingerprint.py:762`

**Severity:** high · **Category:** false-negative · **Verification:** reproduced (adversarially verified) · independently re-reproduced in the main review thread

**Claim.** `default_rpc` is read from `environment["rpcEndpoints"]`, a key the `Environment` model/artifact never has, so `if has_cast and default_rpc:` is unreachable and no on-chain address is ever disassembled.

**Failure scenario.** scope.json declares `chains: [{chainId: 1, rpcUrl: "https://…", addresses: {"vault": "0xAbc…"}}]`, `cast` is installed. `_cmd_structural_fingerprint` loads environment.json (a serialized `Environment`) which has no `rpcEndpoints` key → `rpc_endpoints == []` → `default_rpc == ""` → line 798 is False → `bytecode == ""` → `_analyze_bytecode` is never called. The emitted StructuralFingerprint for 0xAbc… has `cfg.totalBlocks=0`, `delegatecalls=[]`, `dangerousOpcodes=[]`, `creates=0`, `selfdestructs=0` — i.e. an on-chain proxy with a DELEGATECALL and a SELFDESTRUCT is reported as having neither, and p2 `trust_boundaries` (which sums `sf["creates"]`) sees 0.

**Evidence.**

```
Verified: `grep -n "class Environment" -A 12 src/audit_core/models.py` shows fields framework/compilerVersions/optimizer/viaIR/buildSuccess/buildWarnings/testResults/coverage/chainChecks/notes — no `rpcEndpoints`. `src/audit_core/json/p1_fingerprinting/environment.json` likewise has no such key. The sibling `abi_fingerprint.py:564-567` carries the fix comment for exactly this: "RPC comes from scope.chains[].rpcUrl (see _extract_addresses); the legacy environment[\"rpcEndpoints\"] key — never populated on the Environment model — is kept only as a backward-compatible fallback. (#1796)", and its `_extract_addresses` (abi_fingerprint.py:466,476) threads `chain.get("rpcUrl")` into each entry. `structural_fingerprint._extract_addresses` (line 579) does not carry `rpcUrl` at all. `grep -rn rpcUrl src/audit_core` confirms scope.chains[].rpcUrl is the canonical source used by p0 provenance_check, p0 deployment_enumeration and p5 automated_test_prep.
```

**Suggested fix.** Mirror the #1796 fix: have `_extract_addresses` carry `rpc_url = chain.get("rpcUrl", "") or ""` into each entry, and use `rpc_url = entry.get("rpcUrl") or default_rpc` at line 798. This also fixes a second latent bug: `default_rpc = rpc_endpoints[0]` uses one chain's RPC for every chain's addresses, so in a multi-chain scope the L2 addresses would be queried against the L1 RPC and `cast code` would return "0x".


## 31. [P1 structural-fingerprint] Solidity CBOR metadata trailer is disassembled as code — ~22% of contracts get a fabricated SELFDESTRUCT/DELEGATECALL/CREATE2 in dangerousOpcodes

**File:** `src/audit_core/phases/p1_fingerprinting/structural_fingerprint.py:931`

**Severity:** high · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `_analyze_bytecode` feeds the whole runtime bytecode — including solc's ~53-byte CBOR metadata trailer, whose 32-byte IPFS digest is effectively random — straight into `disassemble`/`analyze_opcodes`, so random trailer bytes decode as 0xFF/0xF4/0xF2/0xF0/0xF5 and are reported as real dangerous opcodes.

**Failure scenario.** A benign contract compiled by solc 0.8.20 whose IPFS metadata hash happens to contain byte 0xFF at a decode-aligned position: `analyze_opcodes` records `selfdestructs=1` and `dangerousOpcodes=['SELFDESTRUCT']` for a contract with no `selfdestruct` in its source. If the byte is 0xF0/0xF5, `creates>0`, which makes p2 `trust_boundaries.py:233-247` unconditionally emit a "Factory ↔ deployed child" trust boundary ("CREATE2 or factory pattern deploys child contracts") for a contract that deploys nothing — a fabricated threat-model entry.

**Evidence.**

```
Ran a Monte-Carlo in the scratchpad (2000 trials) appending a realistic solc trailer `a264697066735822 || 0x1220||<32 random bytes> || 64736f6c6343 || 000814 || 0033` to a clean runtime `608060405260043610600f57600080fd5b00` (which by itself yields `dangerousOpcodes == []`):
  [metadata-FP] 440/2000 = 22.0% of contracts get a bogus dangerousOpcode from the CBOR trailer alone
  e.g. ...a264697066735822 1220 0f41cf97f1acb4c6ffc89c4790c9f2b47d15473aabc25ed38488faa2e722da2c 64736f6c6343000814 0033 -> dangerousOpcodes=['SELFDESTRUCT','CALLCODE'], selfdestructs=1
  e.g. ...12208cf05d0f70ef81cd905b3ccabb9709fedb8bc823976815125ec6d4d70251bb04... -> ['CREATE'], creates=1
```

**Suggested fix.** Strip the CBOR trailer before disassembling: the last two bytes of runtime bytecode are the big-endian CBOR length L, so drop the trailing `L+2` bytes when `L+2 <= len(code)` and the region parses as CBOR (the project already has CBOR handling in `metadata_fingerprint.py`). At minimum, stop scanning at the first unreachable region and/or record trailer-derived opcodes separately from `dangerousOpcodes`.


## 32. [P1 surface-scan] Vendored dependencies in nested lib/ or node_modules/ are classified as project source

**File:** `src/audit_core/phases/p1_fingerprinting/surface_scan.py:134`

**Severity:** high · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** _find_dep_dirs only looks at the repo-root lib/ and node_modules/, so in any monorepo or nested-package layout every vendored dependency .sol file is classified as in-scope source and pollutes nSLOC, scope.contracts, category and ERC routing.

**Failure scenario.** Repo layout `packages/core/contracts/Vault.sol`, `packages/core/node_modules/@openzeppelin/contracts/token/ERC721/ERC721.sol`, `packages/core/lib/forge-std/Vm.sol`. _find_dep_dirs(repo) returns [] (no repo-root lib/ or node_modules/), so the dep branch at line 166 never fires and neither vendored file hits the test/mock/script/artifacts branches. Result: sourceContracts=3, dependencyContracts=0, and fp.ercsDetected==['ERC-721'] purely from OpenZeppelin's ERC721.sol — the target is a plain vault with no NFT surface. nSLOC (which drives effort_estimation review-days) and fp.category are computed over the whole vendored tree.

**Evidence.**

```
Executed:
` ` `
src, test, dep = _classify_sol_files(d, p/'contracts')
source: ['packages/core/node_modules/@openzeppelin/contracts/token/ERC721/ERC721.sol', 'packages/core/lib/forge-std/Vm.sol', 'packages/core/contracts/Vault.sol']
dep: []
fp = run_surface_scan(d, {}, {}, skip_tools=True)
sourceContracts= 3 dependencyContracts= 0 ercs= ['ERC-721']
` ` `
Note the sibling `_classify_rs_files` DOES handle nesting (it substring-matches `node_modules/` anywhere in the relative path); only the Solidity path anchors to the repo root.
```

**Suggested fix.** Classify by path component rather than by root-anchored directories: `if any(p in ("lib", "node_modules", "vendor") for p in parts): dep_files.append(f)` (keeping the existing dep-before-test ordering), or extend _find_dep_dirs to `repo.rglob("node_modules")` / `repo.rglob("lib")`.


## 33. [P1 value-flow-scan] Infinite approvals written as `approve(address(spender), type(uint256).max)` are misclassified as bounded/low risk

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_scan.py:913`

**Severity:** high · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** In `_APPROVAL_CALL_PATTERN` the spender group is `([^,)]+)` ("no commas or parens"), but `(` is *not* excluded while `)` is; when the first argument is itself a cast/call the group swallows `address(router`, the optional amount group never matches, and the amount is recorded as `unknown` → risk `low`.

**Failure scenario.** `IERC20(token).approve(address(router), type(uint256).max);` — the single most common way to grant an unlimited allowance to a contract-typed spender — is emitted as `amount="unknown", risk="low", note="bounded approval to address(router"`. The identical call with a bare identifier spender (`approve(router, type(uint256).max)`) is correctly emitted as `risk="high"`. The whole approval-exposure lane silently under-reports the exact drain vector it exists to find.

**Evidence.**

```
Executed:
` ` `
_APPROVAL_CALL_PATTERN.search("IERC20(token).approve(address(router), type(uint256).max);").groups()
  -> ('IERC20', 'approve', 'address(router', None)
_scan_approval_exposure(...) -> amount='unknown' risk='low' note='bounded approval to address(router'
baseline "IERC20(token).approve(router, type(uint256).max);"
  -> amount='type(uint256).max' risk='high' note='infinite approval to router with no revocation path'
` ` `
```

**Suggested fix.** Give the spender the same nested-paren-tolerant form already used for the amount, e.g. `([^,()]*(?:\([^)]*\)[^,()]*)*)`, so `address(router)` is captured whole and the comma/amount branch still matches. The same fix is needed for `revocable_spenders` (line 955-957) so identity binding still works.


## 34. [P1 value-flow-scan] Standard permit-forwarding routers get two HIGH false positives ("permit without nonce increment", "signature use without nonce")

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_scan.py:1258`

**Severity:** high · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `has_nonce` is computed from `NONCE_INCREMENT_PATTERN` (a *local* `nonces[x]++` / `_useNonce(`), but every `PERMIT_PATTERN` hit — including a call site that merely forwards `IERC20Permit(token).permit(...)` — is scored against it. For EIP-2612 the nonce lives in the token, never in the caller, so the caller can never satisfy the check.

**Failure scenario.** A typical zap/router:
```solidity
IERC20Permit(token).permit(msg.sender, address(this), amount, deadline, v, r, s);
IERC20(token).transferFrom(msg.sender, address(this), amount);
```
yields `signatureSemantics.permitSites = [risk=high, "permit without nonce increment — replay risk"]` and `replayRisks = [risk=high, "signature use without nonce or replay context"]`. Two high-severity signature findings on code that has no signature bug at all — the reviewer's permit lane is poisoned on the single most common permit integration.

**Evidence.**

```
Executed:
` ` `
_scan_signature_semantics(zap_src, "Zap.sol")
 -> permit  line=4 risk=high: permit without nonce increment — replay risk
 -> replay  line=0 risk=high: signature use without nonce or replay context (msg.sender/chainid)
` ` `
```

**Suggested fix.** Distinguish a permit *implementation* (a `function permit(address owner, ...)` declaration, or `_useNonce`/`nonces[...]++` in the same file) from a permit *call site*. Only apply the nonce/deadline scoring to the implementation; record call sites as `info` ("forwards permit to the token, which owns nonce/deadline").


## 35. [P1 run-pipeline] `audit-core run` omits 10 of 31 p1 tools, including all three `visualizations.json` producers

**File:** `src/audit_core/run_pipeline.py:29`

**Severity:** high · **Category:** contract-break · **Verification:** reproduced (adversarially verified) · independently re-reproduced in the main review thread

**Claim.** The p1 leg of `PIPELINE` lists 21 subcommands and omits `skeleton`, `erc-compliance`, `source-level-arch-viz`, `storage-layout-viz`, `bytecode-arch-viz`, `forge-coverage`, `hardhat-coverage`, `value-flow-completeness`, `zk-provenance` and `storage-layout-diff`. The three arch-viz tools are the only producers of `visualizations.json`, which `graph-analysis` (in the pipeline) consumes.

**Failure scenario.** `run_pipeline(demo, out, only=1, skip_tools=True)` produces no `visualizations.json`, so `graph-analysis.json` comes back with `parsedGraphs: []` and `inheritanceGraph: {diamondPatterns: [], overrideDepth: [], rootContracts: [], leafContracts: [], multiParent: []}`. Every diamond-inheritance risk, override-depth entry, C3-linearization hazard, CFG hotspot and DFG taint flow is reported as affirmatively absent on every target audited via `audit-core run`. There is a source-level regex fallback for call edges only (graph_analysis.py:3223); none for inheritance, sequence, CFG or DFG.

**Evidence.**

```
Confirmed by reading run_pipeline.py:29-51 — the p1 leg contains 21 entries; `graph-analysis` is present at line 43 while `source-level-arch-viz`, `storage-layout-viz` and `bytecode-arch-viz` are absent. `skeleton` — the artifact CLAUDE.md instructs readers to open before any source — is also absent.
```

**Suggested fix.** Add the missing subcommands to the p1 leg of `PIPELINE`, ordering the three arch-viz producers before `graph-analysis`. If any are deliberately excluded (cost, optional binaries), say so in a comment and make `graph-analysis` record a `skippedReason` when `visualizations.json` is absent instead of emitting empty graph facts as fact.


## 36. [P1 tests] Read-only-reentrancy detector cannot see any function with a custom modifier; the one test that would catch it is vacuous

**File:** `tests/test_composability_detectors.py:272`

**Severity:** high · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_RE_FUNC_DECL` in graph_analysis.py only accepts the fixed keyword set (external/public/internal/private/view/pure/payable/virtual/override/returns) before the body brace, so any function carrying a project modifier (`nonReentrant`, `onlyOwner`, `whenNotPaused`) is never parsed as a mutating function and the read-only-reentrancy scan reports zero surfaces; `test_vault_detects_reentrancy_surface` hides this behind `if findings:`.

**Failure scenario.** Input: the test's own `VAULT_SOL` fixture (an ERC-4626 vault whose `deposit`/`withdraw` carry `nonReentrant` and whose `convertToAssets`/`convertToShares` read `totalAssets`/`totalSupply` across an external `asset.safeTransfer`). Expected: at least one read-only-reentrancy surface (nonReentrant does NOT stop *view* reentrancy — that is precisely the bug class). Actual: `run_read_only_reentrancy_scan` returns `summary.total == 0`, and the test still passes because every assertion sits inside `if findings:`. Deleting the whole detector body and returning `[]` leaves this test green.

**Evidence.**

```
Executed:
` ` `
$ python -c "...run_read_only_reentrancy_scan(vault_repo)..."
[1.2.6] found 0 read-only reentrancy surfaces
ROR total: 0 []
` ` `
and with the single token `nonReentrant` removed from the same fixture:
` ` `
[1.2.6] found 4 read-only reentrancy surfaces
without custom modifier -> 4 [('Vault.convertToAssets','critical'), ...]
` ` `
Drilling in: `_parse_contract_functions(body, state_vars)` returns `view=[('convertToAssets',{...}),('convertToShares',{...})]`, `mutating=[]`.
Root cause, src/audit_core/phases/p1_fingerprinting/graph_analysis.py:1555:
` ` `python
_RE_FUNC_DECL = re.compile(
    r"\bfunction\s+(\w+)\s*\(([^)]*)\)\s+"
    r"((?:(?:external|public|internal|private|view|pure|payable"
    r"|virtual|override|returns\s*\([^)]*\))\s*)+)\{",
)
` ` `
Every fixture in tests/test_graph_analysis.py (`VAULT_SOL` L1210, `AMM_SOL` L1305, `SAFE_CONTRACT_SOL`, `NO_VIEW_SOL`) declares modifier-free functions, so no test in the repo exercises a modifier-bearing mutating function.
```

**Suggested fix.** Widen `_RE_FUNC_DECL`'s qualifier alternation to accept arbitrary `\w+(\([^)]*\))?` modifier tokens (as `control_plane_scan.MODIFIER_PATTERN` already does), and replace the `if findings:` guard in `test_vault_detects_reentrancy_surface` with an unconditional `assert findings` plus a `for/else: pytest.fail(...)` pairing check, mirroring `tests/test_graph_analysis.py::test_vault_dirty_window`.


## 37. [P1 docs] docs/cli-reference.md p1 table omits the registered `value-flow-completeness` (`vfc`) subcommand

**File:** `docs/cli-reference.md:116`

**Severity:** medium · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** `audit-core value-flow-completeness` (alias `vfc`) is a real, registered p1 CLI subcommand writing `p1_fingerprinting/value-flow-completeness.json`, but it has no row in the p1 table of the CLI reference — the doc that claims to be the subcommand catalogue.

**Failure scenario.** A user driving the pipeline from the CLI reads docs/cli-reference.md § p1, runs the 27 listed commands, and never runs `audit-core value-flow-completeness`. The negative-space artifact is never produced, so `value-flow-analyst`'s Method step 3 ("Read `value-flow-completeness.json`") has no file to read and the specialist silently degrades to nothing.

**Evidence.**

```
Executed:
` ` `
$ python3 -c "from audit_core.cli import build_parser,_subparser_action; s=_subparser_action(build_parser(include_packs=False)); print('value-flow-completeness' in s.choices, 'vfc' in s.choices)"
True True
` ` `
Generated CLI extract line 184-185: ``### `value-flow-completeness` (aliases: vfc)`` / "Phase 1.2.4 — negative-space value-flow: sinks with no drain, locks never cleared, write-only mappings → value-flow-completeness.json". `grep -n 'value-flow-completeness' docs/cli-reference.md` → no match.
```

**Suggested fix.** Add `| \`value-flow-completeness\` | \`vfc\` | Negative-space value flow: sinks with no drain, locks never cleared, write-only mappings → \`value-flow-completeness.json\` |` to the p1 table, after the `value-flow-scan` row.


## 38. [P1 docs] docs/mcp-reference.md p1 section header says (30) and its table omits the `value_flow_completeness` row

**File:** `docs/mcp-reference.md:141`

**Severity:** medium · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** `### \`p1\` — Fingerprinting (30)` and the 30-row table below it do not match the live `_GROUP_MAP`, which has 31 p1 tools; `value_flow_completeness` has no row. docs/phases.md explicitly defers to this file as the catalogue of "the phase's full MCP/CLI surface", so the one place that promises exhaustiveness is wrong.

**Failure scenario.** An agent following docs/phases.md:186 ("the phase's full MCP/CLI surface is catalogued in the MCP reference") opens docs/mcp-reference.md, reads the p1 table, and builds its run list from the 30 rows. `mcp__audit-core__value_flow_completeness` is never invoked and never surfaces in the run/N-A/skipped reconciliation.

**Evidence.**

```
`sed -n 141,177p docs/mcp-reference.md` shows 30 table rows (`environment_setup` … `skeleton`) with no `value_flow_completeness`. The generated extract from the live registry (`PYTHONPATH=src python3 .claude/skills/sync-references/generate_references.py --out …`) writes `## \`p1\` (31)` including `- **\`value_flow_completeness\`** — Phase 1.2.4 — Negative-space value-flow analysis: what should move but can't. _(args: repo, output_dir, skip_tools)_`. The count guard in tests/test_readme_counts.py only pins the file-level `N MCP tools` string, not the per-phase section headers, so this drift is unguarded.
```

**Suggested fix.** Regenerate the p1 section from `generate_references.py`: change the header to `(31)` and insert `| \`value_flow_completeness\` | 1.2.4 — Negative-space value-flow: sinks with no drain, locks never cleared, write-only mappings |` after the `dependency_scan` row. Consider extending the count guard to the per-phase `### \`pN\` — … (N)` headers, which are stale for p0/p1/p2/p3/p4 as well.


## 39. [P1 docs] docs/phases.md p1 tool table and "Produces" list omit `value_flow_completeness` / `value-flow-completeness.json` (and `recon.json`)

**File:** `docs/phases.md:161`

**Severity:** medium · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** The p1 playbook table (lines 158-165) lists only 30 of the 31 registered p1 tools, and the "Produces" line (174-176) lists neither `value-flow-completeness.json` nor `recon.json`, both of which p1 tools write.

**Failure scenario.** An agent orienting from docs/phases.md § p1 — the file CLAUDE.md points to as "the exhaustive per-phase tool lists" — builds its p1 run list from the group table and misses `value_flow_completeness` entirely. Downstream, p2/p4 consumers looking for the phase's outputs are told p1 produces 9 files; `recon.json` (written by `doc_recon`, mcp_server.py:768) and `value-flow-completeness.json` (mcp_server.py:646) are absent from that list, so a later phase that wants prior-audit/spec-drift signal does not know the artifact exists.

**Evidence.**

```
docs/phases.md:161 `| Surface & routing | \`surface_scan\`, \`control_plane_scan\`, \`value_flow_scan\`, \`dependency_scan\`, \`test_scan\`, \`doc_recon\` |` — no `value_flow_completeness`; totalling all six group rows gives 30 vs the live 31 (verified via `_GROUP_MAP`). docs/phases.md:174-176 Produces list = fingerprint/actors/value-flow/attack-surface/graph-analysis/visualizations/erc-compliance/fork-delta/skeleton + "the composability outputs"; `recon.json` and `value-flow-completeness.json` are neither named nor composability outputs (the composability set is enumerated in docs/phases/p1-fingerprinting.md:152 and does not include them).
```

**Suggested fix.** Add `value_flow_completeness` to the "Surface & routing" group row and add `recon.json`, `value-flow-completeness.json` to the **Produces:** list.


## 40. [P1 docs] docs/phases/p1-fingerprinting.md claims p1 has 30 MCP tools; the live registry has 31 (`value_flow_completeness` is missing from the exhaustive Tools table)

**File:** `docs/phases/p1-fingerprinting.md:113`

**Severity:** medium · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** The deep-dive p1 doc states the p1 gate exposes 30 MCP tools and enumerates exactly 30 in its "Tools" table, but `mcp_server._GROUP_MAP` puts 31 tools in group `p1`; the omitted one is `value_flow_completeness`, so an agent that treats this table as the phase's exhaustive surface never runs the negative-space value-flow detector.

**Failure scenario.** An agent runs `/fingerprint` on a vault protocol, follows docs/phases/p1-fingerprinting.md as the exhaustive p1 surface (line 113: "The p1 gate exposes **30 MCP tools**"), runs all 30 named tools, and closes the phase reconciling run/N-A/skipped. `value_flow_completeness` — the tool that finds a `protocolReward` credited with no reachable drain (permanently frozen funds, the LEND H-2 class) — is never run and never even recorded as N/A, because it appears nowhere in the doc. The audit silently loses an entire missing-mechanism bug class.

**Evidence.**

```
Executed:
` ` `
$ python3 -c "from audit_core import mcp_server as m; p1=sorted(n for n,g in m._GROUP_MAP.items() if g=='p1'); print(len(p1))"
31
` ` `
and `PYTHONPATH=src python3 .claude/skills/sync-references/generate_references.py` emits `## \`p1\` (31)` listing `value_flow_completeness`. Counting the doc's own table (lines 118-125): 2+6+6+7+7+2 = 30 — `value_flow_completeness` is the one absent. Line 11-12 repeats the wrong number ("— 30 MCP tools —"). The "Outputs" table (lines 137-152) likewise omits `value-flow-completeness.json`, which `mcp_server.py:646` writes to `p1_fingerprinting/value-flow-completeness.json`. `grep -rn 'value_flow_completeness\|value-flow-completeness' docs/` returns zero hits — the tool is undocumented across the whole docs/ tree.
```

**Suggested fix.** Change both occurrences of "30 MCP tools" to 31 (lines 11 and 113), add `value_flow_completeness` to the "Surface & routing" row of the Tools table (line 121) and to the §2 routing table's value-moving row (line 74), and add `value-flow-completeness.json` to the Outputs table.


## 41. [P1 docs] "each has a dash-cased CLI twin" is false for `erc_compliance` and `storage_layout_diff` — two p1 MCP tools with no CLI subcommand

**File:** `docs/phases/p1-fingerprinting.md:114`

**Severity:** medium · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** The p1 doc asserts every p1 MCP tool has a dash-cased CLI twin; `erc_compliance` and `storage_layout_diff` are registered MCP tools with no corresponding `audit-core` subcommand, so a CLI-driven upgradeable-target audit cannot run the two tools the same doc's routing table prescribes for the "upgradeable" branch.

**Failure scenario.** A user audits an upgradeable proxy from the CLI. docs/phases/p1-fingerprinting.md:75 routes "upgradeable → `storage_layout_viz` (+ `storage_layout_diff` for an upgrade), `erc_compliance`", and line 114 tells them each tool has a CLI twin. They run `audit-core storage-layout-diff …` → `argparse` error: `invalid choice: 'storage-layout-diff'`, and the same for `audit-core erc-compliance`. The upgrade-safety storage-slot diff and the ERC conformance matrix are simply unreachable from the CLI, with no note anywhere saying so.

**Evidence.**

```
Executed:
` ` `
$ python3 -c "
from audit_core.cli import build_parser,_subparser_action
from audit_core import mcp_server as m
n=set(_subparser_action(build_parser(include_packs=True)).choices)
for t in sorted(x for x,g in m._GROUP_MAP.items() if g=='p1'):
    d=t.replace('_','-')
    print(('OK ' if d in n else 'MISSING '), t)"
…
MISSING  erc_compliance
MISSING  storage_layout_diff
…
` ` `
`grep -n 'erc-compliance\|storage-layout-diff' docs/cli-reference.md` → no match (they are absent from the CLI reference too, consistently with there being no subcommand). The parity guard `tests/test_cli_mcp_scan_parity.py` only covers `*_scan` tools, so these two are unguarded. docs/mcp-reference.md:385 makes the same false claim ("Every tool above mirrors a core `audit-core` CLI subcommand one-to-one").
```

**Suggested fix.** Either register `erc-compliance` and `storage-layout-diff` CLI subcommands, or soften the claim to "nearly every tool has a dash-cased CLI twin (`erc_compliance` and `storage_layout_diff` are MCP-only)" in docs/phases/p1-fingerprinting.md:113-115 and docs/mcp-reference.md:385.


## 42. [P1 CLI/MCP parity] Two p1 MCP tools — `erc_compliance` and `storage_layout_diff` — have no CLI subcommand

**File:** `src/audit_core/cli.py:6853`

**Severity:** medium · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** The p1 checklist and docs list 31 Phase-1 MCP tools; `build_parser()` registers only 29 matching subcommands. `erc-compliance` and `storage-layout-diff` are unrunnable from the CLI, so `erc-compliance.json` and `storage-layout-diff.json` can never be produced by a CLI-driven audit.

**Failure scenario.** A user follows docs/phases/p1-fingerprinting.md:75 ("upgradeable | `storage_layout_viz` (+ `storage_layout_diff` for an upgrade), `erc_compliance`") and runs `audit-core erc-compliance ./target`. argparse errors with `invalid choice: 'erc-compliance'`. Same for `audit-core storage-layout-diff`. A later `audit-core validate` / p2 consumer that expects `erc-compliance.json` (docs/phases/p1-fingerprinting.md:146, docs/artifacts.md:252) finds it missing on every CLI-only run of an upgradeable target.

**Evidence.**

```
Executed: enumerated `_subparser_action(build_parser(include_packs=False)).choices` and `mcp_phases.build_group_map(mcp._tool_manager._tools)` filtered to group `p1` (31 tools). Result: `MISS erc_compliance -> erc-compliance` and `MISS storage_layout_diff -> storage-layout-diff`; the other 29 map 1:1. `grep -n "erc-compliance\|storage-layout-diff" docs/cli-reference.md` returns nothing, confirming they were never registered. The existing guard tests/test_cli_mcp_scan_parity.py only checks names ending in `_scan`/`-scan`, so neither is covered.
```

**Suggested fix.** Register `erc-compliance` and `storage-layout-diff` subparsers with handlers mirroring the MCP tools (mcp_server.py:1033-1053 and 1002-1030), and widen the parity guard in tests/test_cli_mcp_scan_parity.py from `*_scan` to every phase-tagged MCP tool.


## 43. [P1 CLI/MCP parity] No p1 MCP tool validates that `repo` exists — a wrong path yields a clean-looking empty artifact and success

**File:** `src/audit_core/mcp_server.py:41`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_resolve()` only calls `Path(repo).resolve()`; unlike 20 of the 29 p1 CLI handlers there is no `is_dir()` guard, so a mistyped or hallucinated repo path silently creates `<bad-path>/audit-output/p1_fingerprinting/` and writes an all-empty fingerprint with no error.

**Failure scenario.** Agent calls `mcp__audit-core__surface_scan(repo="typo2/nope", skip_tools=True)`. The path does not exist. The tool returns a normal success payload (`ercsDetected: 0`, `dependencies: 0`, `assemblyUsed: false`, `contracts: 0`) and creates `typo2/nope/audit-output/p1_fingerprinting/fingerprint.json` + `.md`. The agent reads this as "the target has no ERCs, no dependencies, no assembly" and proceeds to p2/p3 on an empty fingerprint — a silent clean security verdict on a target that was never read. The equivalent CLI call `audit-core surface-scan typo2/nope` correctly exits with `error: ... is not a directory` (cli.py:792-793).

**Evidence.**

```
Executed: `asyncio.run(mcp._tool_manager._tools['surface_scan'].fn(repo='typo2/nope', skip_tools=True))` -> returned `{"summary": {"protocol": "", "category": "", "chains": 0, ..., "ercsDetected": 0, "dependencies": 0, "assemblyUsed": false, ...}}` and created `typo2/nope/audit-output/p1_fingerprinting/fingerprint.json` and `fingerprint.md`. No exception, no `skippedReason`.
```

**Suggested fix.** In `_resolve`, raise (or return a `{"skippedReason": "repo not found: <path>"}` envelope) when `r.is_dir()` is False, mirroring the `sys.exit(f"error: {repo} is not a directory")` guard the CLI handlers use.


## 44. [P1 CLI/MCP parity] Terse mode (default ON) hands back an `audit://` URI for 10 p1 artifacts that `read_artifact` cannot resolve

**File:** `src/audit_core/mcp_server.py:4694`

**Severity:** medium · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** Ten of the twenty artifacts written by Phase-1 MCP tools are absent from `_ARTIFACT_MAP`, so the `resource: audit://<name>` that `_write_and_return` returns in terse mode resolves to `{"error": "unknown artifact: ..."}` and the finding-level detail is unreachable from the MCP surface.

**Failure scenario.** `.mcp.json` sets `AUDIT_CORE_MCP_TERSE=1`, so `_terse` is True. An agent calls `mcp__audit-core__return_value_assumptions(repo="/target")`. `_write_and_return` writes `/target/audit-output/p1_fingerprinting/composability-assumptions.json` (3 findings) and returns `{"summary": {"returnValueAssumptions": 3, "summary": {"keys": 5}}, "resource": "audit://composability-assumptions.json"}`. The digest has collapsed the 3 findings to the integer 3. The agent follows the returned URI; `read_artifact("composability-assumptions.json")` returns `{"error": "unknown artifact: composability-assumptions.json"}`. The three return-value findings are irretrievable through MCP. `list_artifacts` likewise never lists them.

**Evidence.**

```
Executed: `python3 -c "from audit_core.mcp_server import _ARTIFACT_MAP; ..."` over the 20 filenames the p1 tools write. MISS for: fork-delta.json, zk-provenance.json, storage-layout-diff.json, erc-compliance.json, composability-assumptions.json, token-compatibility.json, read-only-reentrancy.json, permit2-usage.json, integration-hazards.json, composability.json. Then `read_artifact('composability-assumptions.json')` -> `{"error": "unknown artifact: composability-assumptions.json"}`; `read_artifact('permit2-usage.json')` and `read_artifact('fork-delta.json')` likewise. Digest proof on a real run: `_digest(composability-assumptions.json)` -> `{"returnValueAssumptions": 3, "summary": {"keys": 5}}`. tests/test_mcp_server.py:180-203 asserts membership only for other phases' artifacts, so nothing pins this.
```

**Suggested fix.** Add the ten missing p1 filenames to `_ARTIFACT_MAP` with `("p1_fingerprinting", "<description>")`, and add a test that asserts every path passed to `_write_and_return` has an `_ARTIFACT_MAP` entry (derivable by grepping the `p1 / "...json"` literals) so the map cannot drift again.


## 45. [P1 CLI/MCP parity] `audit://` resources resolve against the server's cwd, not the audited repo — every terse p1 return points at a non-existent file

**File:** `src/audit_core/mcp_server.py:4796`

**Severity:** medium · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** `_resolve()` defaults the output dir to `<repo>/audit-output`, but `read_artifact` resolves `audit://<name>` under `_get_resource_root()`, which is the server-process cwd (`--output-dir audit-output` in `.mcp.json`). Whenever the audited repo is not the server's cwd — the normal case — the resource URI returned by every terse p1 tool 404s.

**Failure scenario.** Server started per `.mcp.json` from the audit-core checkout with `--output-dir audit-output`, so `_resource_root = <audit-core>/audit-output`. Agent calls `skeleton(repo="/work/target")`. The artifact is written to `/work/target/audit-output/p1_fingerprinting/skeleton.json` and terse mode returns `resource: "audit://skeleton.json"`. `read_artifact("skeleton.json")` reads `<audit-core>/audit-output/p1_fingerprinting/skeleton.json` and returns `{"error": "artifact not found: ..."}`. The documented terse workflow (CLAUDE.md: "read the full artifact via that resource") is broken for every p1 tool, and the skeleton — the whole point of which is to be read instead of the source — is unreadable.

**Evidence.**

```
Executed in the scratchpad: set `ms._resource_root = Path('audit-output').resolve()` and `ms._terse = True`, then `asyncio.run(tools['skeleton'].fn(repo='demo'))`. Result: file written -> `demo/audit-output/p1_fingerprinting/skeleton.json` exists = True; `ms.read_artifact('skeleton.json')` -> `{"error": "artifact not found: /.../scratchpad/audit-output/p1_fingerprinting/skeleton.json"}`. Same mismatch applies to fingerprint.json, actors.json, value-flow.json, attack-surface.json, recon.json, visualizations.json, graph-analysis.json, environment.json, value-flow-completeness.json.
```

**Suggested fix.** Track the output dir actually used by the last tool call (or key the resource template on it, e.g. `audit://{repo}/{artifact}`), and have `_write_and_return` set `_resource_root` to `path.parent.parent` so the returned URI and the reader agree.


## 46. [P1 artifacts] fingerprint.json has no `framework` key, yet five p2/p3 sites branch on it with no fallback — Soroban paths are dead

**File:** `src/audit_core/models.py:894`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `models.Fingerprint` (and json/p1_fingerprinting/fingerprint.json) declare no `framework` field, but 14 call sites read `fingerprint.get("framework")`; five of them have no fallback, so their Soroban branches can never execute.

**Failure scenario.** Audit a Soroban target. `run_surface_scan` reads the framework from environment.json/scope.json (surface_scan.py:586) but never writes it onto the Fingerprint, so fingerprint.json has no `framework` key. Then:
- p3/fp_classification.py:217 `framework = (fingerprint.get("framework") or "").lower(); is_soroban = framework == "soroban"` → `is_soroban` is always False, so every Soroban false-positive classification rule is disabled;
- p3/cross_referencing.py:819 → `scan_soroban_unguarded_writes` never runs;
- p2/spec_reconstruction.py:1069 → Soroban spec reconstruction never fires;
- p2/environment_audit.py:1256 → "Soroban assumption heuristics" never fire;
- p2/threat_tooling.py:1217 → the `soroban-auth`, `soroban-storage`, `soroban-cross-contract` threat types are never added.
A Soroban engagement therefore silently loses its whole ecosystem-specific p2/p3 surface. (The sites in p1/control_plane_scan.py:1120, p1/dependency_scan.py:788, p1/doc_recon.py:238, p1/fingerprinting_questions.py:2062, p3/coverage_analysis.py:912, p2/trust_boundaries.py:436 and p6/automated_exploit_prep.py:648 do have scope/environment fallbacks and are unaffected.)

**Evidence.**

```
` ` `
$ python3 -c "import dataclasses; from audit_core.models import Fingerprint; print('framework' in {f.name for f in dataclasses.fields(Fingerprint)})"
False
$ grep -c '"framework"' src/audit_core/json/p1_fingerprinting/fingerprint.json
0
$ grep -rn 'fingerprint.get("framework")' src/audit_core/ --include=*.py | wc -l
14
` ` `
and fp_classification.py:217 has no `if not framework:` fallback, unlike control_plane_scan.py:1120.
```

**Suggested fix.** Either add `framework: str = ""` to `Fingerprint` (+ template) and have `run_surface_scan` populate it from the framework it already resolves at surface_scan.py:586, or give the five unguarded sites the same `scope.target.framework` / `environment.framework` fallback the p1 sites use.


## 47. [P1 abi-fingerprint] selectors_to_abi_entries mis-parses any signature containing a tuple/struct parameter

**File:** `src/audit_core/phases/p1_fingerprinting/abi_fingerprint.py:233`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** The parameter regex `\(([^)]*)\)` stops at the first closing paren, so a canonical signature with an expanded struct parameter (the normal 4byte-directory / selector-database rendering) is split into garbage input types.

**Failure scenario.** A selector fingerprint from Phase 1.3.2 resolves `1f931c1c` to `diamondCut((address,uint8,bytes4[])[],address,bytes)`. `re.search(r"\(([^)]*)\)", sig)` matches from the *inner* opening paren and captures `"(address,uint8,bytes4[]"`, which is split on commas into input types `["(address", "uint8", "bytes4[]"]` — a bogus type `"(address"` and the trailing `[],address,bytes` silently lost. These wrong `inputs` land in `fingerprint.abiFingerprints[].recoveredABI[].inputs` and flow into p5 `semi_automated_testing._build_fn_sig`, which will emit an uncompilable handler signature.

**Evidence.**

```
Executed:
$ python3 -c "from audit_core.phases.p1_fingerprinting.abi_fingerprint import selectors_to_abi_entries; sfs=[{'detectedSelectors':[{'selector':'1f931c1c','signatures':['diamondCut((address,uint8,bytes4[])[],address,bytes)'],'source':'offline'}]}]; e=selectors_to_abi_entries(sfs)[0]; print(e.name, e.inputs)"
name= 'diamondCut'
inputs= [{'name': '', 'type': '(address'}, {'name': '', 'type': 'uint8'}, {'name': '', 'type': 'bytes4[]'}]

Note `abi_to_entries` already got this right via `_canonical_type` (#1796); `selectors_to_abi_entries` was not given the same treatment.
```

**Suggested fix.** Take the argument list as everything between the first `(` and the matching last `)` (`sig[sig.index("(")+1:sig.rindex(")")]`) and split on top-level commas with a paren-depth counter, so nested tuple components stay intact as a single type.


## 48. [P1 abi-fingerprint] Beacon proxy detection both over-fires on any implementation() getter and misses the real UpgradeableBeacon

**File:** `src/audit_core/phases/p1_fingerprinting/abi_fingerprint.py:325`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `detect_proxy_pattern` classifies a contract as a beacon proxy whenever `implementation()` (5c60da1b) is the *only* proxy selector present, which fires on ordinary factories/registries with a public `implementation` variable, and never fires on the canonical OpenZeppelin `UpgradeableBeacon` (which also has `upgradeTo`).

**Failure scenario.** Input A (false positive): a plain clone factory `contract Factory { address public implementation; function createClone() external returns (address); }`. Its ABI yields selectors ['5c60da1b','64f2d4b9']; `proxy_overlap` = {5c60da1b} (len 1) so line 325 returns "beacon". The audit artifact then declares a non-proxy factory a beacon proxy, and `bytecode_arch_viz._extract_proxy_pattern` (which returns the first non-empty `proxyPattern` across all `abiFingerprints`) propagates "beacon" as the whole target's upgrade model.
Input B (false negative): OZ `UpgradeableBeacon` ABI = implementation()/upgradeTo(address)/owner() -> selectors ['5c60da1b','3659cfe6','8da5cb5b']. diamond no, transparent needs >=3 proxy selectors (only 2), uups needs proxiableUUID or >=2 UUPS selectors (only 1), beacon requires `len(proxy_overlap) <= 1` but it is 2 -> returns "none". The one contract that IS a beacon is reported as not a proxy at all.

**Evidence.**

```
Executed:
$ python3 -c "from audit_core.phases.p1_fingerprinting.abi_fingerprint import abi_to_entries, detect_proxy_pattern; ..."
implementation() sel = 5c60da1b
sels ['5c60da1b', '64f2d4b9'] -> proxyPattern = beacon
UpgradeableBeacon sels ['5c60da1b', '3659cfe6', '8da5cb5b'] -> none

Source:
    # Beacon — has implementation() but not admin/upgrade
    if "5c60da1b" in sel_set and len(proxy_overlap) <= 1:
        return "beacon"
Since 5c60da1b is itself a member of _PROXY_SELECTORS, `len(proxy_overlap) <= 1` degenerates to "implementation() and nothing else".
```

**Suggested fix.** Key beacon detection on a beacon-specific signal rather than the absence of other proxy selectors: require the ERC-1967 beacon slot (0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50) in the bytecode, or the `UpgradeableBeacon` pair {implementation(), upgradeTo(address)} plus `owner()`; and require a DELEGATECALL in the bytecode before calling anything a proxy at all, so a plain factory getter can never produce a proxy verdict.


## 49. [P1 abi-fingerprint] solc build-info JSONs are read whole from out/ and artifacts/

**File:** `src/audit_core/phases/p1_fingerprinting/abi_fingerprint.py:430`

**Severity:** medium · **Category:** performance · **Verification:** reproduced (adversarially verified)

**Claim.** `_find_foundry_artifacts` and `_find_hardhat_artifacts` rglob every `*.json` without excluding `build-info/`, so each build-info file — the full solc standard-json input+output for the entire source tree, routinely tens to hundreds of MB — is fully loaded by `read_text()` and `json.loads()` only for `data.get("abi")` to return None.

**Failure scenario.** A Foundry repo after `forge build` has `out/build-info/<hash>.json`. `_find_foundry_artifacts` returns it, `extract_abi_from_foundry_artifact` calls `artifact_path.read_text()` then `json.loads()`, materialising the whole file plus its parsed object graph in memory, then returns `[]` because there is no top-level `"abi"` key. For a Hardhat repo whose `paths.sources` is not `contracts` (e.g. `src`), `repo/artifacts/contracts` does not exist so line 439 falls back to `repo/artifacts`, and `artifacts/build-info/*.json` is likewise rglob'd and read.

**Evidence.**

```
Executed:
foundry: ['out/Vault.sol/Vault.json', 'out/build-info/7f3a.json']
hardhat: ['artifacts/build-info/abc.json', 'artifacts/src/Vault.sol/Vault.json']
(synthetic trees; build-info files are included by both finders)

Filter at line 431 only excludes `.dbg.`, names containing "debug", and a literal `cache` path element; line 446 only `.dbg.` and "debug".
```

**Suggested fix.** Add `"build-info" in p.parts` (and `node_modules`) to the skip conditions in both finders, and guard the readers with a size cap (e.g. skip files > a few MB) before `read_text()`.


## 50. [P1 abi-fingerprint] A '/' in a scope address label crashes the whole phase in save_raw

**File:** `src/audit_core/phases/p1_fingerprinting/abi_fingerprint.py:651`

**Severity:** medium · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** The on-chain loop interpolates the unsanitised `scope.chains[].addresses` key into the raw-output filename; a label containing a path separator makes `save_raw` write to a non-existent directory and raise `FileNotFoundError`, aborting `run_abi_fingerprint` entirely.

**Failure scenario.** `scope = {"chains": [{"chainId": 1, "addresses": {"src/Vault.sol:Vault": "0xAAA"}}]}` (a forge fully-qualified contract name — the natural label form — or simply "Vault/Impl"). `run_abi_fingerprint(..., output_dir=out)` reaches line 651, computes `raw_dir / "abi-src/Vault.sol:Vault.txt"`, whose parent `raw/abi-src` does not exist, and `Path.write_text` raises `FileNotFoundError`. The exception is not caught anywhere in this module or in `save_raw`, so the entire ABI-fingerprinting phase dies. Lines 613 (`evmole-{name or address}`) and 633 (`bytecode-analysis-{name or address}`) have the same defect.

**Evidence.**

```
Executed:
$ python3 sr.py   # scope={'chains':[{'chainId':1,'addresses':{'Vault/Impl':'0xAAA'}}]}
[1.3.3] processing Vault/Impl (chain 1)
Traceback (most recent call last):
  File ".../abi_fingerprint.py", line 651, in run_abi_fingerprint
    save_raw(output_dir, f"abi-{name or address}", "\n".join(abi_lines))
  File ".../runner.py", line 69, in save_raw
    (raw_dir / f"{name}.txt").write_text(content)
FileNotFoundError: [Errno 2] No such file or directory: '/tmp/tmpqzt5xvj8/o/raw/abi-Vault/Impl.txt'

(`save_raw` does no sanitisation: `(raw_dir / f"{name}.txt").write_text(content)`. With intermediate directories that do exist, a label such as "x/../../../pwned" additionally writes outside `output_dir`.)
```

**Suggested fix.** Slug the label before interpolation — the repo already has this helper pattern (`_slug` in p0_scoping/multi_target.py:57, p2_threat_modeling/adversary_hypotheses.py:92). Use `f"abi-{_slug(name) or address}"` for all three save_raw call sites (613, 633, 651).


## 51. [P1 abi-fingerprint] Artefact-derived AbiFingerprints carry no address or contract name, so consumers cannot key them

**File:** `src/audit_core/phases/p1_fingerprinting/abi_fingerprint.py:675`

**Severity:** medium · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** Foundry/Hardhat artefact fingerprints are emitted as `AbiFingerprint(notes=<relative artefact path>)` with `address=""`, and `AbiFingerprint` has no `name` field at all — so downstream code that keys on `address` or `name` either treats them as matching every address or cannot identify them.

**Failure scenario.** Source-only audit (no on-chain addresses). Every `abiFingerprints[]` entry has `address=""`.
(a) `p1_fingerprinting/bytecode_arch_viz._extract_recovered_selectors` (line 100) matches `... or not abi_fp.get("address")`, so *every* artefact's selectors are merged into the label map of *every* address, and `_extract_proxy_pattern` (line 89) returns the first non-empty `proxyPattern` found — a dependency artefact's verdict becomes the whole target's.
(b) `p5_dynamic_analysis/semi_automated_testing` line 433 computes `key = abi_fp.get("name") or abi_fp.get("address") or ""` -> "" for every artefact fingerprint, so none are indexed; and in the no-attack-surface fallback (line 446) each contract's `name` resolves to `"Unknown"`, producing `Handler_Unknown.t.sol`, `Handler_Unknown_2.t.sol`, … for the whole repo.

**Evidence.**

```
Executed:
$ python3 -c "from audit_core.phases.p1_fingerprinting.bytecode_arch_viz import _extract_recovered_selectors, _extract_proxy_pattern; fp={'abiFingerprints':[{'address':'','notes':'out/Ownable.sol/Ownable.json','proxyPattern':'beacon','recoveredABI':[{'selector':'5c60da1b','name':'implementation'}]},{'address':'0xVault','notes':'','proxyPattern':'none','recoveredABI':[{'selector':'b6b55f25','name':'deposit'}]}]}; print(_extract_recovered_selectors(fp,'0xVault')); print(_extract_proxy_pattern(fp))"
selectors for 0xVault: {'5c60da1b': 'implementation', 'b6b55f25': 'deposit'}
target proxy pattern: beacon

Model (models.py:727) has fields address/chainId/recoveredABI/proxyPattern/mutabilitySummary/confidence/source/notes — no `name`.
```

**Suggested fix.** Add a `name` field to `AbiFingerprint` and populate it from the artefact's contract name (Foundry: `metadata.settings.compilationTarget` value / artefact stem; Hardhat: `contractName`), and have `bytecode_arch_viz` stop treating an empty `address` as a wildcard match.


## 52. [P1 bytecode-arch-viz] Phase 1.7.3 never fetches bytecode — the bare address is passed as each tool's input-file argument

**File:** `src/audit_core/phases/p1_fingerprinting/bytecode_arch_viz.py:126`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** When no local `.bin`/`.hex` file exists, `target = address` and the 42-char hex string is handed to `evm-cfg-builder <target>`, `ethersolve -r <target>`, `analyzeHeadless -import <target>` and `ethersplay <target>` — all of which take a *file* path; the module has no RPC/explorer fetch even though the sibling p1 modules do (`_fetch_bytecode_cast`), so the phase produces nothing for exactly the "source is unavailable" targets it exists for.

**Failure scenario.** scope.json lists a verified-nowhere mainnet address `0x1234...5678`, no `bytecode/` directory exists in the audited repo (the normal case — audit repos ship source, not raw runtime bytecode), all four binaries installed. `find_bytecode_file` returns None (line 443), the module logs "no local bytecode for 0x1234..., tools will use address" (line 448) and invokes e.g. `analyzeHeadless <projdir> evm-0x12345678 -import 0x1234567890abcdef1234567890abcdef12345678 ...`. Ghidra reports the import file does not exist, exits non-zero, no output file appears, and `cfgs`/`decompilations` come back empty — reported as "produced no CFG" rather than as an input error. Every bytecode-only target yields an empty Phase 1.7.3.

**Evidence.**

```
Lines 126, 177, 246, 327 all compute `target = str(bytecode_path) if bytecode_path else address`; `find_bytecode_file` (lines 364-380) only inspects `repo/bytecode/<addr>.bin|.hex`, `repo/<addr>.bin|.hex` and an rglob for `*<last-8-hex>*.bin|.hex` — all repo-local. There is no `cast code` / explorer call anywhere in the module (`grep -n 'cast\|rpc\|fetch' bytecode_arch_viz.py` → only `find_bytecode_file`). By contrast `metadata_fingerprint._fetch_bytecode_cast` and `abi_fingerprint._fetch_bytecode_cast` exist precisely to obtain this input, and `p3_automated_triage/bytecode_evm_analysis.py` feeds its bytecode tools a materialised bytecode string.
```

**Suggested fix.** Fetch runtime bytecode via `cast code <address> --rpc-url <scope.chains[].rpcUrl>` (reusing the `abi_fingerprint` helper), write it to `<viz_dir>/<address>.bin`, and pass that path; if no RPC is configured, record a `skippedReason` instead of invoking the tools with an address.


## 53. [P1 composability-scan] Scope values are used unvalidated: `outOfScope: null` or non-string entries raise TypeError and abort the phase

**File:** `src/audit_core/phases/p1_fingerprinting/composability_detectors.py:73`

**Severity:** medium · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** `run_return_value_assumptions`, `run_token_compatibility_matrix` and `run_permit2_scan` iterate `scope["outOfScope"]` unconditionally and call `str.startswith(s)` on each element without checking it is a string, so a JSON `null` or a list of objects crashes; a bare string value silently degrades to per-character prefix matching.

**Failure scenario.** A scope.json (hand-written, or the target repo's own `repo/scope.json`, which `_load_json` will happily pick up) contains `"outOfScope": null` -> `TypeError: 'NoneType' object is not iterable` at line 73, aborting the scan. With `"inScope": [{"path": "src/"}]` -> `TypeError: startswith first arg must be str or a tuple of str, not dict` at line 71. With `"inScope": "src/"` (a string, not a list) there is no crash but the code iterates the characters `s`,`r`,`c`,`/`, so every file whose path starts with `s`, `r` or `c` is treated as in-scope. Note `run_read_only_reentrancy_scan` guards with `if out_scope and ...` and does not crash, so the four sibling entry points behave differently on the same input.

**Evidence.**

```
Ran (proof executed):
` ` `
{'outOfScope': None} -> CRASH TypeError 'NoneType' object is not iterable
{'inScope': [{'path': 'src/'}]} -> CRASH TypeError startswith first arg must be str or a tuple of str, not dict
{'inScope': 'src/'} -> ok 1        # silently matched by first character
ror outOfScope=None -> ok
` ` `
Sibling p0 modules already defend against exactly this (`semi_automated_scoping.py:367` filters `isinstance(s, str)`, `manual_scoping.py:49`, `effort_estimation.py:439`).
```

**Suggested fix.** Add a shared `_scope_paths(scope, key) -> list[str]` helper that returns `[s for s in (scope.get(key) or []) if isinstance(s, str)]` when the value is a list, `[]` otherwise, and use it in all four entry points (also guarding `scope` itself not being a dict).


## 54. [P1 composability-scan] Token-compatibility dedup by (file, function) silently drops overloaded value-moving functions — unsafe overload reported as safe

**File:** `src/audit_core/phases/p1_fingerprinting/composability_detectors.py:154`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `run_token_compatibility_matrix` deduplicates entries on `(e.file, e.function)`, so for an overloaded Solidity function (e.g. the ERC-4626 `withdraw(uint256)` / `withdraw(uint256,address,address)` pair) only the first overload survives and the unsafe one is discarded from both the matrix and the `unsafeCounts` summary.

**Failure scenario.** src/Vault.sol contains `function withdraw(uint256 amount)` using `asset.safeTransfer(...)` followed by `function withdraw(uint256 amount, address receiver, address owner)` using a raw `asset.transfer(receiver, amount)`. The underlying scanner correctly emits two entries — the second with `noReturnTransfer.safe=False, pattern='raw: .transfer('`. After the dedup the artifact contains one entry, `noReturnTransfer.safe=True (safeTransfer)`, and `summary.unsafeCounts.noReturnTransfer == 0` / `functionsAnalysed == 1`. A real unchecked-return transfer is reported as token-safe.

**Evidence.**

```
Ran (proof executed): `_scan_token_compatibility(Vault.sol)` -> `2 [('withdraw', True, 'safeTransfer'), ('withdraw', False, 'raw: .transfer(')]`; then `run_token_compatibility_matrix(repo, {})` -> `entries: [('withdraw', {'safe': True, 'pattern': 'safeTransfer'})]`, `summary unsafeCounts.noReturnTransfer=0, functionsAnalysed=1`. Code at lines 151-157:
` ` `
seen: set[tuple[str, str]] = set()
for e in all_entries:
    key = (e.file, e.function)
` ` `
```

**Suggested fix.** Include a discriminator that distinguishes overloads in the dedup key — e.g. the entry's declaration signature/param list or its source line — or drop the dedup entirely for entries coming from a single file scan (the per-file scanner already cannot emit true duplicates). The same key is used in `value_flow_scan._build_token_compatibility_matrix`, which needs the same fix.


## 55. [P1 composability-scan] Aggregate composability scan applies no scope filter to the ERC-compliance diff

**File:** `src/audit_core/phases/p1_fingerprinting/composability_detectors.py:372`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `scan_erc_compliance_diff(repo, fingerprint or {})` walks every .sol in the repo and takes no scope argument, so `composability.json`'s `ercComplianceDiff` / `summary.ercComplianceIssues` / `ercComplianceHighOrCritical` include findings from files the engagement explicitly excluded, while every other section of the same artifact honours the scope.

**Failure scenario.** Repo with `src/InScope.sol` and `src/OutOfScopeToken.sol`; scope `{"inScope": ["src/InScope.sol"]}`. `run_composability_scan` returns `summary.ercComplianceIssues: 3` with all three entries attributed to `src/OutOfScopeToken.sol` ("does not emit Transfer event", etc.) while every other counter is 0. The auditor is handed three out-of-scope findings inside a scoped artifact.

**Evidence.**

```
Ran (proof executed): `run_composability_scan(Path('agg'), {'inScope': ['src/InScope.sol']})` ->
`summary: {..., 'ercComplianceIssues': 3, ...}` and `erc entries: [('src/OutOfScopeToken.sol', 'does not emit Transfer event', 'medium'), ...]`.
```

**Suggested fix.** Filter the returned `ErcComplianceDiff` list by its `contract` (repo-relative path) against the same in/out-of-scope prefix test the sibling sub-scans use, or thread `scope` into `scan_erc_compliance_diff`'s file collection.


## 56. [P1 control-plane-scan] Inline-auth guard only recognises `msg.sender` on the left-hand side → false unprotected setters

**File:** `src/audit_core/phases/p1_fingerprinting/control_plane_scan.py:59`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `_INLINE_AUTH_PATTERN` requires `msg.sender` to be the *first* operand (`require(msg.sender ==`, `if (msg.sender !=`), so the equally common reversed spelling `owner != msg.sender` / `require(owner == msg.sender)` is not recognised and the guarded setter is reported as permissionless.

**Failure scenario.** `function setFee(uint256 f) external { if (owner != msg.sender) revert NotOwner(); fee = f; }` → `setFee` appears in `unprotected_setters` and the boundary `anyone → setFee (V.sol) — unprotected setter, no access-control modifier` is emitted, asserting that anyone can change the fee when in fact only the owner can. Same for `require(owner == msg.sender)`.

**Evidence.**

```
Executed. `_scan_file` on a contract whose only guard is `if (owner != msg.sender) revert NotOwner();` returned `unprotected: ['setFee', ...]`; the same run also flagged `require(owner == msg.sender)`-guarded `setGuarded`. The alternation at lines 60-62 is `require\s*\(\s*msg\.sender\s*==`, `if\s*\(\s*msg\.sender\s*!=`, `msg\.sender\s*==\s*(?:owner|admin|_owner)` — all left-operand-only. `tests/test_control_plane_scan.py::test_setter_with_inline_auth_not_flagged` only exercises `require(msg.sender == owner, ...)`.
```

**Suggested fix.** Add symmetric alternatives, e.g. `(?:owner|admin|_owner|\w+)\s*[!=]=\s*msg\.sender` and `require\s*\(\s*\w+\s*==\s*msg\.sender`, or normalise by searching for `msg.sender` within a few tokens of `==`/`!=` inside a `require`/`if` in the body.


## 57. [P1 control-plane-scan] `TIMELOCK_PATTERN` matches the bare word `delay` → phantom `timelock` actor and "Timelocked" auth model

**File:** `src/audit_core/phases/p1_fingerprinting/control_plane_scan.py:81`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The timelock regex includes the generic word `delay` under `re.IGNORECASE`, so any contract with a `delay` variable, parameter, or comment is declared timelocked — producing a fabricated `timelock` actor with `timelocked=True`, an `authModel` containing `Timelocked`, and a `timelock → protocol (delayed execution)` boundary.

**Failure scenario.** `contract Swap is Ownable { /// @notice max delay tolerated for the oracle price\n uint256 public delay; function setDelay(uint256 d) external onlyOwner { delay = d; } }` — an oracle staleness parameter, no timelock anywhere — yields `authModel = 'Ownable + Timelocked'`, an actor `timelock` with `timelocked=True, instant=False`, and boundaries `timelock → protocol (delayed execution)` plus `timelock bypass risk → delay may be set to 0 (setDelay()`. Phase 2 consumes `actors.json` and will model owner actions as delayed/reviewable when they are in fact instant — a silently wrong security verdict on the single most severity-relevant property of the control plane.

**Evidence.**

```
Executed. `_scan_file` on the snippet above returned `timelock_present: True bypass: ['setDelay(']`; `_detect_auth_model` returned `Ownable + Timelocked`; `_build_actors` returned `[('owner','modifier-discovered',False,True), ('timelock','timelock-discovered',True,False)]`. Downstream `p2_threat_modeling/trust_boundaries.py:_ACTOR_BOUNDARY_TEMPLATES['timelock']` then emits `Timelock ↔ parameter changes` — "Timelock delays privileged configuration changes".
```

**Suggested fix.** Drop the bare `delay` alternative (and `eta`) from `TIMELOCK_PATTERN`, or require a timelock-specific context: `\b(timelock|TimelockController|timeLock|queueTransaction|executeTransaction|MINIMUM_DELAY|MAXIMUM_DELAY|(?:min|max|execution|queue)Delay)\b`. Gate the synthetic `timelock` actor on the strong indicators only.


## 58. [P1 control-plane-scan] `_enclosing_function_body` uses `rfind("function")`, which matches inside identifiers like `functionCall` → false "ecrecover without address(0) check"

**File:** `src/audit_core/phases/p1_fingerprinting/control_plane_scan.py:234`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The backward search for the enclosing function is a raw substring search, so `Address.functionCall` / `functionStaticCall` / `functionDelegateCall` (ubiquitous OpenZeppelin helpers) are taken as function headers; the following `{` is then some inner block, and its brace-matched body is returned as the "function body", hiding the real zero-address check.

**Failure scenario.** ```solidity\nfunction verify(bytes32 h, uint8 v, bytes32 r, bytes32 s) external {\n    address(target).functionCall(payload);\n    if (paused) { revert Paused(); }\n    address signer = ecrecover(h, v, r, s);\n    require(signer != address(0), "bad sig");\n}\n``` → `rfind("function")` lands inside `functionCall`, the next `{` is the `if` block's, and the returned "body" is `{ revert Paused(); }`. `ecrecover_unchecked` becomes True and the boundary `signature → ecrecover without address(0) check` is emitted even though the check is present — a fabricated signature-forgery finding.

**Evidence.**

```
Executed. `_scan_file` on that exact contract returned `used True checked False unchecked True` and `_detect_trust_boundaries` returned `['signature → ecrecover without address(0) check']`, despite the `require(signer != address(0), "bad sig")` two lines after the ecrecover call.
```

**Suggested fix.** Search for a word-bounded keyword: iterate `re.finditer(r'\\bfunction\\b', text)` and take the last match with `start < pos` (or use `FUNC_HEADER_PATTERN` matches as the candidate set), rather than `text.rfind("function", 0, pos)`.


## 59. [P1 control-plane-scan] Unprotected-setter detector ignores visibility: `internal`/`private` setters reported as "anyone → …"

**File:** `src/audit_core/phases/p1_fingerprinting/control_plane_scan.py:382`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The unprotected-setter loop never checks the function's visibility, so `internal` and `private` helper setters — which no external caller can reach — are emitted as `anyone → X — unprotected setter` trust boundaries.

**Failure scenario.** Source `contract V { function setInternal(uint256 x) internal { thing = x; } function setPrivate(uint256 x) private { thing2 = x; } }` → `_scan_file().unprotected_setters == ['setInternal','setPrivate']` and `_detect_trust_boundaries` emits `anyone → setInternal (V.sol) — unprotected setter, no access-control modifier`. Phase 2 (`trust_boundaries._boundaries_from_actors`) turns each of these into a medium-risk TrustBoundary, and Phase 4 review lanes chase a missing-access-control bug that cannot exist.

**Evidence.**

```
Executed. `_scan_file` on a file containing `function setInternal(uint256 x) internal {...}` / `function setPrivate(uint256 x) private {...}` returned `unprotected: ['setFee', 'setInternal', 'setPrivate', 'setGuarded']` and `_detect_trust_boundaries` produced `anyone → setInternal (V.sol) — unprotected setter, no access-control modifier`. `SETTER_PATTERN` (line 52) matches the bare name only; nothing in the loop at lines 382-393 inspects `external`/`public`/`internal`/`private`. `grep -n internal tests/test_control_plane_scan.py` shows no test covers a non-external setter.
```

**Suggested fix.** Capture the header text between `)` and `{` for each setter match (the same slice `FUNC_HEADER_PATTERN` group 2 produces) and `continue` when it contains `\binternal\b` or `\bprivate\b` — only `external`/`public` (or an unmarked, i.e. defaulted, header) can be an unprotected entry point.


## 60. [P1 control-plane-scan] `scope.json` actor with `"powers": null` crashes the whole control-plane phase

**File:** `src/audit_core/phases/p1_fingerprinting/control_plane_scan.py:478`

**Severity:** medium · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** `list(sa.get("powers", []))` returns `list(None)` when the key is present but null, raising `TypeError: 'NoneType' object is not iterable` — the sibling `name` field was explicitly hardened against exactly this (`(sa.get("name") or "")`, #1778) but `powers` was not; the same bug is duplicated in the Soroban builder at line 990.

**Failure scenario.** `scope.json` contains `"actors": [{"name": "admin", "trustLevel": "trusted", "powers": null}]` (an easy output for an LLM-authored or hand-edited scope). `run_control_plane_scan` raises `TypeError: 'NoneType' object is not iterable` out of `_build_actors`, aborting `control_plane_scan` before `actors.json` is written — no graceful degradation, the whole p1.2.2 step fails.

**Evidence.**

```
Executed. `_build_actors([], [{'name':'admin','powers':None}])` → `EVM CRASH: TypeError 'NoneType' object is not iterable`; `_build_soroban_actors([], [{'name':'admin','powers':None}])` → `SOROBAN CRASH: TypeError ...`. Related garbage-in case: `powers: "pause"` yields `powers == ['p','a','u','s','e']` (no crash, silently wrong artifact).
```

**Suggested fix.** `raw = sa.get("powers") or []` then `powers=[str(p) for p in raw] if isinstance(raw, list) else []` at both line 478 and line 990.


## 61. [P1 control-plane-scan] "pause/unpause" power is granted to an arbitrary (possibly untrusted) actor when no guarded pause function is found

**File:** `src/audit_core/phases/p1_fingerprinting/control_plane_scan.py:588`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** When pause presence is detected but no guarded function name contains "pause", the power is appended to `next(iter(actor_map.values()))` — the first actor in dict insertion order, which is a scope.json-seeded actor (possibly explicitly `untrusted`) or an unrelated actor from whichever file happened to be walked first.

**Failure scenario.** scope.json declares `actors: [{name:'User',trustLevel:'untrusted'},{name:'Admin',trustLevel:'trusted'}]` and the contract has `function deposit(uint256 a) external whenNotPaused {}` plus `function pause() external { _requireAdmin(); _pause(); }` (guard via an internal helper, not a modifier). `_build_actors` returns `user (untrusted) powers=['pause/unpause']` and `admin powers=[]` — actors.json asserts that an untrusted actor can halt the protocol, and Phase 2 escalates it (`risk = 'high'` when `trustLevel` is untrusted) while the real pauser is left with no power at all.

**Evidence.**

```
Executed. With that scope seed and source, `_build_actors` printed `admin trusted []` / `user untrusted ['pause/unpause']`. A second run showed the same power flipping between actors purely by scan order: `_build_actors([rz,ra],[])` → `keeper` gets `pause/unpause`; `_build_actors([ra,rz],[])` → `guardian` gets it, for identical sources.
```

**Suggested fix.** Do not guess an owner for the pause power. Either drop the fallback entirely (the `emergency → protocol (pause/unpause)` boundary already records that a pause system exists) or attach it to an explicit synthetic `pauser` actor with `type='emergency-discovered'`, as the Soroban branch does.


## 62. [P1 control-plane-scan] Nested `node_modules` / `lib` are not pruned — vendored dependency contracts are scanned as protocol source

**File:** `src/audit_core/phases/p1_fingerprinting/control_plane_scan.py:788`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `dep_dirs` is computed only for `repo/lib` and `repo/node_modules`, and the walk prunes only those exact paths, so in any monorepo (`packages/*/node_modules`, `packages/*/lib`) the whole dependency tree is walked and every vendored `.sol` is scanned — contrary to the docstring's claim that a large lib/node_modules tree "isn't traversed at all".

**Failure scenario.** A hardhat/foundry monorepo with `packages/core/contracts/V.sol`, `packages/core/node_modules/@openzeppelin/contracts/access/Ownable.sol` and `packages/core/lib/forge-std/Vm.sol` → all three files are collected and scanned. OpenZeppelin's `Ownable` contributes an `owner` actor and its `_checkOwner`/role machinery, forge-std contributes further modifiers/setters/`ecrecover` sites, and every unguarded `set*`/`update*` in the vendored tree becomes an `anyone → … unprotected setter` boundary attributed to the audited protocol. It is also an unbounded traversal cost (thousands of files) on every p1 run.

**Evidence.**

```
Executed. `_collect_source_files(d, _find_source_root(d))` on that layout returned `['packages/core/node_modules/@openzeppelin/contracts/access/Ownable.sol', 'packages/core/lib/forge-std/Vm.sol', 'packages/core/contracts/V.sol']`. The sibling module already solves this: `dependency_scan.py:427` defines `_ALWAYS_PRUNE_DIRS = frozenset({"node_modules","target",".git",".hg",".svn"})` pruned at any depth. `tests/test_control_plane_scan.py::test_collect_source_files_prunes_and_survives_symlink_cycle` only creates top-level `lib`/`node_modules`, so the nested case is untested.
```

**Suggested fix.** Prune `node_modules` (and `.git`) by directory *name* at any depth, matching `dependency_scan._ALWAYS_PRUNE_DIRS`, keeping the repo-root-only rule for Foundry's `lib` if nested `lib/` may hold first-party code.


## 63. [P1 control-plane-scan] `SOROBAN_PANIC_PATTERN` can never match `panic!("…")`, `.unwrap()` or `.expect("…")` — panic detection is dead

**File:** `src/audit_core/phases/p1_fingerprinting/control_plane_scan.py:905`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The trailing `\b` in `\b(panic!|unwrap\(\)|expect\()\b` sits after a non-word character (`!`, `)`, `(`), so it only matches when the *next* character is a word character — which is never the case for the real spellings; `panics_in_code` is always 0 and the panic/DoS trust boundary never fires.

**Failure scenario.** A Soroban contract containing `let x = m.get(k).unwrap();`, `panic!("nope");` and `v.expect("missing")` yields `panics_in_code == 0`, so `_detect_soroban_trust_boundaries` never emits `panic/unwrap risk → N instances (DoS vector)`. Every Soroban target silently loses the unwrap/panic DoS signal.

**Evidence.**

```
Executed twice. Raw regex: `re.compile(r'\b(panic!|unwrap\(\)|expect\()\b').findall(src)` over a body with `.unwrap();`, `panic!("boom");`, `.expect("missing")`, `panic!()` returned `[]`. End-to-end: `_scan_rs_file` on an `#[contractimpl]` with two `.unwrap()` calls and a `panic!("nope")` returned `panics: 0` and the boundary list contained no panic entry.
```

**Suggested fix.** Remove the trailing `\b`: `re.compile(r'\b(?:panic!|unreachable!|todo!|\.unwrap\(\)|\.expect\()')` (and keep a leading `\b`/`\.` anchor so `foo_unwrap()` doesn't match).


## 64. [P1 control-plane-scan] Soroban pause detection uses exact list membership instead of the substring test the EVM path was fixed to use

**File:** `src/audit_core/phases/p1_fingerprinting/control_plane_scan.py:1034`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `any("pause" in res.emergency_functions ...)` tests membership in a `list[str]`, i.e. an exact-token match, while `SOROBAN_EMERGENCY_PATTERN` records tokens like `set_paused`, `unpause`, `is_paused` — so a Soroban contract with a pause system but no function literally named `pause` gets no `pauser` actor and no emergency trust boundary.

**Failure scenario.** `impl C { pub fn set_paused(env: Env, p: bool) {…} pub fn unpause(env: Env) {…} pub fn is_paused(env: Env) -> bool {…} }` → `emergency_functions == ['set_paused','unpause','is_paused']` but `has_pause` is False at both line 1034 and line 1093, so `_build_soroban_actors` creates no `pauser` actor and `_detect_soroban_trust_boundaries` omits `emergency → contract (pause/unpause)`. The EVM path (lines 573-575, 644-646) was explicitly fixed for exactly this under #1778; the Soroban path still has the bug.

**Evidence.**

```
Executed. `_scan_rs_file` on that impl returned `emergency: ['set_paused', 'unpause', 'is_paused']`; `_build_soroban_actors` returned `actors: ['contract-caller']` (no `pauser`); `_detect_soroban_trust_boundaries` returned `['caller → contract (require_auth boundary)']` with no emergency boundary.
```

**Suggested fix.** Mirror the EVM fix at both sites: `has_pause = any("pause" in fn for r in scan_results for fn in r.emergency_functions)`.


## 65. [P1 dependency-scan] Generic single-word patterns (verify / getPrice / exchange / IPool / IVault) invent dependencies that do not exist

**File:** `src/audit_core/phases/p1_fingerprinting/dependency_scan.py:313`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** Several _DEP_DEFS regexes match bare, extremely common Solidity identifiers, so contracts with zero external dependencies are reported as depending on Pyth, Curve, MerkleProof, Aave and Balancer, activating their whole bug-family sets.

**Failure scenario.** A self-contained staking contract with `function verify(bytes32 leaf) internal`, `function getPrice() public view returns (uint256) { return 1e18; }` and a NatSpec line "Users exchange stake for rewards" produces `deps_found == ['Pyth','Curve','MerkleProof']`. fingerprint.dependencies then asserts a Pyth oracle, a Curve pool and a Merkle-proof dependency, and hands Phase 2/4 bug families such as "Read-only reentrancy (Vyper)" and "Virtual price manipulation" for code that touches none of them. Likewise `interface IVault {…}` (any protocol's own vault interface) → Balancer, `interface IPool {…}` / `struct DataTypes` → Aave, and a bare `uint256 nonces;` → EIP-712/Permit.

**Evidence.**

```
Executed (python3, package imported from the repo):
_scan_file() on a dependency-free staking contract → ['Pyth', 'Curve', 'MerkleProof'].
Per-token isolation, also executed:
  '/// Users exchange stake for rewards.'                -> ['Curve']
  '    function getPrice() public view ...'              -> ['Pyth']
  '    function verify(bytes calldata proof) external;'  -> ['MerkleProof']
  'interface IVault { function deposit() external; }'    -> ['Balancer']
  'interface IPool { function swap() external; }'        -> ['Aave']
  'struct DataTypes { uint256 a; }'                      -> ['Aave']
  'uint256 nonces;'                                      -> ['EIP-712 / Permit']
Offending alternatives: line 313 `verify`, line 61 `getPrice`, line 130 `exchange`, line 118 `IVault`, line 144 `IPool`/`DataTypes`, line 300 `nonces`.
```

**Suggested fix.** Drop the bare generic alternatives (`verify`, `getPrice`, `exchange`, `IVault`, `IPool`, `DataTypes`, `nonces`) or require a qualifying context (e.g. `MerkleProof\.verify`, `IPyth\b.*getPrice`, `ICurve\w*\.exchange`, an import/inheritance of the interface). Where a weak token must stay, require corroboration from a second token in the same file before emitting the dependency.


## 66. [P1 dependency-scan] Multi-line `import { X } from "@openzeppelin/..."` is never matched — OZ dependencies and the openzeppelin-imports artifact silently empty

**File:** `src/audit_core/phases/p1_fingerprinting/dependency_scan.py:325`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The OpenZeppelin _DEP_DEFS patterns and _OZ_IMPORT_PATTERN require the `import` keyword and the path to be on the same physical line (`.` never matches a newline), so the wrapped named-import form emitted by forge fmt yields no detection at all.

**Failure scenario.** A contract written/formatted as
```
import {
    AccessControl
} from "@openzeppelin/contracts/access/AccessControl.sol";
import {
    ReentrancyGuard
} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

contract Treasury is AccessControl, ReentrancyGuard { ... }
```
reports `deps_found == []` and `oz_imports == []`. The dependencies "OpenZeppelin AccessControl" and "OpenZeppelin ReentrancyGuard" — and their bug families ("DEFAULT_ADMIN_ROLE not properly managed", "Cross-contract reentrancy", …) — are never activated, and the `openzeppelin-imports` raw artifact is not written, so downstream phases see an access-control-free, guard-free target.

**Evidence.**

```
Executed: _scan_file() on the exact contract above printed `deps: []` / `oz_imports: []`. The regexes at lines 325, 337, 348 are `import\s+.*@openzeppelin.*AccessControl` (no DOTALL), and _OZ_IMPORT_PATTERN (line 360) uses MULTILINE but still `import\s+.*["']`, which cannot span the newline between `import {` and `} from "@openzeppelin/…"`.
```

**Suggested fix.** Match the import statement as a unit rather than a line: pre-join statements (split the source on `;` or collapse newlines inside `import …;`), or compile the patterns with `re.DOTALL` plus a non-greedy `[^;]*?` body so `import` … `@openzeppelin` … `AccessControl` can cross line breaks.


## 67. [P1 dependency-scan] `f.name.startswith("Test")` drops production contracts (TestnetBridge.sol, TestableVault.sol) from the whole dependency scan

**File:** `src/audit_core/phases/p1_fingerprinting/dependency_scan.py:501`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** _collect_source_files discards any .sol file whose name merely starts with "Test", which sweeps up legitimate in-scope contracts — the exact defect the repo already fixed in surface_scan.py (#916) but left unfixed here.

**Failure scenario.** A repo with `src/TestnetBridge.sol` containing `import {ILayerZeroEndpoint} …; contract TestnetBridge { function lzReceive() external {} }` yields zero collected source files and `run_dependency_scan(...) == []`. The LayerZero bridge dependency and its five bug families (message replay, trustedRemote misconfiguration, …) never reach fingerprint.dependencies, so the bridge lane is never opened for that contract.

**Evidence.**

```
Executed: `_collect_source_files(Path('tn'))` → `[]` and `run_dependency_scan(...)` → `deps: []` for the repo described above. src/audit_core/phases/p1_fingerprinting/surface_scan.py:173-179 documents the same bug and its fix: "Suffix-based, not a bare 'Test' prefix: startswith('Test') swept up production contracts like TestnetBridge.sol / TestableVault.sol / TestToken.sol, dropping them from the fingerprint scope and under-reporting the attack surface … (#916)".
```

**Suggested fix.** Use the surface_scan rule: `f.name.endswith(".t.sol") or f.name.endswith("Test.sol") or f.name.endswith("Tests.sol")` instead of `f.name.startswith("Test")`.


## 68. [P1 dependency-scan] Soroban path loses bug families for scope-seeded dependencies (the regression the EVM path documents and fixes)

**File:** `src/audit_core/phases/p1_fingerprinting/dependency_scan.py:1145`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** _run_soroban_dependency_scan seeds dep_map from scope.json without resolving bug families from _SOROBAN_DEP_DEFS; the later `if dep_def.name not in dep_map` guard then blocks enrichment, so a dependency named in scope permanently ships with an empty bugFamilies list — and an explicit `"bugFamilies": null` crashes the phase.

**Failure scenario.** scope.json = `{"target":{"framework":"soroban"},"dependencies":[{"name":"soroban-sdk","type":"framework"}]}` over a repo whose Cargo.toml declares `soroban-sdk = "20.0"` → the emitted dependency is `{'name': 'soroban-sdk', 'type': 'framework', 'files': [], 'bugFamilies': []}`. All four registry bug families ("Authorization bypass (require_auth missing)", "Storage type misuse", "Panic/unwrap in contract code (DoS)", "Integer overflow") are lost precisely because the auditor bothered to list the dep in scope. Additionally `{"name":"x","bugFamilies":null}` raises `TypeError: 'NoneType' object is not iterable` (line 1145 uses `sd.get("bugFamilies", [])`, whereas the EVM path at line 527 uses the null-safe `sd.get("bugFamilies") or []`).

**Evidence.**

```
Executed both cases; output was `[{'name': 'soroban-sdk', 'type': 'framework', 'files': [], 'bugFamilies': []}]` and `TypeError 'NoneType' object is not iterable`. The EVM branch's own comment at lines 517-522 describes exactly this failure mode as the reason for its registry fallback.
```

**Suggested fix.** Mirror _build_dependencies in the Soroban seed loop: look up `_SOROBAN_DEP_DEFS` by name, fall back to its `type`/`bugFamilies` when scope omits them, and use `list(sd.get("bugFamilies") or [])`.


## 69. [P1 environment-setup] Secrets from the untrusted build leak unredacted into environment.json via buildWarnings/brokenTests (raw capture is redacted, the artifact is not)

**File:** `src/audit_core/phases/p1_fingerprinting/environment_setup.py:136`

**Severity:** medium · **Category:** security · **Verification:** reproduced (adversarially verified)

**Claim.** `_foundry_build`/`_hardhat_build`/`_soroban_build` copy raw build stderr lines into `env.buildWarnings`, and the test parsers copy raw output fragments into `brokenTests`/`missingEnvVars`, all without `redact()` — while the identical byte stream written to `raw/forge-build.txt` IS redacted. `_emit` (cli.py:50) and `_write_and_return` (mcp_server.py:146) write the artifact verbatim, and `_emit` also prints it to stdout.

**Failure scenario.** `forge build` emits on stderr: `Warning (2072): unused var; using RPC https://eth-mainnet.g.alchemy.com/v2/Zk9SuperSecretKey12345`. raw/forge-build.txt correctly stores `.../v2/[REDACTED]`, but environment.json stores the full URL including the API key, and `audit-core environment-setup` prints that JSON to the terminal. Contradicts the module's own #1800 comment ('Raw captures are redacted before they touch disk') and CLAUDE.md's redaction rule.

**Evidence.**

```
EXECUTED. Fake `run` returning that stderr for `forge build`, with AUDIT_CORE_ALLOW_UNTRUSTED_BUILD=1:
` ` `
raw file redacted?  True
buildWarnings in artifact: ['Warning (2072): unused var; using RPC https://eth-mainnet.g.alchemy.com/v2/Zk9SuperSecretKey12345']
secret in artifact JSON?  True
redact() would have caught it: ... /v2/[REDACTED]
` ` `
Confirmed neither cli._emit nor mcp_server._write_and_return applies redaction.
```

**Suggested fix.** Apply `redact()` to every subprocess-derived string before it is stored on the Environment model (warning lines, broken-test names, notes), not only to the `save_raw` payload.


## 70. [P1 environment-setup] Test and coverage parsers ignore the subprocess return code — a failed run is indistinguishable from a clean one

**File:** `src/audit_core/phases/p1_fingerprinting/environment_setup.py:146`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_foundry_test`, `_hardhat_test`, `_soroban_test`, `_foundry_coverage`, `_hardhat_coverage` and `_soroban_coverage` never look at `r.returncode`; they parse whatever text came back and record no note when the tool failed, so 'the run crashed' is emitted as 'zero tests, zero failures, no coverage gaps'.

**Failure scenario.** `forge test`/`forge coverage` exit 1 with `Error: Compiler run failed: ParserError: Expected ';'` and no suite lines. environment.json then reports `testResults {passed:0, failed:0, skipped:0, brokenTests:[]}` and `coverage {zeroCoverage:[], lowBranchCoverage:[]}` with empty notes — a reviewer (and Phase 2/8, which read these) sees 'no failing tests and no coverage gaps' for a repo that does not even compile. This is exactly the 'empty ≠ clean' hazard the codebase makes explicit elsewhere (models.RunProvenance, #1290).

**Evidence.**

```
EXECUTED: `run` patched to return CompletedProcess(rc=1, stdout='', stderr='Error: Compiler run failed…'):
` ` `
after a FAILED forge test+coverage -> passed: 0 failed: 0 broken: [] zeroCov: [] lowBranch: [] notes: ''
` ` `
```

**Suggested fix.** Check `r.returncode` in each parser; on non-zero (or rc 124/127 from runner) append an explicit `env.notes` line ('forge test exited 1 — test tallies are UNKNOWN, not zero') and/or set a degraded flag so downstream consumers can distinguish unknown from clean.


## 71. [P1 environment-setup] _foundry_coverage flags branchless files as low-branch-coverage (forge renders them as `0.00% (0/0)`)

**File:** `src/audit_core/phases/p1_fingerprinting/environment_setup.py:221`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** It reuses `forge_coverage._COV_LINE` but not the `-1` branchless sentinel that forge_coverage.parse_forge_coverage applies (#1827/#925), so any file with zero branches (`0.00% (0/0)`) is classified as `lowBranchCoverage` even at 100% line coverage.

**Failure scenario.** `forge coverage` row `| src/Lib.sol | 100.00% (7/7) | 100.00% (9/9) | 0.00% (0/0) | 100.00% (2/2) |` — a fully-covered branchless library/interface — is appended to `env.coverage.lowBranchCoverage`, telling the auditor a fully-tested file is under-tested. On a repo with many interfaces/libraries this floods the field with false positives.

**Evidence.**

```
EXECUTED with that exact row and `run` patched:
` ` `
=== B: zero= []  lowBranch= ['src/Lib.sol']
` ` `
Compare src/audit_core/phases/p1_fingerprinting/forge_coverage.py:112-119, which sets `branch = -1.0` when the branch denominator is 0 precisely so it is not misclassified.
```

**Suggested fix.** Reuse `forge_coverage.parse_forge_coverage()` (which already applies the -1 sentinel) instead of re-implementing the row loop, and skip files whose branch value is negative.


## 72. [P1 environment-setup] _hardhat_coverage records the istanbul 'All files' and directory rows as source files, and file entries lose their directory prefix

**File:** `src/audit_core/phases/p1_fingerprinting/environment_setup.py:360`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** The istanbul/solidity-coverage text table has an `All files` aggregate row and one indented row per directory, with file rows carrying only the basename. The parser filters only `-`-prefixed, empty, `File` and `%`-containing names, so aggregates land in `coverage.zeroCoverage`/`lowBranchCoverage` as if they were contracts, and real files are stored without their path.

**Failure scenario.** A hardhat repo whose tests fail to run yields the table `All files | 0 | 0 | 0 | 0`, ` contracts/ | 0 …`, `  Vault.sol| 0 …`. `env.coverage.zeroCoverage` becomes `['All files', 'contracts/', 'Vault.sol']` — two non-existent 'files' plus a bare basename that no downstream consumer (which works with repo-relative paths like `contracts/Vault.sol`) can match.

**Evidence.**

```
EXECUTED with a verbatim istanbul-format table and `run` patched:
` ` `
=== F: zeroCoverage: ['All files', 'contracts/', 'Vault.sol']
` ` `
```

**Suggested fix.** Skip rows whose name is `All files` or ends with `/`, and reconstruct the full path by tracking the most recent directory row (istanbul indents file rows one level deeper than their directory row).


## 73. [P1 environment-setup] _foundry_evm_version is profile-unaware: it returns the first evm_version in foundry.toml, which may belong to a non-default profile

**File:** `src/audit_core/phases/p1_fingerprinting/environment_setup.py:544`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The regex `^\s*evm_version\s*=\s*["']…` takes the first match anywhere in foundry.toml with no `[profile.*]` section tracking, so a value from an auxiliary profile is reported as the build's EVM version and drives the PUSH0 verdict.

**Failure scenario.** foundry.toml:
```
[profile.zksync]
evm_version = "paris"

[profile.default]
evm_version = "cancun"
```
`_foundry_evm_version` returns 'paris', so `emits_push0` is False and `chainChecks.push0Risk` stays False even though the default profile compiles for cancun (PUSH0) and zkSync is a target chain — the high-risk Phase-2 boundary is suppressed. The mirror case (a `[profile.ci] evm_version="cancun"` above a paris default) produces a false-positive PUSH0 high-risk boundary.

**Evidence.**

```
EXECUTED with that exact foundry.toml:
` ` `
evm_version picked: paris
` ` `
```

**Suggested fix.** Parse foundry.toml with `tomllib` (stdlib, 3.11+) and read `profile.default.evm_version` (honouring `FOUNDRY_PROFILE` when set), falling back to the regex only when parsing fails.


## 74. [P1 environment-setup] push0Risk can essentially never fire: it depends on compilerVersions, which is only populated inside the default-disabled untrusted-build block

**File:** `src/audit_core/phases/p1_fingerprinting/environment_setup.py:633`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_chain_checks` derives PUSH0 risk from `cc.evmVersion` (read only from foundry.toml) or `env.compilerVersions`, but compilerVersions is only ever filled by `_extract_foundry_compiler_settings` / `_extract_soroban_compiler_settings` / `_extract_hardhat_compiler_settings`, all of which run only inside the `elif want_build:` block that is gated off by default — so on a default run the PUSH0 check has no compiler version to reason about.

**Failure scenario.** Hardhat repo pinned to solc 0.8.24, scope.chains = [{'name':'zkSync Era'}], AUDIT_CORE_ALLOW_UNTRUSTED_BUILD unset (the documented default). run_environment_setup returns compilerVersions=[], chainChecks.evmVersion='' (only foundry.toml is parsed, and there is none), push0Risk=False. Phase 2 `trust_boundaries._boundaries_from_chain_checks` and `environment_audit._assumptions_from_chain_checks` both key off `push0Risk` to emit a **high**-risk 'Compiler ↔ chain EVM version' boundary — it never fires, so a genuine bricked-deployment risk on zkSync is silently absent from the threat model. The same holds for a Foundry repo that does not pin `evm_version` in foundry.toml (the common case, since solc's default is used).

**Evidence.**

```
EXECUTED. Synthetic hardhat repo (hardhat.config.js with version "0.8.24", contracts/V.sol) + scope {'chains':[{'name':'zkSync Era'}]}, AUDIT_CORE_ALLOW_UNTRUSTED_BUILD removed from os.environ, `which` patched True, `run` patched:
` ` `
=== C: run() calls: 0 framework: hardhat
   compilerVersions: [] push0Risk: False evmVersion: '' buildSuccess: False
` ` `
Cross-checked consumers: src/audit_core/phases/p2_threat_modeling/trust_boundaries.py:190 (`if cc.get("push0Risk")` → riskLevel="high") and environment_audit.py:755.
```

**Suggested fix.** Derive compiler versions without executing the target: parse `solc_version` from foundry.toml, `solidity.version`/`compilers[].version` from hardhat.config.*, and the `pragma solidity` ranges of the in-scope sources, and populate `env.compilerVersions` (or a separate `declaredCompilerVersions`) before `_chain_checks` regardless of the untrusted-build gate.


## 75. [P1 environment-setup] Explicit nulls in scope.json crash Phase 1.1 (AttributeError / TypeError)

**File:** `src/audit_core/phases/p1_fingerprinting/environment_setup.py:730`

**Severity:** medium · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** `scope.get("target", {}).get("framework", "")` returns None when the key exists with a null value, and `_chain_checks` iterates `scope.get("chains", [])` the same way — the `default=` of `dict.get` only applies to *absent* keys. Sibling code in this very module (detect_framework, #1800) and in p2 (`cc.get("targetChains") or []`, #1825) was hardened against exactly this, this call site was not.

**Failure scenario.** A hand-written or partially-populated scope.json containing `{"target": null}` → `AttributeError: 'NoneType' object has no attribute 'get'` on line 730, aborting the phase before any output is produced. With `{"target": {}, "chains": null}` the phase instead dies at line 597 with `TypeError: 'NoneType' object is not iterable`.

**Evidence.**

```
EXECUTED against a foundry repo with `which`/`run` patched:
` ` `
scope {'target': None} -> RAISED AttributeError 'NoneType' object has no attribute 'get'
scope {'target': {}, 'chains': None, 'inScope': None} -> RAISED TypeError 'NoneType' object is not iterable
` ` `
```

**Suggested fix.** Use `(scope.get("target") or {}).get("framework", "")`, `scope.get("chains") or []`, `scope.get("inScope") or []` — the `or {}`/`or []` idiom already used by the Phase-2 consumers.


## 76. [P1 erc-compliance] ERC-4626 rounding check only inspects the public convertToShares/Assets body, missing the OZ `_convertToShares(assets, Rounding)` helper where the rounding actually lives

**File:** `src/audit_core/phases/p1_fingerprinting/erc_compliance.py:147`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_fn_bodies(source, "convertToShares")` cannot match `function _convertToShares` (the `\s+convertToShares` anchor excludes the leading underscore), so the round-up idiom in the internal helper — the OpenZeppelin ERC4626 layout — is never seen.

**Failure scenario.** ```solidity
function convertToShares(uint256 assets) public view virtual returns (uint256) {
    return _convertToShares(assets, Math.Rounding.Floor);
}
function _convertToShares(uint256 assets, Math.Rounding r) internal view returns (uint256) {
    return assets.mulDiv(totalSupply() + 1, totalAssets() + 1, Math.Rounding.Ceil);  // ignores `r`, always rounds UP
}
```
This is the exact deposit-favours-depositor bug the check targets, and `ERC4626-ROUND-01` reports **pass** ("No improper rounding detected").

**Evidence.**

```
Executed:
` ` `
  W: ERC4626-ROUND-01 pass
` ` `
(the same source with `Math.Rounding.Ceil` inlined into the public wrapper correctly reports `fail`).
```

**Suggested fix.** Also collect bodies of the `_`-prefixed helper (`_fn_bodies(source, "_convertToShares")`) and of any internal function the public wrapper delegates to; or search `_fn_bodies` for names matching `_?convertToShares`.


## 77. [P1 erc-compliance] ERC-2612 nonce/deadline checks scan the whole file instead of the permit body — a replayable permit passes because an unrelated function bumps a nonce

**File:** `src/audit_core/phases/p1_fingerprinting/erc_compliance.py:208`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** Unlike the ERC-4626/ERC-4337 checks (which use `_fn_bodies`), `has_nonce_increment` and `has_deadline_check` run `re.search` over the entire source, so evidence from any other function or contract in the file satisfies the permit requirement.

**Failure scenario.** ```solidity
contract T {
  mapping(address=>uint256) public nonces;
  bytes32 public DOMAIN_SEPARATOR;
  function permit(address o, …, uint256 deadline, …) external {
      require(block.timestamp <= deadline);
      _approve(o, v);            // nonce never bumped -> permit is replayable
  }
  function cancelAll() external { nonces[msg.sender]++; }
}
```
`ERC2612-NONCE-01` = pass "Nonce increment found" — the genuinely replayable permit is reported compliant.

**Evidence.**

```
Executed:
` ` `
== C. ERC-2612 nonce increment leaks from unrelated function ==
  ERC2612-NONCE-01 pass 
  ERC2612-DEADLINE-01 pass 
  ERC2612-CHAINID-01 pass 
` ` `
```

**Suggested fix.** Scope both searches with the existing helper: `any(re.search(NONCE_RE, b) for b in _fn_bodies(source, "permit"))`, falling back to a `not-applicable`/warning status when `permit` has no body in this file.


## 78. [P1 erc-compliance] ERC2612-CHAINID-01 can never fail: the mere presence of the identifier DOMAIN_SEPARATOR is accepted as chain-ID binding

**File:** `src/audit_core/phases/p1_fingerprinting/erc_compliance.py:212`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `has_chain_id = block.chainid OR DOMAIN_SEPARATOR`, but every EIP-2612 token defines `DOMAIN_SEPARATOR`, so the cross-chain-replay check passes unconditionally for exactly the population it is meant to police.

**Failure scenario.** A permit token that caches a chain-ID-less separator — `bytes32 public DOMAIN_SEPARATOR = keccak256(abi.encode(TYPEHASH, keccak256("T"), keccak256("1"), address(this)));` — is the real cross-chain/fork replay bug. The scan emits `ERC2612-CHAINID-01` = pass, detail "Chain ID binding found". The check is dead: no input can make it warn once `DOMAIN_SEPARATOR` is present, and a contract without `DOMAIN_SEPARATOR` usually fails the 2-of-3 ERC-2612 detection anyway.

**Evidence.**

```
Executed on the snippet above:
` ` `
== 5. chainid check auto-passes on a chainid-less domain separator ==
   pass Chain ID binding found
` ` `
```

**Suggested fix.** Require the chain ID to actually appear in the separator construction, e.g. `re.search(r"block\.chainid", source)` alone, or scope the search to the `DOMAIN_SEPARATOR` / `_domainSeparatorV4` / `_buildDomainSeparator` body via `_fn_bodies` and look for `block.chainid` there.


## 79. [P1 erc-compliance] ERC-2612 checks (fail/critical, fail/high) are emitted for files that contain no `permit` function at all

**File:** `src/audit_core/phases/p1_fingerprinting/erc_compliance.py:214`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** Unlike the 4626/1155 checks, which are gated on the relevant function existing, `_check_erc2612_replay` appends all three checks unconditionally once the file scores 2/3 on the loose ERC-2612 pattern set (`nonces` + `DOMAIN_SEPARATOR` is enough).

**Failure scenario.** An EIP-712 signature-helper or a base contract holding only `mapping(address=>uint256) public nonces; bytes32 public DOMAIN_SEPARATOR;` — no `permit` anywhere — is detected as ERC-2612 and produces `ERC2612-NONCE-01` = fail/**critical** ("No nonce increment detected — replay risk") and `ERC2612-DEADLINE-01` = fail/**high** ("permits never expire") against a function that does not exist, with `function="permit"`.

**Evidence.**

```
Executed:
` ` `
== D. ERC-2612 checks emitted with no permit function at all ==
  detected: ['ERC-2612']
  ERC2612-NONCE-01 fail critical
  ERC2612-DEADLINE-01 fail high
  ERC2612-CHAINID-01 pass 
` ` `
```

**Suggested fix.** Guard the nonce/deadline checks with `if _fn_present(source, "permit"):` (mirroring the `if re.search(r"\bconvertToShares\b", source):` pattern), or emit them as `not-applicable`.


## 80. [P1 erc-compliance] ERC4337-VALIDATE-01 misses most banned opcodes (PREVRANDAO, BASEFEE, GASLIMIT, GASPRICE, BALANCE, SELFDESTRUCT, CREATE)

**File:** `src/audit_core/phases/p1_fingerprinting/erc_compliance.py:262`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The forbidden-opcode regex covers only timestamp/number/coinbase/tx.origin/gasleft/blockhash, but ERC-4337 / ERC-7562 also bans DIFFICULTY-PREVRANDAO, BASEFEE, GASLIMIT, GASPRICE, BALANCE, SELFBALANCE, SELFDESTRUCT and CREATE in the validation phase.

**Failure scenario.** ```solidity
function validateUserOp(UserOperation calldata op, bytes32 h, uint256 f) external returns (uint256 validationData) {
    uint256 x = block.prevrandao + block.basefee + block.gaslimit + tx.gasprice;
    uint256 b = address(this).balance;
    return 0;
}
```
Every one of those is a banned opcode that gets the account throttled/banned by the bundler, yet `ERC4337-VALIDATE-01` reports **pass** ("No forbidden opcodes detected").

**Evidence.**

```
Executed:
` ` `
== E. ERC-4337 forbidden opcodes not covered ==
  ERC4337-VALIDATE-01 pass 
  ERC4337-VALIDATE-02 pass 
` ` `
```

**Suggested fix.** Extend to `r"block\.(?:timestamp|number|coinbase|difficulty|prevrandao|basefee|gaslimit)|tx\.(?:origin|gasprice)|gasleft|blockhash|selfdestruct|\.balance\b|\bcreate2?\b"`.


## 81. [P1 erc-compliance] ERC1155-BATCH-01 scans the whole file for `x.length == y.length`, so an unguarded batch transfer passes on an unrelated function's length check

**File:** `src/audit_core/phases/p1_fingerprinting/erc_compliance.py:306`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `has_length_check` is computed over `source`, not over the `safeBatchTransferFrom` body, so any other function containing a length-equality require satisfies the batch invariant.

**Failure scenario.** ```solidity
contract M {
  function safeBatchTransferFrom(address f,address t,uint256[] calldata ids,uint256[] calldata amounts,bytes calldata d) external {
      for (uint i; i < ids.length; i++) { _move(f,t,ids[i],amounts[i]); }   // no ids.length == amounts.length guard
  }
  function airdrop(address[] calldata to, uint256[] calldata v) external { require(to.length == v.length, "LEN"); }
}
```
`ERC1155-BATCH-01` = pass, "Length check found" — the missing batch invariant (out-of-bounds / silent truncation) is not reported.

**Evidence.**

```
Executed:
` ` `
== B. ERC-1155 length check leaks from another function ==
  ERC1155-BATCH-01 pass 
  ERC1155-CALLBACK-01 warning medium
` ` `
```

**Suggested fix.** Use `_fn_bodies(source, "safeBatchTransferFrom")` (and `safeBatchTransferFrom`'s internal `_safeBatchTransferFrom`) for the length-equality search, as `_check_erc4626_rounding` does.


## 82. [P1 erc-compliance] `_fn_present` ignores Solidity public state-variable getters, so solmate-style ERC-20s report required selectors missing

**File:** `src/audit_core/phases/p1_fingerprinting/erc_compliance.py:368`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** Presence is decided purely by `function <name>(`, but `uint256 public totalSupply;` and `mapping(address => uint256) public balanceOf;` auto-generate the exact required selectors — the dominant solmate/solady idiom — and are reported as missing.

**Failure scenario.** Scanning solmate's `ERC20.sol` (`uint256 public totalSupply; mapping(address => uint256) public balanceOf; mapping(address => mapping(address => uint256)) public allowance;` plus `approve`/`transfer`/`transferFrom` returning bool, no `is` clause) yields `ErcConformance(conformant=False, missingSelectors=['totalSupply','balanceOf','allowance'])` — three fabricated missing selectors on a fully conformant ERC-20 implementation.

**Evidence.**

```
Executed:
` ` `
detected: ['ERC-20']
conformant: False missingSelectors: ['totalSupply', 'balanceOf', 'allowance'] detail: selector/event/behaviour deviations detected
` ` `
```

**Suggested fix.** In `_fn_present`, also accept a public state-variable getter: `re.search(rf"\bpublic\b[^;=]*\b{name}\s*[;=]", source)` (or a mapping/array declaration ending `public <name>;`).


## 83. [P1 erc-compliance] `_check_erc721_conformance` ignores inheritance — the #1814 false-positive fix was applied only to build_erc_conformance

**File:** `src/audit_core/phases/p1_fingerprinting/erc_compliance.py:436`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** ERC721-ERC165-01 fails whenever `supportsInterface` is absent from the file, with no `_inherits_base` guard, so a contract inheriting an OZ ERC-721 base is flagged for a function it provably inherits.

**Failure scenario.** `contract MyNFT is ERC721Enumerable { function safeTransferFrom(address f, address t, uint256 id, bytes memory d) public override { super.safeTransferFrom(f,t,id,d); } }` is detected as ERC-721 (ERC721 name + safeTransferFrom). `supportsInterface` and the receiver hook both live in the OZ base, so the scan emits `ERC721-ERC165-01` = fail/medium and `ERC721-RECEIVER-01` = warning/medium — two false findings on a stock OZ NFT. `build_erc_conformance` correctly suppresses the equivalent signal for the same source.

**Evidence.**

```
Executed:
` ` `
detected: ['ERC-721']
  ERC721-ERC165-01 fail medium | No ERC-165 supportsInterface — wallets/marketplaces cannot d
  ERC721-RECEIVER-01 warning medium | No onERC721Received receiver-hook — tokens may lock in non-a
` ` `
```

**Suggested fix.** Downgrade both checks to `warning` (or `not-applicable`) when `_inherits_base(source)` is True, mirroring the branch in `build_erc_conformance`.


## 84. [P1 erc-compliance] `_base_names` only matches `contract … is`, so interface files (e.g. OZ IERC721 is IERC165) get false missing-selector / ERC-165 failures

**File:** `src/audit_core/phases/p1_fingerprinting/erc_compliance.py:508`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The inheritance-suppression fix keys on the `contract` keyword only; `interface X is Y {` and `library` never register a base, so an interface that inherits IERC165 is judged as if it declared nothing.

**Failure scenario.** OpenZeppelin's `IERC721.sol` — `interface IERC721 is IERC165 { … }` declaring all 9 ERC-721 functions except `supportsInterface` (inherited from IERC165) and all 3 events — yields `_base_names() == []` → `_inherits_base()` False → `ErcConformance(conformant=False, missingSelectors=['supportsInterface'])` and `ERC721-ERC165-01` = fail/medium "No ERC-165 supportsInterface". The canonical reference interface for the standard is reported non-conformant.

**Evidence.**

```
Executed on OZ's IERC721 body:
` ` `
  detected: ['ERC-20', 'ERC-721']
  conformant: False missing: ['supportsInterface'] []
  base_names: []
    ERC721-ERC165-01 fail medium
    ERC721-RECEIVER-01 warning medium
` ` `
```

**Suggested fix.** Broaden the regex to `r"\b(?:contract|interface|abstract\s+contract)\s+\w+\s+is\b([^{;]*)\{"` (abstract already matches via `\bcontract`), and treat interface-only sources as not asserting implementation absence.


## 85. [P1 fingerprinting-questions] 14.3 state-machine check reports "transitions without guards" for correctly-guarded contracts that use custom errors

**File:** `src/audit_core/phases/p1_fingerprinting/fingerprinting_questions.py:194`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** LOGIC_STATE_TRANSITION_GUARD only recognises `require(state == ...)`. Solidity >=0.8.4 custom-error guards (`if (state != State.Open) revert NotOpen();`) — now the dominant idiom — are invisible, so a properly guarded state machine lands in `files_state_no_guard`.

**Failure scenario.** ```solidity
enum State { Open, Closed }
State public state;
function close() external {
    if (state != State.Open) revert NotOpen();   // correct guard
    state = State.Closed;
}
```
logic_has_state_enum=True, logic_has_state_assign=True, logic_has_state_guard=False -> build_logic_risks (line 1264) emits "State machine transitions without guards (invalid transition risk)" for a contract that is fully guarded. It also silently omits the file from files_state_with_guard, so the artifact asserts the opposite of the truth.

**Evidence.**

```
Executed:
` ` `
python3 -c "from audit_core.phases.p1_fingerprinting.fingerprinting_questions import LOGIC_STATE_ASSIGNMENT, LOGIC_STATE_TRANSITION_GUARD
s='''enum State { Open, Closed } State public state;
function close() external { if (state != State.Open) revert NotOpen(); state = State.Closed; }'''
print('assign', bool(LOGIC_STATE_ASSIGNMENT.search(s)), 'guard', bool(LOGIC_STATE_TRANSITION_GUARD.search(s)))"
-> assign True guard False
` ` `
```

**Suggested fix.** Extend the guard regex to cover the revert form, e.g. `(?:require\s*\([^)]*|if\s*\([^)]*)(?:state|status)\s*(?:==|!=)` and, together with the fix below, key it off the actual enum type name rather than the literals `state`/`status`.


## 86. [P1 fingerprinting-questions] 14.3 state-assignment/guard regexes still hardcode `state`/`status`, so the #947 enum widening cannot reach the 14.3 check it claims to fix

**File:** `src/audit_core/phases/p1_fingerprinting/fingerprinting_questions.py:199`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** LIFECYCLE_STATE_VAR was widened (line 343, comment #947) to capture *any* enum explicitly so "the 14.3 state-guard check" would see Phase/Round/Epoch/Mode lifecycles, but LOGIC_STATE_ASSIGNMENT still requires the variable to be literally `state`/`status` and the enum to be literally `State.`/`Status.` — so 14.3 remains blind to exactly the enums the widening was for.

**Failure scenario.** ```solidity
contract Auction {
    enum Phase { Open, Bidding, Settled }
    Phase public phase;
    function settle() external { phase = Phase.Settled; }   // no guard at all
}
```
logic_has_state_enum=True but logic_has_state_assign=False, so the file appears in neither files_state_no_guard nor files_state_with_guard: a genuinely unguarded epoch/auction state machine is silently skipped by 14.3. The in-code comment at lines 338-342 documents behaviour the code does not implement.

**Evidence.**

```
Executed on the snippet above:
` ` `
enum found: True assign: False guard: False
` ` `
(both 14.3 output lists are therefore empty for this file)
```

**Suggested fix.** Derive the enum type names from LIFECYCLE_STATE_VAR's match (`enum\s+(\w+)`) and build the assignment/guard patterns from those names, e.g. `\b\w+\s*=\s*(?:Phase|State|Status|Round|Epoch|Mode)\.` — or match `\b\w+\s*=\s*<CapturedEnumName>\.` per file.


## 87. [P1 fingerprinting-questions] ERROR_EMPTY_CATCH requires `catch ()`, which is not valid Solidity — the empty-catch detector can never fire

**File:** `src/audit_core/phases/p1_fingerprinting/fingerprinting_questions.py:433`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The regex `catch\s*\(\s*\)\s*\{` demands a literal empty parameter list, but Solidity's only forms are `catch { }`, `catch Error(string memory reason) { }`, `catch Panic(uint) { }` and `catch (bytes memory d) { }` — `catch ()` is a syntax error, so `empty_catches` is always 0.

**Failure scenario.** Source `try oracle.getPrice() returns (uint256 p) { price = p; } catch {}` — the textbook silent-failure pattern the detector claims to find — yields empty_catches == 0. Consequently build_error_handling never emits the "empty catch blocks (silent failures)" ErrorHandlingIssue (line 1656), and the `s.empty_catches > 0` branch in build_attack_surface_summary (line 1804) is dead code. Q17 loses its highest-signal check on every real target.

**Evidence.**

```
Executed:
` ` `
python3 -c "from audit_core.phases.p1_fingerprinting.fingerprinting_questions import ERROR_EMPTY_CATCH
print(ERROR_EMPTY_CATCH.findall('''
    try oracle.getPrice() returns (uint256 p) { price = p; } catch {}
    try t.f() {} catch Error(string memory) {}
    try t.g() {} catch (bytes memory) {}
'''))"
-> []
` ` `
The existing test pins the bug rather than catching it: tests/test_fingerprinting_questions.py:1008-1013 feeds the invalid source `try target.foo() {} catch () {}`, and tests/test_fingerprinting_questions.py:1049 does the same, so the suite passes while the detector is inert on real code.
```

**Suggested fix.** Use `re.compile(r"catch\s*(?:\w+\s*\([^)]*\)|\([^)]*\))?\s*\{\s*\}", re.MULTILINE)` (empty *body*, optional catch parameter), and fix both tests to use real Solidity (`catch {}` / `catch (bytes memory d) {}`).


## 88. [P1 fingerprinting-questions] GOV_EXECUTE_FUNCTION is not gated on any governance signal — any `execute*` function yields "Governance execute without timelock"

**File:** `src/audit_core/phases/p1_fingerprinting/fingerprinting_questions.py:539`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** build_governance_risks (line 1110) flags `gov_has_execute and not gov_has_timelock` with no requirement that the file contain any proposal/vote/governor construct, so non-governance contracts with an `execute`-prefixed function are reported as governance timelock bypasses.

**Failure scenario.** An ERC-4337 smart account with `function execute(address t, uint256 v, bytes calldata d) external onlyOwner {}` (or a DEX router with `executeSwap(...)`) and no timelock produces EncodingRisk("Governance execute without timelock (delay bypass risk)"). Combined with finding #2 this becomes a Phase-2 risk cluster labelled as a calldata-decoding risk, on a contract with no governance at all.

**Evidence.**

```
Executed:
` ` `
python3 -c "from audit_core.phases.p1_fingerprinting.fingerprinting_questions import GOV_EXECUTE_FUNCTION
print(bool(GOV_EXECUTE_FUNCTION.search('function execute(address t, uint256 v, bytes calldata d) external onlyOwner {}')))"
-> True
` ` `
```

**Suggested fix.** Require a governance context in the same file before emitting 10.4: `s.gov_has_execute and (s.gov_has_vote or s.gov_has_delegate or s.gov_snapshot_at_creation or s.gov_quorum_totalsupply) and not s.gov_has_timelock`.


## 89. [P1 fingerprinting-questions] Enum body is split on naive commas, so comment text becomes lifecycle state names and real enum members are lost

**File:** `src/audit_core/phases/p1_fingerprinting/fingerprinting_questions.py:706`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `[s.strip() for s in m.group(1).split(",")]` splits the raw enum body including `//` comments; a comma inside a trailing comment produces bogus state names and swallows the following member. LIFECYCLE_STATE_VAR also matches every enum, so non-lifecycle enums become lifecycle states.

**Failure scenario.** ```solidity
enum OrderType { Buy, Sell }
enum Status {
    Open,     // accepting bids, no fills yet
    Settled
}
```
build_lifecycle emits LifecycleState entries state="Buy", state="Sell", state="Open", state="// accepting bids", state="no fills yet\n        Settled" — the real member `Settled` never appears as its own state, two comment fragments do, and two order-type enum members are presented as protocol lifecycle states. Phase 2 review_planning.py:252 turns each into a review-queue entry `lifecycle:<state>`, so the reviewer gets queue items named `lifecycle:// accepting bids`.

**Evidence.**

```
Executed:
` ` `
state_enums: ['Buy', 'Sell', 'Open', '// accepting bids', 'no fills yet\n        Settled']
 state='Buy' ['src/A.sol']
 state='Sell' ['src/A.sol']
 state='Open' ['src/A.sol']
 state='// accepting bids' ['src/A.sol']
 state='no fills yet\n        Settled' ['src/A.sol']
` ` `
```

**Suggested fix.** Strip `//...` and `/*...*/` from the enum body before splitting, and keep only members matching `^[A-Za-z_]\w*$`. Optionally restrict lifecycle enums to those whose *type* name or member set looks lifecycle-ish, and record the enum type name alongside the member.


## 90. [P1 fingerprinting-questions] 11.5 sequential-nonce bridge risk is not gated on a bridge receiver — every ERC-2612 permit token is flagged with cross-chain "message drop risk"

**File:** `src/audit_core/phases/p1_fingerprinting/fingerprinting_questions.py:1165`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** Unlike the 11.3 check directly above it, `files_nonce_no_retry` only tests `bridge_has_nonce_seq and not bridge_has_nonblocking`; BRIDGE_NONCE_SEQ (line 138) matches `_nonces`, `messageNonce`, `nonce++`, so any contract with replay-protection nonces and no bridge at all is reported as a bridge with dropped messages.

**Failure scenario.** A plain ERC-20 with EIP-2612 permit — `mapping(address => uint256) private _nonces; ... uint256 nonce = _nonces[o]++;` — and no cross-chain code whatsoever produces EncodingRisk(pattern="Sequential nonce without retry/non-blocking (message drop risk)", files=["src/T.sol"]). Because of finding #2 this then becomes a Phase-2 risk cluster and a review-queue DoS entry. Identical for Soroban: `_SOL_FP_NONCE_SEQ` (line 954) is an unanchored `(nonce|sequence_number|...)` and `bridge_has_nonblocking` is never set by `_scan_rs_file` at all, so *every* Rust file containing the substring "nonce" — including in a comment — fires.

**Evidence.**

```
Executed on a Solidity permit token:
` ` `
receiver False nonce True nonblocking False
 -> Sequential nonce without retry/non-blocking (message drop risk) ['src/T.sol']
` ` `
and on Rust source `pub fn permit(env: Env, nonce: u64) { /* replay protection */ }`:
` ` `
nonce_seq True nonblocking False receiver False
Sequential nonce without retry/non-blocking (message drop risk) ['src/a.rs']
` ` `
```

**Suggested fix.** Gate 11.5 on the bridge context the check is about: `if s.bridge_has_receiver and s.bridge_has_nonce_seq and not s.bridge_has_nonblocking`. For the Rust path also anchor `_SOL_FP_NONCE_SEQ` with `\b...\b` and add a non-blocking pattern (or skip 11.5 entirely for Soroban, as is already done for `receive()` in build_error_handling).


## 91. [P1 fingerprinting-questions] Soroban Q16: EVM-only invariants fabricated for Rust targets while the scanned solvency variables are never used

**File:** `src/audit_core/phases/p1_fingerprinting/fingerprinting_questions.py:1590`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** derive_invariants keys off the camelCase names `totalAssets`/`totalDebt`/`totalBorrowed`/`totalSupply`, which `_scan_rs_file` never produces (it captures `total_supply`/`reserve`/`balance` via _SOL_FP_SOLVENCY, line 936); meanwhile `_SOL_FP_SHARE_ROUNDTRIP` (line 939) is a DOTALL `(deposit.*withdraw|...)` that fires on any Rust file mentioning both words, emitting ERC-4626 `convertToShares`/`convertToAssets` invariants for a contract that has no such functions.

**Failure scenario.** A minimal Soroban token (`pub fn deposit(...)`, `pub fn withdraw(...)`, `pub fn total_supply(...)`) with scope.target.framework="soroban" produces invariants = ["convertToShares(convertToAssets(shares)) <= shares", "convertToAssets(convertToShares(assets)) <= assets"] — two EVM-vault invariants that cannot be checked on Soroban — and *no* `totalSupply == sum(balanceOf[i])` invariant even though total_supply was scanned. These invariants flow into Phase 2 invariant derivation and Phase 5 harness generation.

**Evidence.**

```
Executed run_fingerprinting_questions on a tmp Soroban crate (src/lib.rs with deposit/withdraw/total_supply, scope={'target':{'framework':'soroban'}}):
` ` `
INVARIANTS:
   convertToShares(convertToAssets(shares)) <= shares (round-trip does not create value)
   convertToAssets(convertToShares(assets)) <= assets (round-trip does not create value)
` ` `
```

**Suggested fix.** Pass `is_soroban` into derive_invariants; match the snake_case names for the Rust path and emit Soroban-worded invariants (`total_supply == sum(balances)`), and replace the DOTALL deposit/withdraw heuristic with a check for an actual share-conversion function.


## 92. [P1 fingerprinting-questions] build_attack_surface_summary slices to [:3] before de-duplicating, so real error-handling/encoding targets are silently dropped

**File:** `src/audit_core/phases/p1_fingerprinting/fingerprinting_questions.py:1806`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `for s in error_files[:3]` (and `encoding_files[:3]`, line 1820) takes the first three candidates in scan order and only *then* checks `if entry.target not in {e.target for e in entries}` — when those first three are already present from the complexity pass, all three slots are consumed by no-ops and the files that actually motivated the check never appear.

**Failure scenario.** A repo with five 200-line contracts that each make 3 low-level calls plus three separate files that make 4 low-level calls each. The five big files fill `entries` from the complexity pass; `error_files` is [Big0..Big4, Err0, Err1, Err2]; `error_files[:3]` == [Big0, Big1, Big2], all already in `entries`, so all three are skipped and Err0/Err1/Err2 — the actual error-handling hot spots — are absent from Q20 output.

**Evidence.**

```
Executed (scratchpad t_as.py): built 5 Big*.sol (202 lines, 3 `.call(` each) + 3 Err*.sol (4 `.call(` each) + 3 Enc*.sol; build_attack_surface_summary returned 14 entries containing Big0-4, Enc0-2, the custody files and trust-boundaries — and **no Err*.sol entry at all**, despite low_level_calls==4 > 2 for each.
```

**Suggested fix.** Filter out already-present targets first, then slice: `for s in [x for x in error_files if x.path not in seen][:3]` (keeping a running `seen` set instead of rebuilding the set each iteration).


## 93. [P1 fingerprinting-questions] entries[:15] cap drops the last-appended Q10 unusual-patterns and zero-test-coverage attack-surface entries

**File:** `src/audit_core/phases/p1_fingerprinting/fingerprinting_questions.py:1873`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** The function appends up to 5 complexity + 3 error + 3 encoding + 3 custody + 1 trust-boundary entries = 15 before it ever reaches the `unusualPatterns` and `testScan.untestedPaths` entries, then truncates with `return entries[:15]`, so on any mid-size target those two signal sources are always cut.

**Failure scenario.** A repo with 5 long contracts, 3 low-level-call-heavy contracts, 3 encodePacked contracts, valueCustody.direct of 3 files, 1 trust boundary, fingerprint.unusualPatterns=["assembly rebase math"] and testScan.untestedPaths=["src/UntestedCritical.sol"]: the returned list is exactly 15 entries ending at "trust-boundaries"; the unusual-patterns entry and the zero-test-coverage entry for src/UntestedCritical.sol are discarded even though they are the highest-value pointers the phase has.

**Evidence.**

```
Executed (scratchpad t_as2.py) with exactly that shape:
` ` `
15
 ... medium src/Enc2.sol / high src/Vault.sol / high src/Pool.sol / high src/Treasury.sol / high trust-boundaries
unusual-patterns present: False
untested present: False
` ` `
```

**Suggested fix.** Collect all candidate entries first, then rank by priority (high before medium) and dedupe before applying the 15-entry cap — or reserve slots for the aggregate signals (trust-boundaries, unusual-patterns, untested paths) before filling with per-file entries.


## 94. [P1 fingerprinting-questions] Every non-encoding risk family (and every "mitigation present" positive) is dumped into encodingRisks, and Phase 2 re-labels them as calldata/type-confusion risks

**File:** `src/audit_core/phases/p1_fingerprinting/fingerprinting_questions.py:2121`

**Severity:** medium · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** build_governance_risks / build_bridge_risks / build_flash_loan_risks / build_evm_risks / build_logic_risks / build_info_disclosure_risks / build_upgrade_proxy_risks all return `EncodingRisk` and are `extend`ed into the Q18 `encodingRisks` list — including entries that state a mitigation is *present* — and the Phase-2 consumers interpret every `encodingRisks` element as an ABI/calldata decoding risk.

**Failure scenario.** A bridge contract that correctly verifies the source chain, has a slash function and charges a non-zero flash fee produces encodingRisks = ["Bridge receiver with source chain verification", "Flash loan fee function present (non-zero)", "Staking/validator with slash mechanism present"]. Phase 2 `boundary_analysis._clusters_from_attack_surface` then emits RiskCluster(name="Encoding risk: Staking/validator with slash mechanism present", risks=["calldata decoding mismatch", "type confusion"]) and `review_planning` emits a priority-2 review-queue entry `encoding-risk:<that text>` with accessControl="dos-vector". Three correct mitigations become three fabricated calldata-decoding risk clusters. Additionally `count_answered` (line 2028) counts Q18 as answered off those mitigation strings, so questionsAnswered is inflated on a target with zero real encoding risk.

**Evidence.**

```
Executed run_fingerprinting_questions on a tmp repo containing a Bridge.sol with `_lzReceive` + `trustedRemoteLookup` + `stake`/`slash` + `flashFee(...) { return 1; }`; output:
` ` `
encodingRisk: Bridge receiver with source chain verification
encodingRisk: Flash loan fee function present (non-zero)
encodingRisk: Staking/validator with slash mechanism present
questionsAnswered: 1     # the sole "answer" is Q18, made entirely of mitigations
` ` `
Then executed:
` ` `
python3 -c "from audit_core.phases.p2_threat_modeling.boundary_analysis import _clusters_from_attack_surface
a={'encodingRisks':[{'pattern':'Staking/validator with slash mechanism present'}]}
for c in _clusters_from_attack_surface(a): print(c.name,'|',c.risks)"
-> Encoding risk: Staking/validator with slash mechanism present | ['calldata decoding mismatch', 'type confusion']
` ` `
Consumers: review_planning.py:258, boundary_analysis.py:407, environment_audit.py:616.
```

**Suggested fix.** Give the non-encoding families their own AttackSurface fields (e.g. governanceRisks, bridgeRisks, logicRisks, upgradeRisks) or a `category` field on EncodingRisk, and drop the "mitigation present" entries from the risk list entirely (or move them to a separate `mitigations` list) so Phase 2 does not turn good news into risk clusters.


## 95. [P1 forge-coverage] p1 zero-coverage/low-branch classification lacks the test/script/mock filter that the identical p3 function has (#1852)

**File:** `src/audit_core/phases/p1_fingerprinting/forge_coverage.py:247`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `classify_zero_coverage` / `classify_low_branch` include every path the coverage tool reports; forge coverage reports `test/` and `script/` files and solidity-coverage reports mocks, so deploy scripts and mock tokens are emitted as zero-coverage "untested critical paths".

**Failure scenario.** `forge coverage --report lcov` on a normal Foundry repo emits records for `script/Deploy.s.sol` (LF:20 LH:0 FNF:3 FNH:0) and `test/mocks/MockERC20.sol` (LF:15 LH:0 FNF:5 FNH:0). p1 puts both into `attack-surface.json.testCoverage.zeroCoverage`; p2 `review_planning._extract_untested_paths` (review_planning.py:153) then pushes both into the manual-review queue, and the report's "Zero Coverage" section lists a deploy script and a mock as audit blind spots. The identical p3 function was fixed for exactly this (`_is_production_path`, coverage_analysis.py:44, #1852) but the p1 copy was not.

**Evidence.**

```
Executed (scratchpad/t1.py, section 3) on the same records:
` ` `
p1 zeroCoverage: ['script/Deploy.s.sol', 'test/mocks/MockERC20.sol']
p3 zeroCoverage: []
` ` `
```

**Suggested fix.** Import/lift `_is_production_path` (p3_automated_triage/coverage_analysis.py) into a shared helper and apply it in p1's `classify_zero_coverage` and `classify_low_branch`.


## 96. [P1 forge-coverage] forge coverage's non-zero exit (any failing test) discards a valid lcov.info → coverage silently empty

**File:** `src/audit_core/phases/p1_fingerprinting/forge_coverage.py:402`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** The LCOV branch is gated on `lcov_result.returncode == 0`, but `forge coverage` exits non-zero whenever any test in the suite fails while still writing a complete `lcov.info`, so the whole coverage analysis silently degrades to "nothing untested".

**Failure scenario.** Target repo whose suite has one failing test (extremely common on an audit snapshot). `forge coverage --report lcov` writes a complete `lcov.info` (e.g. `SF:src/Strategy.sol / LF:12 / LH:0 / FNF:4 / FNH:0`) and exits 1. Because `returncode == 0` is false, the file is never read; the summary fallback then re-runs the whole suite, also exits 1, and `records` stays empty. `attack-surface.json.testCoverage` is written as `{zeroCoverage: [], lowBranchCoverage: [], untestedCriticalPaths: [], ...}` — i.e. a completely untested contract is reported as having no coverage gaps, and p2 `review_planning._extract_untested_paths` sees an empty list. The hardhat sibling explicitly handles this case (`hardhat_coverage.py:313` "Try JSON fallback even on non-zero exit"); forge does not.

**Evidence.**

```
Executed (scratchpad/t2.py, forge_coverage.run monkeypatched to return returncode=1 with a real lcov.info present):
` ` `
[1.5.1] running forge coverage --report lcov
[1.5.1] running forge coverage --report summary (fallback)
[1.5.1] forge coverage failed (exit 1)
forge invocations: [['forge','coverage','--report','lcov'], ['forge','coverage','--report','summary']]
zeroCoverage: [] critical: []
` ` `
Parsing the same lcov.info directly yields `[{'file':'src/Strategy.sol','line':0.0,'function':0.0,...}]` → `zeroCoverage == ['src/Strategy.sol']`.
```

**Suggested fix.** Read `lcov.info` whenever it exists and is newer than the run start, regardless of exit code (mirroring the hardhat non-zero-exit fallback), and only fall through to the summary re-run when the LCOV file is genuinely absent/unparseable.


## 97. [P1 fork-delta] `_MIN_MATCHED = 3` equals the size of the `Ownable` base, making the coverage floor inert for small bases

**File:** `src/audit_core/phases/p1_fingerprinting/fork_delta.py:143`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The shipped `openzeppelin-contracts@4.9` `Ownable` base has exactly 3 selectors, so `_MIN_COVERAGE=0.6`/`_MIN_MATCHED=3` degenerate to "declare these 3 names and you are a fork", producing confidence-1.0 fork attributions for any bespoke ownership contract.

**Failure scenario.** A hand-written 2-step governor that declares `address public owner;`, `transferOwnership(address)`, `renounceOwnership()` and `acceptOwnership()` (plus protocol-specific functions) is reported as `{'forkBase': 'openzeppelin-contracts', 'baseContract': 'Ownable', 'confidence': 1.0, 'matchedSelectors': 3, 'baseSelectors': 3}`. The comment at lines 138-141 claims the thresholds are tuned so an incidental contract does not latch onto a base, but the guard only covers the *large*-base direction; the small-base direction is unguarded and a 3-selector base makes the coverage ratio meaningless.

**Evidence.**

```
Registry inspection: `openzeppelin-contracts@4.9 / Ownable` has exactly 3 signatures `['owner()', 'renounceOwnership()', 'transferOwnership(address)']`. Executed on the bespoke `ProtocolGovernor` above:
` ` `
[{'contract': 'ProtocolGovernor', 'forkBase': 'openzeppelin-contracts', 'version': '4.9',
  'baseContract': 'Ownable', 'confidence': 1.0, 'matchedSelectors': 3, 'baseSelectors': 3, ...}]
` ` `
No test covers a base with fewer than 11 selectors.
```

**Suggested fix.** Raise `_MIN_MATCHED` (e.g. 6) or make it relative — `max(_MIN_MATCHED, ceil(0.8 * len(base_sels)))` — and additionally require a minimum base size (skip bases with < ~5 selectors from coverage matching, or gate them behind an exact source-hash match).


## 98. [P1 fork-delta] `_mapping_getter_params` does not strip named mapping key parameters (Solidity >= 0.8.18), yielding wrong getter selectors

**File:** `src/audit_core/phases/p1_fingerprinting/fork_delta.py:281`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The key captured by the mapping regex is passed straight to `_canonical_type`, which only handles a bare type token; a named key (`mapping(address owner => uint256 balance)`) leaves the parameter name in the signature so the derived selector is wrong and the real getter selector is missing from the coverage computation.

**Failure scenario.** A `^0.8.18` ERC20 fork written as `mapping(address owner => uint256 balance) public balanceOf;` and `mapping(address owner => mapping(address spender => uint256 amount)) public allowance;` derives the signatures `balanceOf(address owner)` and `allowance(address owner,address spender)`, so `balanceOf(address)` and `allowance(address,address)` — two of the 11-13 selectors of every ERC20 base — are absent from the target set. Coverage against `openzeppelin-contracts/ERC20` drops from 11/11 to 9/11 (0.818); for a fork that has additionally dropped `increaseAllowance`/`decreaseAllowance` it drops to 7/11 = 0.636, and a further single removal puts it under the 0.6 floor so the fork is not identified at all.

**Evidence.**

```
Executed:
` ` `
_public_var_signatures('mapping(address owner => uint256 balance) public balanceOf; mapping(address owner => mapping(address spender => uint256 amount)) public allowance;')
  -> ['balanceOf(address owner)', 'allowance(address owner,address spender)']
function_selector('balanceOf(address)') in extract_selectors(src)   -> False
function_selector('allowance(address,address)') in extract_selectors(src) -> False
` ` `
`_canonical_params` (line 253) does `p.split()[0]` to drop the name, but `_mapping_getter_params` never does. No test uses named mapping parameters.
```

**Suggested fix.** In `_mapping_getter_params`, take the first whitespace-separated token of the key (`m.group('k').split()[0]`) before calling `_canonical_type`, mirroring `_canonical_params`.


## 99. [P1 fork-delta] `extract_selectors` counts function signatures that appear inside comments, producing false-positive fork identifications

**File:** `src/audit_core/phases/p1_fingerprinting/fork_delta.py:323`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `_FUNC_RE.finditer(source_text)` scans raw text, so signatures written in a `/** ... */` block or a `//`-commented-out line are added to the target's selector set and can push an unrelated contract over `_MIN_COVERAGE`/`_MIN_MATCHED`.

**Failure scenario.** A `Counter` contract whose header comment says "This contract intentionally does NOT implement Ownable. We removed: function owner() external view returns (address); function renounceOwnership() external; function transferOwnership(address newOwner) external;" is reported as a **confidence-1.0 fork of openzeppelin-contracts `Ownable`** — the exact opposite of what the source says. Symmetrically, a real fork that comments out a base function keeps the selector and stays matched, hiding a removed-surface delta.

**Evidence.**

```
Executed:
` ` `
run_fork_delta([('src/Counter.sol', src)])
-> {'forks': [{'contract': 'intentionally', 'forkBase': 'openzeppelin-contracts', 'version': '4.9',
               'baseContract': 'Ownable', 'confidence': 1.0, 'matchedSelectors': 3, 'baseSelectors': 3, ...}], ...}
` ` `
Also confirmed at the primitive level: for a contract whose only ERC20 signatures live in a `/** ... */` block plus one `// function backdoor(address to) external {}` line, `extract_selectors` returns 4 selectors including `transfer(address,uint256)`, `approve(address,uint256)` and `backdoor(address)`.
```

**Suggested fix.** Strip comments (`_blank_block_comments` + `_LINE_COMMENT_RE` per line) before running `_FUNC_RE`, `_MAPPING_VAR_RE`, `_PUBLIC_VAR_RE` and the `_UDT_*` regexes in `extract_selectors` / `_user_defined_types`.


## 100. [P1 fork-delta] `_contract_name` matches the word "contract" inside NatSpec prose, so the artefact's `contract` field is a random English word

**File:** `src/audit_core/phases/p1_fingerprinting/fork_delta.py:334`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_DECL_RE.search` runs over the raw source text (comments included), so `/// @notice This contract implements a rebasing ERC20.` matches before the real `contract MyToken` declaration and the fork entry is named `implements`.

**Failure scenario.** A completely ordinary OZ-ERC20 fork whose NatSpec header reads `/// @notice This contract implements a rebasing ERC20.` produces `ForkMatch(contract='implements', ...)`. That value is written to `fork-delta.json` as `forks[].contract`, rendered as the first column of the "Identified Forks" table in `render._render_fork_delta`, and is what the auditor / downstream agent sees as the identified contract. Any NatSpec containing "contract that", "contract implements", "contract library", etc. — extremely common phrasing — corrupts the field.

**Evidence.**

```
Executed on a realistic OZ ERC20 fork with the NatSpec line above:
` ` `
_contract_name(src, 'fallback')  -> 'implements'
identify_forks([('src/MyToken.sol', src)])
  -> [ForkMatch(contract='implements', fork_base='openzeppelin-contracts', base_contract='ERC20', confidence=1.0, ...)]
` ` `
The module already ships `_blank_block_comments` (line 444) but uses it only in `_prep` for diffing; `_contract_name`, `extract_selectors` and `_user_defined_types` all read raw text. No test pins `_contract_name`.
```

**Suggested fix.** Strip comments before name extraction — run `_blank_block_comments` + `_LINE_COMMENT_RE` (or a shared `_strip_comments(text)` helper) at the top of `_contract_name`, `extract_selectors` and `_user_defined_types`.


## 101. [P1 fork-delta] OZ and solmate ERC4626 have identical selector sets, so every ERC4626 fork is attributed to OpenZeppelin and the solmate entry is unreachable

**File:** `src/audit_core/phases/p1_fingerprinting/fork_delta.py:373`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** The tie-break `(confidence, matched_selectors) > (best.confidence, best.matched_selectors)` is strict, so on an exact tie the first base in `load_fork_bases()`'s alphabetical order wins; `openzeppelin-contracts@4.9/ERC4626` and `solmate@6/ERC4626` carry the same 16 selectors, so solmate can never win.

**Failure scenario.** A vault forked from solmate's `ERC4626` (16 selectors, all present) gets `coverage = 1.0, matched = 16` against both bases. `openzeppelin-contracts@4.9` sorts before `solmate@6`, becomes `best`, and the strict `>` never replaces it. The artefact reports `forkBase: 'openzeppelin-contracts'` and points the auditor at the wrong upstream (`sourceUrl` github.com/OpenZeppelin/openzeppelin-contracts) — OZ and solmate ERC4626 differ materially in rounding and in whether `totalAssets` is virtual, which is exactly the kind of delta this phase exists to surface. The `solmate@6/ERC4626` registry entry is dead data.

**Evidence.**

```
Executed:
` ` `
set(oz_erc4626.selectors) == set(sm_erc4626.selectors)  -> True
match_contract('MyVault', tuple(sm_erc4626.selectors))
  -> ForkMatch(fork_base='openzeppelin-contracts', base_contract='ERC4626', confidence=1.0, matched_selectors=16, base_selectors=16)
` ` `
`test_solmate_erc20_prefers_solmate_over_oz` only pins ERC20 (solmate 12 sigs vs OZ 11), so nothing catches the ERC4626 tie.
```

**Suggested fix.** Break exact ties with a stronger signal (normalised source-hash / string-literal or error-name fingerprint), or return all tied candidates as `alternativeBases` in the artefact so the auditor knows the attribution is ambiguous.


## 102. [P1 fork-delta] Interface and abstract declarations are reported as forks with confidence 1.0

**File:** `src/audit_core/phases/p1_fingerprinting/fork_delta.py:629`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** Nothing distinguishes an `interface`/abstract declaration from an implementation, so a plain interface file that declares a base's full external surface matches that base at coverage 1.0 and is emitted as a fork.

**Failure scenario.** A repo with `src/interfaces/IERC4626.sol` (a bare 16-function `interface IERC4626 { ... }`, no bodies) — a file `gather_sources` collects because it lives under `src/` and `interfaces` is not in `_SKIP_DIRS` — is emitted as `{'contract': 'IERC4626', 'forkBase': 'openzeppelin-contracts', 'baseContract': 'ERC4626', 'confidence': 1.0, 'matchedSelectors': 16, 'baseSelectors': 16}`. Every interface file in the target's `src/interfaces/` becomes a bogus 'fork' row in the artefact and in the rendered "Identified Forks" table, diluting the real fork identification. Once a base snapshot is vendored it would also diff an interface against an implementation, generating an enormous bogus hunk list.

**Evidence.**

```
Executed `run_fork_delta([('src/interfaces/IERC4626.sol', iface)])` on a 16-function `interface IERC4626` and got exactly the entry above (`snapshotAvailable: False`, `changedHunks: []`). `_DECL_RE` (line 148) deliberately includes `interface`, and neither `identify_forks` nor `run_fork_delta` filters on whether the declaration has function bodies.
```

**Suggested fix.** Skip files whose only top-level declaration is an `interface` (or whose matched functions all have no body — `_FUNC_RE` already captures whether the declaration ends in `;` vs `{`), or record `declKind` on the match and let consumers filter.


## 103. [P1 graph-analysis] Duplicate call-graph edges from multiple tools duplicate every GraphExternalCall and inflate unknownExternals

**File:** `src/audit_core/phases/p1_fingerprinting/graph_analysis.py:685`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `extract_call_graph_facts` iterates the raw `norm_edges` (not the de-duplicated adjacency) when building `externalCalls`, so an edge reported by both surya and slither is emitted twice — the same duplication class that #938 fixed for fan-in/fan-out but missed here.

**Failure scenario.** surya and slither both report `Vault.deposit -> IERC20.transferFrom`; `all_call_edges` concatenates them, `externalCalls` gets two identical entries, `externalCallTrust` gets two, and `summary.unknownExternals` (→ `mediumCount`) is doubled while `fanMetrics` correctly shows fanIn=1.

**Evidence.**

```
Executed `extract_call_graph_facts([("Vault.deposit","IERC20.transferFrom")]*2, {"Vault"})` → two identical `GraphExternalCall` entries, but `fanMetrics` shows `fanIn=1, fanOut=1`, proving the dedup exists in `build_adjacency` and not on this path.
```

**Suggested fix.** Build `externalCalls` by iterating `adj.items()` (already de-duplicated) or keep a `seen: set[tuple[str,str]]` in the loop.


## 104. [P1 graph-analysis] overrideDepth and callbackPatterns emit key names render.py does not read — blank rows in the client report

**File:** `src/audit_core/phases/p1_fingerprinting/graph_analysis.py:855`

**Severity:** medium · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** `OverrideDepthEntry` emits `{function, contracts, depth}` while render.py:879-880 reads `o.get("contract")` and `o.get("chain")`; `CallbackPattern` emits `{source, reEntrantParticipant, callChain}` while render.py:888-890 reads `cb.get("caller")`, `cb.get("callee")`, `cb.get("depth")`.

**Failure scenario.** A diamond hierarchy with depth 3 renders as a "Deep Override Chains" table row `| | 3 | |` (empty Contract, empty Chain); a detected sequence-diagram callback renders as `- **** → → callback (depth: 0)` — every reentrancy callback in the rendered markdown is anonymous.

**Evidence.**

```
Field names read directly: models.py:1503-1506 (`function`, `contracts`, `depth`) and models.py:1542-1545 (`source`, `reEntrantParticipant`, `callChain`) vs render.py:873-882 and 885-892 which read `contract`/`chain` and `caller`/`callee`/`depth`.
```

**Suggested fix.** Align the renderer to the emitted keys (`function`/`contracts`, `reEntrantParticipant`/`callChain`), or rename the model fields and update every consumer at once.


## 105. [P1 graph-analysis] Any `_`-prefixed dependency is treated as a user-controllable taint source, flagging OpenZeppelin private state

**File:** `src/audit_core/phases/p1_fingerprinting/graph_analysis.py:1180`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `if dep in _TAINT_SOURCES or dep.startswith("_")` classifies every underscore-prefixed variable as user-controllable, but `_`-prefixing is the dominant convention for *private state* in OZ-derived code (`_balances`, `_totalSupply`, `_owner`), so ordinary internal accounting reads are emitted as tainted value flows.

**Failure scenario.** slither data-dependency output `amount -> [ _totalSupply ]` in `ERC20.totalSupply` produces `TaintedValueFlow(taintSource='_totalSupply', sinkVariable='amount', valueFlowType='transfer', note='_totalSupply flows into amount in ERC20.totalSupply')`. These entries have risk 'low', which still passes the `_GRAPH_SEV_ORDER >= 1` filters in `find_tainted_flows_to_custody` and `correlate_taint_flows_with_triage`, so they flood phase3-synthesis.

**Evidence.**

```
Executed `_xref_dfg_value_flow` with `DfgFact(contract='ERC20', function='totalSupply', variable='amount', dependsOn=['_totalSupply'])` and `dependsOn=['_balances']` → two `TaintedValueFlow` results with taintSource `_totalSupply` / `_balances`.
```

**Suggested fix.** Restrict the underscore heuristic to variables that are known function parameters of the enclosing function (slither prints the signature on the `Function` header line), or drop it entirely and rely on the explicit `_TAINT_SOURCES` set plus parameter names parsed from `_DEP_FUNCTION_RE`.


## 106. [P1 graph-analysis] Diamond-inheritance upgrade risk fires on non-upgradeable targets because upgradeModel defaults to "" not "none"

**File:** `src/audit_core/phases/p1_fingerprinting/graph_analysis.py:1482`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `Fingerprint.upgradeModel` is `""` whenever `surface_scan` finds no upgrade pattern; `_xref_diamond_upgrade` only early-returns on the exact string `"none"`, and with an empty `upgrade_contracts` set treats *all* contracts as upgradeable, so every diamond in a plain non-upgradeable codebase becomes a `riskLevel='high'` storage-collision risk.

**Failure scenario.** A non-upgradeable protocol using OpenZeppelin (`ERC20` and `Ownable` both deriving from `Context`) with `fingerprint.upgradeModel == ""` emits `DiamondUpgradeRisk(contract='Child', upgradeType='', riskLevel='high', note='diamond inheritance + upgradeable — storage collision risk')` for every diamond, inflating `summary.highCount`.

**Evidence.**

```
Executed `cross_reference` with `fingerprint={'upgradeModel':''}` and the Base→Left/Right→Child diamond: output `diamondUpgradeRisks: [('Child', '', 'high')]`. `upgradeModel` is only assigned when `upgrades` is truthy (surface_scan.py:665,684), so the empty string is the normal non-upgradeable value.
```

**Suggested fix.** Treat empty/absent `upgradeModel` as non-upgradeable here (`if not upgrade_type or upgrade_type == "none": return []`), matching the way this artifact is read elsewhere, or at minimum degrade the emitted `riskLevel` when the upgrade model is unknown.


## 107. [P1 graph-analysis] State-variable declaration regex misses nested mappings, dynamic arrays and user-defined types

**File:** `src/audit_core/phases/p1_fingerprinting/graph_analysis.py:1586`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_RE_STATE_VAR_DECL` only accepts a scalar built-in type followed by whitespace, so `mapping(address => mapping(address => uint256)) public allowance;` (inner `[^)]*` stops at the first `)`), `uint256[] public queue;` (the `[]` breaks the required `\s+`), and `IERC20 public token;` are all skipped — those slots never enter `state_vars` and can never be reported as dirty or as read-only-reentrancy slots.

**Failure scenario.** An ERC-20-style contract whose only mutable accounting lives in `mapping(address => mapping(address => uint256)) public allowance;` and `uint256[] public queue;` yields `state_vars` without them, so `_parse_contract_functions` returns no mutating functions and `_scan_read_only_reentrancy` emits nothing for that contract.

**Evidence.**

```
Executed `_RE_STATE_VAR_DECL.match` per line: `'    mapping(address => uint256) public balances;'` → `balances`; `'    mapping(address => mapping(address => uint256)) public allowance;'` → `None`; `'    uint256[] public queue;'` → `None`; `'    IERC20 public token;'` → `None`; `'    address public owner;'` → `owner`.
```

**Suggested fix.** Use a balanced-paren mapping sub-pattern (`mapping\s*\((?:[^()]|\([^()]*\))*\)`), allow an optional `\[\s*\w*\s*\]` array suffix, and accept a capitalised user-defined type identifier as the type token.


## 108. [P1 graph-analysis] Nested `node_modules` / `lib` are not excluded — the source scans read third-party dependency contracts

**File:** `src/audit_core/phases/p1_fingerprinting/graph_analysis.py:1598`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `_collect_sol_files` only excludes `lib`/`node_modules` when they sit at the repo root (`repo / d`), while the per-part filter covers only test/mock/script names. In a monorepo the dependency trees live one level down and are scanned in full, and the scan also ignores scope.json entirely.

**Failure scenario.** Repo layout `packages/core/node_modules/@openzeppelin/token/ERC721.sol` and `packages/core/lib/forge-std/StdCheats.sol`: both are returned by `_collect_sol_files`, so `readOnlyReentrancy` and `hookInventory` fill up with out-of-scope OpenZeppelin/forge-std hooks (`_safeMint`, `onERC721Received`) and the two full-repo re-reads take proportionally longer.

**Evidence.**

```
Executed against a synthetic monorepo: `_collect_sol_files(Path('mono'))` → `['mono/src/Main.sol', 'mono/packages/core/node_modules/@openzeppelin/token/ERC721.sol', 'mono/packages/core/lib/forge-std/StdCheats.sol']`.
```

**Suggested fix.** Add `"lib"` and `"node_modules"` (and `"out"`, `"artifacts"`, `"cache"`) to the per-part exclusion set, and intersect the result with `scope_contracts` when scope.json declares an in-scope list.


## 109. [P1 graph-analysis] A null-valued artifact key crashes the whole graph-analysis phase (graceful-degradation break)

**File:** `src/audit_core/phases/p1_fingerprinting/graph_analysis.py:3031`

**Severity:** medium · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** `visualizations.get("callGraphs", [])` and the value-flow accessors use `.get(k, default)`, which returns `None` when the key is present with a JSON `null`; the phase then raises `TypeError`/`AttributeError` instead of degrading. The sibling p1 module explicitly fixed this exact class (#1766: "explicit null nested value, not just an absent key").

**Failure scenario.** `visualizations.json` containing `"callGraphs": null` → `run_graph_analysis` raises `TypeError: 'NoneType' object is not iterable` and no artifact is written. Likewise `value-flow.json` with `"valueCustody": null` (or `"valueCustody": {"direct": null}`, `"oracleRisks": null`, `"feeExtractionPoints": null`) crashes `_xref_dfg_value_flow` / `_graph_custody_labels` once any DFG artifact exists.

**Evidence.**

```
Executed. `run_graph_analysis({"callGraphs": None}, …)` → `CRASH: TypeError 'NoneType' object is not iterable`. `_xref_dfg_value_flow(facts, {"valueCustody": None})` → `AttributeError`; `{"valueCustody":{"direct":None}}` → `TypeError`; `{"oracleRisks":None}` → `AttributeError`; `{"feeExtractionPoints":None}` → `TypeError`. `_graph_custody_labels` fails on the same two inputs.
```

**Suggested fix.** Replace every `d.get(k, default)` on artifact input with `d.get(k) or default` (the established convention in this package), for all of `callGraphs`, `inheritanceGraphs`, `sequenceDiagrams`, `cfgs`, `dfgs`, `valueCustody`, `oracleRisks`, `feeExtractionPoints`, `flows`, `actors`, `attackSurface`.


## 110. [P1 graph-analysis] CFG blocks from different files sharing a digraph name silently overwrite each other

**File:** `src/audit_core/phases/p1_fingerprinting/graph_analysis.py:3176`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `all_cfg_blocks[key] = edges` uses only the digraph block name as the key across all CFG artifacts; `parse_dot_blocks` de-duplicates names within one file but nothing de-duplicates across files, so the last file wins and earlier CFGs are dropped without warning.

**Failure scenario.** Two bytecode CFGs (proxy `evm-cfg-0xaaa.dot` and implementation `evm-cfg-0xbbb.dot`) both containing `digraph "Vault" { … }`: only the second file's blocks survive, so the first contract's complexity/unreachable-block facts vanish from `cfgFacts` while `parsedGraphs` still claims both were parsed.

**Evidence.**

```
Executed. Wrote `digraph "Vault" { a->b; b->c }` and `digraph "Vault" { x->y }` as two separate cfg entries; the run logged "parsed CFG" twice but produced a single `CfgFact(function='Vault', cyclomaticComplexity=1)` — the 3-node graph was lost.
```

**Suggested fix.** Key on `f"{rel_path}:{name}"` (or `name or rel_path` prefixed by the artifact path) so blocks from different files cannot collide.


## 111. [P1 graph-analysis] All 11 graph_analysis synthesis / cross-reference functions consumed by p3 triage_output have zero tests

**File:** `src/audit_core/phases/p1_fingerprinting/graph_analysis.py:3451`

**Severity:** medium · **Category:** test-gap · **Verification:** reproduced (adversarially verified)

**Claim.** `cross_ref_cfg_hotspots_with_triage`, `find_hook_custody_risks`, `find_tainted_flows_to_custody`, `find_ro_reentrancy_with_triage`, `score_external_call_cycles`, `find_unprotected_fan_in_with_custody`, `correlate_taint_flows_with_triage`, `find_dead_code_in_security_context`, `analyze_cfg_hotspots`, `find_external_call_cycles` and `analyze_dead_code_hotspots` are never referenced by any test file, and each is 80-100% uncovered under a full-suite coverage run.

**Failure scenario.** Any wrong-output regression in these functions (e.g. the `split('.')[-1]` defect reported separately, an inverted `_GRAPH_SEV_ORDER` sort, an `inCustody` label mismatch, or a wrong artifact key) ships silently: `p3_automated_triage/triage_output.py:562-569` writes their return values straight into the triage artifact as `cfgHotspots`, `hookCustodyRisks`, `taintedFlowsToCustody`, `roReentrancy`, `externalCallCycles`, `unprotectedFanIn`, `taintFlowsCorroborated`, `deadCodeSecurityContext`. A reviewer reading an empty `reviewPriorityQueue` cannot distinguish "no correlated leads" from "the correlation is broken".

**Evidence.**

```
` ` `
$ for fn in cross_ref_cfg_hotspots_with_triage find_hook_custody_risks find_tainted_flows_to_custody find_ro_reentrancy_with_triage score_external_call_cycles find_unprotected_fan_in_with_custody correlate_taint_flows_with_triage find_dead_code_in_security_context analyze_cfg_hotspots find_external_call_cycles analyze_dead_code_hotspots; do echo "$fn -> $(grep -rl \"$fn\" tests/ --include=*.py)"; done
cross_ref_cfg_hotspots_with_triage ->
find_hook_custody_risks ->
... (all 11 empty)
` ` `
Full-suite coverage (`python -m pytest tests/ --cov=audit_core.phases.p1_fingerprinting`, 13412 passed) reports graph_analysis.py at 77% with the contiguous blocks 2759-2823, 2860-2905, 2940-2973, 3471-3523, 3545-3575, 3597-3624, 3647-3680, 3702-3729, 3751-3776, 3799-3847, 3869-3912 unexecuted — exactly these functions.
```

**Suggested fix.** Add a `tests/test_graph_cross_reference.py` with one table-driven test per function: a minimal `graph_analysis` dict + `triage`/`value_flow` dict, asserting (a) a matching lead is attached, (b) a non-matching lead is not, and (c) the documented sort order and key set of the returned dicts.


## 112. [P1 graph-analysis] Triage cross-reference keys triage leads by file *extension* ("sol"), never by contract — 4 untested functions in graph_analysis.py

**File:** `src/audit_core/phases/p1_fingerprinting/graph_analysis.py:3480`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `cross_ref_cfg_hotspots_with_triage`, `find_ro_reentrancy_with_triage`, `correlate_taint_flows_with_triage` and `find_dead_code_in_security_context` all build their triage index with `stem = f.split(".")[-1].lower()` where `f` is a file path, which yields `"sol"` for every lead, so the graph×triage correlation is always empty (and falsely total for any contract whose name contains "sol"). No test anywhere references these functions.

**Failure scenario.** Input: `graph_analysis = {"cfgHotspots":[{"contract":"Vault","function":"withdraw","riskTier":"critical",...}]}`, `triage = {"confirmedLeads":[{"file":"src/Vault.sol","detector":"reentrancy"}]}`. Expected: the confirmed lead on Vault.sol attaches to the Vault hotspot (the function's stated purpose: "highest priority review targets"). Actual: `confirmedLeadsCount: 0`, `triageDetectors: []` — the top-priority review queue in `p3_automated_triage/triage_output.py:562` is always empty. Conversely, input contract `SoladyVault` with leads on unrelated files `src/Unrelated.sol`/`src/Other.sol` returns `confirmedLeadsCount: 2` with both detectors attached (false positive), because `"sol" in "soladyvault"`.

**Evidence.**

```
Executed both cases:
` ` `
$ python -c "from ...graph_analysis import cross_ref_cfg_hotspots_with_triage; ..."
# case 1 (Vault + src/Vault.sol lead):
  "triageDetectors": [], "triageFindings": [], "confirmedLeadsCount": 0
# case 2 (SoladyVault + two unrelated leads):
  ['dos', 'oracle'] 2
` ` `
The four identical sites: graph_analysis.py:3480, :3655, :3807, :3877 — `stem = f.split(".")[-1].lower() if f else ""`. Compare graph_analysis.py:3818 which correctly does `contract.split(".")[-1]` on a *label*.
Test coverage: `grep -rl cross_ref_cfg_hotspots_with_triage tests/` → no hits (same for the other three).
```

**Suggested fix.** Use `Path(f).stem.lower()` (or `f.rsplit("/",1)[-1].split(".")[0].lower()`) at all four sites, and add a regression test pinning both directions: a `src/Vault.sol` lead attaching to the `Vault` hotspot, and unrelated leads NOT attaching to a `SoladyVault` hotspot.


## 113. [P1 graph-datalog] _engine evaluates the entire graph.dl ruleset regardless of the queried relation — reachable_from is ~2,000,000x slower than bfs_reachable

**File:** `src/audit_core/phases/p1_fingerprinting/graph_datalog.py:35`

**Severity:** medium · **Category:** performance · **Verification:** reproduced (adversarially verified)

**Claim.** `_engine(adj).run()` materialises `reachable`, `in_cycle`, `up` and `diamond` on every call, so `reachable_from` (used in production by p2 state-machine / message-lifecycle analysis) pays for the expensive `up`+`diamond` join it never queries.

**Failure scenario.** `statemachine_datalog.analyze_states` calls `reachable_from(adj, entry)` (statemachine_datalog.py:62) once per state machine — `state_machine_analysis.py:646`, `:705` (inside `for sm in machines:`) and `message_lifecycle_analysis.py:851`. State-transition graphs are *cyclic*, which makes `up` the dense V^2 relation and blows up the `diamond` join that the caller never looks at. On a 60-state cyclic lifecycle graph (180 edges) `reachable_from` takes 93.84 s where the `reachable`-only ruleset takes 0.33 s and `graph_analysis.bfs_reachable` returns the identical set in 0.00005 s. On realistic 12-24-state cyclic machines it is 0.21-2.64 s *per machine*; a repo with ~30 enums/state machines therefore loses tens of seconds of p2 wall-clock to derivations that are immediately discarded.

**Evidence.**

```
RAN (scratchpad/reach2.py):
` ` `
n= 30  reachable_from(full graph.dl)=   6.52s  reachable-only ruleset=  0.05s  bfs_reachable=0.00004s  equal=True
n= 60  reachable_from(full graph.dl)=  93.84s  reachable-only ruleset=  0.33s  bfs_reachable=0.00005s  equal=True
` ` `
RAN (scratchpad/sm.py) through the real p2 entry point `analyze_states`, cyclic lifecycle + the `(entry_state, t.toState)` unguarded-transition edges that `state_machine_analysis.py:642` synthesises:
` ` `
states=  8 edges= 24  analyze_states=   0.06s
states= 12 edges= 36  analyze_states=   0.21s
states= 16 edges= 48  analyze_states=   0.57s
states= 20 edges= 60  analyze_states=   1.28s
states= 24 edges= 72  analyze_states=   2.64s
` ` `
Symmetrically, `diamond_pairs` pays for `reachable`/`in_cycle`: measured `|reachable|=1152` tuples derived and thrown away on the 122-contract inheritance graph (scratchpad/attrib.py).
```

**Suggested fix.** Split `graph.dl` into the relations each entry point actually needs (a `reachable`/`in_cycle` ruleset and an `up`/`diamond` ruleset), and have `_engine` take the ruleset text (or a `wanted` predicate set) so `reachable_from`/`nodes_in_cycles` never load the diamond rule and `diamond_pairs` never loads the transitive closure. Additionally, memoise/derive once per `adj` instead of rebuilding and re-running the whole fixpoint on every call (`why_reachable` runs a second full evaluation of the same graph).


## 114. [P1 hardhat-coverage] parse_hardhat_coverage's unguarded float() aborts the whole phase on a non-float percentage cell

**File:** `src/audit_core/phases/p1_fingerprinting/hardhat_coverage.py:101`

**Severity:** medium · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** The `[\d.]+` cell pattern matches strings that are not valid floats (a lone `.`, `1.2.3`), and unlike the forge parser — hardened for exactly this in #1827 — the four `float()` calls are not guarded, so a `ValueError` propagates out of `run_hardhat_coverage` and kills Phase 1.5.2.

**Failure scenario.** `npx hardhat coverage` stdout is captured verbatim from the untrusted target. Any line matching the table shape with a malformed number — e.g. a repo whose test prints `  Evil.sol  | . | 0 | 0 | 0 |`, or interleaved/garbled reporter output — reaches `float(m.group(2))` and raises `ValueError: could not convert string to float: '.'`. Neither `parse_hardhat_coverage` nor `run_hardhat_coverage` nor `_cmd_hardhat_coverage` (cli.py:1873) catches it, so the CLI/MCP call aborts instead of degrading to zero records. The identical hazard in `parse_forge_coverage` is wrapped in `try/except ValueError: continue` (forge_coverage.py:102-111).

**Evidence.**

```
Executed (scratchpad/t3.py):
` ` `
=== C. hardhat terminal parser: unguarded float() aborts the phase ===
RAISED: ValueError could not convert string to float: '.'
` ` `
```

**Suggested fix.** Mirror forge_coverage.py:102-111 — wrap the four `float()` conversions in `try/except ValueError: continue` so a garbled row is skipped and the valid rows still parse.


## 115. [P1 hardhat-coverage] Hardhat JSON path emits absolute file paths, breaking every cross-reference in find_untested_critical_paths

**File:** `src/audit_core/phases/p1_fingerprinting/hardhat_coverage.py:183`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `parse_hardhat_coverage_json` uses the Istanbul JSON keys verbatim, and `coverage/coverage-final.json` keys are absolute paths, while every consumer (`attackSurface[].target`, `lifecycle[].files`, `asyncBoundaries[].files`) holds repo-relative paths — so the exact-match cross-reference never fires.

**Failure scenario.** Hardhat repo at /work/proto. `coverage/coverage-final.json` has key `/work/proto/contracts/Vault.sol` with `s`/`b`/`f` all zero. `classify_zero_coverage` returns `['/work/proto/contracts/Vault.sol']`, but `attack-surface.json` has `attackSurface: [{target: 'contracts/Vault.sol', priority: 'high'}]` and `lifecycle: [{state:'Emergency', files:['contracts/Vault.sol']}]` (produced from `_FileScan.path`, which is repo-relative — fingerprinting_questions.py:660). `target in uncovered_set` is False for both, so `untestedCriticalPaths == []`: a zero-coverage, high-priority, lifecycle-critical contract is reported as having no untested critical path. Secondarily, the auditor's absolute filesystem path is written into `attack-surface.json` (and thence the client report), and the artifact's path shape flips depending on whether the JSON or the terminal-table fallback fired (terminal produces relative paths).

**Evidence.**

```
Executed (scratchpad/t2.py):
` ` `
records: [{'file': '/tmp/.../repo/contracts/Vault.sol', 'line': 0.0, ...}]
zeroCoverage: ['/tmp/.../repo/contracts/Vault.sol']
untestedCriticalPaths: []      # attackSurface target 'contracts/Vault.sol', lifecycle files ['contracts/Vault.sol']
` ` `
```

**Suggested fix.** Normalise the key against the repo root before storing it: `rel = Path(filepath); file = str(rel.relative_to(repo)) if rel.is_absolute() and rel.is_relative_to(repo) else filepath` — pass `repo` into `parse_hardhat_coverage_json` (it is already available at the two call sites).


## 116. [P1 integration-packs-scan] integration packs: Uniswap-v3 pack flags only the swap callback, though its own note covers "swap/mint callbacks"

**File:** `src/audit_core/phases/p1_fingerprinting/integration_version_packs.py:68`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The trigger is the literal `function\s+uniswapV3SwapCallback`, so the equally-exploitable `uniswapV3MintCallback` and `uniswapV3FlashCallback` are never checked, contradicting the hazard's own note text at line 73.

**Failure scenario.** `contract Minter { function uniswapV3MintCallback(uint256 a0, uint256 a1, bytes calldata data) external { pay(a0); } function uniswapV3FlashCallback(uint256 f0, uint256 f1, bytes calldata data) external { repay(f0); } }` — both callbacks completely unauthenticated, i.e. anyone can call them and drain the contract's tokens — produces zero hazards.

**Evidence.**

```
Executed that file (with the `IUniswapV3Pool` import so the pack detects): `run_integration_packs_scan(...)` → `total 0, []`. Line 73 note reads "swap/mint callbacks must verify the caller is the expected pool or funds can be stolen".
```

**Suggested fix.** Widen the trigger to `function\s+uniswapV3(Swap|Mint|Flash)Callback`.


## 117. [P1 integration-packs-scan] integration packs: guard regexes hardcode one identifier spelling, so `address(POOL_MANAGER)` reads as unguarded

**File:** `src/audit_core/phases/p1_fingerprinting/integration_version_packs.py:83`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The v4/morpho guard patterns require a literal lowercase `poolManager` / uppercase `MORPHO` identifier, so an equivalent check written with any other (extremely common) variable name is not recognised and the hazard stays at critical.

**Failure scenario.** `function unlockCallback(bytes calldata data) external returns (bytes memory) { require(msg.sender == address(POOL_MANAGER), "not manager"); return data; }` — a fully-correct PoolManager authorization written against an immutable named `POOL_MANAGER` — is reported as `unlockCallback without PoolManager authorization`, risk=critical, guardFound=false. Same for Morpho when the singleton is stored as `morpho` (lowercase) instead of `MORPHO` (line 147).

**Evidence.**

```
Executed the snippet above through `scan_integration_hazards`; output: `5 critical False unlockCallback without PoolManager authorization`. The guard is `require\s*\(\s*msg\.sender\s*==\s*(address\()?\s*poolManager|onlyPoolManager`, which is case-sensitive and identifier-specific.
```

**Suggested fix.** Match the *shape* of the check rather than the name: `require\s*\(\s*msg\.sender\s*==` (as the v4 hook hazard already does at line 91), optionally with `re.IGNORECASE` for the named alternatives.


## 118. [P1 integration-packs-scan] integration packs: Uniswap-v4 pack covers 3 of the 10 hook entrypoints

**File:** `src/audit_core/phases/p1_fingerprinting/integration_version_packs.py:90`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The hook trigger enumerates only `beforeSwap|afterSwap|beforeAddLiquidity`, so `afterAddLiquidity`, `before/afterRemoveLiquidity`, `before/afterDonate` and `before/afterInitialize` are never checked for PoolManager gating.

**Failure scenario.** A v4 hook implementing `function afterAddLiquidity(address s, PoolKey calldata k, bytes calldata d) external returns (bytes4) { stealFees(); }` and `function beforeDonate(...) external returns (bytes4) { doThing(); }` with no caller restriction at all — anyone can invoke them with attacker-controlled `hookData` — yields zero hazards.

**Evidence.**

```
Executed that file with an `IHooks` import: `run_integration_packs_scan(...)` → `v4 hooks -> 0 []`.
```

**Suggested fix.** Use `function\s+(before|after)(Initialize|AddLiquidity|RemoveLiquidity|Swap|Donate)\b` for the entrypoint trigger.


## 119. [P1 integration-packs-scan] integration packs: `IVault` detect is too generic — a protocol's own IVault + getRate() yields a spurious Balancer high

**File:** `src/audit_core/phases/p1_fingerprinting/integration_version_packs.py:129`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The Balancer-v2 pack applies to any file mentioning `IVault`, a name thousands of unrelated vault protocols use for their own interface, and its trigger `.getRate(` is likewise not Balancer-specific.

**Failure scenario.** `interface IVault { function getRate() external view returns (uint256); } contract Wrapper { IVault vault; function price() external view returns (uint256) { return vault.getRate(); } }` — a protocol that has never heard of Balancer — is reported as `balancer v2 / Balancer pool read without read-only reentrancy guard`, risk=high, with the remediation "VaultReentrancyLib.ensureNotInVaultContext()". A reviewer then chases a non-existent read-only-reentrancy path.

**Evidence.**

```
Executed that exact file: `own IVault -> 1 [('balancer', 'v2', 'high', 'Balancer pool read without read-only reentrancy guard')]`.
```

**Suggested fix.** Require a Balancer-specific token (`IBalancerVault`, `balancer-labs`, `getPoolTokens`, `WeightedPool`, `IBasePool`) rather than the bare `IVault`, and drop `IVault` from `detect` (or require two independent hints).


## 120. [P1 integration-packs-scan] integration packs: per-file detect gating misses every hazard when the interface import and the call live in different files

**File:** `src/audit_core/phases/p1_fingerprinting/integration_version_packs.py:256`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** A pack's `detect` patterns must match in the *same file* as the trigger, so a base contract that declares the integration type and a derived contract that performs the dangerous call are both silently exempt.

**Failure scenario.** `src/Base.sol`: `import "@uniswap/v3-core/interfaces/IUniswapV3Pool.sol"; contract Base { IUniswapV3Pool public pool; }` and `src/Derived.sol`: `contract Derived is Base { function p() external view returns (uint160 s) { (s,,,,,,) = pool.slot0(); } }`. The unguarded single-block-manipulable `slot0` read in Derived.sol is reported nowhere, because Derived.sol contains no `IUniswapV3*` token.

**Evidence.**

```
Executed exactly that two-file repo: `run_integration_packs_scan(...)['summary']` → `{'total': 0, 'critical': 0, 'high': 0, 'unguarded': 0, 'returned': 0, 'truncated': False, 'protocols': []}`.
```

**Suggested fix.** Compute pack applicability repo-wide (union of detect matches over all in-scope files) and then run the triggers per file, instead of gating each file on its own imports.


## 121. [P1 integration-packs-scan] integration packs: hazard array truncation is severity-blind and order-dependent, silently dropping criticals

**File:** `src/audit_core/phases/p1_fingerprinting/integration_version_packs.py:312`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `hazards[:_HAZARD_CAP]` keeps the first 200 hazards in filesystem-walk order (`_collect_source_files` uses unsorted `rglob`), so low-risk guarded hazards from early files evict critical unguarded ones from later files, and the retained set differs between machines.

**Failure scenario.** A repo where `src/Pools.sol` contains 200+ `getReserves()`/`slot0()` reads (each a separate hazard) and `src/Callbacks.sol` contains one unguarded `uniswapV3SwapCallback` (critical). `summary.critical == 1` but `integrationHazards` contains none of the critical entries, so a consumer reading the array — including render/report phases — never sees the funds-stealing finding. Because `_collect_source_files` returns `repo.rglob("*.sol")` unsorted, which 200 survive is not reproducible across clones.

**Evidence.**

```
Code read: `emitted = hazards[:_HAZARD_CAP]` with `hazards` appended in `for f in _collect_source_files(repo)` order; `_collect_source_files` (value_flow_scan.py:1755-1775) returns `list(repo.rglob("*.sol"))` filtered but never sorted. The repo's own test `test_summary_reconciles_with_truncated_array` only pins the counts, not which hazards survive.
```

**Suggested fix.** Sort hazards by (risk rank, file, line) before slicing so the cap keeps the most severe, and sort the file list for deterministic output.


## 122. [P1 metadata-fingerprint] Unsanitised scope-supplied name/address interpolated into `save_raw` filename crashes Phase 1.3.1

**File:** `src/audit_core/phases/p1_fingerprinting/metadata_fingerprint.py:419`

**Severity:** medium · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** `save_raw(output_dir, f"bytecode-{name or address}", ...)` (and the `cbor-`/`sourcify-` calls at lines 439 and 455) interpolate a raw scope.json key/address into a filesystem path with no sanitisation; any `/` in the value makes `Path.write_text` raise an uncaught `FileNotFoundError` that aborts the whole phase.

**Failure scenario.** scope.json contains `{"chains":[{"chainId":1,"addresses":{"periphery/Router":"0x1234...5678"}}]}` (a perfectly ordinary hierarchical label) and `curl`/`cast` are on PATH. `save_raw` builds `<out>/raw/bytecode-periphery/Router.txt`; the directory `raw/bytecode-periphery` does not exist → `FileNotFoundError: [Errno 2] No such file or directory` propagates out of `run_metadata_fingerprint`, killing Phase 1.3.1 (and, via `/audit`, the p1 lead). With a value like `../../x` the path also escapes the output directory lexically — the same path-traversal class that `bytecode_arch_viz._valid_address` was added to prevent (#1823).

**Evidence.**

```
Ran (proof executed):
` ` `
scope = {"chains":[{"chainId":1,"addresses":{"periphery/Router":"0x1234567890abcdef1234567890abcdef12345678"}}]}
with patch.object(M,"which",return_value=True), patch.object(M,"run",fake_run):
    M.run_metadata_fingerprint(repo, scope, {"rpcEndpoints":["http://x"]}, output_dir=out)
` ` `
output: `CRASH: FileNotFoundError [Errno 2] No such file or directory: '.../pt/out/raw/bytecode-periphery/Router.txt'`

A second run with name `"../../../../tmp/.../PWNED"` produced the same uncaught crash with the traversing path. The repo already has the fix pattern: `src/audit_core/phases/p3_automated_triage/bytecode_evm_analysis.py:187` does `safe_label = re.sub(r"[^a-zA-Z0-9_-]", "_", label)` before `save_raw`, and `bytecode_arch_viz.py:26` validates addresses with `_ADDRESS_RE` for exactly this reason.
```

**Suggested fix.** Sanitise before use, e.g. `safe = re.sub(r"[^A-Za-z0-9_.-]", "_", name or address)` and pass `f"bytecode-{safe}"` / `f"cbor-{safe}"` / `f"sourcify-{safe}"`; additionally reject non-canonical addresses with an `_ADDRESS_RE`-style guard as `bytecode_arch_viz` does.


## 123. [P1 selector-fingerprint] Dependency directories are only excluded at the repo root — nested `node_modules`/`lib` are fully scanned

**File:** `src/audit_core/phases/p1_fingerprinting/selector_fingerprint.py:383`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `dep_dirs` is built as `[repo/"lib", repo/"node_modules"]`, so in a monorepo/workspace layout the vendored OpenZeppelin/forge-std trees under `packages/*/node_modules` or `contracts/lib` are treated as in-scope target source and run through every ERC compliance checker.

**Failure scenario.** A pnpm/yarn-workspace repo with `packages/core/node_modules/@openzeppelin/contracts/token/ERC20/IERC20.sol`. `_collect_sol_files` returns it, `_detect_ercs_in_source` flags ERC-20, and `_check_erc20` emits three HIGH 'does not return bool' diffs against a dependency the auditor cannot change — plus thousands of files' worth of scan time. Combined with finding #2 this floods `ercComplianceDiff` with dependency noise.

**Evidence.**

```
Executed: created `<tmp>/packages/core/node_modules/@openzeppelin/token/IERC20.sol` and ran `_collect_sol_files(tmp)`:
` ` `
collected: ['packages/core/node_modules/@openzeppelin/token/IERC20.sol']
` ` `
```

**Suggested fix.** Match on path components instead of root-anchored prefixes: extend the existing `any(p in ("test","tests","mock","mocks") for p in parts)` check to also include `"lib"`, `"node_modules"`, `"out"`, `"cache"`, `"dependencies"`.


## 124. [P1 selector-fingerprint] ERC-4626 rounding detector is whitespace-dependent: `+ 1` never matches, `+1` does

**File:** `src/audit_core/phases/p1_fingerprinting/selector_fingerprint.py:654`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** In `\b(?:roundUp|[Rr]ound[Uu]p|mulDivUp|\+\s*1\b|\+\s*(?:rounding|1))` the group-leading `\b` is evaluated immediately before `+`, so a word boundary only exists when a word character directly precedes the operator; the round-up-by-one idiom written with a space is invisible.

**Failure scenario.** `function convertToShares(uint256 assets) public view returns (uint256) { return (assets * totalSupply() + 1) / totalAssets(); }` rounds up, violating EIP-4626's MUST-round-down for `convertToShares`, but is not reported. Reformat the identical code as `(assets*totalSupply()+1)/totalAssets()` and the same detector fires — output depends on the project's spacing style. The same defect affects the `convertToAssets` check at line 667.

**Evidence.**

```
Executed with `ROUNDUP = r"\b(?:roundUp|[Rr]ound[Uu]p|mulDivUp|\+\s*1\b|\+\s*(?:rounding|1))"`:
` ` `
'return x + 1;'          -> False
'return x+1;'            -> True
'return (a * b + 1) / c;'-> False
'return (a*b+1)/c;'      -> True
` ` `
and `_check_erc4626("UpVault.sol", SRC)` on a `convertToShares` returning `(assets * totalSupply() + 1) / totalAssets()` produced zero findings.
```

**Suggested fix.** Move the `\b` inside the identifier alternatives only: `(?:\b(?:roundUp|mulDivUp)\b|\+\s*1\b|\+\s*rounding\b)`. Also drop the redundant `[Rr]ound[Uu]p` (superset of `roundUp`).


## 125. [P1 selector-fingerprint] ERC-4626 converter-purity check strips the very identifiers it then searches for — `balanceOf` / `totalAssets` alternatives are dead code

**File:** `src/audit_core/phases/p1_fingerprinting/selector_fingerprint.py:767`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `re.sub(r"\b(?:totalAssets|totalSupply|balanceOf)\s*\(", "", fn_body)` removes those call heads before `re.search(r"\.(?:latestAnswer|getReserves|balanceOf|totalAssets|getRate|exchangeRate)\s*\(", stripped)` runs, so the `balanceOf` and `totalAssets` alternatives can never match — the canonical donation-attackable converter is never flagged.

**Failure scenario.** `function convertToAssets(uint256 shares) public view returns (uint256) { return shares * asset.balanceOf(address(this)) / _supply; }` — reading the vault's *external* token balance is the textbook donation/inflation vector the check exists to catch (risk="high", "calls external state in converter"). The strip pass turns the body into `return shares * asset.address(this)) / _supply;`, so the `\.balanceOf\s*\(` alternative has nothing to match and no diff is emitted.

**Evidence.**

```
Executed `_check_erc4626("DonationVault.sol", SRC)` with the converter above -> no "calls external state" finding at all. Direct proof of the dead alternation:
` ` `
stripped: return shares * asset.address(this)) / _supply;
search hit: False
` ` `
(`re.sub(r"\b(?:totalAssets|totalSupply|balanceOf)\s*\(", "", body)` then `re.search(r"\.(?:…|balanceOf|totalAssets|…)\s*\(", stripped)`.)
```

**Suggested fix.** Strip only *self* calls — i.e. occurrences not preceded by `.` — e.g. `re.sub(r"(?<![.\\w])(?:totalAssets|totalSupply|balanceOf)\s*\(", "", fn_body)`; that keeps `asset.balanceOf(` intact for the search while still excluding bare `totalAssets()`.


## 126. [P1 selector-fingerprint] Inflation-protection regex is written backwards (`1\s*[+*]` instead of `[+*]\s*1`) — vaults that DO use the virtual-assets offset are flagged HIGH

**File:** `src/audit_core/phases/p1_fingerprinting/selector_fingerprint.py:790`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The `has_virtual` alternation targets the virtual-shares/assets `+1` offset but spells it digit-then-operator, so `totalAssets() + 1` never matches; a vault with correct first-depositor protection is reported as `risk="high"` "no first-depositor / inflation attack protection".

**Failure scenario.** A Solmate/custom vault using the canonical offset: `return assets * (totalSupply() + 1) / (totalAssets() + 1);` and `deposit(...)`. `has_virtual` is False (the `+ 1` idiom is operator-then-digit), `has_min_deposit` is False (`require(assets > 0)` — 0 is excluded by `[1-9]`), so the HIGH inflation diff fires on a protected vault. Conversely the same alternative *suppresses* the check on unrelated arithmetic such as `uint256 y = 1*x;` (no space), producing a false negative.

**Evidence.**

```
Executed `_check_erc4626("SafeVault.sol", SRC)` on the vault above:
` ` `
high | deposit(uint256,address) | no first-depositor / inflation attack protection
has_virtual: False
would match if written [+*]\s*1 : True
` ` `
Regex analysis: for the alternative `1\s*[+*]` the group's trailing `\b` sits after `+`/`*` (non-word), so it additionally requires the next char to be a word char — `1 + x` fails on two counts.
```

**Suggested fix.** Replace `1\s*[+*]` with an offset-shaped pattern such as `[+*]\s*1\b` (or better, `(?:totalAssets|totalSupply)\s*\(\s*\)\s*\+\s*1`) and drop the group-wide trailing `\b`, which is wrong for operator-terminated alternatives.


## 127. [P1 selector-fingerprint] On-chain bytecode path is dead: RPC read from environment["rpcEndpoints"], a key that is never populated

**File:** `src/audit_core/phases/p1_fingerprinting/selector_fingerprint.py:1382`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified) · independently re-reproduced in the main review thread

**Claim.** `run_selector_fingerprint` takes its RPC endpoint only from `environment["rpcEndpoints"]`, but the `Environment` model and `environment.json` template have no such field, so `default_rpc` is always `""` and `_fetch_bytecode_cast` is never called — the module's headline "bytecode-only path" silently produces nothing.

**Failure scenario.** scope.json declares `chains:[{chainId:1, rpcUrl:"https://eth.llamarpc.com", addresses:{vault:"0x…"}}]`, `cast` is installed, environment.json is the standard p1 artifact. `environment.get("rpcEndpoints", [])` -> `[]` -> `default_rpc=""` -> `if has_cast and default_rpc` is False -> `bytecode=""` -> the whole `if bytecode:` block is skipped. The emitted `selectorFingerprints[]` entry has `detectedSelectors: []` and `candidateInterfaces: []`, so downstream `abi_fingerprint.selectors_to_abi_entries()` receives nothing and the auditor sees "no selectors" for a live, verified contract.

**Evidence.**

```
Line 1382-1383: `rpc_endpoints = environment.get("rpcEndpoints", []); default_rpc = rpc_endpoints[0] if rpc_endpoints else ""`. `grep -n "class Environment" -A 12 src/audit_core/models.py` shows fields framework/compilerVersions/optimizer/viaIR/buildSuccess/buildWarnings/testResults/coverage/chainChecks/notes — no `rpcEndpoints`; `src/audit_core/json/p1_fingerprinting/environment.json` likewise has no such key. The sibling module already fixed exactly this: `src/audit_core/phases/p1_fingerprinting/abi_fingerprint.py:564-567` — "RPC comes from scope.chains[].rpcUrl (see _extract_addresses); the legacy environment['rpcEndpoints'] key — never populated on the Environment model — is kept only as a backward-compatible fallback. (#1796)" — and its `_extract_addresses` carries `rpcUrl` per entry (abi_fingerprint.py:466,476). `selector_fingerprint._extract_addresses` (line 313-330) drops `rpcUrl` entirely. Ran `python3 -c` on a representative environment.json dict: `rpcEndpoints -> []`.
```

**Suggested fix.** Mirror abi_fingerprint: have `_extract_addresses` read `chain.get("rpcUrl", "")` into each entry, and in the loop use `rpc_url = entry.get("rpcUrl") or default_rpc` before calling `_fetch_bytecode_cast`.


## 128. [P1 similarity-fingerprint] Line-comment stripping deletes the rest of any line containing `//` inside a string literal → false source clones

**File:** `src/audit_core/phases/p1_fingerprinting/similarity_fingerprint.py:165`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `re.sub(r"//[^\n]*", "", text)` is not string-literal aware, so a URI such as `"ipfs://…"` or `"https://…"` truncates the whole remainder of that line, making two contracts that differ only after such a URI normalise to identical text and hash equal.

**Failure scenario.** `src/TokenA.sol` contains `string public constant BASE_URI = "ipfs://QmAAAAAAAA";` and `src/TokenB.sol` contains `string public constant BASE_URI = "ipfs://QmBBBBBBBB";`, everything else identical. `source_hash` returns the same digest for both → they are emitted as a `source-clone` group with `similarity=1.0` and `confidenceScore=1.0`, telling the auditor two genuinely different NFT/token contracts are byte-identical copies. The same helper is imported by `fork_delta.py:28` and used at `fork_delta.py:393` where an exact source-hash match short-circuits to `confidence=1.0` "unmodified fork base", so a fork modified only after a URI on that line would be ranked as *not* modified — a false negative in the "the bug lives in the diff" flow.

**Evidence.**

```
Executed:
` ` `
$ python3 -c "from audit_core...similarity_fingerprint import normalise_source, source_hash; a='contract T {\n  string public constant BASE_URI = \"ipfs://QmAAAAAAAA\";\n  uint x;\n}'; b=a.replace('QmAAAAAAAA','QmBBBBBBBB'); print(repr(normalise_source(a))); print('same hash?', source_hash(a)==source_hash(b))"
'contract T { string public constant BASE_URI = "ipfs: uint x; }'
same hash? True
` ` `
Note the closing quote, the value and the `;` are all gone.
```

**Suggested fix.** Tokenise instead of regex-substituting: scan the text once tracking `"`/`'` string state (and existing block-comment state) and drop `//` only when not inside a string literal. A cheap partial mitigation is to require the `//` not to be preceded by an unbalanced quote on that line.


## 129. [P1 similarity-fingerprint] _find_solidity_sources scans lib/ contrary to its docstring, so diffyscan and slither-simil are pointed at dependency files

**File:** `src/audit_core/phases/p1_fingerprinting/similarity_fingerprint.py:251`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** The docstring says "Find *.sol files in src/ or contracts/ directories" but the loop also walks `lib/`, and because the result is `sorted()`, `lib/...` sorts before `src/...` — so `sol_sources[0]` (diffyscan's comparison target) and `sol_sources[:5]` (slither-simil's inputs) are always dependency files, never the audited contracts.

**Failure scenario.** A standard Foundry target with `lib/forge-std`, `lib/openzeppelin-contracts` and `src/Vault.sol`. `_run_diffyscan(repo, address, str(sol_sources[0]), …)` at line 823 compares the deployed contract's bytecode against `lib/forge-std/src/Test.sol`, producing a guaranteed-meaningless "deployed != source" result. `_run_slither_simil` at line 877 burns its 5-file budget on forge-std/OpenZeppelin files and never looks at `src/`. Separately, Foundry vendors nested dependencies (`lib/openzeppelin-contracts/lib/forge-std/…` alongside `lib/forge-std/…`), so the identical vendored copies are emitted as confidence-1.0 `source-clone` SimilarityFingerprint entries — burying any real first-party duplicate under dependency noise.

**Evidence.**

```
Executed on a synthetic repo with `src/Vault.sol`, `lib/forge-std/src/Test.sol`, `lib/openzeppelin-contracts/contracts/token/ERC20/ERC20.sol`:
` ` `
repo1/lib/forge-std/src/Test.sol
repo1/lib/openzeppelin-contracts/contracts/token/ERC20/ERC20.sol
repo1/src/Vault.sol
first (used by diffyscan): repo1/lib/forge-std/src/Test.sol
` ` `
`environment-setup` runs `forge install` (environment_setup.py:124) earlier in the same phase (run_pipeline.py ordering), so `lib/` is reliably populated by the time 1.3.5 runs.
```

**Suggested fix.** Drop `"lib"` from the tuple (matching the docstring), or keep it only for a separate "dependency corpus" and always pick the diffyscan/slither-simil targets from the first-party `src`/`contracts` subset.


## 130. [P1 similarity-fingerprint] exclude_label is path-based, so the same contract built by two toolchains is reported as a 0.95-confidence clone of itself

**File:** `src/audit_core/phases/p1_fingerprinting/similarity_fingerprint.py:387`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** Self-exclusion compares the artefact *path* (`entry["label"]`), not contract identity, so the Foundry and Hardhat artefacts of one contract (or two artefacts of the same contract under different solc profiles) are treated as two distinct contracts and reported as exact/normalised clones of each other.

**Failure scenario.** A Hardhat+Foundry hybrid repo containing both `out/Token.sol/Token.json` and `artifacts/contracts/Token.sol/Token.json` for the same `Token`. similarityFingerprints reports `cloneOf=artifacts/contracts/Token.sol/Token.json` with `confidenceScore=0.95` for the Foundry entry and the mirror-image claim for the Hardhat entry — a "clone detected" verdict where nothing was cloned. The existence of `exclude_label` shows self-comparison was meant to be suppressed; the key is just too weak.

**Evidence.**

```
Executed:
` ` `
out/Token.sol/Token.json -> cloneOf artifacts/contracts/Token.sol/Token.json conf 0.95 [('artifacts/contracts/Token.sol/Token.json','normalised-bytecode')]
artifacts/contracts/Token.sol/Token.json -> cloneOf out/Token.sol/Token.json conf 0.95 [('out/Token.sol/Token.json','normalised-bytecode')]
` ` `
(Foundry object shape with metadata `aa*3`, Hardhat string shape with metadata `bb*3` — same code section.)
```

**Suggested fix.** Key self-exclusion on the contract name (`art.stem`) in addition to the path, or de-duplicate the registry by `(stem, bytecodeHash)` before the self-comparison and record the alternate artefact paths on a single entry.


## 131. [P1 similarity-fingerprint] Quadratic artefact self-comparison writes an uncapped similarTo list into fingerprint.json (measured 199 MB)

**File:** `src/audit_core/phases/p1_fingerprinting/similarity_fingerprint.py:842`

**Severity:** medium · **Category:** performance · **Verification:** reproduced (adversarially verified)

**Claim.** The self-comparison loop is O(n²) over every build artefact and nothing caps the number of `SimilarityMatch` objects appended per entry, so a registry containing a large selector-similar cluster produces O(n²) matches that are serialised wholesale into `fingerprint.json` by the CLI/MCP wrappers.

**Failure scenario.** A repo whose `out/` holds 1200 ERC-20-shaped artefacts (token adapters/mocks, or a large vendored dependency tree — Foundry `out/` routinely has 1000–5000 JSON files once `lib/` is compiled). `run_similarity_fingerprint` returns 1200 entries carrying 1,438,800 SimilarityMatch objects; `[asdict(f) for f in sfs]` at cli.py:1456 serialises to a 199 MB `fingerprint.json`, which every later phase then re-reads via `_upstream(...)`. Pure comparison time also scales cleanly quadratically: 500→0.18 s, 1000→0.73 s, 2000→2.77 s, 4000→11.41 s.

**Evidence.**

```
Executed (1200 artefacts, ERC-20 selector sets, `deployedBytecode.object == "0x"`):
` ` `
artifacts 1200 entries 1200 matches 1438800 secs 6.8
json MB 199.1
` ` `
And the timing harness over `_compare_to_registry` alone:
` ` `
500 0.18 s
1000 0.73 s
2000 2.77 s
4000 11.41 s
` ` `
```

**Suggested fix.** Cap `similar_to` per entry (e.g. keep the top-K by similarity) and cap/短-circuit the self-comparison above a registry-size threshold, recording the truncation in `notes`. Bucketing entries by `normHash` and by selector-set minhash would remove the quadratic scan entirely.


## 132. [P1 skeleton] skeleton: any Rust/Sway/Cairo `fn` with a fixed-size array type in its signature is never elided

**File:** `src/audit_core/phases/p1_fingerprinting/skeleton.py:209`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The "bodyless declaration" guard treats the `;` inside a fixed-size array type (`[u8; 32]`) as a statement terminator, so the whole function body is emitted verbatim instead of being elided.

**Failure scenario.** A Solana/Anchor (or Sway/Cairo) source containing `pub fn verify(hash: [u8; 32], sig: &[u8]) -> bool { ...50 lines... }`: `semi = code.find(";", m.end())` finds the `;` inside `[u8; 32]`, which is before the body's `{`, so the `continue` fires. The whole body is copied into `skeleton.md`, and `files[].functions` under-counts. `[u8; 32]` / `[u8; 64]` (pubkeys, hashes, signatures) are ubiquitous in Solana code, so the token-reduction contract the module advertises silently collapses on exactly the biggest Rust files.

**Evidence.**

```
Executed:

    from audit_core.phases.p1_fingerprinting.skeleton import skeletonize
    RS = 'pub fn verify(hash: [u8; 32], sig: &[u8]) -> bool {\n    let mut acc = 0u8;\n    for b in hash.iter() {\n        acc ^= b;\n    }\n    acc == 0\n}\n\npub fn ok(x: u64) -> u64 {\n    x + 1\n}\n'
    print(skeletonize(RS, '.rs'))

Output: `verify` is printed in full (body NOT elided); only `pub fn ok(x: u64) -> u64 { /* 1 lines */ }` is elided. Same for `.sw`: `fn hash_it(data: [u64; 4]) -> b256 { ... }` passes through unchanged. `run_skeleton` on a file with both reports `'functions': 1` instead of 2.
```

**Suggested fix.** Only treat a `;` as a bodyless-declaration marker when it is not inside brackets: scan forward from `m.end()` tracking `[`/`]` (and `(`/`)`) depth and take the first depth-0 `;` or `{`, rather than using two independent `str.find` calls.


## 133. [P1 source-level-arch-viz] `run_sol2uml_class` infers success from file existence, never the return code — a stale diagram from a previous run is reported as freshly generated

**File:** `src/audit_core/phases/p1_fingerprinting/source_level_arch_viz.py:132`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** The function checks only `out_file.exists() and out_file.stat().st_size > 0`; `result.returncode` is ignored, and the output file is never cleared before the run, so any pre-existing `sol2uml-class.svg` makes a failed invocation look successful.

**Failure scenario.** An audit is re-run after a contract edit introduces syntax sol2uml cannot parse. sol2uml exits 1 with `Error: Failed to parse solidity code` and writes nothing, but last run's `<out>/p1_fingerprinting/visualizations/sol2uml-class.svg` is still on disk, so the phase logs `sol2uml class diagram generated` and emits a `VisualizationEntry` pointing at a diagram of the *old* source. The auditor reviews an out-of-date architecture picture believing it reflects the code under review.

**Evidence.**

```
Executed (scratchpad/t9.py) with a pre-seeded stale SVG and `run` mocked to return `returncode=1, stderr="Error: Failed to parse solidity code"`:
` ` `
[1.7.1] sol2uml class diagram generated
entry: VisualizationEntry(tool='sol2uml', scope='src', format='svg', path='sol2uml-class.svg')
content still: <svg>STALE DIAGRAM FROM LAST WEEK</svg>
` ` `
`run_forge_flatten` (line 400) does check `result.returncode == 0`; this one does not. `run_surya_graph`/`run_surya_inheritance`/`run_solgraph`/`run_sol2seq` likewise trust stdout without checking the exit code, so a partially-written graph from a failing run is recorded as complete.
```

**Suggested fix.** Unlink `out_file` before invoking sol2uml and require `result.returncode == 0` in addition to the size check; add a `returncode == 0` guard (or at least a recorded warning) to the other runners.


## 134. [P1 source-level-arch-viz] solgraph / sol2seq / forge-flatten use an unfiltered `rglob("*.sol")`, so vendored deps and build output are graphed and one subprocess is spawned per dependency file

**File:** `src/audit_core/phases/p1_fingerprinting/source_level_arch_viz.py:306`

**Severity:** medium · **Category:** performance · **Verification:** reproduced (adversarially verified)

**Claim.** `run_solgraph` (306), `run_sol2seq` (340) and `run_forge_flatten` (382) call `list(source_root.rglob("*.sol"))` instead of the `_in_scope_sol_files` helper added for #1768, so when `find_source_root` falls back to the repo root they process `lib/`, `node_modules/`, `out/` etc. — one 60-second-timeout subprocess per file — and emit out-of-scope entries into `callGraphs`/`sequenceDiagrams`.

**Failure scenario.** A monorepo whose sources live in `packages/core/contracts/` (no top-level `src`/`contracts`), with `lib/forge-std` and `node_modules/@openzeppelin` present. `find_source_root` returns the repo root; solgraph is then invoked once per dependency file (an OZ + forge-std checkout is ~400 `.sol` files → up to 400×60 s of subprocess wall time), and the resulting `callGraphs` list is dominated by dependency graphs that Phase 1.7.5 then folds into the call-edge set, skewing every cross-contract statistic.

**Evidence.**

```
Executed (scratchpad/t5.py) on a repo with `packages/core/contracts/Vault.sol`, `lib/forge-std/src/Test.sol`, `node_modules/@openzeppelin/.../ERC20.sol`, `out/Vault.sol/Vault.json.sol`:
` ` `
source_root == repo: True
solgraph invocations: 5 scopes: ['packages/core/contracts/Vault.sol', 'out/Vault.sol', 'out/Vault.sol/Vault.json.sol', 'node_modules/@openzeppelin/contracts/token/ERC20.sol', 'lib/forge-std/src/Test.sol']
sol2seq scopes: [same 5]
forge-flatten scopes: [same 5]
surya argv files: ['/tmp/.../packages/core/contracts/Vault.sol']   <- filtered correctly
` ` `
Note `out/Vault.sol` is a *directory* (Foundry artifact layout) and is still handed to solgraph as a file path, because `rglob("*.sol")` matches directories too.
```

**Suggested fix.** Replace the three `list(source_root.rglob("*.sol"))` calls with `_in_scope_sol_files(repo, source_root)` and add an `f.is_file()` guard inside that helper.


## 135. [P1 source-level-arch-viz] Soroban module identity is the bare file stem, so a multi-crate workspace (every crate is `src/lib.rs`) collapses to one node and yields an empty call graph

**File:** `src/audit_core/phases/p1_fingerprinting/source_level_arch_viz.py:514`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `mod_name = fpath.stem` and `all_mods = {fpath.stem for fpath in files}` key modules by filename only, so all crates in the canonical Cargo workspace layout (`contracts/<crate>/src/lib.rs`) map to the single stem `lib`; `XxxClient::new` cross-contract calls can then never resolve to a target and no edges are emitted at all.

**Failure scenario.** Repo `contracts/oapp/src/lib.rs` containing `let c = EndpointClient::new(&e, &a);` and `contracts/endpoint/src/lib.rs`. `all_mods == {"lib"}`; `_resolve_client("Endpoint")` tries `endpoint` against `snake_to_mod == {"lib": "lib"}` — direct, prefix-strip, collapsed and prefix matches all fail — so no edge is produced, `_generate_soroban_mermaid_call_graph` returns `""`, no `soroban-call-graph.mmd` is written, and `callGraphs` is empty for a workspace whose cross-contract calls are the whole point of the diagram.

**Evidence.**

```
Executed (scratchpad/t2.py case A) on a real temp repo with those two files:
` ` `
A files: ['contracts/endpoint/src/lib.rs', 'contracts/oapp/src/lib.rs']
A stems: ['lib', 'lib']
A graph: ''
` ` `
Same collapsing also merges two different crates' clients into one `module_clients["lib"]` bucket (line 518) when edges do resolve, misattributing callers.
```

**Suggested fix.** Derive the module name from the crate/package directory when the stem is `lib`/`mod` (e.g. use `fpath.parent.parent.name` for `<crate>/src/lib.rs`, `fpath.parent.name` for `mod.rs`), or key modules by their repo-relative dotted path; keep a lookup from crate name → node id for `_resolve_client`.


## 136. [P1 source-level-arch-viz] `_resolve_client` prefix fallback maps the soroban-sdk `TokenClient` onto any local module whose name starts with the same text, inventing cross-contract edges

**File:** `src/audit_core/phases/p1_fingerprinting/source_level_arch_viz.py:556`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** After exact/collapsed matching fails, `_resolve_client` accepts any module whose stem merely starts with (or is a prefix of) the client's snake_case name, so SDK-provided clients that correspond to no local module are attached to unrelated modules.

**Failure scenario.** `src/vault.rs` contains the ubiquitous Soroban SEP-41 call `let t = TokenClient::new(&e, &addr);` (from `soroban_sdk::token`), and the repo also has an unrelated helper `src/token_utils.rs`. `_resolve_client("Token")` → snake `token`; the `elif key.startswith(snake)` branch matches `token_utils`, so the diagram claims `vault --> token_utils`, i.e. a cross-contract call that does not exist. The auditor reading the Phase-1 architecture map (and Phase 1.7.5, which turns these edges into cross-contract facts) is pointed at a fabricated trust boundary.

**Evidence.**

```
Executed (scratchpad/t2.py case B):
` ` `
flowchart TD
    vault["vault"]
    token_utils["token_utils"]
    vault --> token_utils
` ` `
```

**Suggested fix.** Drop the loose prefix/`startswith` fallback (or require the module stem to be an exact or collapsed match), and keep a small allow-list of SDK client names (`TokenClient`, `StellarAssetClient`, …) that should map to an explicit external node instead of a local module.


## 137. [P1 source-level-arch-viz] A supertrait bound with a `where` clause is emitted verbatim as a Mermaid class name, producing a syntactically broken classDiagram

**File:** `src/audit_core/phases/p1_fingerprinting/source_level_arch_viz.py:639`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_RS_TRAIT_SUPER` captures everything up to `{` as the bound list; the per-part cleanup only strips generics and `::` paths, so a `where` clause (or any multi-word remainder) becomes a "trait name" containing spaces, commas and newlines that is written straight into `class <name> { <<trait>> }` and `<child> --|> <parent>`.

**Failure scenario.** `src/traits.rs` containing valid Rust:
```rust
pub trait Vault: Base
where
    Self: Sized,
{ fn deposit(&self); }
```
produces `class Base\nwhere\n    Self: Sized, { <<trait>> }` in `soroban-trait-diagram.mmd`. The file is not renderable Mermaid, so the entire inheritance diagram for the target fails to display (and the `Base` node is never actually created), while `inheritanceGraphs` still advertises the artifact as generated.

**Evidence.**

```
Executed (scratchpad/t4.py) — actual output:
` ` `
classDiagram
    class Vault { <<trait>> }
    class Base
where
    Self: Sized, { <<trait>> }
    class MyVault
    MyVault ..|> Vault
    Vault --|> Base
where
    Self: Sized,
` ` `
The flowchart path sanitizes ids/labels via `_mermaid_node_id`/`_mermaid_label` (lines 477-494); the classDiagram path applies neither.
```

**Suggested fix.** Cut the bound list at the first `where` (and at any newline/`,`), then validate each parent with `re.fullmatch(r"[A-Za-z_]\w*", parent)` before emitting; run every classDiagram identifier through `_mermaid_node_id` as the flowchart does.


## 138. [P1 source-level-arch-viz] Soroban visualization entries record paths relative to the output dir while graph_analysis joins them to <output>/visualizations — the whole trait-analysis branch is dead

**File:** `src/audit_core/phases/p1_fingerprinting/source_level_arch_viz.py:727`

**Severity:** medium · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** The Soroban branch writes `path=str(out_path.relative_to(output_dir))` (→ `visualizations/soroban-trait-diagram.mmd`) while every EVM runner passes `viz_dir` as its `output_dir` and therefore records a viz-relative path; `run_graph_analysis` resolves `viz_dir / rel_path`, producing `<out>/visualizations/visualizations/…` for the Soroban entries only.

**Failure scenario.** A Soroban audit produces `p1_fingerprinting/visualizations/soroban-trait-diagram.mmd` and a visualizations.json entry `{"format":"mermaid","path":"visualizations/soroban-trait-diagram.mmd"}`; graph-analysis logs `trait diagram not found: visualizations/soroban-trait-diagram.mmd` and returns an empty `traitAnalysis` — every trait/auth/upgrade-topology analysis in Phase 1.7.5 is unreachable on the only ecosystem that produces classDiagrams. The Soroban Mermaid call graph is lost the same way.

**Evidence.**

```
Executed. Wrote a valid classDiagram to `out2/visualizations/soroban-trait-diagram.mmd`, passed `path='visualizations/soroban-trait-diagram.mmd'` (exactly what source_level_arch_viz.py:727/740/759 records) and `output_dir=Path('out2')`; log: `trait diagram not found: …`, `traitSurface: []`. Contrast run_surya_graph (source_level_arch_viz.py:175) and run_evm_cfg_builder (bytecode_arch_viz.py:143), which receive `viz_dir` as their `output_dir` and so record `surya-call-graph.dot` / `evm-cfg-<addr>.dot`.
```

**Suggested fix.** In `_run_soroban_arch_viz`, record `str(out_path.relative_to(viz_dir))` so Soroban entries use the same viz-relative convention as every other producer.


## 139. [P1 source-level-arch-viz] Re-running Phase 1.7.1 silently wipes storageMaps / cfgs / dfgs / decompilations / flattenedFiles from visualizations.json

**File:** `src/audit_core/phases/p1_fingerprinting/source_level_arch_viz.py:873`

**Severity:** medium · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** The orchestrator builds a fresh `Visualizations` and, despite the comment `# Preserve existing fields`, copies only `notes` from *existing_viz*; the CLI/MCP wrapper then overwrites the whole `visualizations.json`, destroying the storage maps, CFGs, DFGs, decompilations and flattened files written by Phase 1.7.2 / 1.7.3 / 3.1.4.

**Failure scenario.** Run the full pipeline (1.7.1 → 1.7.2 storage maps → 1.7.3 decompilations → 3.1.4 slither CFG/DFG), then re-run `/fingerprint` or `mcp__audit-core__source_level_arch_viz` (a normal thing to do after installing a missing binary). `_cmd_source_level_arch_viz` (cli.py:1505) writes `result.to_dict()` over `visualizations.json`, and `storageMaps`, `cfgs`, `dfgs`, `decompilations` all become `[]`; with `skip_tools=True` even the previously generated `flattenedFiles` are lost. Phase 1.7.5 graph analysis and the Phase 8 report then see no CFG/DFG/storage artifacts.

**Evidence.**

```
Executed (scratchpad/t8.py) with an `existing_viz` containing one entry in each list and `skip_tools=True`:
` ` `
storageMaps: [] cfgs: [] dfgs: [] decomp: [] flattened: [] notes: keep me
` ` `
Every sibling module does preserve the other fields: `storage_layout_viz.py:470-474,502-506` and `bytecode_arch_viz.py:493` copy `callGraphs/inheritanceGraphs/sequenceDiagrams/notes`, and `viz_arch_extraction.py:462-480` explicitly re-hydrates `storageMaps/decompilations/flattenedFiles`. Only this module drops them. The Soroban branch (lines 765-773) has the same defect and additionally hardcodes `flattenedFiles=[]`.
```

**Suggested fix.** In both branches copy forward the fields this phase does not own — `storageMaps`, `cfgs`, `dfgs`, `decompilations`, and (when `skip_tools` or when nothing was produced) `flattenedFiles` — from `existing_viz`, mirroring `viz_arch_extraction.run_viz_arch_extraction`.


## 140. [P1 source-level-arch-viz] visualizations.json producers overwrite each other — flattenedFiles/cfgs/decompilations are lost

**File:** `src/audit_core/phases/p1_fingerprinting/source_level_arch_viz.py:873`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** Three p1 tools write the same visualizations.json but each preserves a different subset of the existing fields, so running them in the documented order silently deletes artefacts the previous one produced.

**Failure scenario.** Documented p1 order is 1.7.1 source-level-arch-viz → 1.7.2 storage-layout-viz → 1.7.3 bytecode-arch-viz, all writing `p1_fingerprinting/visualizations.json` (cli.py:1505, 1552, 1596).
1. `source-level-arch-viz` writes `callGraphs`, `inheritanceGraphs`, `sequenceDiagrams`, `flattenedFiles` and preserves only `notes` from existing_viz (source_level_arch_viz.py:873-875) — so if bytecode/storage ran first, their `storageMaps`/`cfgs`/`decompilations` are wiped.
2. `storage-layout-viz` (storage_layout_viz.py:503) preserves only `("callGraphs","inheritanceGraphs","sequenceDiagrams","notes")` — so the `flattenedFiles` written in step 1 are deleted.
3. `bytecode-arch-viz` (bytecode_arch_viz.py:493) preserves `("callGraphs","inheritanceGraphs","sequenceDiagrams","storageMaps","notes")` — `flattenedFiles` are deleted again.
Running the three in order therefore ends with `flattenedFiles: []` even though forge flatten produced entries, and any `dfgs` entry is unrecoverable (no producer preserves it).

**Evidence.**

```
storage_layout_viz.py:502-505:
` ` `
    if existing_viz:
        for key in ("callGraphs", "inheritanceGraphs", "sequenceDiagrams", "notes"):
` ` `
bytecode_arch_viz.py:492-494:
` ` `
        for key in ("callGraphs", "inheritanceGraphs", "sequenceDiagrams",
                     "storageMaps", "notes"):
` ` `
source_level_arch_viz.py:873-875 preserves only `notes`. The union of `models.Visualizations` fields is {callGraphs, inheritanceGraphs, sequenceDiagrams, flattenedFiles, storageMaps, cfgs, dfgs, decompilations, notes}; no producer preserves `flattenedFiles` or `dfgs`.
```

**Suggested fix.** Factor one `merge_visualizations(existing: dict, produced: Visualizations) -> Visualizations` helper that carries forward every field the producer did not populate (iterate `dataclasses.fields(Visualizations)`), and call it from all three run_* functions.


## 141. [P1 storage-layout-viz] solc type identifiers embed AST ids, so any user-defined-type state variable is falsely reported as a critical `type-changed` collision

**File:** `src/audit_core/phases/p1_fingerprinting/storage_layout_viz.py:771`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** Pass 1 compares the raw solc `type` string with `b["type"] != h["type"]`; for user-defined types solc encodes the declaration's AST id into that string (`t_contract(IERC20)1234`, `t_struct(Position)5678_storage`, `t_enum(Status)42`), and that id shifts whenever anything earlier in the compilation unit changes — so an identical variable is reported as a critical slot collision and the upgrade is declared unsafe.

**Failure scenario.** Same contract, same slot, same variable `IERC20 public token;` — base layout entry type `t_contract(IERC20)1234`, head layout entry type `t_contract(IERC20)1290` (an import or a preceding declaration was added in the head revision). diff_storage_layouts emits change='type-changed', risk='critical', a `newSlotCollisions` entry, and safe=False for a completely layout-preserving upgrade.

**Evidence.**

```
Executed: base `{"contract":"src/V.sol:V","slot":"0","label":"token","type":"t_contract(IERC20)1234","offset":0}` vs head with `...)1290` -> `E [('type-changed', 'critical')] ['src/V.sol:V: slot 0 offset 0: token:t_contract(IERC20)1234 -> token:t_contract(IERC20)1290'] safe= False`. Nothing in `_parse_storage_json` (lines 551-561) normalises the type identifier, and the `types` map that would give the canonical encoding is discarded.
```

**Suggested fix.** Normalise type identifiers before comparison — strip the AST id from `t_contract(X)<id>` / `t_struct(X)<id>_storage` / `t_enum(X)<id>` (e.g. `re.sub(r'\)(\d+)(?=_storage|_memory|$|\))', ')', typ)`) — or resolve types through the layout's `types` map and compare `(encoding, numberOfBytes, label)`.


## 142. [P1 storage-layout-viz] Wholesale __gap removal leaves safe=True — the bidirectional footprint check is missing from the fallback branch

**File:** `src/audit_core/phases/p1_fingerprinting/storage_layout_viz.py:917`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** When a contract's `__gap` is deleted entirely, `head_gap_start` is absent, so the code falls into the one-directional `shrink < added` fallback, which never fires for a shrink with no additions; the removal diff is only `medium` risk, so `safe` stays True for an upgrade that shrinks the contract's reserved footprint by 50 slots.

**Failure scenario.** base = {"storage":[{slot 0 owner t_address C},{slot 1 __gap t_array(t_uint256)50_storage C}]}, head = {"storage":[{slot 0 owner t_address C}]} (the gap deleted). Reserved footprint drops from 51 to 1 slot, shifting every variable of any contract that inherits C by 50 slots. diff_storage_layouts returns safe=True.

**Evidence.**

```
Executed: `diff_storage_layouts(base, head)` -> `A safe= True diffs= [('removed', 'medium')] gapEx= ['slot 1: gap variable removed'] gapUnder= [] notes= '1 diffs (0 critical, 0 high); 1 gap slots consumed'`. The both-present branch (lines 896-914) is bidirectional (`added == shrink` else flag either way), but the wholesale add/remove fallback at lines 915-923 only keeps `if shrink < added:`. `gapExhausted` is also excluded from the `safe` expression at lines 933-937.
```

**Suggested fix.** In the fallback branch flag both directions (`if shrink != added: ...`), i.e. treat a gap that disappears (or appears) without a matching change in appended slots as a footprint change; and/or include `gap_exhausted` in the `safe` conjunction at line 933.


## 143. [P1 storage-layout-viz] Orchestrator drops flattenedFiles / cfgs / dfgs / decompilations from visualizations.json (data loss)

**File:** `src/audit_core/phases/p1_fingerprinting/storage_layout_viz.py:1044`

**Severity:** medium · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** `run_storage_layout_viz` rebuilds `Visualizations` from scratch and copies back only `callGraphs`, `inheritanceGraphs`, `sequenceDiagrams`, `notes`; the CLI/MCP entry points then overwrite `visualizations.json` wholesale, so the `flattenedFiles` produced by phase 1.7.1 and any `cfgs`/`dfgs`/`decompilations` already present are silently erased.

**Failure scenario.** Run `audit-core source-level-arch-viz` (1.7.1) — visualizations.json now has `flattenedFiles: [{tool: forge-flatten, ...}]`. Then run `audit-core storage-layout-viz` (1.7.2, the documented next step). The rewritten visualizations.json has `flattenedFiles: []`; the flattened-source inventory is gone for every downstream consumer (render.py, p3 viz_arch_extraction).

**Evidence.**

```
Executed end-to-end with existing_viz containing flattenedFiles/cfgs/dfgs/decompilations and skip_tools=True -> `flattenedFiles: []  cfgs: [] dfgs: [] decompilations: []  callGraphs kept: [{'tool': 'surya'}]`. cli.py:1556 and mcp_server.py:998 both write `result.to_dict()` over `p1_fingerprinting/visualizations.json`. That the loss is unintended is shown by the sibling modules: bytecode_arch_viz.py:493 preserves `storageMaps`, and p3 viz_arch_extraction.py:462-480 explicitly preserves `storageMaps`/`decompilations`/`flattenedFiles`.
```

**Suggested fix.** Extend the preserve list at line 1044 (and the identical list at line 471/503 in the Soroban path) to every Visualizations field this module does not produce: `flattenedFiles`, `cfgs`, `dfgs`, `decompilations`.


## 144. [P1 structural-fingerprint] `detect_function_boundaries` scans the whole bytecode, so ERC-165 interface IDs and magic constants are reported as function selectors

**File:** `src/audit_core/phases/p1_fingerprinting/structural_fingerprint.py:435`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The PUSH4 scan is not restricted to the dispatcher region, and `_find_dispatch_target` accepts any `EQ … JUMPI` within 6 instructions, so every `bytes4`/uint32 equality comparison inside a function body is recorded as a `FunctionBoundary`.

**Failure scenario.** Any OZ ERC-721: `supportsInterface` compiles `interfaceId == type(IERC721).interfaceId` to `DUP1; PUSH4 80ac58cd; EQ; ISZERO; PUSH2 <tag>; JUMPI`. The four ERC-165 interface IDs 01ffc9a7 / 80ac58cd / 5b5e139f / d9b67a26 are emitted as `functionBoundaries` entries. They then flow into p2 `review_planning.py:126-134`, which emits each as an `entryPoint` for manual review, and into `classify_contract` as spurious selectors. Same for any `require(magic == 0xdeadbeef)`.

**Evidence.**

```
Executed against the real functions in the scratchpad:
  code = ('80' '63'+iid+'14' '15' 'PUSH2 tag' '57') for iid in [01ffc9a7, 80ac58cd, 5b5e139f, d9b67a26]
  [erc165-FP] boundaries reported as *functions*: [('01ffc9a7','0x20'), ('80ac58cd','0x30'), ('5b5e139f','0x40'), ('d9b67a26','0x50')]
  code2 = '63deadbeef14 610030 57 00'
  [magic-FP] ['deadbeef']
The existing tests only exercise the two-selector synthetic dispatcher, so this class is unpinned.
```

**Suggested fix.** Bound the scan to the dispatcher: stop at the first `JUMPDEST` that is a resolved dispatch target (or at the first CALLDATALOAD/SHR selector-extraction prologue's terminating fallback JUMP), and/or require the PUSH4 to be preceded by a `DUP1`/`DUP2` of the shifted calldata selector. A cheaper mitigation: require the `EQ` to be immediately adjacent (`push4_idx+1` or `+2`) and reject boundaries whose `entryBlock` is not a JUMPDEST offset.


## 145. [P1 structural-fingerprint] `"cache" in p.parts` matches ancestor directories of the repo, silently discarding every Foundry artifact

**File:** `src/audit_core/phases/p1_fingerprinting/structural_fingerprint.py:627`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_find_foundry_artifacts` rejects any artifact whose *absolute* path contains a component named `cache`; since `p` comes from `(repo/"out").rglob(...)` it includes every ancestor component, so a repo checked out anywhere under a `cache` directory yields zero artifacts and the whole phase silently produces nothing.

**Failure scenario.** The target repo is cloned to `~/.cache/audit-core/myrepo` (or any CI workspace under `/var/cache/...`, `/home/runner/.cache/...`). `_find_foundry_artifacts` returns `[]`, `run_structural_fingerprint` returns `[]`, `fingerprint.json["structuralFingerprints"]` is empty, and p2 `review_planning` / `trust_boundaries` see no entry points, no CREATE2 factory boundary, no delegatecalls — a clean "nothing found" verdict with no `skippedReason` and no log line explaining it.

**Evidence.**

```
Executed in the scratchpad against the real function: built `<tmp>/cache/myrepo/out/Token.sol/Token.json` with a valid dispatcher bytecode →
  [cache-parts] artifacts found under .../cache/myrepo: []
  [cache-parts] structural fingerprints emitted: 0
Control at `<tmp>/ok/myrepo` with the identical artifact →
  [cache-parts] control artifacts: 1 ; control fingerprints: 1 funcs= 2
Note the filter can never do anything useful: `p` is always under `repo/out/`, and Foundry's cache lives at `repo/cache`, a sibling of `out/` — so the clause only ever produces this false negative.
```

**Suggested fix.** Test the path *relative to `out_dir`*, not the absolute path: `rel = p.relative_to(out_dir); if "cache" in rel.parts: continue` — or simply drop the `cache` clause, since `out/` never contains Foundry's cache.


## 146. [P1 structural-fingerprint] Every JSON under `out/` is parsed and fingerprinted — dependency, test and build-info artifacts included, with no scope filter or size guard

**File:** `src/audit_core/phases/p1_fingerprinting/structural_fingerprint.py:833`

**Severity:** medium · **Category:** performance · **Verification:** reproduced (adversarially verified)

**Claim.** `_find_foundry_artifacts` returns every `out/**/*.json`, and the orchestrator `json.loads(art.read_text())`s and fully analyses each one, with no cross-check against `scope["inScope"]` and no file-size cap.

**Failure scenario.** A typical Foundry repo with forge-std + OpenZeppelin compiles 800-2000 artifacts into `out/` (test helpers, `Vm.json`, every OZ contract, every interface). All of them are disassembled and appended to `results`, so `fingerprint.json["structuralFingerprints"]` contains ~1500 entries — most of them out-of-scope dependencies — each carrying a `storageAccesses` list with one entry per SLOAD/SSTORE (hundreds for a large contract). p2 `review_planning.py:126` then emits an `entryPoint` for every recovered boundary of every dependency. If `build_info` is enabled, `out/build-info/<hash>.json` (tens to hundreds of MB of compiler input/output) is read entirely into memory and JSON-parsed only to yield `""`.

**Evidence.**

```
Read lines 620-630 and 833-902: the only exclusions are `.dbg.`, `debug` in the name, and the (broken) `cache` component check — nothing about `build-info`, `lib/`, `test/`, or `scope["inScope"]`. Contrast line 911 in the same function, `for sol_file in sol_files[:20]:  # cap to avoid long runs`, which shows the author was aware of this cost for pyrometer but not for artifacts.
```

**Suggested fix.** Skip `out/build-info/**`, and filter artifacts against `scope["inScope"]` / the source paths the p1 fingerprint already resolved (the artifact's `metadata.settings.compilationTarget` or the `out/<Source>.sol/` directory name maps back to the source file). Add a size guard (e.g. skip files > 8 MB) before `read_text()`.


## 147. [P1 structural-fingerprint] Unlinked-library bytecode (`__$…$__` placeholder) silently yields an all-zero fingerprint with no note and empty classification

**File:** `src/audit_core/phases/p1_fingerprinting/structural_fingerprint.py:932`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `disassemble` returns `[]` for any bytecode that isn't pure hex; `_analyze_bytecode` then returns `sf` untouched, so a contract with unlinked library placeholders is appended to the results as a fully-analysed-looking entry with `dangerousOpcodes=[]`, `delegatecalls=[]`, `classification=""` and no explanation.

**Failure scenario.** A Foundry project that uses `library Math` with external functions: `out/Vault.sol/Vault.json` has `deployedBytecode.object == "6080604052 73 __$5a1b…$__ 5af4 00"` (the `DELEGATECALL` library stub is right there in the object). `_is_empty_bytecode` is False so it is not skipped; `bytes.fromhex` raises ValueError; `disassemble` returns `[]`; the emitted fingerprint claims zero delegatecalls, zero storage accesses and an empty CFG for a contract that delegatecalls a library. `classification` is left `""` rather than the `"unknown"` every successful path produces, so consumers cannot even distinguish the two.

**Evidence.**

```
Executed in the scratchpad:
  lib = '6080604052' + '73' + '__$5a1b2c3d4e5f60718293a4b5c6d7e8f900$__' + '5af4' + '00'
  [unlinked] disassemble -> []
  [unlinked] entries: 1
     classification='' dangerous=[] delegatecalls=0 cfg=CfgSummary(totalBlocks=0, totalEdges=0, unreachableBlocks=0, backEdges=0) notes='out/Vault.sol/Vault.json' conf='low'
```

**Suggested fix.** In `_analyze_bytecode`, when `instructions` is empty but `bytecode_hex` is non-empty, record the reason on the artifact (e.g. `sf.notes += " | bytecode not disassemblable (unlinked library placeholders?)"`, `sf.classification = "unknown"`), or resolve placeholders by substituting a dummy 20-byte address (`re.sub(r'__\\$[0-9a-fA-F]{34}\\$__', '00'*20, obj)`) before disassembly.


## 148. [P1 surface-scan] BUCKET_DISCRIMINATORS makes Compound-style timelocks and non-Synthetix staking unclassifiable

**File:** `src/audit_core/phases/p1_fingerprinting/surface_scan.py:74`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** governance-timelock requires the token `quorum` and staking-rewards requires `rewardPerToken`/`earned`, but a standalone Timelock has no quorum and MasterChef-style staking uses `pendingRewards`/`accRewardPerShare`, so both classes return an empty category and lose all category-driven downstream routing.

**Failure scenario.** A Compound `Timelock.sol` with `queueTransaction`/`cancelTransaction`/`executeTransaction`/`setDelay` matches the distinct signals {queue, execute} but has no `quorum`, so `_resolve_categories` drops it and fp.category == '' — the target is reported as unclassified and no governance/timelock lane is routed. Likewise a MasterChef-style `StakingPool` with `stake`/`unstake`/`claim`/`pendingRewards`/`accRewardPerShare` matches {stake, unstake, claim} but not {rewardPerToken, earned}, and is also left unclassified.

**Evidence.**

```
Executed:
` ` `
Compound Timelock categories: []
MasterChef-style staking categories: []
Governor categories: ['governance-timelock']   # only the quorum-bearing Governor survives
` ` `
```

**Suggested fix.** Broaden the discriminator sets to the real vocabulary of each class — governance-timelock: `quorum`, `queueTransaction`, `getMinDelay`, `TimelockController`, `castVote`; staking-rewards: `rewardPerToken`, `earned`, `pendingRewards`, `accRewardPerShare`, `rewardRate` — or split 'timelock' out of the governance bucket.


## 149. [P1 surface-scan] ERC-721 asserted for any contract that calls SafeERC20.safeTransferFrom

**File:** `src/audit_core/phases/p1_fingerprinting/surface_scan.py:83`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The ERC-721 pattern includes the bare token `safeTransferFrom`, which is also OpenZeppelin SafeERC20's ERC-20 helper, so every protocol that pulls ERC-20 tokens with SafeERC20 is fingerprinted as implementing ERC-721.

**Failure scenario.** A pure ERC-20 lending pool:
```solidity
using SafeERC20 for IERC20;
function supply(IERC20 t, uint a) external { t.safeTransferFrom(_msgSender(), address(this), a); }
```
fp.ercsDetected == ['ERC-20','ERC-2771','ERC-721']. Downstream every ercsDetected consumer (p2 trust_boundaries/environment_audit/threat_tooling, p3 custom_pattern_matching, p5 automated_test_prep mock selection, p6 economic_modeling) routes an NFT lane and the report tells the client the protocol implements ERC-721. The same token also makes ERC-721 fire on any ERC-1155-only contract.

**Evidence.**

```
Executed the snippet above through `_scan_source_content` — output `ercs: ['ERC-20', 'ERC-2771', 'ERC-721']`.
```

**Suggested fix.** Drop the bare `safeTransferFrom` alternative (ERC-721 is already keyed on `ownerOf|tokenURI|ERC721`), or require the 721 arity, e.g. `safeTransferFrom\\s*\\(\\s*address[^)]*uint256\\s+tokenId`.


## 150. [P1 surface-scan] ERC-2771 asserted for any contract that calls OpenZeppelin's _msgSender()

**File:** `src/audit_core/phases/p1_fingerprinting/surface_scan.py:95`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The ERC-2771 pattern matches the bare token `_msgSender`, which is defined by OpenZeppelin's Context and used by every contract inheriting Ownable/ERC20/AccessControl, so a target with no trusted forwarder and no meta-transaction surface is fingerprinted as ERC-2771.

**Failure scenario.** ```solidity
contract Pool is Ownable {
    function supply(IERC20 t, uint a) external { t.safeTransferFrom(_msgSender(), address(this), a); }
}
```
fp.ercsDetected contains 'ERC-2771'. Phase 2/3 consumers (trust_boundaries.py:136, custom_pattern_matching.py:363, threat_tooling.py:1193) then reason about a trusted-forwarder / meta-tx trust boundary and a `_msgSender()` spoofing surface that does not exist, adding noise to the threat model and the report's standards list.

**Evidence.**

```
Executed `_scan_source_content` on the snippet above -> `ercs: ['ERC-20', 'ERC-2771', 'ERC-721']`. `_msgSender` alone is the sole trigger.
```

**Suggested fix.** Require the actual ERC-2771 surface: `trustedForwarder|isTrustedForwarder|ERC2771|_msgSender\\s*\\(\\)\\s*internal\\s+view\\s+virtual\\s+override` — i.e. only count `_msgSender` when the contract *overrides* it, not when it merely calls it.


## 151. [P1 surface-scan] ASSEMBLY_PATTERN cannot match `assembly ("memory-safe") {` — assemblyUsed is a systematic false negative

**File:** `src/audit_core/phases/p1_fingerprinting/surface_scan.py:105`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The regex `\bassembly\s*\{` requires the opening brace to follow `assembly` with only whitespace, so the Solidity >=0.8.13 memory-safe annotation form `assembly ("memory-safe") { ... }` never matches and fp.assemblyUsed stays False.

**Failure scenario.** A Solady/OZ-style library whose only inline assembly is written as `assembly ("memory-safe") { mstore(0x14, to) }` — the dominant modern spelling — yields fp.assemblyUsed == False. Phase 2 environment_audit.py:586 (`if fingerprint.get("assemblyUsed")`) then never emits the "Inline assembly operates within expected memory/stack bounds" environment assumption, so the assembly trust assumption silently disappears from the threat model for an assembly-heavy target.

**Evidence.**

```
Executed:
` ` `
f.write_text('library SafeTransferLib { function safeTransfer(...) internal { assembly ("memory-safe") { mstore(0x14, to) } } }')
print(_scan_source_content([f])[2])
-> assemblyUsed for memory-safe assembly: False
` ` `
Consumer confirmed at src/audit_core/phases/p2_threat_modeling/environment_audit.py:586.
```

**Suggested fix.** `ASSEMBLY_PATTERN = re.compile(r"\\bassembly\\s*(?:\\(\"[^\"]*\"\\)\\s*)?\\{")` — or simply `r"\\bassembly\\s*[({]"`.


## 152. [P1 surface-scan] Root-level Rust tests/ directory is classified as source

**File:** `src/audit_core/phases/p1_fingerprinting/surface_scan.py:215`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** The test predicate checks `"/tests/" in rel` on a repo-relative path, so the canonical single-crate Cargo integration-test directory at the repo root (`tests/foo.rs`, whose relative path has no leading slash) is never matched and is counted as project source.

**Failure scenario.** Soroban repo with `src/lib.rs` and `tests/integration.rs` (the standard single-crate layout). `_classify_rs_files` returns src == ['src/lib.rs', 'tests/integration.rs'], test == []. fp.scope.sourceContracts and nSLOC include the integration test file, testContracts reports 0, and the test file's tokens feed `_scan_soroban_content` category detection and the panic/unwrap counts (tests are full of `.unwrap()`), inflating fp.unwrapCount and fp.panicCount that Phase 2 uses for the panic-DoS trust boundary.

**Evidence.**

```
Executed:
` ` `
src,test,dep = _classify_rs_files(r, r/'src')
rust root tests: src= ['src/lib.rs', 'tests/integration.rs'] test= []
` ` `
The existing test tests/test_surface_scan.py::test_classify_rs_files only covers the nested `contracts/endpoint/tests/` case, which does have leading slashes, so this is unguarded.
```

**Suggested fix.** Classify on path components: `parts = f.relative_to(repo).parts; if "tests" in parts or "test" in parts or f.name.startswith("test_")`. Same for the `target/`/`.cargo/`/`node_modules/` dep check.


## 153. [P1 surface-scan] _count_nsloc_native leaks block-comment state across files, zeroing every file after an unterminated /*

**File:** `src/audit_core/phases/p1_fingerprinting/surface_scan.py:228`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `in_block_comment` is initialised once before the file loop instead of per file, so one source file that ends inside a block comment makes every subsequent file in the list count 0 lines; separately, a block comment opened after code on the same line is never tracked, over-counting the comment body.

**Failure scenario.** (a) Cross-file leak: files = [A.sol, B.sol] where A.sol is `contract A {\n/* unterminated`. Counting A alone gives 1 and B alone gives 4, but `_count_nsloc_native([A,B])` returns 1 — B's 4 lines are silently discarded, and so is every file after it (rglob order is arbitrary, so which files vanish is not even stable). (b) `uint x = 1; /* start\nstill comment */\nuint y = 2;` returns 3 instead of 2 because the trailing `/*` does not set the flag. This is the default nSLOC path whenever tokei/cloc are absent AND unconditionally whenever a scope filter is active (line 635), and the same function is imported by p0 effort_estimation.py:135 to compute the review-day budget.

**Evidence.**

```
Executed:
` ` `
nsloc A alone: 1
nsloc B alone: 4
nsloc [A,B]: 1 (expected 5)
nsloc C: 3 (expected 2)   # 'uint x = 1; /* start' case
` ` `
```

**Suggested fix.** Move `in_block_comment = False` inside the `for f in files:` loop, and scan each line for `/*` / `*/` positionally (track the flag from any `/*` occurrence, not only a line-leading one).


## 154. [P1 surface-scan] Soroban category resolution still uses raw hit counts, not distinct signals — the #1963 fix was never applied to the Rust path

**File:** `src/audit_core/phases/p1_fingerprinting/surface_scan.py:562`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** _scan_soroban_content increments a per-(file,signal) counter and asserts a category at count >= 2, so two files each matching one generic token — or one file matching two generic tokens — mislabels the protocol; the Solidity path was fixed for exactly this (distinct-signal set + discriminators) but the Soroban path was not.

**Failure scenario.** Two unrelated Rust files, `one.rs` containing `pub fn transfer_admin_role() {}` and `two.rs` containing `pub fn balance_check() {}`, produce fp.category == 'token'. Separately, a single file whose only match is the doc comment `/// This contract can be upgraded via upgrade() and set_admin()` produces fp.category == 'upgradeable' AND fp.upgradeModel == 'upgrade, set_admin' (line 557 also scans comments), which threat_tooling.py:1198 then turns into the 'upgradeable' target type. Both are wrong verdicts that route the whole downstream Soroban threat model.

**Evidence.**

```
Executed:
` ` `
cats,_,_ = _scan_soroban_content([f1,f2])   # transfer_admin_role / balance_check
-> soroban cats from 2 unrelated files: ['token']
_scan_soroban_content([f3])[0]             # doc comment only
-> soroban single-file upgrade cats: ['upgradeable']
` ` `
```

**Suggested fix.** Mirror the Solidity path: track `dict[str, set[str]]` of distinct matched tokens across files, reuse `_resolve_categories`, and add SOROBAN discriminators (e.g. vault -> `shares`/`total_supply`, token -> `token::Client`/`StellarAssetClient`). Also anchor the upgrade regex to word boundaries and skip comment lines.


## 155. [P1 surface-scan] tokei/cloc measure source_root while every other metric measures repo-wide source_files, so nSLOC counts deps and tests in non-standard layouts

**File:** `src/audit_core/phases/p1_fingerprinting/surface_scan.py:635`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** source_files come from `repo.rglob` while nSLOC comes from tokei/cloc run over `source_root`; when the repo has no top-level src/contracts/solidity/protocol directory _find_source_root falls back to the repo root, so nSLOC includes lib/, node_modules/, test/ and script/ — a denominator inconsistent with scope.contracts.

**Failure scenario.** Hardhat/monorepo layout `packages/core/contracts/Vault.sol` plus `node_modules/`. `_find_source_root(repo)` returns the repo root (verified), no scope filter is set, so `_run_tokei(repo)` / `_run_cloc(repo)` count every .sol in the tree — thousands of OpenZeppelin lines — and fp.scope.nsloc is reported as the audit's code size. effort_estimation.py:381-390 consumes scope.nsloc as the authoritative count and sizes review-days from it, so the engagement is over-scoped by an order of magnitude with no warning. The `source_root` parameter of `_classify_sol_files`/`_classify_rs_files` is accepted but never used, which is why the two file sets can diverge at all.

**Evidence.**

```
Executed: for layout `packages/core/contracts/Vault.sol` + `node_modules/oz/ERC20.sol`, `_find_source_root(d)` returned the repo root (`== repo? True`), so tokei/cloc would be invoked on the whole tree while `_classify_sol_files` builds a different (also wrong, see finding 1) set.
```

**Suggested fix.** Always count nSLOC natively over the classified `source_files` (the code already does this when scope_filtered), or pass the explicit file list to tokei/cloc instead of a directory. Also drop or actually use the unused `source_root` parameter.


## 156. [P1 surface-scan] fp.category values never match the consumer's CATEGORY_TRIGGERS — the whole category routing axis is dead

**File:** `src/audit_core/phases/p1_fingerprinting/surface_scan.py:680`

**Severity:** medium · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** surface_scan is the only producer of fingerprint.category and emits compound hyphenated bucket names joined with ', ', while p3 custom_pattern_matching adds the whole string as one token and does an exact set intersection against bare names ('vault', 'amm', 'dex', 'lending', 'bridge'), so no surface_scan category value can ever activate a custom rule category.

**Failure scenario.** fp.category == 'amm-dex' (a Uniswap-style DEX). `select_rule_categories({'category': 'amm-dex', 'ercsDetected': []}, {}, {})` returns [] — neither 'mev-ordering' nor 'defi-math' is activated, even though CATEGORY_TRIGGERS explicitly annotates its 'amm'/'dex' entries with `# fingerprint.category`. With two categories it is worse: 'amm-dex, lending-cdp' is added as a single token, so even a hypothetically matching name could not intersect.

**Evidence.**

```
Executed against the real consumer:
` ` `
category='amm-dex'            -> []
category='vault-erc4626'      -> []
category='lending-cdp'        -> []
category='bridge-messaging'   -> []
category='amm-dex, lending-cdp' -> []
` ` `
Producer is unique: `grep -rn '\\.category\\s*=' src/audit_core/phases/p1_fingerprinting/` shows only surface_scan.py:662,680.
```

**Suggested fix.** Either emit the category as a list of atoms on the Fingerprint (and keep a joined string only for display), or have the consumer split on ', ' and additionally split each compound name on '-' before intersecting. The producer side is the cheaper fix: also add the atoms ('amm', 'dex', 'vault', 'lending', 'bridge') to the emitted set.


## 157. [P1 surface-scan] run_surface_scan crashes on scope.json chains that is null or a list of strings

**File:** `src/audit_core/phases/p1_fingerprinting/surface_scan.py:711`

**Severity:** medium · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** The chains carry-forward does `for c in scope.get("chains", [])` and `c.get("name")` with no null/type guard, so an explicit `"chains": null` raises TypeError and the natural hand-written `"chains": ["ethereum"]` raises AttributeError — aborting Phase 1.2.1 entirely.

**Failure scenario.** `run_surface_scan(repo, {"chains": None}, {}, skip_tools=True)` -> `TypeError: 'NoneType' object is not iterable`. `run_surface_scan(repo, {"chains": ["ethereum"]}, {}, skip_tools=True)` -> `AttributeError: 'str' object has no attribute 'get'`. Both are realistic hand-authored/agent-authored scope.json shapes (CLAUDE.md tells the agent to author scope.json), and the module already added explicit-null handling for `target` and `optimizer` in #1806 (tests test_run_surface_scan_null_target / test_run_surface_scan_null_optimizer) — chains was missed.

**Evidence.**

```
Executed:
` ` `
{'chains': None}        -> CRASH TypeError 'NoneType' object is not iterable
{'chains': ['ethereum']} -> CRASH AttributeError 'str' object has no attribute 'get'
` ` `
Sibling modules already defend this way, e.g. p5 automated_test_prep.py:520 `for chain in scope.get("chains", []) or []`.
```

**Suggested fix.** ```python
fp.chains = [
    c.get("name", "") if isinstance(c, dict) else str(c)
    for c in (scope.get("chains") or [])
    if (c.get("name") if isinstance(c, dict) else c)
]
```


## 158. [P1 surface-scan] ERCs are re-mined from whole-repo slither output (including stderr and dependency paths), defeating the scope filter

**File:** `src/audit_core/phases/p1_fingerprinting/surface_scan.py:724`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** _run_slither_summary runs slither over the entire repo (including lib/ and node_modules/) and returns stdout+stderr concatenated; that blob is then matched against ERC_PATTERNS and any hit is appended to fp.ercsDetected, so ERCs implemented only by out-of-scope dependencies (or merely named in a compilation log path) are recorded as the target's ERCs.

**Failure scenario.** An ERC-20-only vault with `lib/openzeppelin-contracts/` present and `scope.inScope = ['src/vault']`. The #1806 scope filter correctly narrows source_files, but slither compiles and summarises the whole tree; its output contains `lib/openzeppelin-contracts/contracts/token/ERC721/ERC721.sol` and a `Contract ERC721` row, so 'ERC-721' is appended to fp.ercsDetected after the filtered scan already excluded it. The scope-consistent denominator that lines 596-612 were written to guarantee is broken by this block.

**Evidence.**

```
Executed the pattern match against a representative slither blob:
` ` `
slither_out = "Compilation warnings/errors on lib/openzeppelin-contracts/contracts/token/ERC721/ERC721.sol:\nINFO:Printers:\nContract ERC721\n"
[e for e,p in ERC_PATTERNS.items() if p.search(slither_out)] -> ['ERC-721']
` ` `
Also note `_run_slither_summary` returns `(stdout or "") + "\n" + (stderr or "")`, so stderr compile logs are part of the matched text.
```

**Suggested fix.** Restrict slither to the in-scope paths (or drop the ERC re-mining entirely — the source-file scan at line 393 already covers it), and at minimum match only stdout, never stderr.


## 159. [P1 test-scan] Test discovery is Solidity-only — a Hardhat/JS/TS suite yields testCount=0, adversarialTestsExist=False and every contract "untested"

**File:** `src/audit_core/phases/p1_fingerprinting/test_scan.py:115`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_find_test_files` globs only `*.sol` (and `*.t.sol` under src/contracts), so for the Hardhat/Truffle framework — which `environment.framework` explicitly reports and which the scan does not dispatch on — the entire mocha/chai test suite (`test/*.test.ts|js`) is invisible and the phase reports a fully-tested protocol as having no tests at all.

**Failure scenario.** Repo with `contracts/Vault.sol`, `hardhat.config.ts` and `test/Vault.test.ts` containing two `it(...)` cases (one asserting `revertedWith`). `run_test_scan(repo, {}, {"scope": {"contracts": ["contracts/Vault.sol"]}}, {"framework": "hardhat"})` returns `testCount=0, revertTestCount=0, adversarialTestsExist=False, untestedPaths=['contracts/Vault.sol']`. Downstream, `forge_coverage.check_adversarial_tests` (used by `hardhat_coverage.run_hardhat_coverage`, hardhat_coverage.py:340) then reports `adversarialTestsExist=False`, and `fingerprinting_questions.py:1861-1871` emits an attack-surface entry "zero test coverage" for a contract that is in fact covered by the JS suite.

**Evidence.**

```
Executed (temp repo as described):

    discovered: []
    [1.2.5] found 0 test files
    testCount 0 adversarial False untested ['contracts/Vault.sol']

Grep confirms nothing in p1 counts JS/TS tests: `grep -rn "test\.(js|ts)|describe\(|it\(" src/audit_core/phases/p1_fingerprinting/*.py` returns no test-file discovery; `environment_setup.py:314` only scrapes mocha's "N passing" into `environment.testResults`, never into `testScan`.
```

**Suggested fix.** Extend `_find_test_files` (or add a `_find_js_test_files` branch dispatched on `environment.get('framework') in ('hardhat','truffle','hardhat+foundry')`) to collect `test/**/*.{js,ts}` matching `*.test.*`/`*.spec.*`, and count `it(`/`test(` blocks, `expect(...).to.be.reverted*` as revert tests, and `describe` actors — mirroring the Solidity path. At minimum, record a `skippedReason`-style note so a 0 test count on a Hardhat repo is not read as "no tests exist".


## 160. [P1 test-scan] untestedPaths is filled with out-of-scope forge paths (script/, test/mocks) when coverage data exists

**File:** `src/audit_core/phases/p1_fingerprinting/test_scan.py:351`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** When forge coverage yields any zero-coverage file, `_determine_untested` returns that list normalized-but-unfiltered, so entries that are not scope contracts at all (deploy scripts, test mocks — which `forge coverage` also reports) end up in `untestedPaths`, contradicting the function's own docstring ("Return scope contracts with …").

**Failure scenario.** scope.contracts = ['src/Vault.sol'] (surface_scan emits source files only, surface_scan.py:614-617) and forge coverage reports 0% for `script/Deploy.s.sol` and `test/mocks/MockToken.sol` (normal: scripts and mocks are never exercised). `_determine_untested` returns `['script/Deploy.s.sol', 'test/mocks/MockToken.sol']`. `fingerprinting_questions.py:1863-1871` then takes `untested[:3]` and emits attack-surface entries with rationale "zero test coverage" for a deploy script and a mock, crowding out real targets in a list capped at 15.

**Evidence.**

```
Executed:

    _determine_untested(['src/Vault.sol'], ['script/Deploy.s.sol', 'test/mocks/MockToken.sol'], [])
    -> ['script/Deploy.s.sol', 'test/mocks/MockToken.sol']

`_normalize_zero_coverage` (line 338) explicitly keeps unmapped paths "as-is" and never intersects with `scope_set`.
```

**Suggested fix.** After normalization, intersect with `scope_contracts` when a scope is known (`[p for p in normalized if p in scope_set]`), or keep the extras under a separate key (e.g. `zeroCoverage` on `testCoverage`, which already carries them) so `untestedPaths` keeps its documented "scope contracts" meaning.


## 161. [P1 test-scan] Phase-1 Soroban/Rust lane is dispatched at runtime but has zero test coverage in 4 modules

**File:** `src/audit_core/phases/p1_fingerprinting/test_scan.py:697`

**Severity:** medium · **Category:** test-gap · **Verification:** reproduced (adversarially verified)

**Claim.** `run_test_scan`, `run_value_flow_scan`, `run_storage_layout_viz` and `run_source_level_arch_viz` all branch to a Soroban implementation on `environment["framework"] == "soroban"`, but no test in the repo calls any of them with that framework, leaving `_run_soroban_test_scan` (34/35 stmts), `_run_soroban_value_flow_scan` (43/44), `_run_soroban_storage_viz` (64/65), `_scan_rs_test_file` (12/13), `_scan_rs_value_flow` (13/32), `_collect_rs_source_files_vf` (12/13), `_find_rs_source_root_storage` (100%) and `_generate_soroban_mermaid_trait_diagram` (49/57) unexecuted.

**Failure scenario.** Audit a Soroban target (`scope.target.framework = "soroban"`). `run_test_scan` returns a `SuiteScan` whose `revertTestCount` silently drops every `#[should_panic]` test (`total_panics` is computed at test_scan.py:721 and used only for the `adversarial` boolean, never written into the artifact), and whose `testCount` omits every `#[tokio::test]` (see the separate `_RS_TOKIO_TEST` finding). `run_value_flow_scan`'s Soroban path can return any shape at all — including a crash — and CI stays green. The Phase-5/7/8 consumers read `testCoverage`/`revertTestCount` and under-report the adversarial surface with no signal that the lane was never validated.

**Evidence.**

```
` ` `
$ for f in test_value_flow_scan test_storage_layout_viz; do echo "$f: $(grep -c -i soroban tests/$f.py)"; done
test_value_flow_scan: 5   # all 5 are SOROBAN_PANIC_VALUE_PATTERN regex asserts, L2772-2777
test_storage_layout_viz: 0
$ grep -n -i soroban tests/test_test_scan.py
631:# ── Rust / Soroban test discovery ──   # only _find_rs_test_files is tested
` ` `
Full-suite coverage missing-line report: test_scan.py `706-773`, value_flow_scan.py `2406-2496`, storage_layout_viz.py `425-520`, source_level_arch_viz.py `620-666,671-691`.
I drove the lane manually on a synthetic Soroban crate; it does not crash, but nothing pins its output:
` ` `
$ python - <<'PY' ... run_test_scan(repo,{},{},{'framework':'soroban'},skip_tools=True)
[1.2.5] done: 2 tests, 0 error tests, 1 should_panic, adversarial=True
SuiteScan(testCount=2, revertTestCount=0, ...)   # the should_panic count is dropped
PY
` ` `
```

**Suggested fix.** Add a shared Soroban fixture repo (crate with `Cargo.toml`, `#[contractimpl]`, a `DataKey` enum, `#[cfg(test)] mod tests` with `#[test]`/`#[should_panic]`) and one end-to-end test per orchestrator asserting the concrete artifact fields (`testCount`, `revertTestCount`, `storageMaps[0].path`, the emitted `.mmd` body), mirroring what `tests/test_surface_scan.py` already does for `run_surface_scan(framework=soroban)`.


## 162. [P1 value-flow-completeness] lock-never-cleared fires on one-way `unlocked`/`unpaused` flags, reporting a launch switch as a permanent freeze (high severity)

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_completeness.py:63`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The name pattern `\w*(?:locked|...|paused|...)\w*` also matches the negated forms `unlocked` and `unpaused`, whose intended lifecycle is exactly set-true-once-and-never-clear, so the detector inverts the semantics and emits a `severity: high` "permanent lock/freeze" for correct code.

**Failure scenario.** ```solidity
contract T {
    bool public unlocked;
    function openTrading() external { unlocked = true; }
    function trade() external { require(unlocked); }
}
```
A standard one-way trading-enable switch. `sets_lock` fires on `unlocked = true`, no `clears_lock` fact exists (by design), and the artifact reports template `lock-never-cleared`, node `unlocked`, severity `high` with the rationale "a path that sets it and reverts/returns before clearing leaves it stuck, a permanent lock/freeze" — the opposite of the truth. The module's docstring explicitly claims one-time flags are "deliberately excluded to stay zero-FP".

**Evidence.**

```
Executed:
` ` `
one-way unlock flag -> [('lock-never-cleared', 'unlocked', 'high')]
regex on "bool public unlocked;": ['unlocked']
` ` `
```

**Suggested fix.** Anchor the name alternation so a negating prefix is rejected, e.g. add a negative lookbehind for `un`/`not` before the token: `(?!\w*un)` on the name group, or change the alternation to `(?:^|_)(?:locked|lock|entered|paused|frozen|halted|suspended|stopped)` with an explicit `un(?:locked|paused)` exclusion, mirroring the existing `used`/`claimed` nullifier exclusion.


## 163. [P1 value-flow-completeness] value_flow_completeness: a policy that merely mentions 'burn' suppresses every value node whose name appears in the same sentence

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_completeness.py:132`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_intentional_sink_nodes` adds *every* 4+-character word of a policy statement to the suppress set as soon as the statement contains any `_INTENTIONAL_SINK_WORDS` substring, so an unrelated mention of a burn silences genuine stuck-value findings — including for nodes the same statement explicitly says must be recoverable.

**Failure scenario.** `expected-policies.json` contains the policy statement "The burn() function destroys tokens; protocolFees accrue to the treasury and MUST be withdrawable by the owner." The word 'burn' matches `_INTENTIONAL_SINK_WORDS`, so the whole statement is tokenised and `{accrue, burn, destroys, function, must, owner, protocolfees, tokens, treasury, withdrawable}` all become suppression keys. The contract's `uint256 public protocolFees;` — credited by `accrue()` with no drain anywhere, a real permanent fund lock — is moved from `findings` to `suppressed` even though the policy states the opposite intent.

**Evidence.**

```
Executed:
` ` `
no policy: ['protocolFees']
suppress set: ['accrue', 'burn', 'destroys', 'function', 'must', 'owner', 'protocolfees', 'tokens', 'treasury', 'withdrawable']
with unrelated burn-mentioning policy -> findings: []
  suppressed: ['protocolFees']
` ` `
Code (lines 128-134):
` ` `python
if not any(w in stmt for w in _INTENTIONAL_SINK_WORDS):
    continue
for tok in re.findall(r"[A-Za-z_]\w{3,}", stmt):
    out.add(tok.lower())
` ` `
```

**Suggested fix.** Bind the intent to the node it actually names rather than to every word in the sentence: only add tokens that are (a) known candidate node names collected from the source, and (b) adjacent to the intent word (same clause), and prefer the structured `ExpectedPolicy.function` / `locus` fields, which the code currently ignores. At minimum, intersect the token set with the set of declared candidate names and drop a stop-word list (`function`, `owner`, `must`, `tokens`, …).


## 164. [P1 value-flow-completeness] Sink analysis is quadratic: every source's function bodies are re-parsed for every candidate node (96 s on a 1 MB repo)

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_completeness.py:207`

**Severity:** medium · **Category:** performance · **Verification:** reproduced (adversarially verified)

**Claim.** `_func_bodies(ftext)` is called inside the per-candidate loop, so the whole corpus is brace-parsed once per candidate node, and `_has_inflow`/`_has_egress` re-`split(';')` each body per candidate — O(candidates x corpus) with a large constant; half of that work (the `outflow_fns` half) is then discarded.

**Failure scenario.** A mid-size Solidity target: 150 files, ~1 MB total, 600 value-named state variables. `run_value_flow_completeness` takes 96.5 s. Growth is measurably quadratic (10/20/40 files -> 0.08/0.24/0.96 s, 4x per doubling), so a realistic 3-5 MB / 400-file engagement is tens of minutes for a single p1 producer. Worse, the `outflow_fns` computation at lines 211-212 has zero observable effect: `outflows=[]` is hard-coded at line 281, and every per-function `outflow` fact is strictly dominated by the corpus-level backstop at lines 222-223 (a regex/statement match inside a function body is necessarily also a match in the joined corpus that contains it), so it can never change the `sink_no_drain` verdict.

**Evidence.**

```
Measured with a synthetic repo:
` ` `
files=10 candidates=30:  0.08s
files=20 candidates=60:  0.24s
files=40 candidates=120: 0.96s
corpus bytes: 1022900 files:150 candidates:600 -> elapsed: 96.5s
` ` `
Code:
` ` `python
for name in _candidate_names(text):        # per candidate
    for fpath, ftext in sources:           # x every file
        for fn_name, body, _ln in _func_bodies(ftext):   # re-parsed every time
` ` `
```

**Suggested fix.** Hoist the parse: build `parsed = [(fpath, _func_bodies(ftext)) for fpath, ftext in sources]` once before the candidate loop and reuse it. Delete the `outflow_fns` accumulation and the per-function `outflow` facts entirely (the corpus backstop already decides drain), which halves the remaining work.


## 165. [P1 value-flow-completeness] Inflow enumeration ignores receive()/fallback()/constructor bodies, so the canonical stuck-ETH sink is silently dropped

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_completeness.py:208`

**Severity:** medium · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_FUNC_RE` only matches `function <name>(`, so value credited in `receive()`, `fallback()`, a `constructor`, or a `modifier` produces an empty `inflow_fns` and the node is discarded by the `if not inflow_fns: continue` guard at line 214 — the sink-no-drain template can never fire on it.

**Failure scenario.** `contract Vault { uint256 public pendingFees; receive() external payable { pendingFees += msg.value; } }` — ETH is credited to `pendingFees` on every plain transfer and there is no withdrawal anywhere in scope. `_func_bodies` returns [] because `receive() external payable` does not match `\bfunction\s+(\w+)\s*\(`, so `inflow_fns == []`, the loop `continue`s at line 214, no `inflow` fact is ever asserted, and the run reports zero findings. The byte-identical logic written as `function seed(uint256 a) external { pendingFees += a; }` is flagged.

**Evidence.**

```
Executed:
` ` `
receive-only -> []
ctor-only -> []
normal-fn (control) -> ['pendingFees']
` ` `
(`receive() external payable { pendingFees += msg.value; }`, `constructor(uint256 a) { pendingFees += a; }`, and `function seed(uint256 a) external { pendingFees += a; }` respectively, each in an otherwise identical contract with no drain.)
```

**Suggested fix.** Extend `_FUNC_RE` to `\b(?:function\s+(\w+)|(receive|fallback|constructor)|modifier\s+(\w+))\s*\(` (naming the anonymous bodies `receive`/`fallback`/`constructor`) so `_func_bodies` returns them, or add a corpus-level inflow backstop mirroring the corpus-level egress backstop at line 222 so a credited node is never dropped just because the crediting site is not a named function.


## 166. [P1 value-flow-scan] `USELESS_DEADLINE_PATTERN` third arm matches any call/emit passing `block.timestamp`, producing bogus `uselessDeadlines`

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_scan.py:223`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The arm `,\s*block\.timestamp\s*[,)]` is documented as "block.timestamp passed as a swap deadline arg" but is not anchored to any swap/router call — it matches the last argument of *any* function call or event.

**Failure scenario.** `emit Deposited(msg.sender, amount, block.timestamp);` — a ubiquitous event emission — produces `mevExposure.uselessDeadlines = ["E.sol: , block.timestamp)"]`, i.e. an MEV/timing risk entry pointing at an event. `_build_useless_deadlines` caps the list at 20, so 20 such files bury any genuine `swapExactTokensForTokens(..., block.timestamp)`. The recorded evidence string `", block.timestamp)"` also gives the reviewer no way to tell the two apart.

**Evidence.**

```
Executed on a contract whose only `block.timestamp` uses are an `emit`, a mapping write and an internal `_record(...)` call:
` ` `
_scan_file -> useless_deadlines: [', block.timestamp)']
_build_mev_exposure -> uselessDeadlines: ['E.sol: , block.timestamp)']
` ` `
```

**Suggested fix.** Anchor the arm to a swap/router call name, e.g. `(?:swap\w*|addLiquidity|removeLiquidity|exactInput\w*|exactOutput\w*)\s*\([^;]*,\s*block\.timestamp\s*[,)]`, and record the whole call fragment rather than the bare `, block.timestamp)`.


## 167. [P1 value-flow-scan] `ROUNDING_DIV_PATTERN` matches import paths, flooding `roundingStrategy.sensitivePaths` and displacing real division sites

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_scan.py:244`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The first alternative `(\w+)\s*/\s*(\w+)` is applied to raw file text (comments and imports included, line 1582), so every `/` in an import path becomes a "rounding site"; `_build_rounding_strategy` then caps `sensitivePaths` at 20 (line 2150), so import noise evicts genuine division sites.

**Failure scenario.** A file with three OpenZeppelin imports produces the rounding sites `openzeppelin/contracts`, `token/ERC20`, `utils/SafeERC20`, `access/Ownable` before the real `a / b`. A contract with 8+ imports fills the 20-entry `sensitivePaths` cap entirely with import fragments, and the real `shares * totalAssets / totalSupply` never reaches the artifact. A contract with imports but *no* division at all still reports `direction = "default (Solidity truncation)"` instead of `""`.

**Evidence.**

```
Executed:
` ` `
[m.group(0) for m in ROUNDING_DIV_PATTERN.finditer(sol)]
 -> ['openzeppelin/contracts', 'token/ERC20', 'openzeppelin/contracts', 'token/ERC20',
     'utils/SafeERC20', 'openzeppelin/contracts', 'access/Ownable', 'a / b']
` ` `
```

**Suggested fix.** Strip comments and skip `import`/`pragma` lines before running the pattern (as `_scan_file` already does for `MAGIC_NUMBER_PATTERN`), and/or require the division to sit outside a string literal. Also prefer keeping named-helper hits (`mulDiv`, `divUp`, …) ahead of bare `a / b` hits when applying the 20-entry cap.


## 168. [P1 value-flow-scan] `DOMAIN_SEP_CACHED_PATTERN` second arm uses DOTALL `.*`, matching any `immutable` var anywhere before any DOMAIN_SEPARATOR mention

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_scan.py:485`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `immutable\s+.*DOMAIN_SEPARATOR` is compiled with `re.DOTALL`, so `.*` spans newlines and links a totally unrelated `immutable` state variable to a `DOMAIN_SEPARATOR` token dozens of lines later.

**Failure scenario.** ```solidity
contract Router {
    address public immutable asset;
    function depositWithPermit(address token, uint256 v) external {
        bytes32 ds = IERC20Permit(token).DOMAIN_SEPARATOR();
    }
}
```
There is no cached domain separator anywhere, yet `signatureSemantics.domainSeparatorIssues` gets `risk="medium", note="DOMAIN_SEPARATOR cached in constructor — not fork-safe"`. Any contract that has at least one `immutable` field and reads a token's `DOMAIN_SEPARATOR()` triggers it.

**Evidence.**

```
Executed:
` ` `
DOMAIN_SEP_CACHED_PATTERN.search(src) -> match text:
 'immutable asset;\n\n    function depositWithPermit(address token, uint256 v) external {\n        bytes32 ds = IERC20Permit(token).DOMAIN_SEPARATOR'
_scan_signature_semantics -> eip712 line=0 risk=medium: DOMAIN_SEPARATOR cached in constructor — not fork-safe
` ` `
```

**Suggested fix.** Restrict the arm to a single declaration, e.g. `immutable\s+\w*DOMAIN_SEPARATOR\w*\s*[;=]` (or `[^;\n]*DOMAIN_SEPARATOR`), so it cannot span statements.


## 169. [P1 value-flow-scan] `bool ok = IERC20(t).transfer(...); require(ok)` is falsely reported as a discarded return value (high)

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_scan.py:585`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `_RETURN_CAPTURE_PATTERN` requires a bare-identifier receiver (`[\w.]+\.\w+\s*\(`), so it cannot match the cast idiom `IERC20(token).transfer(...)`; `_return_is_checked` therefore returns False and a correctly-checked transfer is emitted as `returnHandling="discarded", risk="high"`. `_EXT_CALL_PATTERN` (line 536) was explicitly fixed for this idiom; `_RETURN_CAPTURE_PATTERN` was not.

**Failure scenario.** ```solidity
bool ok = IERC20(token).transfer(to, amt);
require(ok, "transfer failed");
```
is reported as `high — ERC-20 transfer return value not checked — silent failure with non-compliant tokens`, while the byte-identical logic with a bare receiver (`bool ok = token.transfer(...)`) is correctly suppressed (pinned by `tests/test_value_flow_scan.py::test_return_check_inline_and_captured_not_flagged`). Since `IERC20(x).transfer()` is the dominant spelling, this is a systematic false-positive class in the highest-risk bucket of `returnValueAssumptions`.

**Evidence.**

```
Executed:
` ` `
_scan_return_value_assumptions(src, "T.sol") -> line 3 high discarded: bool ok = IERC20(token).transfer(to, amt);
_RETURN_CAPTURE_PATTERN.search("bool ok = IERC20(token).transfer(to, amt);") -> None
baseline (token.transfer) -> (no findings)
` ` `
```

**Suggested fix.** Mirror the `_EXT_CALL_PATTERN` fix: `r"\b(?:bool\s+)?(\w+)\s*=\s*[\w.]+(?:\s*\([^()]*\))?\.\w+\s*\("`.


## 170. [P1 value-flow-scan] Native-ETH `.transfer(amount)` is treated as an ERC-20 transfer — false "return not checked" findings and phantom ERC-20 token surface

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_scan.py:638`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `ETH_TRANSFER_PATTERN` (line 65) deliberately uses argument count to tell native `x.transfer(amt)` from ERC-20 `t.transfer(to, amt)`, but neither `_scan_return_value_assumptions` (skip list at 638 only covers the `payable(...)`/`address(...)` cast spelling) nor `TOKEN_TRANSFER_PATTERN` (line 51) applies that distinction.

**Failure scenario.** `recipient.transfer(amt);` / `msg.sender.transfer(amt);` (where `recipient` is `address payable`) are emitted as `risk="high", returnHandling="discarded", note="ERC-20 transfer return value not checked"` — but `address.transfer` returns nothing and reverts on failure, so there is no bug. Separately, a contract that only pays out ETH (`to.transfer(amt)`) is listed in `tokenSurface.erc20s` and its `noReturnTransfer` compatibility cell is marked unsafe with `pattern="raw: .transfer("`.

**Evidence.**

```
Executed:
` ` `
_scan_return_value_assumptions(pay_src, "P.sol")
  line 3 high discarded :: recipient.transfer(amt);
  line 4 high discarded :: msg.sender.transfer(amt);
  (payable(msg.sender).transfer(amt) correctly suppressed)

_scan_file(Payout.sol) -> token_transfers=['transfer']
_build_token_surface([r], {}).erc20s -> ['Payout.sol']
` ` `
```

**Suggested fix.** Reuse the arity heuristic: in `_scan_return_value_assumptions` skip a `transfer` whose call has a single argument; in `TOKEN_TRANSFER_PATTERN` require two arguments for the bare `transfer` arm (leave `transferFrom`/`safeTransfer*` as-is).


## 171. [P1 value-flow-scan] Comment stripping collapses block comments, shifting every reported line number in approvalExposure / permit2Usage / signatureSemantics

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_scan.py:944`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_scan_approval_exposure`, `_scan_permit2_usage` and `_scan_signature_semantics` compute `line = i + 1` over the *comment-stripped* text, but `re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)` deletes the newlines inside a multi-line `/* */` block, so every finding after the first NatSpec block points at the wrong source line.

**Failure scenario.** A contract with a 5-line `/** ... */` NatSpec header and `IERC20(t).approve(s, type(uint256).max);` on real line 11 is reported at line 7. Every real-world Solidity file has NatSpec, so essentially every approval/permit2/signature finding in the artifact — and in the rendered `Approval Exposure` table in `render.py` — cites a line that contains unrelated code. `_scan_return_value_assumptions` (which scans raw `text`) gets it right, so the artifact mixes correct and shifted line numbers.

**Evidence.**

```
Executed (python3, repo package on sys.path):
` ` `
src lines: 1 '// SPDX...', 4 '/**', 5..7 ' * ...', 8 ' */', 11 '        IERC20(t).approve(s, type(uint256).max);'
_scan_approval_exposure(src, "Vault.sol") -> REPORTED LINE: 7   (actual line 11)
` ` `
Same for signatures: `_scan_signature_semantics` reported `ecrecover line=7` for an `ecrecover(...)` on real line 10.
Code: line 944-945 (`_scan_approval_exposure`), 1087-1088 (`_scan_permit2_usage`), 1209-1210 (`_scan_signature_semantics`) all do `cleaned = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)` and then `lines = cleaned.splitlines()`.
```

**Suggested fix.** Replace the block-comment removal with a newline-preserving blanker, e.g. `re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), text, flags=re.DOTALL)`, and blank (not delete) `//` comments the same way. Line indices then stay aligned with the original file.


## 172. [P1 value-flow-scan] `aggregator_count` counts feed-typed function parameters, producing false "multi-oracle without deviation check"

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_scan.py:1662`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `agg_vars` counts every distinct identifier that follows `AggregatorV[23]Interface`, including setter/constructor parameters and locals, so a contract with exactly one feed plus an admin setter counts as two feeds.

**Failure scenario.** ```solidity
AggregatorV3Interface public priceFeed;
function setFeed(AggregatorV3Interface newFeed) external onlyOwner { priceFeed = newFeed; }
```
yields `aggregator_count = 2` and, since there is no deviation check, `oracleRisks.multiOracleNoDeviation = ["O.sol: 2 feeds, no deviation check"]` — a fabricated oracle-consistency risk for a single-feed contract. The setter pattern is near-universal in Chainlink integrations.

**Evidence.**

```
Executed:
` ` `
_scan_file(O.sol) -> aggregator_count = 2 deviation = False
_build_oracle_risks -> multiOracleNoDeviation = ['O.sol: 2 feeds, no deviation check']
` ` `
Also note lines 1652-1655 assign `result.aggregator_count` and are unconditionally overwritten at 1668 — dead code that no longer reflects the intended logic.
```

**Suggested fix.** Only count declarations that end in `;` or `=` at statement level (e.g. require `AggregatorV[23](?:V3)?Interface\s+(?:public|private|internal|immutable|constant\s+)*(\w+)\s*[;=]`), which excludes parameters; and delete the dead first assignment at 1652-1655.


## 173. [P1 value-flow-scan] Nested `node_modules/` and `lib/` are scanned as in-scope source (dep exclusion only checks repo root)

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_scan.py:1758`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `dep_dirs = [repo / d for d in ("lib", "node_modules") if (repo / d).is_dir()]` only excludes dependency directories located directly at the repo root, so a monorepo/workspace layout has its vendored dependencies scanned as protocol code.

**Failure scenario.** In `packages/core/node_modules/@openzeppelin/contracts/…` or `packages/core/lib/forge-std/…`, every OpenZeppelin/forge-std `.sol` file is scanned: OZ's `ERC20.sol` contributes `approve` sites, `ecrecover`/`ECDSA` signature entries, rounding sites and token-compatibility rows to the audit artifact, filling the 200/100/50/20-entry caps with dependency code and pushing the actual in-scope findings out. It also multiplies scan time on a large workspace.

**Evidence.**

```
Executed:
` ` `
_collect_source_files(root) ->
 ['packages/core/src/App.sol',
  'packages/core/node_modules/@openzeppelin/contracts/ERC20.sol',
  'packages/core/lib/forge-std/src/Vm.sol']
` ` `
```

**Suggested fix.** Exclude by path component like the test/mock filter already does: `if any(p in ("lib", "node_modules", ".git", "out", "artifacts", "cache") for p in parts): continue`.


## 174. [P1 zk-provenance] extract_vk_constants: one incidental uint256(<literal>) cast collapses the whole VK fingerprint to that literal

**File:** `src/audit_core/phases/p1_fingerprinting/zk_provenance.py:75`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** The `_BARE_CONST_RE` fallback fires only when `_VK_CONST_RE` finds *zero* matches, so a single unrelated `uint256(<numeric literal>)` cast anywhere in the verifier file wins and every real verifying-key constant is dropped, making structurally different verifiers hash identically.

**Failure scenario.** A verifier that carries its VK as `uint256 constant alphax = <77-digit decimal>;` (the form snarkjs emits) plus any one incidental cast such as `bytes32 constant SALT = bytes32(uint256(1));`. `_VK_CONST_RE` matches only `uint256(1)`, so `raw == ['1']`, the `if not raw` fallback never runs, and `deployedVkHash` becomes sha256('1\n') = 4355a46b19c3... — the same value for EVERY such verifier. Changing alphax to a completely different field element leaves the recorded `deployedVkHash` byte-identical, so the artifact's only VK fingerprint cannot distinguish the audited circuit's verifier from a substituted one.

**Evidence.**

```
Executed:
` ` `
$ python3 -c "from audit_core.phases.p1_fingerprinting.zk_provenance import extract_vk_constants, deployed_vk_hash; ..."
constants(a): ['1']
hash(a): 4355a46b19d348dc2f57c046f8ef63d4538ebb936000f3c9ee954a27460dd865
hash(b): 4355a46b19d348dc2f57c046f8ef63d4538ebb936000f3c9ee954a27460dd865
IDENTICAL despite different VK -> True
` ` `
where (a) and (b) differ only in the value of `uint256 constant alphax`. Code (lines 74-76):
` ` `python
raw = _VK_CONST_RE.findall(verifier_source)
if not raw:
    raw = _BARE_CONST_RE.findall(verifier_source)
` ` `
```

**Suggested fix.** Union the two extractions instead of using the bare-constant pattern as an all-or-nothing fallback, and drop constants below a plausible field-element magnitude: `raw = _VK_CONST_RE.findall(src) + _BARE_CONST_RE.findall(src)`, then filter to values with at least ~16 hex digits before normalising and hashing. (Sorting or de-duplicating is not required — but the length filter is, otherwise a `uint256(0)`/`uint256(1)` sentinel still perturbs the digest.)


## 175. [P1 zk-provenance] _find_verifier has no mock/test exclusion, so deployedVkHash can fingerprint a MockVerifier stub

**File:** `src/audit_core/phases/p1_fingerprinting/zk_provenance.py:155`

**Severity:** medium · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** Unlike `_find_circuit`, which skips `test/`/`tests/`, `_find_verifier` filters only `node_modules/` and returns the first sorted `*erifier*.sol`, so a mock verifier that sorts earlier is chosen as "the deployed verifier contract".

**Failure scenario.** A repo with `src/mocks/MockVerifier.sol` (a stub whose `verifyProof` returns `true`) and `src/verifiers/Groth16Verifier.sol` (the real one). `sorted()` orders `src/mocks/...` before `src/verifiers/...`, so `prov.deployedVkHash` is computed from the mock's constants and the log line reports `deployed verifier: MockVerifier.sol`. The artifact then carries a VK fingerprint for a contract that is never deployed, and any manual cross-check against the regenerated key is done against the wrong file.

**Evidence.**

```
Executed:
` ` `
picked verifier: /tmp/.../src/mocks/MockVerifier.sol
picked circuit (test dir skipped): None
` ` `
(the same run's `_find_circuit` correctly skipped the `test/` directory, showing the inconsistency inside one module).
```

**Suggested fix.** Apply the same skip list `_find_circuit` uses (plus `mock`/`mocks`) to `_find_verifier`, prefer a candidate whose name matches `Groth16|Plonk|Verifier` outside those directories, and record in `notes` which file was chosen (or degrade to `unknown` when several plausible verifiers exist).


## 176. [P1 zk-provenance] _verify_ceremony / _resolve_final_zkey pick the r1cs and ptau from node_modules, producing a false 'ceremony did not verify'

**File:** `src/audit_core/phases/p1_fingerprinting/zk_provenance.py:281`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The r1cs and ptau discovery globs the entire repo with no node_modules/test exclusion and takes the first sorted hit, while the sibling `_find_zkey` and `_find_circuit` in the same module do exclude vendored paths — so an unrelated vendored circuit's transcript is fed to `snarkjs zkey verify` against the project's real zkey.

**Failure scenario.** A repo laid out as `zk/build/{main.r1cs, pot16.ptau, final.zkey}` with circomlib installed under `node_modules/`. `sorted(repo.rglob('*.r1cs'))[0]` is `node_modules/circomlib/test/smt.r1cs` and `sorted(repo.rglob('*.ptau'))[0]` is `node_modules/snarkjs/tiny.ptau` (both sort before `zk/`). snarkjs is invoked with a transcript that belongs to a different circuit, exits non-zero, and the artifact records `"ceremonyVerified": false` — a false alarm on a perfectly valid ceremony. `_resolve_final_zkey` (line 205) has the same unfiltered ptau glob and will run `groth16 setup` against that foreign ptau, producing a meaningless `final.zkey` and a meaningless `regeneratedVkHash`.

**Evidence.**

```
Executed:
` ` `
ceremonyVerified = False
argv used = ['snarkjs', 'zkey', 'verify', '<repo>/node_modules/circomlib/test/smt.r1cs', '<repo>/node_modules/snarkjs/tiny.ptau', '<repo>/zk/build/final.zkey']
` ` `
Compare `_find_zkey` (line 169) which does `if "node_modules/" not in str(candidate.relative_to(repo))`.
```

**Suggested fix.** Factor the vendored-path filter used by `_find_zkey`/`_find_circuit` into one helper and apply it to the `*.r1cs` and `*.ptau` globs in both `_verify_ceremony` and `_resolve_final_zkey`; prefer an r1cs sitting next to the resolved circuit/zkey, and return `UNKNOWN` when the choice is ambiguous rather than guessing.


## 177. [P1 zk-provenance] _verify_ceremony reports ceremonyVerified=false on a subprocess timeout or a missing binary instead of 'unknown'

**File:** `src/audit_core/phases/p1_fingerprinting/zk_provenance.py:291`

**Severity:** medium · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `runner.run` returns rc=124 on timeout and rc=127 when the binary is absent/non-executable, but `_verify_ceremony` maps any non-zero return code to `False` — an affirmative "the trusted setup did NOT verify" verdict — contradicting the module's stated degrade-to-unknown contract.

**Failure scenario.** A production circuit whose `snarkjs zkey verify` takes longer than the hard-coded 600 s timeout (routine for a multi-million-constraint circuit). `run` kills the child and returns `CompletedProcess(rc=124)`; `_verify_ceremony` returns `False`; the artifact records `"ceremonyVerified": false`, which a reader interprets as a failed trusted setup — one of the most severe possible ZK findings — for a ceremony that is in fact fine. Same for rc=127 if `snarkjs` disappears between the `toolchain_available` check and the call.

**Evidence.**

```
Executed (monkeypatching `zkp.run` with the exact envelopes `runner.run` produces):
` ` `
on timeout, ceremonyVerified = False
on missing binary, ceremonyVerified = False
` ` `
Code (lines 291-296):
` ` `python
if r.returncode != 0:
    return False
return "ZKey Ok" in (r.stdout or "")
` ` `
Module docstring line 16: "degrades to 'unknown' (never 'clean')".
```

**Suggested fix.** Distinguish infrastructure failure from a verification failure: `if r.returncode in (124, 127): return UNKNOWN` (and log the reason) before the existing `if r.returncode != 0: return False`.


## 178. [P1 artifacts] environment.md renderer reads keys environment.json never emits — compiler, chainChecks, coverage and build warnings are silently dropped

**File:** `src/audit_core/render.py:524`

**Severity:** medium · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** `_render_environment` reads `compiler`, `buildCommand`, `testResults.total`, `coverage.line/branch/function` — none of which exist in the Environment artifact — and never renders the keys that do exist (compilerVersions, optimizer, viaIR, buildWarnings, chainChecks, coverage.zeroCoverage/lowBranchCoverage, testResults.brokenTests/missingEnvVars/mocksCriticalDeps).

**Failure scenario.** run_environment_setup produces Environment(compilerVersions=['0.8.24'], chainChecks.push0Risk=True, coverage.zeroCoverage=['src/Vault.sol'], buildWarnings=[...]). The rendered environment.md shows `**Compiler:**` (blank), `**Build Command:**` (blank), `**Line:**`/`**Branch:**`/`**Function:**` (blank), `Total: 0` — and no PUSH0 risk, no zero-coverage list, no compiler version at all. A reviewer reading environment.md sees an empty, misleading page while the JSON holds a high-risk PUSH0 flag.

**Evidence.**

```
EXECUTED. `python3 -c` building the artifact and calling render._render_environment(env.to_dict()) printed:
` ` `
# Environment
**Compiler:**  
**Framework:** foundry
**Build Command:** 
**Build Success:** Yes
## Test Results
- **Total:** 0
- **Passed:** 8
...
## Coverage
- **Line:** 
- **Branch:** 
- **Function:** 
` ` `
Artifact keys are ['buildSuccess','buildWarnings','chainChecks','compilerVersions','coverage','framework','notes','optimizer','testResults','viaIR'] — matching src/audit_core/json/p1_fingerprinting/environment.json — none of which are 'compiler'/'buildCommand'/'coverage.line'.
```

**Suggested fix.** Rewrite `_render_environment` against the real Environment schema: render `compilerVersions`, `optimizer.enabled/runs`, `viaIR`, `buildWarnings` (truncated), the full `testResults` (incl. brokenTests / missingEnvVars / mocksCriticalDeps) and a `chainChecks` section (targetChains, evmVersion, push0Risk, sequencerAware, gasModelRisks, hardcodedAddresses).


## 179. [P1 artifacts] _render_environment reads a `compiler` object and coverage/test keys that environment.json never has

**File:** `src/audit_core/render.py:527`

**Severity:** medium · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** The environment renderer reads `d['compiler'].name/version/optimizer`, `buildCommand`, `testResults.total` and `coverage.line/branch/function`; `models.Environment` has `compilerVersions`, top-level `optimizer`, and a `Coverage` of `zeroCoverage/lowBranchCoverage/untestedPaths`, and no `compiler` or `buildCommand` at all.

**Failure scenario.** `run_environment_setup` returns an `Environment`; cli.py:760 writes it and renders environment.md. For a foundry target with compilerVersions=['0.8.24'], optimizer enabled/200 runs, viaIR=True, the rendered file shows `**Compiler:**  ` (two blanks), no optimizer line at all (because `d['compiler']['optimizer']['enabled']` is missing), `**Build Command:** `, `- **Total:** 0`, and `- **Line:**/**Branch:**/**Function:** ` blank. `viaIR`, `buildWarnings`, `chainChecks` (push0Risk, sequencerAware, hardcodedAddresses, gasModelRisks) and `testResults.brokenTests/missingEnvVars/mocksCriticalDeps` are never rendered.

**Evidence.**

```
Executed:
` ` `
>>> env = Environment(framework='foundry', compilerVersions=['0.8.24'], optimizer=Optimizer(enabled=True, runs=200), viaIR=True, buildSuccess=True, testResults=TestResults(passed=40, failed=1, skipped=1), coverage=Coverage(zeroCoverage=['Vault.sol']), chainChecks=ChainChecks(targetChains=['mainnet']))
>>> print(render('environment.json', env.to_dict()))
# Environment
**Compiler:**  
**Framework:** foundry
**Build Command:** 
**Build Success:** Yes
## Test Results
- **Total:** 0
...
## Coverage
- **Line:** 
- **Branch:** 
- **Function:** 
` ` `
```

**Suggested fix.** Render `', '.join(d['compilerVersions'])`, `d['optimizer']`, `d['viaIR']`, `passed+failed+skipped` for the total, and the real Coverage lists; drop `buildCommand` or add it to the model.


## 180. [P1 artifacts] _render_fingerprint reads keys the Fingerprint model never emits — fingerprint.md renders empty

**File:** `src/audit_core/render.py:560`

**Severity:** medium · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** Every field the fingerprint renderer reads (`protocolCategory`, `scope.totalContracts/totalNsloc/complexity`, `ercs`, `testScan.framework/testFileCount/testFunctionCount/hasFuzzing/hasInvariantTests/hasForkTests`) is absent from `models.Fingerprint` and from json/p1_fingerprinting/fingerprint.json.

**Failure scenario.** `run_surface_scan` returns a `Fingerprint` and cli.py:820 writes `fp.to_dict()`, then renders fingerprint.md. For a real target with protocol='Acme', category='lending', scope.nsloc=3400, ercsDetected=['ERC-20','ERC-4626'], testScan.testCount=42, the rendered markdown is: `**Protocol Category:** ` (blank), `- **Total Contracts:** 0`, `- **Total nSLOC:** 0`, `- **Complexity:** `, no Detected-ERCs section, `- **Test Files:** 0`, `- **Fuzzing:** No`, `- **Invariant Tests:** No`. The p1 headline artefact renders as an empty shell; `upgradeModel`, `chains`, `assemblyUsed`, `compositionModel`, `unusualPatterns` and all five fingerprint families are never rendered either.

**Evidence.**

```
Executed:
` ` `
>>> fp = Fingerprint(protocol='Acme', category='lending', scope=Scope(contracts=['a.sol'], nsloc=3400, sourceContracts=12), ercsDetected=['ERC-20','ERC-4626'], testScan=SuiteScan(testCount=42, invariantTestCount=3, forkTestCount=2))
>>> print(render('fingerprint.json', fp.to_dict()))
# Fingerprint
**Protocol Category:** 
## Scope
- **Total Contracts:** 0
- **Total nSLOC:** 0
- **Complexity:** 
## Test Scan
- **Framework:** 
- **Test Files:** 0
- **Test Functions:** 0
- **Fuzzing:** No
- **Invariant Tests:** No
- **Fork Tests:** No
` ` `
```

**Suggested fix.** Map the renderer onto `models.Fingerprint`: `protocol`/`category`, `scope.nsloc`/`scope.sourceContracts`/`len(scope.contracts)`, `ercsDetected`, and `testScan.testCount`/`invariantTestCount`/`forkTestCount`/`adversarialTestsExist`. Replace the fabricated dict in tests/test_render.py::TestFingerprint with `Fingerprint(...).to_dict()`.


## 181. [P1 artifacts] fingerprint.md renderer reads six testScan keys that SuiteScan never emits — Test Scan section always renders zeros/"No"

**File:** `src/audit_core/render.py:587`

**Severity:** medium · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** `_render_fingerprint` reads `testScan.framework/testFileCount/testFunctionCount/hasFuzzing/hasInvariantTests/hasForkTests`, none of which exist in `SuiteScan` (which emits `testCount`, `invariantTestCount`, `forkTestCount`, `adversarialTestsExist`, …), so the human-readable fingerprint report always claims zero tests and no invariant/fork tests.

**Failure scenario.** A target with 42 test functions, 3 invariant tests and 5 fork tests: `run_test_scan` returns `SuiteScan(testCount=42, invariantTestCount=3, forkTestCount=5)`; `_cmd_test_scan` writes it to `fingerprint.json["testScan"]` via `asdict`; the rendered `fingerprint.md` shows "Test Files: 0 / Test Functions: 0 / Fuzzing: No / Invariant Tests: No / Fork Tests: No" — the reader concludes the target is untested.

**Evidence.**

```
Executed:

    python3 -c 'from dataclasses import asdict; from audit_core.models import SuiteScan; from audit_core.render import render; print(render("fingerprint.json", {"testScan": asdict(SuiteScan(testCount=42, invariantTestCount=3, forkTestCount=5, adversarialTestsExist=True))}))'

output:

    ## Test Scan
    - **Framework:** 
    - **Test Files:** 0
    - **Test Functions:** 0
    - **Fuzzing:** No
    - **Invariant Tests:** No
    - **Fork Tests:** No

`src/audit_core/json/p1_fingerprinting/fingerprint.json` and `models.SuiteScan` (models.py:852) both use the producer's key names; only render.py:586-591 uses the phantom ones. The guarding test hides the break: tests/test_render.py:200-207 feeds a hand-written `testScan` dict ({"framework": "forge", "testFileCount": 8, …}) that the producer never emits, so it passes while the real pipeline renders zeros.
```

**Suggested fix.** Render the real keys: `ts.get('testCount')`, `ts.get('revertTestCount')`, `ts.get('invariantTestCount')`, `ts.get('forkTestCount')`, `ts.get('adversarialTestsExist')`, `ts.get('testCoverage', {}).get('linePercent')`, and change tests/test_render.py to build the dict with `asdict(SuiteScan(...))` so the shape is pinned to the producer.


## 182. [P1 artifacts] _render_actors drops every actor power — Actor.powers is never rendered

**File:** `src/audit_core/render.py:621`

**Severity:** medium · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** The actors renderer emits "Functions" and "Modifiers" columns from `a['functions']`/`a['modifiers']`, but `models.Actor` carries the privileged capabilities in `powers`, so the privileged-power inventory renders as empty cells.

**Failure scenario.** `run_control_plane_scan` builds `Actor(..., powers=list(sa.get('powers', [])))` (control_plane_scan.py:479) and cli.py:871 writes actors.json + actors.md. For `Actor(name='admin', trustLevel='high', powers=['pause','upgrade'])` the rendered table is `| admin | high |  |  |` — the entire reason the actor is privileged is dropped. `trustBoundaries`, `missingAuthFunctions`, and per-actor `instant`/`timelocked`/`timelockDelay` (the timelock evidence) are never rendered either.

**Evidence.**

```
Executed:
` ` `
>>> ac = Actors(actors=[Actor(name='admin', trustLevel='high', powers=['pause','upgrade'], type='EOA')], authModel='role-based', trustBoundaries=['owner->users'], missingAuthFunctions=['f1'])
>>> print(render('actors.json', ac.to_dict()))
## Actors (1)
| Name | Trust Level | Functions | Modifiers |
| --- | --- | --- | --- |
| admin | high |  |  |
` ` `
tests/test_render.py:219 pins the bug by feeding a hand-written `{"functions": [...], "modifiers": [...]}` dict that no producer ever writes.
```

**Suggested fix.** Replace the Functions/Modifiers columns with `Powers` (`', '.join(a['powers'])`), add Type/Timelock columns, and render `trustBoundaries` + `missingAuthFunctions`. Fix the test to use `Actors(...).to_dict()`.


## 183. [P1 artifacts] `_render_value_flow` reads key names the value-flow artifact never emits — MEV section always renders "No" and the custody section never renders

**File:** `src/audit_core/render.py:654`

**Severity:** medium · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** The renderer reads `d["custody"]`, `mevExposure.sandwich/frontrun/backrun/jit` and `tokenSurface.nativeETH/erc721s/erc1155s`, but `run_value_flow_scan` emits `valueCustody`, `mevExposure.sandwichTargets/frontrunTargets/backrunTargets` (no `jit`) and `tokenSurface.nativeEth/erc721/erc1155`.

**Failure scenario.** For a router with 3 detected sandwich targets and `nativeEth=true`, the rendered `value-flow.md` prints `**Sandwich:** No / **Frontrun:** No / **Backrun:** No / **JIT:** No`, omits the native-ETH line entirely, and prints no Custody section at all. A human reading the rendered artifact gets the inverse of the scan's actual verdict. `roundingStrategy`, `oracleRisks`, `economicParams`, `permit2Usage` and `signatureSemantics` are not rendered at all.

**Evidence.**

```
Executed `run_value_flow_scan` on a small router repo and rendered the result:
` ` `
mev sandwichTargets: ['swap (src/Router.sol)', 'getAmountOut (src/Router.sol)', 'addLiquidity (src/Router.sol)']
tokenSurface.nativeEth: True
--- RENDERED ---
## MEV Exposure
- **Sandwich:** No
- **Frontrun:** No
- **Backrun:** No
- **JIT:** No
(no Custody section, no nativeEth line)
` ` `
Producer key names: value_flow_scan.py:2010-2018 and models.py:970-1001.
```

**Suggested fix.** In `render.py::_render_value_flow` use the emitted names: `d.get("valueCustody")`, `mev.get("sandwichTargets")` etc. (render the lists, not a Yes/No), `tokens.get("nativeEth")`, `tokens.get("erc721")`, `tokens.get("erc1155")`; drop the non-existent `jit`. Add sections for the oracle/rounding/economic/permit2/signature blocks.


## 184. [P1 artifacts] _render_value_flow reads MEV keys that no producer emits — MEV exposure always renders "No"

**File:** `src/audit_core/render.py:655`

**Severity:** medium · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** The value-flow renderer reads `mevExposure.sandwich/frontrun/backrun/jit`, but `ValueFlow.mevExposure` is a `MevExposure` with `sandwichTargets/frontrunTargets/backrunTargets`, so every rendered value-flow.md claims no MEV exposure regardless of what the scan found.

**Failure scenario.** `run_value_flow_scan` builds `MevExposure(sandwichTargets=sandwich, ...)` (value_flow_scan.py:2011) and writes `vf.to_dict()`. `_emit` then renders value-flow.md. With `sandwichTargets=['swap']` populated, the rendered artefact prints `- **Sandwich:** No`, `- **Frontrun:** No`, `- **Backrun:** No`, `- **JIT:** No` — a silently inverted security statement in a client-facing deliverable. The same function has three more dead reads: line 635 `nativeETH` (model field is `nativeEth`), `erc721s`/`erc1155s` (model has boolean `erc721`/`erc1155`), and line 646 `custody` (model field is `valueCustody`), so the whole Custody section never renders. `feeExtractionPoints`, `accountingModel`, `roundingStrategy`, `economicParams`, `oracleRisks`, `permit2Usage`, `signatureSemantics` are never rendered at all.

**Evidence.**

```
Executed against a model-shaped artefact:
` ` `
>>> vf = ValueFlow(valueCustody=ValueCustody(direct=['Vault.sol']), tokenSurface=TokenSurface(erc20s=['USDC'], nativeEth=True, erc721=True), mevExposure=MevExposure(sandwichTargets=['swap'], frontrunTargets=['x']))
>>> print(render('value-flow.json', vf.to_dict()))
# Value Flow
## Token Surface
- **erc20s:** ['USDC']
## MEV Exposure
- **Sandwich:** No
- **Frontrun:** No
- **Backrun:** No
- **JIT:** No
` ` `
No Custody section; nativeEth/erc721 dropped; MEV inverted.
```

**Suggested fix.** Rewrite `_render_value_flow` against `models.ValueFlow`: `d['valueCustody']`, `tokenSurface['nativeEth']`, boolean `erc721`/`erc1155`, and render `mevExposure.sandwichTargets` etc. as lists (`Sandwich: swap, addLiquidity`). Add a test that feeds `ValueFlow(...).to_dict()` (not a hand-written dict) into `render`.


## 185. [P1 artifacts] attack-surface.md renderer reads a key the module never emits — Q5/Q13/Q14/Q16/Q17/Q18/Q20 vanish from the report

**File:** `src/audit_core/render.py:714`

**Severity:** medium · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** `_render_attack_surface` renders `d["entries"]` with keys file/function/category/riskLevel, but `run_fingerprinting_questions` emits `attackSurface` entries of {target, priority, rationale}, and the renderer has no branch at all for asyncBoundaries / lifecycle / timingDeps / invariants / errorHandling / encodingRisks / gaps / questionsAnswered.

**Failure scenario.** Run `audit-core fingerprinting-questions <repo> --markdown` on any real target. attack-surface.json is fully populated (Q5 async boundaries, Q13 lifecycle, Q14 timing deps, Q16 invariants, Q17 error handling, Q18 encoding risks, Q20 attack surface, gaps, questionsAnswered), but the human-facing attack-surface.md contains only the `# Attack Surface` heading (plus Dependencies / testCoverage / livenessDeps if present). 8 of the 9 answer fields the phase produces are silently dropped from the rendered artifact.

**Evidence.**

```
Executed:
` ` `
python3 -c "
from audit_core.render import _render_attack_surface
d={'attackSurface':[{'target':'src/Vault.sol','priority':'high','rationale':'holds tokens'}],
   'asyncBoundaries':[{'pattern':'bridge-message','files':['src/B.sol']}],
   'lifecycle':[{'state':'Paused','files':['src/V.sol']}],
   'timingDeps':[{'pattern':'block.timestamp','files':['src/V.sol']}],
   'invariants':['totalSupply == sum(balanceOf)'],
   'errorHandling':[{'pattern':'low-level calls','files':['src/V.sol']}],
   'encodingRisks':[{'pattern':'abi.encodePacked','files':['src/V.sol']}],
   'questionsAnswered':17,'gaps':['Q10: none flagged']}
print(_render_attack_surface(d))"
` ` `
Output was exactly: `# Attack Surface` — nothing else. render.py:714 is `entries = d.get("entries", [])`; models.AttackSurface (models.py:1263-1281) has no `entries` field, and fingerprinting_questions.py:2169 assigns `attackSurface=attack_entries`.
```

**Suggested fix.** In `_render_attack_surface`, read `d.get("attackSurface")` with the target/priority/rationale columns, and add sections for asyncBoundaries, lifecycle, timingDeps, invariants, errorHandling, encodingRisks, questionsAnswered and gaps.


## 186. [P1 artifacts] _render_attack_surface reads `entries`; the artefact key is `attackSurface` — the prioritised surface never renders

**File:** `src/audit_core/render.py:714`

**Severity:** medium · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** `AttackSurface` stores the ranked review targets under `attackSurface: list[AttackSurfaceEntry]` (target/priority/rationale); the renderer reads `d['entries']` with columns file/function/category/riskLevel, so the ranked attack surface is never rendered.

**Failure scenario.** `fingerprinting_questions.py:1793+` builds `AttackSurfaceEntry(target=..., priority=..., rationale=...)` into `AttackSurface.attackSurface`, and the p1.4 CLI/MCP handler writes attack-surface.json + .md. With one high-priority entry present, the rendered file contains only the Test-Coverage and Liveness sections — the ranked list an auditor is supposed to read first is missing entirely. `asyncBoundaries`, `lifecycle`, `timingDeps`, `invariants`, `errorHandling`, `encodingRisks`, `gaps` and `questionsAnswered` are also never rendered, even though p2/p3/p4 consumers (boundary_analysis.py:398, review_planning.py:245, lifecycle_review.py:152) read exactly those keys.

**Evidence.**

```
Executed:
` ` `
>>> asf = AttackSurface(attackSurface=[AttackSurfaceEntry(target='Vault.deposit', priority='high', rationale='value entry')], testCoverage=CoverageAnalysis(lowBranchCoverage=[CoverageBranchEntry(contract='Vault.sol', branch=40.0, statement=60.0)]), invariants=['x==y'], gaps=['g'])
>>> print(render('attack-surface.json', asf.to_dict()))
# Attack Surface
## Test Coverage Gaps
| Contract | Branch % | Statement % |
...
` ` `
No "Entries" section — `Vault.deposit` is absent.
```

**Suggested fix.** Read `d['attackSurface']` with Target/Priority/Rationale columns, and add sections for lifecycle, asyncBoundaries, timingDeps, errorHandling, encodingRisks, invariants and gaps.


## 187. [P1 artifacts] 30 registered artefacts (incl. p1 graph-analysis.json) ship no golden template and are never validated

**File:** `src/audit_core/validate.py:106`

**Severity:** medium · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** `_check_template_shapes` iterates only over shipped `json/<phase>/*.json` templates, so any artefact without a template is invisible to `validate`, to `doctor._check_contracts` and to `manifest.collect_phase_artefacts` — including graph-analysis.json, which phase_inputs declares as an upstream input for two phases.

**Failure scenario.** `phase_inputs.PHASE_INPUTS["state_machine_analysis"]` and `["review_workspace"]` both declare `Artifact("graph_analysis", "p1_fingerprinting", "graph-analysis.json")`. If `run_graph_analysis` writes a drifted shape (e.g. `callGraph` as an array), `audit-core validate` reports zero issues and `doctor` reports zero contract findings, because `json/p1_fingerprinting/` has no graph-analysis.json template — the drift only surfaces as a crash or a silent empty result three phases later, which is exactly what validate.py's module docstring promises to prevent. Same for p1's skeleton.json and value-flow-completeness.json, plus 27 more across p2/p4/p5/p6/p7/p8/p9.

**Evidence.**

```
` ` `
$ python3 -c "...compare mcp_server._ARTIFACT_MAP against validate._templates_root()..."
registered artifacts without a golden template: 30 of 81
   ('p1_fingerprinting', 'graph-analysis.json')
   ('p1_fingerprinting', 'skeleton.json')
   ('p1_fingerprinting', 'value-flow-completeness.json')
   ('p2_threat_modeling', 'state-machine-analysis.json')
   ... 26 more
` ` `
```

**Suggested fix.** Generate the missing golden templates from their `_Artefact` models (`dataclasses.asdict(Model())`) as part of the sync-references flow, and add a test asserting every entry in `mcp_server._ARTIFACT_MAP` has a template under `json/<phase>/`.


## 188. [P1 tests] `test_run_with_proxy_artifact` accepts either outcome, so it cannot detect a regression of the #911 proxy-detection bug it was written for

**File:** `tests/test_abi_fingerprint.py:682`

**Severity:** medium · **Category:** test-gap · **Verification:** reproduced (adversarially verified)

**Claim.** The test asserts `afs[0].proxyPattern in ("transparent", "none")`, which is the complete outcome set for the fixture, and its comment still describes the pre-#911 behaviour ("proxy won't be detected from ABI signatures alone") that the code no longer has.

**Failure scenario.** Regress `abi_to_entries` to store the canonical signature text in `AbiEntry.selector` instead of the 4-byte selector (the exact #911 defect). `detect_proxy_pattern` then never intersects `_PROXY_SELECTORS` and returns `"none"` — proxy/upgradeability detection is silently off for every ABI-sourced target — yet this test still passes because `"none"` is in the accepted tuple. Nothing else in the suite drives `run_abi_fingerprint` end-to-end on a proxy ABI.

**Evidence.**

```
Ran the real orchestrator against the same fixture:
` ` `
$ python -c "...run_abi_fingerprint(d,scope={},fingerprint={},environment={},skip_tools=True)..."
proxyPattern = transparent
` ` `
The assertion under test (tests/test_abi_fingerprint.py:694):
` ` `python
    # Proxy pattern detection uses selector text, which is the signature string
    # from abi_to_entries (e.g. "implementation()")
    # ... so proxy won't be detected -> proxyPattern defaults to "none"
    assert afs[0].proxyPattern in ("transparent", "none")
` ` `
```

**Suggested fix.** Replace with `assert afs[0].proxyPattern == "transparent"` and delete the stale comment; the unit-level companion `test_source_artifact_proxy_detected_via_real_selectors` already proves the selector wiring, so pinning the end-to-end value costs nothing.


## 189. [P1 docs] Generated p1 checklist shows a truncated, mid-sentence description for `skeleton`

**File:** `.claude/skills/p1-fingerprint/checklist.md:29`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** The checklist entry reads "`skeleton` — Phase 1 — Signature-level source skeleton: every contract/interface/module with" — the sentence is cut off, because the generator takes the *first physical line* of the docstring and `mcp_server.skeleton`'s summary wraps across three lines.

**Failure scenario.** An agent loads the p1 checklist (the file `/fingerprint` step 0 and SKILL.md both point at as the authoritative tool list) and sees a description that ends in a dangling "with" — it conveys neither that bodies are elided nor which languages are covered, which is exactly the information that makes an agent choose to read `skeleton.md` before the source. Regenerating does not fix it; the defect is in the docstring's line wrapping.

**Evidence.**

```
checklist.md:29 verbatim: `- [ ] \`skeleton\` — Phase 1 — Signature-level source skeleton: every contract/interface/module with`. Source: src/audit_core/mcp_server.py:526-528 — the docstring's first physical line is `Phase 1 — Signature-level source skeleton: every contract/interface/module with` and `generate_references.py:195` applies `_first_line(tool.description)`. The same truncation appears for `list_tool_groups` in the `core` group. `PYTHONPATH=src python3 .claude/skills/_generate_phase_checklists.py --check` exits 0, so the stale-checklist guard cannot catch this.
```

**Suggested fix.** Rewrap `mcp_server.skeleton`'s docstring so the first physical line is a self-contained summary (e.g. `"""Phase 1 — Signature-level source skeleton with function bodies elided.`), then regenerate the checklists. Optionally make `_first_line` fall back to the whole first *paragraph* truncated at a sentence boundary.


## 190. [P1 docs] docs/mcp-reference.md states "199 tools" in two places while the live surface is 212 (and the same file says 212 twice)

**File:** `docs/mcp-reference.md:3`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** The file's opening sentence calls itself "The exhaustive catalog of the **199 `mcp__audit-core__*` tools**" and line 48 says `set_phase("all")` restores "the full 199-tool surface", but the registry has 212 tools — and lines 31 and 391 of the same file say 212, so the document contradicts itself.

**Failure scenario.** An agent (or reviewer) uses the doc's headline to sanity-check the surface: it reads 199 at line 3, then 212 at line 31, then 199 again at line 48. Any completeness reconciliation keyed to "199" under-counts by 13 tools; the internal contradiction also makes the doc untrustworthy as the parity/count source it claims to be at line 391.

**Evidence.**

```
`grep -n '199\|212' docs/mcp-reference.md` → lines 3 (199), 31 (212), 48 (199), 391 (212). Live count verified by running the repo's own generator: `PYTHONPATH=src python3 .claude/skills/sync-references/generate_references.py` prints `OK docs/mcp-reference.md: 'N MCP tools' = 212` and its extract header reads `**212 \`mcp__audit-core__*\` tools**`. The drift checker's regex only matches the literal phrase "N MCP tools", so the "199 `mcp__audit-core__*` tools" and "199-tool surface" spellings slipped past CI.
```

**Suggested fix.** Replace both 199s with 212, and broaden the count-guard regex in generate_references.py / tests/test_readme_counts.py to also match `N \`mcp__audit-core__*\` tools` and `N-tool surface`.


## 191. [P1 docs] "(the largest group)" is wrong — `p3-scan:core` has 36 tools vs p1's 31

**File:** `docs/phases/p1-fingerprinting.md:113`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** The doc calls p1 "the largest group" of the MCP phase gating, but `_GROUP_MAP` shows `p3-scan:core` with 36 tools, and the p3 family (p3 + its three scan sub-groups) totals 74.

**Failure scenario.** A maintainer budgeting phase effort or a reader reasoning about gating trusts "p1 is the largest group" and mis-sizes p3, which is in fact the fat phase (docs/phases.md and the p3 checklist both describe p3 as "the one fat phase").

**Evidence.**

```
Executed:
` ` `
$ python3 -c "from audit_core import mcp_server as m; from collections import Counter; [print(k,v) for k,v in sorted(Counter(m._GROUP_MAP.values()).items(), key=lambda x:-x[1])]"
p3-scan:core 36
p1 31
p2 21
…
` ` `
```

**Suggested fix.** Change to "(the largest single-phase group outside p3's scanner banks)" or drop the parenthetical.


## 192. [P1 CLI/MCP parity] `run_skeleton`'s engagement-scope filter is dead code — neither the CLI nor the MCP entrypoint passes `scope`

**File:** `src/audit_core/cli.py:774`

**Severity:** low · **Category:** dead-code · **Verification:** reproduced (adversarially verified)

**Claim.** `run_skeleton(repo, scope=None)` implements `inScope`/`outOfScope` prefix filtering (skeleton.py:256-264, "Honour an explicit engagement scope when one is supplied"), but cli.py:774 calls `run_skeleton(repo)` and mcp_server.py:541 calls `run_skeleton(r)`; the `skeleton` subparser has no `--scope` flag and the MCP tool has no `scope`/`output_dir`-adjacent parameter. The documented scoping never takes effect from either surface.

**Failure scenario.** Engagement with `scope.json` = `{"inScope": ["src/core/"], "outOfScope": ["src/legacy/"]}`. `audit-core skeleton ./target` (or the MCP `skeleton` tool) emits `skeleton.md` covering `src/legacy/` as well as `src/core/`. Since CLAUDE.md instructs the agent to "read the skeleton before the source" and use it to decide which functions to review, the agent spends review budget on, and may report findings in, explicitly out-of-scope contracts. Conversely a target whose in-scope set is a narrow subdirectory gets a skeleton diluted by the rest of the tree.

**Evidence.**

```
`grep -rn "run_skeleton" src/ tests/` shows only two production call sites: cli.py:774 `run_skeleton(repo)` and mcp_server.py:541 `run_skeleton(r)`; the only callers that pass `scope` are tests/test_skeleton.py:323,326 (`run_skeleton(tmp_path, {"outOfScope": ["b/"]})`). Inspection of `_subparser_action(build_parser()).choices['skeleton']` shows its only options are `--output-dir` (and `-h`) — no `--scope`.
```

**Suggested fix.** Load `scope.json` in both entrypoints the way every other p1 tool does (`_load_json(args.scope, output_dir/'p0_scoping'/'scope.json', repo/'scope.json', 'scope.json')` in the CLI, `_upstream(o, 'p0_scoping', 'scope.json')` in MCP) and pass it to `run_skeleton`; add a `--scope` flag to the `skeleton` subparser.


## 193. [P1 CLI/MCP parity] Nine p1 CLI subcommands skip the `repo.is_dir()` guard and fabricate a directory tree + empty artifacts for a bad path

**File:** `src/audit_core/cli.py:1416`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_cmd_similarity_fingerprint`, `_cmd_fingerprinting_questions`, `_cmd_forge_coverage`, `_cmd_hardhat_coverage`, `_cmd_doc_recon`, `_cmd_source_level_arch_viz`, `_cmd_storage_layout_viz`, `_cmd_bytecode_arch_viz` and `_cmd_graph_analysis` omit the `if not repo.is_dir(): sys.exit(...)` guard that the other 20 p1 handlers apply, so a typo'd repo path exits 0 after creating the output tree under the non-existent path.

**Failure scenario.** `audit-core graph-analysis ./contractz` (typo for `./contracts`) exits 0, creates `./contractz/audit-output/p1_fingerprinting/`, and writes `graph-analysis.json` with zero nodes/edges. The auditor concludes the call graph is empty rather than that the path was wrong. `audit-core forge-coverage ./contractz` likewise writes `attack-surface.json` with a 0% `testCoverage` block. Both are silent clean verdicts.

**Evidence.**

```
Executed a loop over all 29 p1 subcommands, each against a freshly-removed `typo/nope` path: 20 printed `guarded` (SystemExit), while `similarity-fingerprint, fingerprinting-questions, forge-coverage, hardhat-coverage, doc-recon, source-level-arch-viz, storage-layout-viz, bytecode-arch-viz, graph-analysis` printed `NO-GUARD ... created-tree=True`. Inspecting the created tree showed real artifacts written (`graph-analysis.json`, `visualizations.json`, `recon.json`, `attack-surface.json`, plus a `raw/` directory of tool logs).
```

**Suggested fix.** Add the same two-line guard (`if not repo.is_dir(): sys.exit(f"error: {repo} is not a directory")`) to the nine handlers, or better, factor the repo/output-dir resolution into one helper (like `_p0_dir`) that all p1 handlers call.


## 194. [P1 CLI/MCP parity] Global `--markdown` is silently reset to False on `value-flow-completeness`, `fork-delta` and `zk-provenance`

**File:** `src/audit_core/cli.py:6379`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** These three p1 subparsers re-declare `--markdown` (already a parent-parser flag at cli.py:5871). argparse's `_SubParsersAction` parses the subcommand into a fresh namespace and copies every attribute back, so the subparser's `store_true` default `False` overwrites the parent's `True` — the global flag is silently ignored on exactly the commands that redeclare it.

**Failure scenario.** `audit-core --markdown fork-delta ./target` writes `fork-delta.json` but no `fork-delta.md`, even though `audit-core --markdown surface-scan ./target` does write `fingerprint.md`. The `--markdown` help text ("Write a human-readable Markdown summary next to each JSON artifact") is false for these three. The user must instead discover the subcommand-local spelling `audit-core fork-delta ./target --markdown`, which behaves differently from every other p1 subcommand.

**Evidence.**

```
Executed: `p = build_parser(include_packs=False); p.parse_args(['--markdown', cmd, '/tmp']).markdown` -> value-flow-completeness: False, fork-delta: False, zk-provenance: False, surface-scan: True. Confirmed the mechanism is CPython's `_SubParsersAction.__call__`, which does `subnamespace = parser.parse_known_args(...)` then `for key, value in vars(subnamespace).items(): setattr(namespace, key, value)`.
```

**Suggested fix.** Drop the three redundant subparser `--markdown` declarations (cli.py:6379, 6398-6401, 6431-6434) and rely on the parent flag, or give them `default=None` and treat `None` as "inherit".


## 195. [P1 artifacts] p1 golden templates carry placeholder singleton objects, producing phantom "(1)" records

**File:** `src/audit_core/json/p1_fingerprinting/actors.json:3`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** actors.json, attack-surface.json, recon.json and visualizations.json seed their arrays with one all-blank object instead of `[]` (unlike fingerprint.json and fork-delta.json), so a scaffolded output tree contains phantom records that consumers and the renderer count as real.

**Failure scenario.** After `audit-core init ./target`, `audit-output/p1_fingerprinting/actors.json` contains one actor with `name: ""`. Rendering it yields `## Actors (1)` with an empty row; recon.json yields `## Previous Audits (1)` and `## Related Exploits (1)` with blank rows; visualizations.json yields `Call Graphs (1) … CFGs (1)` — eight phantom sections. attack-surface.json seeds one blank `lifecycle` state, one blank `asyncBoundaries`, one blank `attackSurface` entry and one blank `livenessDeps` entry, all of which p2/p3/p4 consumers iterate (review_planning.py:116/245, lifecycle_review.py:152, boundary_analysis.py:398). The templates are internally inconsistent: fingerprint.json uses `"dependencies": []` while attack-surface.json uses `"dependencies": []` but `"asyncBoundaries": [{"pattern": "", "files": []}]`.

**Evidence.**

```
Executed after `init_output`:
` ` `
##### recon.json
## Previous Audits (1)
**** ()
## Related Exploits (1)
| Protocol | Date | Category | Relevance |
| --- | --- | --- | --- |
|  |  |  |  |
##### actors.json
## Actors (1)
| admin-row-is-blank |
##### visualizations.json
## Call Graphs (1) ... ## CFGs (1)   (all blank rows)
` ` `
```

**Suggested fix.** Make every list in the golden templates an empty `[]` (as fingerprint.json/fork-delta.json already do); move the element shape documentation into models.py / docs/artifacts.md rather than into the scaffold.


## 196. [P1 CLI/MCP parity] MCP tools ignore `.audit-core.toml` `output-dir`, so CLI and MCP write the same p1 artifacts to different directories

**File:** `src/audit_core/mcp_server.py:43`

**Severity:** low · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** `main()` in cli.py applies the config file's `output-dir` as the argparse default for every subcommand (cli.py:9010-9016), but `_resolve()` in the MCP server hardcodes `r / DEFAULT_OUTPUT_DIR`. A project with `output-dir = "reports"` gets its p1 artifacts split across two trees depending on which surface produced them, and MCP `_upstream()` then reads the wrong (empty) one.

**Failure scenario.** Repo with `.audit-core.toml` containing `output-dir = "reports"`. `audit-core surface-scan .` writes `reports/p1_fingerprinting/fingerprint.json`. The agent then calls `mcp__audit-core__control_plane_scan(repo=".")`, whose `_upstream(o, "p1_fingerprinting", "fingerprint.json")` reads `./audit-output/p1_fingerprinting/fingerprint.json`, which does not exist, so `fp = {}` and the control-plane scan runs with no fingerprint context — silently degraded actor/auth detection — and writes `actors.json` into a second, divergent `audit-output/` tree.

**Evidence.**

```
Executed in a temp repo containing `.audit-core.toml` with `output-dir = "reports"`: `sys.argv=['audit-core','skeleton','.']; main()` -> wrote `reports/p1_fingerprinting/skeleton.json`. Then `asyncio.run(mcp._tool_manager._tools['skeleton'].fn(repo='.'))` -> additionally created `audit-output/p1_fingerprinting/skeleton.json`. Two trees, same repo, same tool. The `load_config` MCP tool exists (mcp_server.py:243) and documents the precedence "CLI flag > config > default", but nothing in the server ever calls it.
```

**Suggested fix.** In `_resolve`, when `output_dir` is None, fall back to `audit_core.config.output_dir(load_config(r))` before `DEFAULT_OUTPUT_DIR`, matching the CLI precedence.


## 197. [P1 CLI/MCP parity] MCP `environment_setup` collapses the CLI's `--skip-tests` and `--skip-coverage` into one `skip_tools` parameter

**File:** `src/audit_core/mcp_server.py:515`

**Severity:** low · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** `run_environment_setup` takes independent `skip_tests` and `skip_coverage` flags, which cli.py:756-757 exposes as separate `--skip-tests`/`--skip-coverage` options. The MCP tool binds both to a single `skip_tools` boolean, so one of the two CLI capabilities is unreachable from the MCP surface.

**Failure scenario.** An agent wants the test suite to run (to populate `environment.testResults`) but wants to skip the slow `forge coverage` pass. From the CLI that is `audit-core environment-setup ./target --skip-coverage`. From MCP there is no such call: `environment_setup(repo, skip_tools=True)` also suppresses the test run, and `skip_tools=False` runs the full multi-minute coverage pass. The agent either loses the test results or pays the coverage cost.

**Evidence.**

```
mcp_server.py:515-518 `run_environment_setup(r, scope, provenance, output_dir=p1, skip_tests=skip_tools, skip_coverage=skip_tools)` vs cli.py:751-758 `run_environment_setup(repo, scope, provenance, output_dir=..., skip_tests=args.skip_tests, skip_coverage=args.skip_coverage)`. Parser introspection confirms the `environment-setup` subparser registers both `--skip-tests` and `--skip-coverage` (cli.py:6292-6293) and no `--skip-tools`, while the MCP tool signature (mcp_server.py:500-504) has only `skip_tools`.
```

**Suggested fix.** Give the MCP tool `skip_tests: bool = False, skip_coverage: bool = False` parameters matching the phase function and the CLI, keeping `skip_tools` (if desired) as a convenience that sets both.


## 198. [P1 abi-fingerprint] Anonymous events are given a topic0 they never emit on-chain

**File:** `src/audit_core/phases/p1_fingerprinting/abi_fingerprint.py:176`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `abi_to_entries` computes `topic0 = keccak256(signature)` for every `type: "event"` entry, ignoring the ABI's `anonymous` flag; an anonymous event emits no topic0 at all, so the recorded value is fabricated.

**Failure scenario.** ABI entry `{"type":"event","name":"Secret","anonymous":true,"inputs":[{"name":"a","type":"address"}]}` produces `topic0='91b3b4cc7be61030282697cb1da5fd5713496e2257c903919d0016799ada0252'`. Any later phase that matches artifact topic0s against real receipt logs (p10 monitors, p6 PoC log assertions) will never match this event's logs, whose first topic is the first indexed argument, not this hash.

**Evidence.**

```
Executed:
$ python3 -c "from audit_core.phases.p1_fingerprinting.abi_fingerprint import abi_to_entries; print(abi_to_entries([{'type':'event','name':'Secret','anonymous':True,'inputs':[{'name':'a','type':'address'}]}],'t')[0])"
AbiEntry(selector='', topic0='91b3b4cc7be6...ada0252', name='Secret', type='event', ...)
```

**Suggested fix.** Leave `topic0` empty when `item.get("anonymous") is True` (optionally recording the anonymous flag on the entry so consumers know why).


## 199. [P1 abi-fingerprint] Artefacts whose filename contains "debug" are silently dropped, excluding legitimately-named contracts

**File:** `src/audit_core/phases/p1_fingerprinting/abi_fingerprint.py:431`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The artefact finders exclude any JSON whose *filename* case-insensitively contains the substring "debug", which is meant to catch Hardhat `.dbg.json` sidecars but also drops every real contract artefact whose contract name contains "Debug".

**Failure scenario.** A target ships `src/DebugToken.sol` (or `Debugger.sol`, `DebugHelper.sol`). Foundry writes `out/DebugToken.sol/DebugToken.json`. `_find_foundry_artifacts` evaluates `"debug" in "debugtoken.json"` -> True and skips it, so that contract never gets an AbiFingerprint, never contributes selectors to proxy detection, and never appears as a Phase-2 review entry point — with no log line, no skippedReason, no trace at all. `_find_hardhat_artifacts` (line 446) is identical.

**Evidence.**

```
Executed (synthetic out/ containing out/DebugToken.sol/DebugToken.json with a real abi, plus out/Vault.sol/Vault.json):
foundry: ['out/Vault.sol/Vault.json', 'out/build-info/7f3a.json']
-> DebugToken.json is absent from the returned list.

Source line 431: `if ".dbg." in p.name or "debug" in p.name.lower() or "cache" in p.parts:`
```

**Suggested fix.** Drop the `"debug" in p.name.lower()` clause entirely — `.dbg.json` is already matched by the first clause, which is the actual Hardhat debug-sidecar convention.


## 200. [P1 abi-fingerprint] cast returning "0x" for a codeless address is treated as bytecode present, spawning empty EVMole/Heimdall runs

**File:** `src/audit_core/phases/p1_fingerprinting/abi_fingerprint.py:603`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_fetch_bytecode_cast` returns the literal string `"0x"` for an EOA or not-yet-deployed address, which is truthy, so the bytecode sub-layer runs with an empty payload.

**Failure scenario.** `scope.chains[].addresses` includes a multisig/EOA (a very common way to list an owner address), or an address that is not deployed on the chosen RPC's chain. `cast code 0x… --rpc-url …` prints `0x`. Line 603 takes the bytecode branch, `_run_evmole` strips the prefix to `""` and executes `evmole -s -a ""` (30 s timeout), `_run_heimdall_abi` executes `heimdall decompile --abi-out ""` (60 s timeout), and `bytecode-analysis-<name>.txt` is written with an all-false analysis that reads as a real result rather than "no code at this address".

**Evidence.**

```
`_fetch_bytecode_cast` (line 495): `if result.returncode == 0 and result.stdout: return result.stdout.strip()` — `cast code` on a codeless address exits 0 with stdout `0x\n`, so the returned value is `"0x"`, which passes `if bytecode:` at line 603.
```

**Suggested fix.** Normalise in `_fetch_bytecode_cast`: strip the `0x` prefix and return `""` when nothing remains, so a codeless address takes the selector-only branch.


## 201. [P1 abi-fingerprint] _merge_entries silently discards ABI entries that have neither selector nor name (fallback/receive)

**File:** `src/audit_core/phases/p1_fingerprinting/abi_fingerprint.py:754`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_merge_entries` builds its result solely from a dict keyed on `selector or name`; entries in *existing* with an empty key are never inserted, so they are dropped from the merged output rather than merely not deduped.

**Failure scenario.** Heimdall recovers a `fallback` or `receive` entry (`abi_to_entries` leaves `selector=""` and `name=""` for those types, lines 164/180). On the on-chain path (line 623) `all_entries = _merge_entries(all_entries, heimdall_entries)` drops it. Any pre-existing keyless entry is likewise lost the moment any merge runs, so the presence of a payable fallback — a security-relevant fact — disappears from `recoveredABI`. Overloaded events collide too: two distinct `Transfer(...)` events both key on the name "Transfer" and only one survives.

**Evidence.**

```
Executed:
$ python3 -c "from audit_core.phases.p1_fingerprinting.abi_fingerprint import _merge_entries; from audit_core.models import AbiEntry; print(_merge_entries([AbiEntry(name='',selector='',type='fallback',source='heimdall')], []))"
merge keeps fallback? []

Source:
    for e in existing:
        key = e.selector or e.name
        if key:
            by_selector[key] = e
    ... return list(by_selector.values())
```

**Suggested fix.** Collect keyless entries into a separate passthrough list and append them to the result, and include the entry `type` (and, for events, `topic0`) in the merge key so events and functions of the same name cannot collide.


## 202. [P1 abi-fingerprint] _primary_source tie-break iterates a set, making af.source nondeterministic across runs

**File:** `src/audit_core/phases/p1_fingerprinting/abi_fingerprint.py:786`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_primary_source` picks the max-priority source by iterating `sources = {e.source for e in entries}`; several sources share a priority in `_SOURCE_PRIORITY`, so the winner among ties depends on set iteration order, which varies between processes because of Python string-hash randomisation.

**Failure scenario.** An on-chain address whose ABI was recovered by both EVMole and Heimdall produces entries with sources {"evmole", "heimdall"}, both priority 3. `af.source` — persisted into `fingerprint.abiFingerprints[].source` — is "evmole" on one run and "heimdall" on the next for byte-identical inputs, so re-running the phase produces a diff in the committed artifact. The same applies to the priority-5 group {foundry-artifact, hardhat-artifact, solc} and the priority-1 group {offline, selector-lookup}, and to any unknown source (e.g. `"cast"`, which `selectors_to_abi_entries` will happily copy from `ds["source"]`) which maps to 0 and ties with "selector-only".

**Evidence.**

```
Executed:
$ for s in 0 1 2 3 4 5 6 7; do PYTHONHASHSEED=$s python3 ps.py; done   # entries = [AbiEntry(source='evmole'), AbiEntry(source='heimdall')]
heimdall
evmole
heimdall
heimdall
evmole
heimdall
evmole
evmole
```

**Suggested fix.** Make the tie-break total and stable: `max(sources, key=lambda s: (_SOURCE_PRIORITY.get(s, 0), s))`, or iterate `sorted(sources)` instead of the raw set.


## 203. [P1 bytecode-arch-viz] Address-fallback chain in _extract_addresses is gated on the pre-filter list, dropping target/flat addresses

**File:** `src/audit_core/phases/p1_fingerprinting/bytecode_arch_viz.py:76`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** The `scope.target.addresses` and flat `scope.addresses` fallbacks are gated on `if not results`, but `results` may hold entries whose `address` is empty; those entries suppress both fallbacks and are then removed by the final `[r for r in results if r.get("address")]` filter, yielding an empty list.

**Failure scenario.** scope.json = `{"chains":[{"chainId":1,"addresses":{"vault":""}}], "addresses":["0x1234…5678"]}` — i.e. a chain entry left as a placeholder (the p0 template ships `addresses: {}`, and partially-filled placeholders are common) plus a real flat address list. Expected: the flat address is analysed. Actual: the placeholder appends `{"address": "", "chainId": 1}`, so `if not results` is False at both lines 76 and 80, the fallbacks are skipped, and the final filter returns `[]` — Phase 1.7.3 logs "no addresses to analyse" and silently analyses nothing.

**Evidence.**

```
Ran (proof executed):
` ` `
>>> B._extract_addresses({'chains':[{'chainId':1,'addresses':{'vault':''}}],
...                       'addresses':['0x1234567890abcdef1234567890abcdef12345678']})
[]
` ` `
```

**Suggested fix.** Filter empty addresses inside `_collect` (skip `addr` when falsy) so `results` only ever contains usable entries, making the `if not results` fallback gates correct.


## 204. [P1 bytecode-arch-viz] _extract_recovered_selectors raises AttributeError on a null address in fingerprint.json

**File:** `src/audit_core/phases/p1_fingerprinting/bytecode_arch_viz.py:100`

**Severity:** low · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** `abi_fp.get("address", "").lower()` uses the default only when the key is absent; a present-but-null `address` returns `None` and `.lower()` raises, aborting Phase 1.7.3 during label enrichment — after all the external tools have already been run.

**Failure scenario.** fingerprint.json (loadable via `--fingerprint`, or produced by a tool that emitted JSON `null`) contains `{"abiFingerprints": [{"address": null, "recoveredABI": []}]}` and scope has one valid address. The four bytecode tools run to completion (potentially minutes of ghidra), then line 100 raises `AttributeError: 'NoneType' object has no attribute 'lower'` inside `run_bytecode_arch_viz`, so `visualizations.json` is never written and all the tool work is lost.

**Evidence.**

```
Ran (proof executed):
` ` `
>>> _extract_recovered_selectors({'abiFingerprints':[{'address':None,'recoveredABI':[]}]}, ADDR)
AttributeError: 'NoneType' object has no attribute 'lower'
` ` `
The surrounding module already normalises this way elsewhere — `abi_fingerprint.py:466` uses `chain.get("rpcUrl", "") or ""` for exactly the present-but-null case.
```

**Suggested fix.** Use `(abi_fp.get("address") or "").lower()` at line 100 (and guard `if not isinstance(abi_fp, dict): continue` at the top of the loop).


## 205. [P1 bytecode-arch-viz] `_GHIDRA_LOG_RE`'s `REPORT:` alternative can never match — bare REPORT lines are recorded as decompiled C

**File:** `src/audit_core/phases/p1_fingerprinting/bytecode_arch_viz.py:206`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The alternation `...|REPORT:)\b` places a `\b` immediately after `:`; since `:` is a non-word character, the boundary only holds when the next character is a word character, so the normal `REPORT: <text>` form never matches and the line survives into `_decompilation_from_stdout`'s output.

**Failure scenario.** `analyzeHeadless` emits pure log output ending in `REPORT: Analysis succeeded for file: /tmp/x.bin ; project deleted`. Expected (per the #1823 comment on lines 201-207 and 271-275): the log is stripped and no `DecompilationEntry` is emitted. Actual: the `REPORT:` line is not stripped, it contains `;` and `:` so it passes the `any(token in code for token in ("{", "}", ";"))` gate, and `run_ghidra_evm` writes it to `ghidra-decomp-<addr>.c` and emits `DecompilationEntry(tool='ghidra-evm', format='c', ...)` — visualizations.json then claims a decompilation exists for an address where nothing was decompiled.

**Evidence.**

```
Ran (proof executed):
` ` `
>>> _GHIDRA_LOG_RE.match('REPORT: Analysis succeeded for file')   # -> None  (should match)
>>> _GHIDRA_LOG_RE.match('REPORT:Analysis')                       # -> match (only the no-space form works)
>>> _decompilation_from_stdout('INFO  Using log config file (HeadlessAnalyzer)\n'
...     'REPORT: Analysis succeeded for file: /tmp/x.bin ; project deleted\n')
'REPORT: Analysis succeeded for file: /tmp/x.bin ; project deleted'
` ` `
The existing test `test_pure_ghidra_log_is_rejected` only feeds `INFO  REPORT: ...` (prefixed by `INFO`, matched by a different alternative), so the dead `REPORT:` branch is not covered.
```

**Suggested fix.** Drop the trailing `\b` for the punctuation-terminated alternative, e.g. split the pattern: `r"^\s*(?:(?:INFO|WARN|WARNING|ERROR|DEBUG|TRACE|FATAL|analyzeHeadless|HEADLESS)\b|REPORT:)"`.


## 206. [P1 bytecode-arch-viz] ethersplay stdout fallback ignores the exit code and has no content gate — usage/error text is stored as disassembly

**File:** `src/audit_core/phases/p1_fingerprinting/bytecode_arch_viz.py:347`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `if result.stdout.strip():` accepts any stdout as disassembly, unlike the sibling runners which check for a `digraph` marker (line 147) or strip log noise (line 285); `result.returncode` is never consulted, so a failed invocation is recorded as a successful decompilation artifact.

**Failure scenario.** `ethersplay` is installed but rejects the `-o` flag (or the address-as-file target — see the related bytecode-fetch finding). It exits 2 and prints `usage: ethersplay [-h] target\nethersplay: error: unrecognized arguments: -o` to stdout. Expected: `_log("ethersplay produced no output")` and `None`. Actual: the usage text is written to `ethersplay-<addr>.txt` and a `DecompilationEntry(tool='ethersplay', format='text', ...)` is appended to `visualizations.decompilations`, so Phase 1.7.3 reports a disassembly that is an error message — and Phase 1.7.5 `graph_analysis`/the report then count it as recovered bytecode coverage.

**Evidence.**

```
Ran (proof executed):
` ` `
def fake_run(cmd, cwd=None, timeout=None):
    return subprocess.CompletedProcess(cmd, 2,
        stdout="usage: ethersplay [-h] target\nethersplay: error: unrecognized arguments: -o\n", stderr="")
with patch.object(B,"which",return_value=True), patch.object(B,"run",fake_run):
    e = B.run_ethersplay_disasm(Path('.'), out, ADDR, None)
` ` `
output: `entry: DecompilationEntry(tool='ethersplay', address='0x1234...', format='text', path='ethersplay-0x1234....txt')` and the file contains the usage/error text verbatim.
```

**Suggested fix.** Gate the fallback on `result.returncode == 0` and on a disassembly marker (e.g. a line matching `^[0-9a-fA-Fx]+\s+(PUSH|JUMPDEST|CALLDATALOAD|STOP)`), mirroring the `"digraph"` gate in `run_evm_cfg_builder`.


## 207. [P1 bytecode-arch-viz] find_bytecode_file returns an unsorted rglob result and walks the whole repo twice per address

**File:** `src/audit_core/phases/p1_fingerprinting/bytecode_arch_viz.py:376`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `found = list(repo.rglob(pattern)); return found[0]` picks an arbitrary match — `Path.rglob` yields `os.scandir` order, not sorted order — so which bytecode file feeds the CFG tools varies between machines/filesystems; the two rglobs also traverse the entire repo (including `node_modules`, `lib/`, `.git`) once per pattern per address.

**Failure scenario.** A repo containing both `deployments/mainnet/0x…12345678.bin` (the real runtime bytecode) and `test/fixtures/stub-12345678.bin` (a stub). `find_bytecode_file` returns whichever `scandir` happens to yield first, so on one machine Phase 1.7.3 builds the CFG of the deployed contract and on another it builds the CFG of the test stub, with no indication in the artifact which was used — the audit output is nondeterministic. Separately, with 10 in-scope addresses this performs 20 full recursive walks of the target tree.

**Evidence.**

```
Lines 376-379: `for pattern in (f"*{address[-8:]}*.bin", f"*{address[-8:]}*.hex"): found = list(repo.rglob(pattern)); if found: return found[0]`. CPython's `Path.rglob` is backed by `_RecursiveWildcardSelector`, which iterates `os.scandir` order and applies no sort. The sibling discovery helper in the same unit does sort — `metadata_fingerprint._find_foundry_artifacts` ends with `return sorted(artifacts)` (line 342) — showing the intended convention.
```

**Suggested fix.** Use `found = sorted(repo.rglob(pattern))` and prefer paths under a deployments/bytecode directory; hoist a single tree walk outside the per-address loop and index candidates by filename.


## 208. [P1 bytecode-arch-viz] Same address on two chains collides on output filenames and label_index keys

**File:** `src/audit_core/phases/p1_fingerprinting/bytecode_arch_viz.py:434`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** The per-address loop keys every artifact path on the address alone (`evm-cfg-{address}.dot`, `ethersolve-{address}.json`, `ghidra-decomp-{address}.c`, `label_index[addr]`) and `CfgEntry`/`DecompilationEntry` carry no `chainId`, so the same address deployed on two chains overwrites its own outputs while still emitting two entries.

**Failure scenario.** scope.json = `{"chains":[{"chainId":1,"addresses":["0x1234…5678"]},{"chainId":10,"addresses":["0x1234…5678"]}]}` — a normal CREATE2/deterministic-deploy setup. `_extract_addresses` returns two entries with the same address; the chain-10 run overwrites `evm-cfg-0x1234…5678.dot` produced for chain 1, but `cfgs` contains two `CfgEntry` rows both pointing at that one file. A reviewer comparing the mainnet and Optimism CFGs to spot a chain-specific divergence sees the same (Optimism) graph twice, with nothing in the artifact indicating the collision.

**Evidence.**

```
Ran (proof executed): `_extract_addresses({'chains':[{'chainId':1,'addresses':[ADDR]},{'chainId':10,'addresses':[ADDR]}]})` → `[{'address': ADDR, 'chainId': 1}, {'address': ADDR, 'chainId': 10}]`. The loop at lines 434-479 never reads `addr_info["chainId"]`; `out_file` is built from `address` only at lines 127, 178, 268-269, 328; `CfgEntry`/`DecompilationEntry` (models.py:1303, 1319) have no chainId field.
```

**Suggested fix.** Include the chain id in the filename stem and the label key (e.g. `evm-cfg-{chain_id}-{address}.dot`, `label_index[f"{chain_id}:{addr}"]`), or de-duplicate `addresses` by `(chainId, address)` and add a `chainId` field to the entry models.


## 209. [P1 bytecode-arch-viz] A single global proxyPattern is stamped onto every address in cfg-labels.json

**File:** `src/audit_core/phases/p1_fingerprinting/bytecode_arch_viz.py:476`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `_extract_proxy_pattern` returns the first non-empty `proxyPattern` found across *all* `abiFingerprints`, and the orchestrator writes that one value into `label_index[addr]["proxyPattern"]` for every address — even though `_extract_recovered_selectors` right above it correctly filters per address.

**Failure scenario.** fingerprint.json has `abiFingerprints: [{"address": "0xAAA…", "proxyPattern": "UUPS"}, {"address": "0xBBB…", "proxyPattern": ""}]` and scope lists both addresses. Expected: cfg-labels.json marks 0xAAA as UUPS and 0xBBB as not-a-proxy. Actual: `proxy_pattern == "UUPS"` is global, so `cfg-labels.json` contains `{"0xAAA…": {"proxyPattern": "UUPS", ...}, "0xBBB…": {"proxyPattern": "UUPS", ...}}` — a reviewer reading the labelled CFG for the plain implementation contract is told it is a UUPS proxy, and the raw summary line `Proxy pattern: UUPS` reinforces it.

**Evidence.**

```
`_extract_proxy_pattern` (lines 86-93) loops `for abi_fp in fingerprint.get("abiFingerprints", [])` and `return pattern` on the first non-empty one, with no address argument; it is called once at line 421 outside the per-address loop, and the resulting string is reused at line 477 for every `addr`. `AbiFingerprint` (models.py:727-735) is per-address and carries its own `proxyPattern`, so the per-address value is available and simply not used.
```

**Suggested fix.** Give `_extract_proxy_pattern` an `address` parameter and match on `abi_fp.get("address", "").lower() == address.lower()` (mirroring `_extract_recovered_selectors`), falling back to the top-level `fingerprint["proxyPattern"]` only when no per-address entry exists.


## 210. [P1 bytecode-arch-viz] Re-running bytecode_arch_viz wipes cfgs/decompilations and drops flattenedFiles/dfgs from visualizations.json

**File:** `src/audit_core/phases/p1_fingerprinting/bytecode_arch_viz.py:493`

**Severity:** low · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** The docstring promises "Other Visualizations fields are preserved from existing_viz", but the preservation loop enumerates only `callGraphs, inheritanceGraphs, sequenceDiagrams, storageMaps, notes` — `flattenedFiles` and `dfgs` are silently dropped — and `cfgs`/`decompilations` are replaced with the (usually empty) fresh result and written back to the same `visualizations.json` path.

**Failure scenario.** Run `audit-core bav <repo>` on a box with `evm-cfg-builder` installed → visualizations.json gets `cfgs: [ ... ]`. Re-run the same command in a container where the four bytecode binaries are absent (or with `--skip-tools`, which the p1 lead uses routinely): the CLI writes the result to the very same `<out>/p1_fingerprinting/visualizations.json` (cli.py:1598), so `cfgs`, `decompilations`, `flattenedFiles` and `dfgs` all become `[]` — previously generated artifact references are lost, and the empty `cfgs` carries no `skippedReason`, so a consumer cannot tell "no tools" from "nothing found" (the "empty ≠ clean" guarantee the repo made first-class with `RunProvenance`).

**Evidence.**

```
Ran (proof executed):
` ` `
existing = {"callGraphs":[{...}], "flattenedFiles":[{...}], "dfgs":[{...}],
            "cfgs":[{...}], "decompilations":[{...}]}
r = run_bytecode_arch_viz(Path('.'), {}, {}, existing, output_dir=out, skip_tools=True)
` ` `
output:
` ` `
callGraphs: 1
flattenedFiles: []
dfgs: []
cfgs: []
decompilations: []
` ` `
`flattenedFiles` is produced by Phase 1.7.1 (`source_level_arch_viz.py:869`) and is consumed by `render.py:792` ("Flattened Files") and `p3_automated_triage/viz_arch_extraction.py:475`, which explicitly carries it forward — so the omission here is a deviation from the established merge contract, not an intentional reset.
```

**Suggested fix.** Add `"flattenedFiles"` and `"dfgs"` to the preservation tuple, and merge (rather than replace) `cfgs`/`decompilations` — or at minimum leave the previous lists untouched when `skip_tools` is set or every binary was missing, and record the missing binaries in `notes`/a `skippedReason`.


## 211. [P1 composability-scan] Return-value dedup by (file, line) discards a second unchecked call on the same source line

**File:** `src/audit_core/phases/p1_fingerprinting/composability_detectors.py:85`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `run_return_value_assumptions` dedups on `(a.file, a.line)`, but the underlying scanner legitimately emits one finding per external call, so a line holding two sensitive calls loses one from both the array and `summary.total`.

**Failure scenario.** `token.transfer(a, x); token.transfer(b, y);` on one line of src/Payer.sol: the scanner returns 2 findings; the artifact reports `summary.total: 1`. The same key pattern in `run_permit2_scan` (line 312, `(file, line, kind)`) collapses two `permit2.approve(...)` calls of the same kind on one line.

**Evidence.**

```
Ran (proof executed): `_scan_return_value_assumptions(text, 'src/Payer.sol')` -> `raw scanner findings: 2`; `run_return_value_assumptions(repo, {})` -> `after dedup: 1 [(5, 'token.transfer(a, x); token.transfer(b, y);')]`.
```

**Suggested fix.** Include the matched call fragment in the key (`(a.file, a.line, a.externalCall)`) or, since each file is scanned exactly once, dedup only across files rather than within one.


## 212. [P1 composability-scan] Artifact arrays are truncated at 200 with no truncation indicator, unlike the sibling integration scan

**File:** `src/audit_core/phases/p1_fingerprinting/composability_detectors.py:93`

**Severity:** low · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** All four entry points emit `[...][:200]` while their `summary` counts the full set, but none emit the `returned`/`truncated` keys that `run_integration_packs_scan` added for exactly this reason (#1832), so a consumer cannot distinguish "200 findings" from "200 of 900".

**Failure scenario.** A large protocol produces 900 return-value assumptions. `composability-assumptions.json` shows `summary.total: 900` and 200 array entries with nothing marking the cut; the renderer prints `Findings (200)` under a `Total: 900` header. Read-only reentrancy is the most exposed: it emits one entry per (view × mutating) pair, so ~15 views and ~15 mutating functions already exceed the cap (lines 172, 249, 320 have the same pattern).

**Evidence.**

```
Compare line 93/172/249/320 (`[:200]`, summary over the full list) with `integration_version_packs.run_integration_packs_scan`, which emits `"returned": len(emitted), "truncated": len(hazards) > _HAZARD_CAP` and documents why.
```

**Suggested fix.** Add `"returned": len(emitted)` and `"truncated": len(unique) > 200` to each summary, following the #1832 convention.


## 213. [P1 composability-scan] read-only-reentrancy.json summary is built from sets — the artifact is nondeterministic across runs

**File:** `src/audit_core/phases/p1_fingerprinting/composability_detectors.py:255`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `summary.viewFunctions` and `summary.mutatingFunctions` are `list({...})` over a set of strings, so their order depends on per-process string hash randomisation; two identical runs on an unchanged repo emit different JSON.

**Failure scenario.** Repo with contract `Pool` exposing `virtualPrice()` and `getRate()` and mutating `withdraw()`/`deposit()`. Six consecutive runs of `run_read_only_reentrancy_scan(repo, {})` produced `["Pool.getRate", "Pool.virtualPrice"]` on some runs and `["Pool.virtualPrice", "Pool.getRate"]` on others (and likewise for `mutatingFunctions`). Any consumer that diffs artifacts (re-audit delta, git-committed audit-output, golden tests) sees a spurious change for an unchanged codebase.

**Evidence.**

```
Ran (proof executed) `for i in 1..6; python3 t2.py ror` ->
` ` `
["Pool.getRate", "Pool.virtualPrice"] ["Pool.deposit", "Pool.withdraw"]
["Pool.virtualPrice", "Pool.getRate"] ["Pool.deposit", "Pool.withdraw"]
...
["Pool.virtualPrice", "Pool.getRate"] ["Pool.withdraw", "Pool.deposit"]
` ` `
```

**Suggested fix.** Wrap both in `sorted(...)` (or dedupe order-preservingly with a `dict.fromkeys` pass) — `sorted({e.viewFunction for e in findings})`.


## 214. [P1 composability-scan] Aggregate scan re-walks the repo and re-reads every source file 7 times

**File:** `src/audit_core/phases/p1_fingerprinting/composability_detectors.py:367`

**Severity:** low · **Category:** performance · **Verification:** reproduced (adversarially verified)

**Claim.** `run_composability_scan` calls seven independent sub-scans, each of which does its own `repo.rglob('*.sol')` and its own `read_text()` of every file, so I/O and parsing cost is multiplied by seven for a single logical pass.

**Failure scenario.** Running `composability_scan` on a repo with N Solidity files performs 7 full-tree rglob walks and reads each file 7 times (return-value, token-compat, read-only-reentrancy, permit2, integration packs, ERC-compliance diff, reentrancy-lock-scope). On a 1500-file monorepo that is ~10500 file reads where 1500 would do; there is also no per-file size cap, so a single oversized .sol is read fully into memory seven times.

**Evidence.**

```
Ran (proof executed) with `Path.read_text`/`Path.rglob` instrumented around `run_composability_scan(Path('ovl'), {})`: `rglob calls: 7 {('ovl', '*.sol'): 7}` and `reads of Vault.sol: 7`.
```

**Suggested fix.** Collect the file list and text once in the aggregate shell and pass `(rel_path, text)` pairs to the pure per-file scanners (the functional-core/imperative-shell split AGENTS.md prescribes), rather than letting each sub-scan own its own I/O.


## 215. [P1 composability-scan] highestSeverityCount mixes 'critical' from some detectors with 'high' from Permit2 while ignoring high findings elsewhere

**File:** `src/audit_core/phases/p1_fingerprinting/composability_detectors.py:379`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** The `critical` roll-up adds read-only-reentrancy `critical`, Permit2 `high`, integration `critical` and ERC `critical`, but never counts read-only-reentrancy `high` or return-value-assumption `high`, so the headline severity number is inconsistent across detectors.

**Failure scenario.** A repo with 5 unchecked ERC-20 `transfer` returns (return-value risk `high`) and 3 read-only-reentrancy surfaces at risk `high` and no criticals reports `summary.highestSeverityCount: 0` — reading as "nothing severe" — while a single Permit2 `high` entry in another repo makes the same field 1.

**Evidence.**

```
Lines 378-384: `critical = ror['summary'].get('critical',0) + permit2['summary'].get('high',0) + integrations['summary'].get('critical',0) + _sev(erc_diff,'risk','critical')`; `rva['summary']['high']` and `ror['summary']['high']` are never referenced in any roll-up (grep of the module confirms `"high"` is only read for permit2).
```

**Suggested fix.** Either roll up by severity level consistently (a `criticalCount` summing every detector's `critical`, plus a `highCount` summing every detector's `high`), or rename the field to what it actually measures and document why Permit2 `high` is treated as top severity.


## 216. [P1 composability-scan] Custody correlation never matches bridge-custody entries, because value-flow annotates those paths

**File:** `src/audit_core/phases/p1_fingerprinting/composability_detectors.py:468`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `custodyConfirmed` / `inCustody` are computed with `f.endswith(c) or c.endswith(f)` against `valueCustody.direct`, but `value_flow_scan._build_value_custody` appends bridge-custody files as `"<path> (bridge custody: <signals>)"`, so a bridge/lock-unlock contract holding funds never matches and its findings are de-prioritised.

**Failure scenario.** src/Bridge.sol has `lockedBalance`, `relayer`, `lockTokens` and an `oracle.latestAnswer() * amount / 1e18` computation. `run_value_flow_scan` puts `'src/Bridge.sol (bridge custody: lockedBalance, relayer, lockTokens)'` into `valueCustody.direct`. `find_manipulation_sensitive_arithmetic` then reports the high-risk oracle-arithmetic finding for `src/Bridge.sol` with `custodyConfirmed: False`, i.e. "not a fund-custody file", for a contract whose whole purpose is custody. Same defect at line 525 for `find_token_compatibility_gaps`'s `inCustody`. A related edge: an empty string in `direct` makes `f.endswith("")` true for every entry, marking everything custody-confirmed.

**Evidence.**

```
Ran (proof executed) end to end: `valueCustody.direct = ['src/Bridge.sol (bridge custody: lockedBalance, relayer, lockTokens)']`; `find_manipulation_sensitive_arithmetic(...)` -> `{'file': 'src/Bridge.sol', ..., 'risk': 'high', 'custodyConfirmed': False}`. Also verified `valueCustody.direct=[""]` -> `custodyConfirmed: True` for an unrelated file.
```

**Suggested fix.** Normalise custody entries before comparing — strip the ` (bridge custody: …)` / ` → protocols` / `: vars` annotations (e.g. `c.split(" (")[0].split(" → ")[0].split(":")[0]`) — compare on path components rather than raw `endswith`, and skip empty entries.


## 217. [P1 composability-scan] score_ro_reentrancy_exposure lacks the aggregate-shape guard its two siblings have — AttributeError on composability.json

**File:** `src/audit_core/phases/p1_fingerprinting/composability_detectors.py:572`

**Severity:** low · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** `view_entries = ro_reentrancy.get("readOnlyReentrancy", [])` is iterated without the `isinstance(..., list)` check that #1818 added to `find_manipulation_sensitive_arithmetic` (line 457) and `find_token_compatibility_gaps` (line 508), so handing it the aggregate artifact — where `run_composability_scan` nests a dict under the same key — iterates dict keys and crashes.

**Failure scenario.** Caller reads `audit-output/p1_fingerprinting/composability.json` and passes it to `score_ro_reentrancy_exposure(comp, attack_surface)`. `comp["readOnlyReentrancy"]` is `{"readOnlyReentrancy": [...], "summary": {...}}`; the loop binds `entry` to the string `"readOnlyReentrancy"` and `entry.get("viewFunction", "")` raises `AttributeError: 'str' object has no attribute 'get'` — the identical failure the other two helpers were explicitly fixed for.

**Evidence.**

```
Ran (proof executed): passing the nested aggregate shape -> `CRASH AttributeError 'str' object has no attribute 'get'`. `tests/test_composability_detectors.py::TestDeadHelperShapeGuards` covers only the two sibling helpers, so nothing pins this one.
```

**Suggested fix.** Mirror the sibling guard: `view_entries = ro_reentrancy.get("readOnlyReentrancy", []); if not isinstance(view_entries, list): view_entries = []` (and add the matching regression test).


## 218. [P1 control-plane-scan] `CREATE2_PATTERN` is case-sensitive and misses the dominant `Create2.deploy` spelling

**File:** `src/audit_core/phases/p1_fingerprinting/control_plane_scan.py:112`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The alternation lists only `CREATE2` and `create2` (no `re.IGNORECASE`), so OpenZeppelin's `Create2` library — by far the most common way Solidity does deterministic deployment — is not detected and the factory/metamorphic trust boundary is never emitted.

**Failure scenario.** `address a = Create2.deploy(0, salt, bytecode);` in a factory contract → `create2_present` stays False and `_detect_trust_boundaries` omits `factory → child contracts (CREATE2 deterministic deployment)`. The metamorphic-contract / address-precompute risk class is silently dropped from the phase-1 map.

**Evidence.**

```
Executed. `CREATE2_PATTERN.findall('Create2.deploy(0, salt, bytecode);')` → `[]`; `CREATE2_PATTERN.findall('address a = Create2.computeAddress(salt, hash);')` → `[]`; the assembly form `create2(0,0,0,s)` → `['create2']`. Note the second alternative (`new\s+\w+\{[^}]*salt`) does not rescue it because `Create2.deploy` has no `new X{salt:…}` syntax.
```

**Suggested fix.** Add `Create2` to the alternation (or compile with `re.IGNORECASE` and keep the `selfdestruct` branch comparing on `.lower()`, which it already does).


## 219. [P1 control-plane-scan] Role constants with a leading underscore produce malformed actor names (`_ADMIN_ROLE` → `-admin`), dropping the admin trust boundary

**File:** `src/audit_core/phases/p1_fingerprinting/control_plane_scan.py:195`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_role_to_actor` (and the duplicated inline conversion at lines 496-500) does `replace("_ROLE","").replace("_","-").lower()` without stripping a leading underscore, so `_ADMIN_ROLE` becomes the actor `-admin` — which fails the exact-membership checks in `_detect_trust_boundaries` and does not merge with an `ADMIN_ROLE`-derived `admin` actor.

**Failure scenario.** `contract A is AccessControl { bytes32 private constant _ADMIN_ROLE = keccak256("ADMIN"); function setFee(uint256 x) external onlyRole(_ADMIN_ROLE) { fee = x; } }` → actors are `['-admin','role-based']` and `_detect_trust_boundaries` returns only `['role-gated → protocol (role-based access)']`; the `admin → protocol (privileged configuration)` boundary (line 628-629, which tests `"admin" in actor_names`) is lost. If the same codebase also defines `ADMIN_ROLE` elsewhere, two disjoint actors `admin` and `-admin` split the powers between them.

**Evidence.**

```
Executed. `_scan_file` gave `roles: ['_ADMIN_ROLE']`; `_build_actors` gave `['-admin','role-based']`; `_detect_trust_boundaries` gave `['role-gated → protocol (role-based access)']`. The existing test `test_private_constant_role_discovered_as_actor` uses `MINTER_ROLE` (no leading underscore), so the underscore-prefixed form is unguarded.
```

**Suggested fix.** In `_role_to_actor`, strip leading/trailing underscores before the substitution — `role.strip('_').replace('_ROLE','').strip('_').replace('_','-').lower()` — and reuse `_role_to_actor` at line 497 instead of duplicating the conversion inline.


## 220. [P1 control-plane-scan] `guarded_names` is matched file-globally, so a guarded setter in one contract suppresses an unguarded same-named setter in another contract in the same file

**File:** `src/audit_core/phases/p1_fingerprinting/control_plane_scan.py:373`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `guarded_names` / `only_guarded` are sets of bare function names collected across the whole file with no contract scoping, so a genuinely permissionless setter is skipped whenever any other contract in the same file defines a guarded function with the same name.

**Failure scenario.** One file containing `contract Base { function setFee(uint256 x) external onlyOwner { fee = x; } }` and `contract Impl { function setFee(uint256 x) external { fee = x; } }` → `unprotected_setters == []`. `Impl.setFee` is callable by anyone and the missing-access-control boundary is never emitted. Base+implementation (or contract+mock/harness) in a single .sol file is a routine layout.

**Evidence.**

```
Executed. `_scan_file` on exactly that two-contract file returned `unprotected: []`. The dedup logic at lines 373-388 keys only on `f`/`m.group(1)` (the function name), never on the enclosing contract or the match offset.
```

**Suggested fix.** Key the guarded sets on the function's source offset instead of its name — e.g. record `(name, match.start())` in `guarded_functions`/`only_guarded` and compare offsets when filtering setters, or split the file into contract bodies before scanning.


## 221. [P1 control-plane-scan] `emergency_functions` collects rescue/sweep/emergency/recover tokens that nothing downstream ever uses

**File:** `src/audit_core/phases/p1_fingerprinting/control_plane_scan.py:644`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `EMERGENCY_PATTERN` deliberately enumerates `emergency*`, `rescue*`, `sweep*`, `recover*` alongside pause, but every consumer (`_build_actors` line 573, `_detect_trust_boundaries` line 644) only tests for the substring `pause`, so the fund-extraction emergency surface produces no boundary of its own.

**Failure scenario.** `contract E { function emergencyWithdraw(address t) external { _onlyGov(); } function rescueTokens(address t, uint256 a) external { _onlyGov(); } }` (guards via internal helpers, no recognised modifier, no pause anywhere) → `emergency_functions == ['emergencywithdraw','rescuetokens']` but `_detect_trust_boundaries` emits nothing about them and no actor gains the power; the admin fund-drain surface is absent from actors.json.

**Evidence.**

```
Executed. `_scan_file` on an emergency/rescue/sweep contract returned `emergency tokens: ['emergencywithdraw','rescuetokens','sweep']`; with `onlyOwner` guards the powers were attributed via `guarded_functions`, but the boundary list was just `['admin → protocol (privileged configuration)']` — no emergency boundary, because `has_pause` (line 644) is False. Removing the modifiers removes the powers too, leaving the signal entirely unused.
```

**Suggested fix.** Emit a separate boundary for non-pause emergency tokens, e.g. `if any(t.startswith(('emergency','rescue','sweep')) for …): boundaries.append("emergency → protocol (rescue/sweep/emergency withdrawal)")`.


## 222. [P1 control-plane-scan] `_run_surya_describe` feeds surya an unfiltered file set (tests, mocks, vendored deps) and caps it arbitrarily at 100

**File:** `src/audit_core/phases/p1_fingerprinting/control_plane_scan.py:740`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** It builds its file list with `source_root.rglob("*.sol")` rather than the already-computed `source_files`, bypassing every exclusion (`lib`, `node_modules`, `test`, `mocks`, `script`, `.t.sol`) and the scope `inScope`/`outOfScope` filters, then truncates to the first 100 in unsorted rglob order.

**Failure scenario.** A hardhat repo with no `src`/`contracts` dir → `_find_source_root` returns `repo`, and `rglob("*.sol")` yields `node_modules/**` first; `sol_files[:100]` is then 100 OpenZeppelin files and the saved `surya-describe.txt` raw artifact describes dependencies only, with zero coverage of the audited contracts. It also contradicts an explicit `outOfScope` entry in scope.json.

**Evidence.**

```
Lines 740-748 use `source_root.rglob("*.sol")`, while `run_control_plane_scan` (lines 1132-1144) has already computed a filtered, scope-respecting `source_files` list and does not pass it in. Verified `_collect_source_files` and `rglob` diverge: on a monorepo fixture the collector returned dependency files too, and `rglob` from `repo` returns strictly more (it also includes `test/`, `.t.sol`, `script/`).
```

**Suggested fix.** Pass the already-filtered `source_files` into `_run_surya_describe` and, if a cap is still needed, sort before slicing.


## 223. [P1 control-plane-scan] `_collect_source_files` ignores its `source_root` argument — source-root detection has no effect on what is scanned

**File:** `src/audit_core/phases/p1_fingerprinting/control_plane_scan.py:779`

**Severity:** low · **Category:** dead-code · **Verification:** reproduced (adversarially verified)

**Claim.** The function takes `source_root: Path` and never references it; the walk always starts at `repo`, so the `src`/`contracts`/`solidity`/`protocol` root discovered by `_find_source_root` is only used for a log line and for surya.

**Failure scenario.** A repo with in-scope contracts under `contracts/` but also a large sibling `examples/` or `deprecated/` tree of `.sol` files: the log says `source root: contracts`, implying the scan is confined there, but every `.sol` in `examples/` and `deprecated/` is scanned and its actors/unprotected setters land in actors.json. The signature is a silent lie to callers and to reviewers reading the log.

**Evidence.**

```
`grep -n source_root` over the module shows the only occurrences are the signature (line 779), `_run_surya_describe` (740), `_find_source_root*` (757/765), and the call site/log (1128-1132, 1169). The body of `_collect_source_files` (lines 788-818) walks `repo` unconditionally.
```

**Suggested fix.** Either walk `source_root` (and keep `repo` only for `relative_to`/dep-dir computation), or drop the parameter so the signature matches the behaviour.


## 224. [P1 control-plane-scan] Scan order follows unsorted `os.walk`, making actors.json / trustBoundaries nondeterministic across machines

**File:** `src/audit_core/phases/p1_fingerprinting/control_plane_scan.py:792`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_collect_source_files` and `_collect_rs_source_files` return files in raw `os.walk`/`os.scandir` order (filesystem-dependent, never sorted), and that order feeds `actor_map` insertion order, the ordering of every actor's `powers` list, and the ordering of the `unprotected setter` boundaries — so two checkouts of the same commit can produce different artifacts.

**Failure scenario.** Two files `Zeta.sol` (`function f() external onlyKeeper {}`) and `Alpha.sol` (`function g() external onlyGuardian {} bool paused;`). Scanned in order Z,A the `pause/unpause` power lands on `keeper`; scanned in order A,Z it lands on `guardian` — for byte-identical sources. More generally, artifact diffs between runs are pure noise, defeating the `reaudit_delta` / artifact-diff workflows.

**Evidence.**

```
Executed. `_build_actors([rz,ra],[])` → `[('guardian',['g (Alpha.sol)']), ('keeper',['f (Zeta.sol)','pause/unpause'])]`; `_build_actors([ra,rz],[])` → `[('guardian',['g (Alpha.sol)','pause/unpause']), ('keeper',['f (Zeta.sol)'])]`. Separately, `_collect_source_files` on a monorepo layout returned `['packages/core/node_modules/…','packages/core/lib/…','packages/core/contracts/V.sol']` — creation order, not sorted.
```

**Suggested fix.** `return sorted(source_files)` in both collectors (and `dirnames.sort()` / `filenames` iteration in sorted order inside the walk) so the scan order — and therefore the artifact — is reproducible.


## 225. [P1 control-plane-scan] Soroban branch re-reads every file and hands `missing_auth_functions` the un-stripped text

**File:** `src/audit_core/phases/p1_fingerprinting/control_plane_scan.py:1218`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `_scan_rs_file` strips `#[cfg(test)] mod … { … }` blocks before analysing, but the `sb_sources` list built for `missing_auth_functions` re-reads each file from disk with the raw text — and `soroban.source.parse_contract_impls` does not strip test modules either (unlike `value_flow_sites`, which calls `strip_test_modules`).

**Failure scenario.** A Soroban crate whose `lib.rs` ends with `#[cfg(test)] mod tests { #[contractimpl] impl MockToken { pub fn set_balance(env: Env, a: Address, v: i128) { env.storage().instance().set(&a,&v); } } }` → `set_balance` is reported in `Actors.missingAuthFunctions`, and Phase 2's missing-`require_auth` trust boundary fires on a test-only mock. Every file is also read from disk twice per run.

**Evidence.**

```
Lines 1204-1206 call `_scan_rs_file`, which calls `_strip_cfg_test_modules` (line 935). Lines 1218-1226 independently `f.read_text(errors="replace")` and build `SourceFile(...)` with the raw text. `grep -n 'def parse_contract_impls' -A 10 src/audit_core/soroban/source.py` shows it uses `text = sf.text` directly, with no `strip_test_modules` call — whereas `value_flow_sites` (line 356) does `text = strip_test_modules(sf.text)`.
```

**Suggested fix.** Read each file once, keep the stripped text alongside the `_RsFileScanResult`, and construct `SourceFile(rel, stripped_text)` from it (or call `strip_test_modules` when building `sb_sources`).


## 226. [P1 dependency-scan] Dependency patterns are matched against raw source, so comments and strings create phantom dependencies

**File:** `src/audit_core/phases/p1_fingerprinting/dependency_scan.py:390`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** _scan_file searches the whole file text, including comments and string literals, for every dependency pattern — unlike sibling p1 detectors that strip comments first — so ordinary English prose in NatSpec triggers dependency detections.

**Failure scenario.** The doc comment `/// @notice Users exchange stake for rewards. The exchange rate is fixed; no external oracle is used.` makes `_scan_file` report a **Curve** dependency (bug families "Read-only reentrancy (Vyper)", "Virtual price manipulation", "Imbalanced pool attacks") on a contract that imports nothing. Similarly `// handle the origin of the funds` reports **Hyperlane** (ISM misconfiguration, origin-chain spoofing).

**Evidence.**

```
Executed: `_DEP_DEFS` match of `'    /// Users exchange stake for rewards.'` → ['Curve']; `'// handle the origin of the funds'` → ['Hyperlane']; `'// the owner may permit withdrawals'` → ['EIP-712 / Permit']. Note the same module deliberately skips comment lines for the hardcoded-address sweep (lines 401-404), and sibling modules provide `_strip_comments` (selector_fingerprint.py:365, graph_analysis.py:1632) — this scan uses neither.
```

**Suggested fix.** Blank comments and string literals before the `_DEP_DEFS` loop (reuse `_strip_comments` from selector_fingerprint / `_blank_noncode` from skeleton.py), keeping the raw text only where an import path must be read.


## 227. [P1 dependency-scan] Soldeer / non-`lib` vendored dependency trees are scanned as project source, producing dependencies evidenced only by library code

**File:** `src/audit_core/phases/p1_fingerprinting/dependency_scan.py:489`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** Only root-level `lib/` and `node_modules/` are treated as dependency directories; Soldeer's `dependencies/` install root (Foundry's current package manager) is neither pruned nor filtered, so vendored library contracts are inventoried as in-scope source.

**Failure scenario.** A Soldeer project laid out as `src/Vault.sol` (a plain contract) plus `dependencies/@openzeppelin-contracts-5.0.2/proxy/utils/UUPSUpgradeable.sol` yields `{'name': 'Proxy (UUPS)', 'type': 'proxy', 'files': ['dependencies/@openzeppelin-contracts-5.0.2/proxy/utils/UUPSUpgradeable.sol'], 'bugFamilies': [4 upgrade bug families]}`. The fingerprint tells the next phases the target is a UUPS-upgradeable system when no in-scope contract is upgradeable; on a real Soldeer repo every vendored file also lands in `Dependency.files`, swamping the artifact.

**Evidence.**

```
Executed the layout above; run_dependency_scan returned exactly that Dependency record. `_SOL_PRUNE_DIRS`/`prune_top` (lines 437-439, 486) and `dep_dirs` (line 489) know only `lib` and `node_modules`. The same hole applies to a nested Foundry `lib/` in a monorepo (`packages/core/lib/...`), which is deliberately not pruned (comment lines 430-433) and is not covered by the `dep_dirs` filter either.
```

**Suggested fix.** Add `dependencies` (Soldeer) to the dependency-dir set and to `prune_top`, and drop any file with a `lib`/`node_modules`/`dependencies` path component at any depth rather than only under the repo root.


## 228. [P1 dependency-scan] Vendored-advisory cross-reference only looks at root `lib/`, giving Soldeer projects zero dependency-CVE coverage

**File:** `src/audit_core/phases/p1_fingerprinting/dependency_scan.py:693`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** _scan_lib_advisories hard-codes `repo/"lib"`, so the offline advisory check — whose stated purpose is to cover Foundry repos that ship no package.json — misses Soldeer's `dependencies/` layout, which likewise has no package.json and therefore also gets no npm/yarn audit.

**Failure scenario.** A Soldeer repo with `dependencies/openzeppelin-contracts-4.8.0/package.json` = `{"name":"@openzeppelin/contracts","version":"4.8.0"}` and no root package.json → `_scan_lib_advisories(repo) == []`, no `lib-advisories.txt` artifact, and npm/yarn audit never runs (no package.json). A known-vulnerable pinned OpenZeppelin 4.8.0 is reported as clean, which is the exact gap the module docstring (lines 565-573, 728-735) claims to close.

**Evidence.**

```
Executed: `_scan_lib_advisories(Path('sd'))` on that layout → `[]`, while the identical package.json under `lib/openzeppelin-contracts` is flagged.
```

**Suggested fix.** Iterate over every vendored root that exists — `lib/`, `dependencies/` (Soldeer), and optionally `node_modules/@openzeppelin/*` — instead of only `repo/"lib"`; keep the version-unknown degrade-to-clean rule.


## 229. [P1 dependency-scan] `scope.json` with an explicit null `dependencies` crashes the whole phase

**File:** `src/audit_core/phases/p1_fingerprinting/dependency_scan.py:821`

**Severity:** low · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** `scope.get("dependencies", [])` returns None when the key is present-but-null, and both the EVM and Soroban paths then iterate it, raising TypeError — the same present-but-null class the module already guards for `target` (lines 783-786).

**Failure scenario.** A hand-edited or partially-populated `scope.json` containing `"dependencies": null` makes `run_dependency_scan` raise `TypeError: 'NoneType' object is not iterable` at `_build_dependencies` (via line 821→523) and at line 1139 in the Soroban branch, aborting Phase 1.2.4 rather than degrading.

**Evidence.**

```
Executed: `run_dependency_scan(repo, {'dependencies': None}, {}, {}, skip_tools=True)` → `TypeError 'NoneType' object is not iterable`. (`provenance` with `"vendoredDeps": null` is safe because of the truthiness check at line 853.)
```

**Suggested fix.** Use `scope.get("dependencies") or []` at lines 821 and 1139, matching the `or {}` guard already applied to `target`.


## 230. [P1 dependency-scan] Cargo.toml dotted-key and quoted-key dependency declarations are silently dropped

**File:** `src/audit_core/phases/p1_fingerprinting/dependency_scan.py:983`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** _CARGO_DEP_LINE requires the dependency name to be followed directly by `=`, so the very common workspace forms `dep.workspace = true` / `dep.version = "…"` and quoted keys `"dep" = "…"` never match and the dependency is lost from the inventory.

**Failure scenario.** A member manifest
```
[dependencies]
soroban-sdk.workspace = true
serde = { workspace = true }
ed25519-dalek.version = "2.0"
```
parses to `['serde']` — soroban-sdk and ed25519-dalek vanish. In a Soroban run those two dependencies (and their bug families: "Authorization bypass (require_auth missing)", "Signature malleability", …) are missing from fingerprint.dependencies and from the `cargo-dependencies` raw artifact unless some .rs file happens to `use` them. `"soroban-sdk" = "20.0"` parses to `[]`.

**Evidence.**

```
Executed: `_parse_cargo_deps` on the manifest above returned `['serde']`; on `[dependencies]\n"soroban-sdk" = "20.0"\n` it returned `[]`.
```

**Suggested fix.** Parse with `tomllib` (stdlib, Python 3.11+) instead of line regexes, or at minimum accept `^\s*("[^"]+"|'[^']+'|\w[\w-]*)\s*(?:\.\w[\w-]*)*\s*=` and strip quoting/dotted suffixes before recording the name.


## 231. [P1 dependency-scan] `.rs` sweep scans tests/ and benches/, re-introducing the dev-dependencies that Cargo parsing deliberately excludes

**File:** `src/audit_core/phases/p1_fingerprinting/dependency_scan.py:1085`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** _scan_rs_source_deps walks every .rs file under the repo (pruning only node_modules/target/VCS), so a crate referenced solely from an integration test — i.e. a dev-dependency — is inventoried as a production dependency, contradicting _parse_cargo_deps which filters dev-/build-dependencies.

**Failure scenario.** A crate with `src/lib.rs` (no crypto) and `tests/sig.rs` containing `use ed25519_dalek::Verifier;` (declared under `[dev-dependencies]`) yields `['ed25519-dalek|tests/sig.rs']`, so fingerprint.dependencies claims an ed25519-dalek runtime dependency with "Signature malleability" / "Batch verification assumptions" bug families that no shipped contract code can exhibit.

**Evidence.**

```
Executed: `_scan_rs_source_deps(Path('rst'))` on that layout returned `['ed25519-dalek|tests/sig.rs']`.
```

**Suggested fix.** Prune `tests`, `benches`, `examples`, `fuzz` (and files under a `#[cfg(test)]` module) from the .rs sweep, matching the dev-dependency exclusion already applied to Cargo.toml.


## 232. [P1 dependency-scan] `cargo audit` skip guard is an OR over the wrong binaries — a missing cargo-audit writes an error string as the artifact

**File:** `src/audit_core/phases/p1_fingerprinting/dependency_scan.py:1108`

**Severity:** low · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** The guard skips only when BOTH `cargo-audit` and `cargo` are absent, so on a normal Rust toolchain without cargo-audit installed the tool runs `cargo audit`, logs "cargo audit", and persists cargo's "no such command" error as the cargo-audit artifact instead of recording a skip.

**Failure scenario.** Container with rustup (cargo on PATH) but no `cargo install cargo-audit`: `_run_cargo_audit` logs "cargo audit" and writes `<output>/raw/cargo-audit.txt` containing `error: no such command: \`audit\`  View all installed commands with \`cargo --list\``. A reader (or a later phase collecting raw artifacts) sees a cargo-audit artifact and concludes the CVE audit ran; the graceful-degradation contract ("no-op with a skippedReason when the binary is absent") is not honoured.

**Evidence.**

```
Executed with `which` monkeypatched to `lambda n: n=='cargo'` and `run` returning cargo's real "no such command" stderr: `ca/raw/cargo-audit.txt` was created containing that error text.
```

**Suggested fix.** Gate on `which("cargo-audit")` alone (cargo-audit installs a `cargo-audit` binary on PATH), and/or discard output when `returncode` indicates the subcommand was not found; log a skip reason instead of persisting the artifact.


## 233. [P1 doc-recon] doc_recon: TODO/FIXME regex has no leading word boundary, so `debug` and `whack` are reported as developer-flagged concerns

**File:** `src/audit_core/phases/p1_fingerprinting/doc_recon.py:55`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `_TODO_PATTERN` anchors only the trailing `\b`, so any identifier ending in a marker word matches — most notably every occurrence of `debug`/`Debug` (matching `BUG`).

**Failure scenario.** A contract containing `emit Debug(x);`, `bool public debug;` or `event LogDebug();` — routine in any repo that kept its Hardhat/Forge debug hooks — produces `recon.gitHistory.todoFixmeHack` entries, so the artifact reports non-existent developer-flagged concerns and drowns the real TODO/FIXME markers a reviewer is supposed to act on.

**Evidence.**

```
Executed:

    from audit_core.phases.p1_fingerprinting.doc_recon import _TODO_PATTERN as P
    'emit Debug(x);'            -> 'bug'
    'bool public debug;'        -> 'bug'
    'event LogDebug();'         -> 'bug'
    'function whack() public {}'-> 'hack'
    'address subtemp;'          -> 'temp'
    'uint256 constant DEBUG_MODE=1;' -> None   (only because `_` is a word char)
```

**Suggested fix.** Add a leading boundary: `re.compile(r"\b(TODO|FIXME|HACK|XXX|BUG|TEMP|WORKAROUND|UNSAFE|DANGER)\b", re.IGNORECASE)`.


## 234. [P1 doc-recon] doc_recon: TODO scan only looks in four fixed top-level dirs and does not exclude tests/mocks

**File:** `src/audit_core/phases/p1_fingerprinting/doc_recon.py:63`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_scan_todo_fixme_hack` scans only `src|contracts|solidity|protocol` and stops at the first of those that holds any `.sol`, with no test/mock filtering — so monorepo and root-level layouts yield nothing, and test scaffolding can shadow the real sources.

**Failure scenario.** (a) A monorepo with contracts at `packages/core/contracts/V.sol` containing `// TODO: fix rounding` returns `[]` — neither `repo/src` nor `repo/contracts` exists. (b) A repo where the only `.sol` under `src/` are in `src/test/` gets the test-file TODOs reported as target concerns and `contracts/` is never reached, since `found_sol` is set for test files too (contrast `detect_solidity_files`, which filters `_NON_SOURCE_DIRS`, and `skeleton.run_skeleton`, which walks the whole tree).

**Evidence.**

```
Executed: repo with `packages/core/contracts/V.sol` = `"// TODO: fix rounding\n"` → `_scan_todo_fixme_hack(repo)` returned `[]`. Code read confirms no `test/mock/script` filtering in the `rglob("*.sol")` loop at lines 69-82.
```

**Suggested fix.** Walk the repo once (as `skeleton.run_skeleton` does), pruning `lib/node_modules/out/cache/test/mocks/script`, rather than probing four hard-coded directory names; and set `found_sol` only for non-test files.


## 235. [P1 doc-recon] doc_recon: a large README is dropped entirely instead of truncated, silently emptying collected-docs

**File:** `src/audit_core/phases/p1_fingerprinting/doc_recon.py:199`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_collect_docs` appends a document only if the whole thing fits in the 60 000-char budget, so a document larger than the budget contributes nothing at all rather than its first 60 000 chars.

**Failure scenario.** A target whose `README.md` is 70 000 chars (common for protocol monorepos that inline their spec) produces an empty `raw/collected-docs.txt`, `recon.notes == ""`, and no signal anywhere that the spec text was seen and discarded — the downstream spec-drift work then runs with no specification at all, and `test_run_doc_recon_no_docs_leaves_notes_empty` makes the empty result look like the "no docs" case.

**Evidence.**

```
Code read: line 199 `if total + len(header) + len(text) <= max_chars:` with no `else` branch — the only outcomes are "whole document" or "nothing". `run_doc_recon` then reports availability purely from `len(docs)`.
```

**Suggested fix.** Truncate to the remaining budget (`text[: max_chars - total - len(header)]`) and append a `… [truncated]` marker so consumers know the doc exists and was clipped.


## 236. [P1 doc-recon] doc_recon: the Rust TODO scan is reachable only for Soroban, so every other non-EVM target reports zero markers

**File:** `src/audit_core/phases/p1_fingerprinting/doc_recon.py:246`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The scanner dispatches to `_scan_todo_fixme_hack_rs` only when the framework string contains "soroban"; for Solana/Anchor, CosmWasm, ink!, Stylus (and any Cairo/Move target) it runs the Solidity-only scanner, which finds no `.sol` files and returns an empty list.

**Failure scenario.** An Anchor program at `programs/vault/src/lib.rs` containing `// TODO: missing signer check` yields `recon.gitHistory.todoFixmeHack == []`. `detect_framework` (scope_recon.py:49) only ever returns foundry/hardhat/truffle/brownie/ape/soroban/"", so no Rust ecosystem other than Soroban can ever set `is_soroban`, even though `_scan_todo_fixme_hack_rs` already handles the `programs/` and `crates/` layouts.

**Evidence.**

```
Executed: repo with `programs/vault/src/lib.rs` containing `// TODO: missing signer check`, `run_doc_recon(repo, {"target": {"framework": ""}}, {}, output_dir=...)` → `solana todos: []`. Calling `_scan_todo_fixme_hack_rs` on the same repo returns the marker.
```

**Suggested fix.** Run both scanners and concatenate (each already no-ops when its language is absent), or route on the presence of `.rs`/`.sol` sources rather than on the single `soroban` framework string.


## 237. [P1 doc-recon] doc_recon: git history silently skipped for worktrees and submodules (`.git` is a file, not a dir)

**File:** `src/audit_core/phases/p1_fingerprinting/doc_recon.py:253`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `has_git = (repo / ".git").is_dir()` is false whenever the target was checked out as a git worktree or is a submodule, where `.git` is a regular file containing `gitdir: …`, so recent changes, contributor count and the changelog are all dropped even though git works fine there.

**Failure scenario.** An auditor runs `git worktree add ../target-audit <commit>` (a standard way to pin the audited commit without touching the main checkout) and points the pipeline at `../target-audit`. `.git` is a file, so `recon.gitHistory.recentChanges == []` and `contributorCount == 0`, and the log line claims "no .git directory" — the phase reports a source snapshot with no history when a full history is available.

**Evidence.**

```
Executed: writing `.git` as a file containing `gitdir: /somewhere/.git/worktrees/wt` gives `(w/'.git').is_dir() -> False`. `git log` in such a directory succeeds normally.
```

**Suggested fix.** Use `(repo / ".git").exists()`, or better, probe with `run(["git", "rev-parse", "--git-dir"], cwd=repo)` and treat a zero exit as "has git" (the `run` wrapper already returns 127 when git is absent).


## 238. [P1 environment-setup] detect_framework checks Soroban before honouring the scope.json framework hint, contradicting its own docstring

**File:** `src/audit_core/phases/p1_fingerprinting/environment_setup.py:47`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** The docstring says 'Honour the hint from scope.json if present', but `_is_soroban_project(repo)` is evaluated at line 47, before the `if scope_framework:` fallback at line 50 — so any repo containing a soroban-sdk Cargo.toml anywhere is forced to 'soroban' even when the operator explicitly scoped it as foundry/hardhat.

**Failure scenario.** Monorepo whose Solidity lives in `evm/` (Foundry config in the subdirectory, so no root foundry.toml) and which also ships `crates/token/Cargo.toml` depending on soroban-sdk. scope.json sets `target.framework = "foundry"`. detect_framework returns 'soroban' → the whole phase runs `cargo build`/`cargo test` and never builds, tests, or extracts compiler settings for the actual audit target; `_chain_checks` is skipped too (it only runs for foundry/hardhat/mixed).

**Evidence.**

```
EXECUTED: repo containing only `crates/Cargo.toml` with `soroban-sdk = "21"`:
` ` `
=== G: detect_framework(hint='foundry') -> soroban
` ` `
```

**Suggested fix.** Move the `if scope_framework: return scope_framework` check above the `_is_soroban_project` probe (config-file detection stays first, since it is direct evidence).


## 239. [P1 environment-setup] Dependency-install failures are silently discarded — no return code, no raw capture, no note

**File:** `src/audit_core/phases/p1_fingerprinting/environment_setup.py:123`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_foundry_install` and `_hardhat_install` call `run(...)` and drop the CompletedProcess entirely: the return code is not checked, stdout/stderr are not passed to `save_raw`, and nothing is written to `env.notes`.

**Failure scenario.** A Yarn-Berry repo (`yarn.lock` present): `yarn install --ignore-scripts` is rejected by Yarn 2+ ('Unsupported option name'), so no dependencies are installed. The failure is invisible; `npx hardhat compile` then fails with 'Cannot find module hardhat', and the artifact reports `buildSuccess:false` with build stderr that blames the target's code rather than the missing install. Identically, a `forge install` that fails behind a proxy leaves the repo without libs and the resulting 'file not found' compile errors are attributed to the audited code.

**Evidence.**

```
Code inspection of lines 123-126 and 237-244: the `run()` result is not bound to a variable in either function, and neither calls `save_raw`. Contrast every other step in `run_environment_setup`, which wraps its helper in `save_raw(output_dir, ..., redact(...))`.
```

**Suggested fix.** Bind the result, `save_raw` the (redacted) install output, and append an `env.notes` line when `returncode != 0` so a downstream reader knows the build ran without dependencies.


## 240. [P1 environment-setup] Non-UTF-8 output from any build/test tool raises UnicodeDecodeError and aborts the whole phase

**File:** `src/audit_core/phases/p1_fingerprinting/environment_setup.py:130`

**Severity:** low · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** Every subprocess in this module goes through `runner.run`, which calls `subprocess.run(..., text=True)` with strict decoding; `UnicodeDecodeError` is not a subclass of `OSError`/`TimeoutExpired`, so it propagates out of `run`, out of `_foundry_build`, and out of `run_environment_setup` — breaking the 'never crash' degradation contract. The module carefully uses `errors="replace"` for every *file* read but nothing guards the subprocess decode.

**Failure scenario.** An in-scope .sol/.rs file is Latin-1 encoded (or contains a stray 0xFF byte in a string literal/comment). solc/forge/cargo echoes the offending source line verbatim, so `forge build` stderr contains an invalid UTF-8 byte → `UnicodeDecodeError: 'utf-8' codec can't decode byte 0xff` escapes `_foundry_build`, aborting Phase 1.1 with a traceback and producing no environment.json at all.

**Evidence.**

```
EXECUTED. A helper writing bytes([...,255,254,...]) to stdout:
` ` `
subprocess text=True RAISED UnicodeDecodeError: 'utf-8' codec can't decode byte 0xff in position 4: invalid start byte
runner.run RAISED: UnicodeDecodeError 'utf-8' codec can't decode byte 0xff in position 4: invalid start byte
` ` `
Root cause at src/audit_core/runner.py:36 (`except subprocess.TimeoutExpired` / `except OSError` do not cover it).
```

**Suggested fix.** Pass `errors="replace"` to `subprocess.run` in `runner.run` (and/or capture bytes and decode with errors='replace'), mirroring the `errors="replace"` convention already used for every file read in this module.


## 241. [P1 environment-setup] mocksCriticalDeps is set by any occurrence of the substring 'mock', making the other four signals dead code

**File:** `src/audit_core/phases/p1_fingerprinting/environment_setup.py:192`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The tuple `("MockOracle","MockToken","MockBridge","MockPriceFeed","mock")` is compared case-insensitively; every earlier entry contains 'mock', so the loop is equivalent to `"mock" in combined.lower()` and fires on any path/identifier mentioning a mock, including ones in third-party libraries the target never uses.

**Failure scenario.** A Foundry repo with no mocks of its own but with OpenZeppelin vendored under lib/: `forge test` prints `Compiling lib/openzeppelin-contracts/contracts/mocks/ERC20Mock.sol`, so `testResults.mocksCriticalDeps` is set True, asserting the suite mocks critical dependencies when it does not.

**Evidence.**

```
EXECUTED: `run` patched to return that single Compiling line plus one passing suite →
` ` `
mocksCriticalDeps from an OZ lib path: True
` ` `
```

**Suggested fix.** Restrict the check to the target's own test sources (e.g. look for mock contract *declarations* in files under `test/`), and drop the redundant specific spellings.


## 242. [P1 environment-setup] Duplicate entries in compilerVersions when hardhat build-info lacks solcVersion

**File:** `src/audit_core/phases/p1_fingerprinting/environment_setup.py:271`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** The membership test uses the unsplit string (`solc_ver not in env.compilerVersions`) while the appended value is `solc_ver.split("+")[0]`, so the de-duplication never matches when the long, commit-suffixed form is used.

**Failure scenario.** Two build-info files each carrying only `"solcLongVersion": "0.8.20+commit.abc"` (no `solcVersion` key) → `env.compilerVersions == ['0.8.20', '0.8.20']`, and the report/JSON lists the same compiler twice.

**Evidence.**

```
EXECUTED: two build-info JSONs with only solcLongVersion →
` ` `
compilerVersions: ['0.8.20', '0.8.20']
` ` `
```

**Suggested fix.** Normalise first: `ver = solc_ver.split("+")[0]` and then test `if ver and ver not in env.compilerVersions`.


## 243. [P1 environment-setup] Hardhat brokenTests records mocha suite names and progress lines instead of failing test names

**File:** `src/audit_core/phases/p1_fingerprinting/environment_setup.py:325`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `^\s+\d+\)\s+(.+)$` matches both mocha's inline failure marker in the progress output and the first line of each entry in the failure summary — where the numbered line holds the *suite* title and the test name is on the following indented line.

**Failure scenario.** Standard mocha output for one failing test in suite `Vault` yields `brokenTests == ['should revert on zero', 'Vault']` — a duplicate plus a suite name that is not a test. A suite with 12 failures produces 12 entries all reading `Vault`, so the artifact's list of broken tests is unusable for identifying which tests to investigate.

**Evidence.**

```
EXECUTED with a verbatim mocha failure block (progress marker + summary entry):
` ` `
brokenTests: ['should revert on zero', 'Vault'] passed/failed: 5 1
` ` `
```

**Suggested fix.** Parse only the failure-summary section (after the `N failing` line) and join the numbered line with the following indented continuation lines up to the trailing `:` to reconstruct the full `suite → test` title; de-duplicate.


## 244. [P1 environment-setup] Hardhat missingEnvVars matches every `process.env.X` mention in the output, not just missing ones

**File:** `src/audit_core/phases/p1_fingerprinting/environment_setup.py:328`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `re.finditer(r"(?:process\.env\.(\w+)|env\s+var\s+…)")` over the combined stdout/stderr records any variable *referenced* anywhere in the output as a missing environment variable.

**Failure scenario.** `npx hardhat test` fails while loading the config; Node prints the offending source line, e.g.
```
/repo/hardhat.config.ts:12
      url: process.env.ALCHEMY_MAINNET_URL,
           ^
TypeError: ...
```
`env.testResults.missingEnvVars` becomes `['ALCHEMY_MAINNET_URL']` even when that variable is set and the failure was unrelated. The same fires for any console.log or stack frame that quotes `process.env.FOO`, so the field reports configured variables as missing.

**Evidence.**

```
EXECUTED with exactly that output and `run` patched:
` ` `
=== E: missingEnvVars: ['ALCHEMY_MAINNET_URL'] ...
` ` `
```

**Suggested fix.** Require an actual failure context, e.g. match hardhat/dotenv wording (`HH8`, `... is not defined`, `Cannot read properties of undefined (reading 'X')`, `Missing environment variable`) or require the `process.env.X` mention to occur on a line that also contains 'undefined'/'not set'/'missing'.


## 245. [P1 environment-setup] Unbounded in-memory capture of build/test output, then re-lowered up to five times and redacted at ~1.4 MB/s

**File:** `src/audit_core/phases/p1_fingerprinting/environment_setup.py:340`

**Severity:** low · **Category:** performance · **Verification:** reproduced (adversarially verified)

**Claim.** `forge test -vvv` output is fully buffered by `capture_output=True`, concatenated (`combined`), then `combined.lower()` is recomputed inside the mock-signal loop (a fresh full-size copy per iteration, up to 5), and finally passed through `redact()` before `save_raw` — with no size cap anywhere.

**Failure scenario.** A large protocol's `forge test -vvv` easily emits 100+ MB of traces. Phase 1.1 then holds stdout+stderr, the concatenation, up to five lowercase copies and the redacted copy simultaneously (~0.5 GB peak), and spends ~70 s purely in `redact()` (measured 1.4 MB/s) before writing a 100 MB raw file into the audit output directory.

**Evidence.**

```
EXECUTED throughput measurement on realistic forge-trace text:
` ` `
0.56 MB -> 0.40s  (1.40 MB/s)
2.24 MB -> 1.64s  (1.37 MB/s)
8.96 MB -> 6.33s  (1.42 MB/s)
` ` `
Code: `combined.lower()` is inside the `for mock_signal in (...)` loop at lines 340/196/468.
```

**Suggested fix.** Hoist `lowered = combined.lower()` out of the loop (or test `"mock" in combined.lower()` once), and truncate the captured text to a bounded size (e.g. head+tail of a few MB) before redaction/persistence.


## 246. [P1 environment-setup] _find_soroban_workspace picks a nondeterministic crate when the repo has no root Cargo.toml

**File:** `src/audit_core/phases/p1_fingerprinting/environment_setup.py:383`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** It returns the first `rglob("Cargo.toml")` hit containing `soroban-sdk` or `[workspace]`; below the repo root, `rglob` yields directories in `os.scandir` order, which is filesystem/inode dependent, so the chosen build/test directory can differ between machines or after a re-clone.

**Failure scenario.** Repo layout `contracts/token/Cargo.toml` and `contracts/pool/Cargo.toml`, both using soroban-sdk, with no root Cargo.toml. `cargo build`/`cargo test` run in whichever crate scandir happens to return first — so on one machine environment.json reports the token crate's build/test results and on another the pool crate's, and the other crate is never built. The same substring exclusion (`"target/" in rel`) also drops any crate whose directory name merely ends in `target` (e.g. `build-target/Cargo.toml`).

**Evidence.**

```
Code inspection of lines 381-393 and 75-87: both use `repo.rglob("Cargo.toml")` with no sorting, and `any(part in rel for part in ("target/", ".cargo/", "node_modules/"))` is a plain substring test rather than a path-component test.
```

**Suggested fix.** Sort the rglob results (e.g. `sorted(repo.rglob("Cargo.toml"))`) for determinism, prefer a `[workspace]` root over a leaf crate, and exclude directories by path component (`"target" in cargo.relative_to(repo).parts`) instead of substring.


## 247. [P1 environment-setup] Volta detection keys off the substring 'volta' anywhere in the candidate path, and the PATH mutation is never reverted

**File:** `src/audit_core/phases/p1_fingerprinting/environment_setup.py:764`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `if "volta" in str(node_mgr_dir)` inspects the whole absolute path rather than the known candidate, and the successful branch permanently prepends to `os.environ["PATH"]` for the rest of the process (the later `_scrubbed_environ` snapshots and restores the already-mutated value).

**Failure scenario.** A user whose home directory contains the string 'volta' (e.g. `/home/volta`): the nvm candidate `/home/volta/.nvm/versions/node` takes the volta branch, looks for `/home/volta/.nvm/versions/node/npx` (which never exists), and the numeric version scan is skipped — so a perfectly good nvm install is not found and hardhat is disabled with 'npx not found on PATH'. Separately, on success the audit process's PATH is mutated for every later phase in the same process, with no restoration.

**Evidence.**

```
Code inspection of lines 752-788: the branch predicate is a substring test over `str(node_mgr_dir)`, and `os.environ["PATH"] = f"{bin_dir}:{...}"` at lines 767/779 is never undone (`_scrubbed_environ` at line 694 snapshots os.environ *after* this mutation).
```

**Suggested fix.** Compare against the known volta candidate object (or iterate over `(kind, path)` tuples) instead of substring-matching the path, and pass the resolved bin directory to `run(..., env={"PATH": ...})` rather than mutating the process environment.


## 248. [P1 environment-setup] buildSuccess=False conflates 'build never attempted' (the default) with 'build failed'

**File:** `src/audit_core/phases/p1_fingerprinting/environment_setup.py:802`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** Because the untrusted-build gate is off by default, the normal run path leaves `env.buildSuccess` at its `False` default while never invoking any compiler; the artifact and the report then assert the build failed.

**Failure scenario.** Default run (`AUDIT_CORE_ALLOW_UNTRUSTED_BUILD` unset) on a perfectly healthy Foundry repo: environment.json contains `"buildSuccess": false`, and render.py:536 prints `**Build Success:** No`. Nothing in the JSON distinguishes this from a genuine compilation failure except a prose sentence in `notes`. The MCP tool docstring and .claude/skills/p1-fingerprint/checklist.md both advertise this tool as 'run build + tests', and the opt-in variable is documented nowhere outside this source file (grep over the repo shows it only in environment_setup.py and its tests).

**Evidence.**

```
EXECUTED (same run as finding #2): `run() calls: 0 … buildSuccess: False` on a repo that was never built. `grep -rn ALLOW_UNTRUSTED_BUILD` across the repo returns only environment_setup.py and tests/test_environment_setup.py — no README/docs/skill mention.
```

**Suggested fix.** Make the field tri-state (e.g. `buildStatus: "not-attempted" | "failed" | "ok"`, keeping `buildSuccess` for compatibility) and document the opt-in variable in docs/phases.md and the p1 skill checklist.


## 249. [P1 erc-compliance] ERC-4626 inflation mitigation regex misses the common VIRTUAL_SHARES/VIRTUAL_ASSETS and dead-shares idioms

**File:** `src/audit_core/phases/p1_fingerprinting/erc_compliance.py:182`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `has_virtual_shares` matches only `_decimalsOffset`, `virtualAssets` and `_initialConvertToShares`, case-sensitively, so vaults that mitigate via SCREAMING_CASE virtual constants or an initial dead-share mint are warned about anyway.

**Failure scenario.** A Morpho-style vault using `uint256 constant VIRTUAL_SHARES = 1e6; uint256 constant VIRTUAL_ASSETS = 1;` (or one that mints dead shares to `address(0)` in the constructor) gets `ERC4626-INFLATE-01` = warning/medium "No inflation attack mitigation found" despite being mitigated.

**Evidence.**

```
Line 183: `r"\b_decimalsOffset\b|\bvirtualAssets\b|\b_initialConvertToShares\b"` — no `re.IGNORECASE`, and `VIRTUAL_ASSETS` does not match `\bvirtualAssets\b`.
```

**Suggested fix.** Add case-insensitive variants and the dead-share idiom: `virtual[_]?(?:shares|assets)`, `DECIMALS_OFFSET`, `_mint(address(0)`, `MIN_(?:INITIAL_)?DEPOSIT`.


## 250. [P1 erc-compliance] `nonces\[.*\]` uses a greedy `.*` that spans unrelated statements on the same line

**File:** `src/audit_core/phases/p1_fingerprinting/erc_compliance.py:209`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The greedy `.*` between the brackets lets `nonces[` on one statement pair with a `++` belonging to a different variable later on the same line, producing a false "nonce increment found".

**Failure scenario.** A single-line permit body `require(sigs[o] == nonces[o], "bad"); counter[o]++;` (or any minified/flattened source where several statements share a line) makes `nonces\[.*\]\s*\+\+` match the span `nonces[o], "bad"); counter[o]++`, so `ERC2612-NONCE-01` reports pass for a permit that never bumps its nonce.

**Evidence.**

```
Executed:
` ` `
== greedy nonces[.*]++ FP ==
   pass Nonce increment found
` ` `
```

**Suggested fix.** Use a non-crossing character class: `nonces\[[^\]]*\]\s*(?:\+\+|\+=\s*1)`.


## 251. [P1 erc-compliance] `_fn_returns_bool` accepts any declaration in the file, so an interface declaration masks a USDT-style implementation in the same file

**File:** `src/audit_core/phases/p1_fingerprinting/erc_compliance.py:373`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The check is `any(... for sig in _fn_signatures(source, name))`; a single-file source that declares `interface IERC20 { function transfer(...) returns (bool); }` above a contract whose `transfer` returns nothing reports the file as bool-conformant.

**Failure scenario.** ```solidity
interface IERC20 { function transfer(address,uint256) external returns (bool); function approve(address,uint256) external returns (bool); function transferFrom(address,address,uint256) external returns (bool); }
contract Tether is IERC20 { function transfer(address to, uint256 v) public { } function approve(address s, uint256 v) public { } function transferFrom(address f,address t,uint256 v) public { } }
```
All three `ERC20-RETBOOL-*` checks report **pass** and `build_erc_conformance` records no deviation — the exact USDT-style bug the checker exists for is suppressed by the interface declaration bundled in the same file (common in single-file flattened deployments and in files that inline their interface).

**Evidence.**

```
Executed:
` ` `
  ERC20-RETBOOL-TRANSFER pass
  ERC20-RETBOOL-TRANSFERFROM pass
  ERC20-RETBOOL-APPROVE pass
` ` `
```

**Suggested fix.** Require *every* non-interface (body-bearing) declaration to return bool, e.g. evaluate `_fn_signatures` per declaration and fail if any implementation-form (`… ) … {`) declaration lacks `returns (bool)`.


## 252. [P1 erc-compliance] `sol.name.startswith("Test")` silently drops production contracts whose name begins with "Test"

**File:** `src/audit_core/phases/p1_fingerprinting/erc_compliance.py:627`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The test-file filter matches on a bare name prefix rather than a test-file convention, so in-scope contracts like `TestnetToken.sol` or `TestableVault.sol` are excluded from ERC compliance analysis with no record of the skip.

**Failure scenario.** A repo shipping `src/TestnetUSDC.sol` (an in-scope faucet token deployed on testnet) has that file dropped before analysis; the file never appears in the `scanned N files` count and none of its ERC-20 conformance issues are reported.

**Evidence.**

```
Line 627: `if sol.name.endswith(".t.sol") or sol.name.startswith("Test"):`
```

**Suggested fix.** Restrict to real test conventions: `sol.name.endswith((".t.sol", ".test.sol")) or sol.stem.endswith("Test")`, or require the path to be under a test directory (already handled by the `parts` filter above).


## 253. [P1 fingerprinting-questions] isContract(...) alternative in EVM_EXTCODESIZE_CHECK is polarity-blind — positive contract checks reported as bypassable EOA checks

**File:** `src/audit_core/phases/p1_fingerprinting/fingerprinting_questions.py:182`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The first two alternatives correctly require `== 0` (the EOA-check idiom), but the third, `isContract\s*\([^)]*\)`, matches any use of `isContract` regardless of polarity.

**Failure scenario.** `require(token.isContract(), "not a contract");` — a check that the target *is* a contract, the opposite of an EOA check — sets evm_extcodesize_check=True and build_evm_risks (line 1236) reports "extcodesize/code.length == 0 as EOA check (bypassable in constructor)", a claim that is false for that code.

**Evidence.**

```
Executed:
` ` `
python3 -c "from audit_core.phases.p1_fingerprinting.fingerprinting_questions import EVM_EXTCODESIZE_CHECK
print(bool(EVM_EXTCODESIZE_CHECK.search('require(token.isContract(), \\"not a contract\\");')))"
-> True
` ` `
```

**Suggested fix.** Require the negating polarity: `!\s*\w+\.isContract\s*\(|isContract\s*\([^)]*\)\s*==\s*false`, or drop the alternative and keep only the `== 0` forms.


## 254. [P1 fingerprinting-questions] EVM_MSG_VALUE_IN_LOOP's `[^)]*` loop header breaks on any loop condition containing a call

**File:** `src/audit_core/phases/p1_fingerprinting/fingerprinting_questions.py:189`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `(for|while)\s*\([^)]*\)\s*\{` cannot span a nested paren pair, so a loop header with a function call (`i < recipients.count()`, `i < getLen()`) never reaches the `{`, and the msg.value-in-loop check (13.6) silently skips the loop.

**Failure scenario.** ```solidity
function pay(address[] calldata to) external payable {
    for (uint i = 0; i < count(); i++) {
        payable(to[i]).transfer(msg.value);   // same ETH sent N times
    }
}
```
evm_msg_value_in_loop stays False, so build_evm_risks emits no "msg.value used inside loop (same ETH counted multiple times)" entry for a genuine value-duplication bug. The same loop written `i < to.length` is detected, so detection depends on an irrelevant syntactic detail.

**Evidence.**

```
Executed:
` ` `
msg.value in loop simple: True
msg.value in loop w/ call in header: False
` ` `
```

**Suggested fix.** Allow one level of nesting in the header: `(?:for|while)\s*\((?:[^()]|\([^()]*\))*\)\s*\{`, and add `\b` before `for`/`while`.


## 255. [P1 fingerprinting-questions] INFO_SENSITIVE_PARAM matches only exact function names, missing the common suffixed spellings (15.3 false negatives)

**File:** `src/audit_core/phases/p1_fingerprinting/fingerprinting_questions.py:255`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The alternation `(?:bid|placeBid|submitBid|swap|trade|reveal|submitOrder|placeOrder|commit)\s*\(` requires the name to end exactly there, unlike INFO_COMMIT_FUNC one screen above which uses `commit\w*`; the standard suffixed names in real protocols never match.

**Failure scenario.** A DEX router with `function swapExactTokensForTokens(uint256 amountIn, uint256 amountOutMin) external` or an auction with `function placeBidFor(uint256 auctionId, uint256 amount) external` yields info_has_sensitive_param=False, so build_info_disclosure_risks (line 1361) never emits "Sensitive parameters in calldata without private submission (front-runnable)" for the most front-runnable functions in the protocol.

**Evidence.**

```
Executed:
` ` `
swapExact: False
placeBidFor: False
bid exact: True
` ` `
```

**Suggested fix.** Use `(?:bid|placeBid|submitBid|swap|trade|reveal|submitOrder|placeOrder|commit)\w*\s*\(` to match the prefix, consistent with INFO_COMMIT_FUNC.


## 256. [P1 fingerprinting-questions] LIFECYCLE_MIGRATION captures non-function words, putting "deprecated"/"migration" into LifecycleState.entryFunctions

**File:** `src/audit_core/phases/p1_fingerprinting/fingerprinting_questions.py:333`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** The alternation includes the nouns/adjectives `migration`, `deprecated`, `shutdown` alongside real function names, and every match is appended to `migration_funcs`, which build_lifecycle (line 1536) writes to `entryFunctions` — a field the #1766 comment says is "strictly function names".

**Failure scenario.** A contract carrying only the NatSpec line `/// @notice deprecated, use V2` (no migration code) yields has_migration=True and LifecycleState(state="Emergency/Migration", entryFunctions=["deprecated"], files=[that file]) — a lifecycle state that does not exist, whose entry "function" is a comment word. Phase 2 review_planning turns it into a `lifecycle:Emergency/Migration` review-queue entry.

**Evidence.**

```
Executed:
` ` `
python3 -c "from audit_core.phases.p1_fingerprinting.fingerprinting_questions import LIFECYCLE_MIGRATION
print(LIFECYCLE_MIGRATION.findall('/// @notice deprecated, use V2\n'))"
-> ['deprecated']
` ` `
```

**Suggested fix.** Split the pattern: keep a function-name regex (`function\s+(migrate\w*|shutdown\w*|emergency\w+)\s*\(`) feeding entryFunctions, and keep the loose keyword regex only as a boolean hint that does not populate entryFunctions.


## 257. [P1 fingerprinting-questions] LIVENESS_GUARDIAN misses the canonical OpenZeppelin AccessControl role constants

**File:** `src/audit_core/phases/p1_fingerprinting/fingerprinting_questions.py:402`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The pattern is case-sensitive lowercase (`\bguardian\b`, `\bpauser\b`), while the dominant real spelling is the uppercase role constant `GUARDIAN_ROLE` / `PAUSER_ROLE`; LIVENESS_KEEPER shows the author was aware of casing (`[Gg]elato`) but the guardian pattern was not given the same treatment.

**Failure scenario.** An OZ AccessControl contract declaring `bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");` and guarding pause() with `onlyRole(PAUSER_ROLE)` produces liveness_guardian=False, so Q15 omits the "guardian-pauser" LivenessDependency entirely — the availability dependency on the emergency responder is not recorded for the most common access-control library in the ecosystem.

**Evidence.**

```
Executed:
` ` `
GUARDIAN_ROLE: False
PAUSER_ROLE: False
address guardian: True
` ` `
```

**Suggested fix.** Add the role-constant spellings, e.g. `\b(GUARDIAN_ROLE|PAUSER_ROLE|EMERGENCY_ROLE)\b` (or apply re.IGNORECASE to the guardian/pauser alternatives only).


## 258. [P1 fingerprinting-questions] ENCODING_MULTICALL's trailing \b after `\(` makes the delegatecall/batch alternatives fail on the common multi-line form

**File:** `src/audit_core/phases/p1_fingerprinting/fingerprinting_questions.py:519`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `\b(multicall|Multicall|delegatecall\s*\(|batch\s*\()\b` puts a word boundary immediately after `(`, so those two alternatives only match when the very next character is a word character; a newline, space or `)` after the paren kills the match.

**Failure scenario.** The standard proxy/batch idiom
```solidity
(bool ok, bytes memory r) = impl.delegatecall(
    data
);
```
leaves has_multicall False, so build_encoding_risks never emits "multicall/batch (msg.value reuse in delegatecall loop)" for a contract that does exactly that. `impl.delegatecall( data)` (one space) fails the same way.

**Evidence.**

```
Executed:
` ` `
multicall on newline delegatecall: False
multicall on delegatecall(data): True
multicall on delegatecall( data): False
` ` `
```

**Suggested fix.** Move the boundary inside each alternative: `r"\bmulticall\b|\bMulticall\b|\bdelegatecall\s*\(|\bbatch\s*\("`.


## 259. [P1 fingerprinting-questions] GOV_QUORUM_SNAPSHOT has the ungrouped-alternation defect that #1766 fixed in its sibling — fires on ERC20Snapshot's snapshot()

**File:** `src/audit_core/phases/p1_fingerprinting/fingerprinting_questions.py:537`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `r"quorum\s*=\s*snapshot|snapshotTotalSupply|snapshot\s*\("` — the `|` splits the whole pattern, so the bare `snapshot\s*\(` branch matches any `snapshot(` call. This is exactly the bug the comment at lines 533-535 says was fixed for GOV_QUORUM_TOTALSUPPLY, left unfixed one line below.

**Failure scenario.** An OpenZeppelin ERC20Snapshot token with `function snapshot() external onlyOwner { _snapshot(); }` and no governance whatsoever sets gov_quorum_snapshot=True, and build_governance_risks (line 1104) emits "Quorum based on snapshot (less manipulable)" — a governance verdict about a contract that has no quorum.

**Evidence.**

```
Executed:
` ` `
python3 -c "from audit_core.phases.p1_fingerprinting.fingerprinting_questions import GOV_QUORUM_SNAPSHOT
print(bool(GOV_QUORUM_SNAPSHOT.search('function snapshot() external onlyOwner { _snapshot(); }')))"
-> True
` ` `
```

**Suggested fix.** Parenthesise as `r"quorum\s*=\s*(?:snapshot|snapshotTotalSupply|[^;\n]*snapshot\s*\()"`, mirroring the GOV_QUORUM_TOTALSUPPLY fix.


## 260. [P1 fingerprinting-questions] "contracts with external calls but no receive()" fires on essentially every contract that calls an ERC-20

**File:** `src/audit_core/phases/p1_fingerprinting/fingerprinting_questions.py:1702`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `external_calls` (line 878) counts `.transfer(`/`.send(` as well as low-level calls, so any contract that calls `token.transfer(...)` and does not declare `receive()` is emitted as an error-handling issue — a condition that is only a problem for contracts that are meant to receive ETH.

**Failure scenario.** A pure ERC-20-only vault with `token.transfer(to, amt);` and no `receive()` (correct — it should not accept ETH) is listed under ErrorHandlingIssue("contracts with external calls but no receive()"). Because the branch is at the end of build_error_handling and truncated to `no_receive_files[:10]`, on a 40-contract repo the artifact reports an arbitrary 10 of them, and Q17 is counted as "answered" (count_answered line 2025) on the strength of this alone.

**Evidence.**

```
Code read: `external_calls = len(re.findall(r"\.(call|delegatecall|staticcall|transfer|send)\s*[\({]", text))` at line 878-880, consumed by `not s.has_receive and s.external_calls > 0` at line 1703. In the Bridge.sol run above the only reason Q17 stayed empty was that the toy contract made no calls at all; adding a single `token.transfer(...)` is enough to trip it.
```

**Suggested fix.** Gate on ETH-handling evidence instead: only flag files that also contain `payable`, `msg.value`, `address(this).balance`, or a `.call{value:` / `.transfer(` on a `payable` address.


## 261. [P1 forge-coverage] Subprocess env allowlists drop proxy/CA variables, so solc download fails in a proxied container and coverage is always empty

**File:** `src/audit_core/phases/p1_fingerprinting/forge_coverage.py:37`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** Neither `_ENV_ALLOWLIST` passes `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY` / `SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS`, but both `forge coverage` and `hardhat coverage` must fetch the pragma-matching solc binary over HTTPS on first compile, so in an environment where outbound HTTPS is only reachable through a proxy the run always fails.

**Failure scenario.** Audit runs in a container whose only egress is `HTTPS_PROXY=http://proxy:8080` with a custom CA at `SSL_CERT_FILE` (this repository's own documented environment). `run_forge_coverage` scrubs `os.environ` down to the allowlist, forge's svm cannot reach `binaries.soliditylang.org`, `forge coverage` exits non-zero, both the LCOV and the summary run fail, and Phase 1.5.1 reports zero coverage records with no indication that the failure was environmental. Same for hardhat (`_scrubbed_env`, hardhat_coverage.py:200), which additionally omits `XDG_CACHE_HOME` so a relocated hardhat compiler cache is missed too. The failure is silent because the LCOV run's stdout/stderr are never saved (see forge_coverage.py:396-400 — only the summary run calls `save_raw` for stderr).

**Evidence.**

```
Code read: `_ENV_ALLOWLIST` (forge_coverage.py:37-48) and `_ENV_ALLOWLIST` (hardhat_coverage.py:200-211) contain no proxy or CA entries; `run_forge_coverage` lines 395-400 wrap the LCOV invocation in `_scrubbed_environ()` and discard `lcov_result.stdout`/`.stderr` entirely.
```

**Suggested fix.** Add `HTTP_PROXY/HTTPS_PROXY/NO_PROXY` (plus lowercase spellings), `SSL_CERT_FILE`/`SSL_CERT_DIR`/`NODE_EXTRA_CA_CERTS`, and `XDG_CACHE_HOME` to both allowlists — none of them carry credentials — and `save_raw` the LCOV run's stdout/stderr so an environmental failure is diagnosable.


## 262. [P1 forge-coverage] LCOV parser silently reports 0% for every file when lcov.info has CRLF line endings

**File:** `src/audit_core/phases/p1_fingerprinting/forge_coverage.py:137`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_extract_lcov_int` anchors with `^LF:(\d+)$` under `re.MULTILINE`; with CRLF the `\r` sits between the digits and the `$`, so LF/LH/FNF/FNH/BRF/BRH all fall back to 0 and every file in the tracefile is reported as 0% line and 0% function coverage.

**Failure scenario.** An `lcov.info` with `\r\n` line endings — produced on Windows or normalised by a `git` checkout with `core.autocrlf=true`, or a report pulled from the target's CI artifacts. `SF:` survives (the `.strip()` at line 154 removes the stray `\r`), so file names parse fine and the failure is invisible; but every record comes back `line=0.0, function=0.0, branch=-1.0`, so `classify_zero_coverage` flags 100% of the codebase as zero coverage and every high-priority target becomes an "untested critical path". Same parser is reused by p3 `coverage_analysis`.

**Evidence.**

```
Executed (scratchpad/t1.py, section 2) — the same input as section 1 with `\n` → `\r\n`:
` ` `
[{'file': 'src/interfaces/IVault.sol', 'line': 0.0, ..., 'lf': 0},
 {'file': 'src/Vault.sol',            'line': 0.0, ..., 'lf': 0}]   # was line=100.0, lf=10
` ` `
```

**Suggested fix.** Use `\s*$` (or `\r?$`) in the patterns, or normalise once in `parse_lcov_to_records`: `raw = raw.replace("\r\n", "\n")` before splitting.


## 263. [P1 forge-coverage] LCOV record with no LF/FNF (interface, constants library, truncated file) is reported as 0% → false zero-coverage finding

**File:** `src/audit_core/phases/p1_fingerprinting/forge_coverage.py:168`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `_extract_lcov_int` returns 0 for an absent record, and `lf == 0` / `fnf == 0` collapse to `0.0`, which `classify_zero_coverage` cannot distinguish from "has code, none of it executed" — so a file with nothing instrumentable is reported as completely untested.

**Failure scenario.** `forge coverage --report lcov` emits `TN:\nSF:src/interfaces/IVault.sol\nFNF:0\nFNH:0\nLF:0\nLH:0\nBRF:0\nBRH:0\nend_of_record` for an interface / pure-constants library (and a run killed by the 600 s timeout leaves a truncated final block with `SF:` but no `LF:`). The record becomes `line=0.0, function=0.0`, `classify_zero_coverage` adds it to `zeroCoverage`, and if the attack surface lists it as high priority the audit reports `"src/interfaces/IVault.sol (zero coverage, high-priority target)"`. The branchless case was given a `-1` N/A sentinel in #925; the lineless/functionless case was not.

**Evidence.**

```
Executed (scratchpad/t1.py):
` ` `
=== 1. interface / no-LF file -> false zeroCoverage ===
records[0] = {'file':'src/interfaces/IVault.sol','line':0.0,'statement':0.0,'branch':-1.0,'function':0.0,'lf':0,...}
zeroCoverage: ['src/interfaces/IVault.sol']
critical: ['src/interfaces/IVault.sol (zero coverage, high-priority target)']
` ` `
```

**Suggested fix.** Apply the same N/A sentinel as branch: `line_pct = round(lh/lf*100,2) if lf else -1.0` (likewise `func_pct`), and make `classify_zero_coverage` require `r["line"] == 0.0 and r["function"] == 0.0` with both >= 0 (or gate on `lf > 0 or fnf > 0` when raw counts are present).


## 264. [P1 forge-coverage] Aggregate branchPercent reports 0.0 for a fully branchless repo, contradicting the per-file -1 N/A sentinel

**File:** `src/audit_core/phases/p1_fingerprinting/forge_coverage.py:223`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** When no file in the target has branches, `tot["brf"] == 0` and `branchPercent` is set to `0.0` — the literal "0% of branches covered" value — even though every individual record carries the `-1` N/A sentinel for exactly this situation.

**Failure scenario.** A target consisting only of branchless code (e.g. a set of pure-getter/constant libraries, or a Vyper-adjacent tree where forge reports `BRF:0` for every file). `parse_lcov_to_records` marks every record `branch=-1.0` (N/A) and `classify_low_branch` correctly flags nothing, but `SuiteCoverage.branchPercent` is written as `0.0`. The p5 consumer (`automated_test_prep.py:309`) and any dashboard reading that field report "0% branch coverage" for a codebase that has no branches to cover. The unweighted path (line 233, `_avg("branch", filt=True)`) has the same hole: it returns `0.0` when every value is filtered out.

**Evidence.**

```
Code read: line 223 `cov.branchPercent = round(...) if tot["brf"] else 0.0` and line 230 `return round(sum(vals)/len(vals), 2) if vals else 0.0`, versus line 172 `branch_pct = ... if brf else -1.0` which establishes -1 as the N/A sentinel for the same quantity.
```

**Suggested fix.** Return `-1.0` for `branchPercent` when `tot["brf"] == 0` (and when the filtered `_avg` list is empty), matching the per-file sentinel, and have consumers render -1 as "n/a".


## 265. [P1 forge-coverage] check_adversarial_tests / find_untested_* crash on an explicit JSON null instead of degrading

**File:** `src/audit_core/phases/p1_fingerprinting/forge_coverage.py:348`

**Severity:** low · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** These functions use `d.get(key, default)`, which returns `None` for a key explicitly present as `null`; sibling p1 code deliberately uses the `or {}` / `or []` form for the very same artifacts (fingerprinting_questions.py:1828, "#1766 tolerate an explicit null nested value, not just an absent key").

**Failure scenario.** `audit-core forge-coverage --fingerprint fp.json` where `fp.json` contains `"testScan": null` (a hand-edited or partially-populated artifact) → `AttributeError: 'NoneType' object has no attribute 'get'` aborts Phase 1.5.1. Likewise `--attack-surface` with `"lifecycle": null` or `"attackSurface": null` → `TypeError: 'NoneType' object is not iterable`, and `actors.json` with `"actors": null` in `find_untested_privileged_functions`. All four are reachable from the CLI's `--fingerprint/--attack-surface/--actors` flags (cli.py:1900-1940) and from any upstream artifact that ever writes a null.

**Evidence.**

```
Executed:
` ` `
check_adversarial_tests({'testScan': None})             -> RAISED AttributeError
find_untested_critical_paths(.., {'lifecycle': None})   -> RAISED TypeError
find_untested_critical_paths(.., {'attackSurface': None})-> RAISED TypeError
find_untested_privileged_functions(.., {'actors': None})-> RAISED TypeError
` ` `
```

**Suggested fix.** Switch to the established defensive form: `fingerprint.get("testScan") or {}`, `attack_surface.get("attackSurface") or []`, `attack_surface.get("lifecycle") or []`, `attack_surface.get("asyncBoundaries") or []`, `actors.get("actors") or []`, and `ab.get("files") or []`.


## 266. [P1 fork-delta] Frozen value objects lack `slots=True` and are not registered in the immutability guard

**File:** `src/audit_core/phases/p1_fingerprinting/fork_delta.py:36`

**Severity:** low · **Category:** convention · **Verification:** reproduced (adversarially verified)

**Claim.** All five dataclasses in the module (`ForkBaseContract`, `ForkBase`, `ForkMatch`, `ForkHunk`, `ScoredHunk`) are `@dataclass(frozen=True)` without `slots=True`, contrary to the AGENTS.md rule that a value object "must be `@dataclass(frozen=True, slots=True)`", and none is registered in the guard test.

**Failure scenario.** `tests/test_value_object_immutability.py::test_value_object_has_slots` asserts `"__slots__" in vars(cls)` for every registered value object; these five are pure construct-then-read records but are absent from `VALUE_OBJECTS`, so the convention is neither applied nor guarded. Concretely, `hunks` lists in `rank_hunks`/`run_fork_delta` allocate a `__dict__` per hunk, and a future contributor adding a sixth dataclass here has no guard to follow.

**Evidence.**

```
`grep -rn '@dataclass' src/audit_core/phases/p1_fingerprinting/*.py` shows 5 occurrences of `@dataclass(frozen=True)` in the whole p1 package, all in `fork_delta.py` (lines 36, 54, 168, 405, 548), none with `slots=True`. `grep -n 'fork_delta' tests/test_value_object_immutability.py` returns nothing. AGENTS.md line 35: "must be `@dataclass(frozen=True, slots=True)`".
```

**Suggested fix.** Add `slots=True` to all five decorators and register the classes in `VALUE_OBJECTS` in `tests/test_value_object_immutability.py`.


## 267. [P1 fork-delta] Public-array getters: multi-dimensional arrays produce no selector and mapping-to-array getters drop the index parameter

**File:** `src/audit_core/phases/p1_fingerprinting/fork_delta.py:303`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_PUBLIC_VAR_RE`'s type group only allows a single `[\d*]` suffix so `uint256[][] public` never matches, and `_mapping_getter_params` derives only the mapping key types, so `mapping(K => V[]) public` misses the trailing `uint256` index the compiler-generated getter takes.

**Failure scenario.** For `contract C { uint256[][] public grid; mapping(address => uint256[]) public lists; }`, `_public_var_signatures` returns only `['lists(address)']`: `grid` yields nothing at all (the real getter is `grid(uint256,uint256)`) and `lists` yields the wrong selector (the real getter is `lists(address,uint256)`). Both errors shrink the target selector set and can push a genuine fork under `_MIN_COVERAGE`.

**Evidence.**

```
Executed:
` ` `
_public_var_signatures('contract C { uint256[][] public grid; mapping(address => uint256[]) public lists; }')
  -> ['lists(address)']
` ` `
Only `test_public_state_variables_contribute_getter_selectors` covers this area and it uses a single-dimension `uint[] public items;`.
```

**Suggested fix.** Allow repeated array suffixes in the type group (`(?:\[\d*\])*`) and append one `uint256` per suffix; in `_mapping_getter_params` also append `uint256` per array suffix on the final value type.


## 268. [P1 fork-delta] The documented exact-source-hash fast path is dead: no shipped base carries a `sourceHash`, yet `source_hash` is computed for every file

**File:** `src/audit_core/phases/p1_fingerprinting/fork_delta.py:354`

**Severity:** low · **Category:** dead-code · **Verification:** reproduced (adversarially verified)

**Claim.** `match_contract` documents that "an exact normalised-source-hash match wins outright (confidence 1.0)", but all 8 contracts across the 3 shipped fork bases have `sourceHash: ""`, so the branch can never fire — while `identify_forks`/`run_fork_delta` still SHA-256 every source file to feed it.

**Failure scenario.** An unmodified byte-for-byte copy of the vendored `UniswapV2ERC20.sol` — the one base whose canonical source *is* shipped under `json/forkbases/sources/` — is matched only by selector coverage, so it can be beaten by a coincidental tie and never gets the documented outright confidence-1.0 identification. Meanwhile every `run_fork_delta` invocation pays `normalise_source` + SHA-256 over every `.sol` file in `src/`+`contracts/` for a comparison whose right-hand side is always `""`.

**Evidence.**

```
Registry dump: `openzeppelin-contracts@4.9` (ERC20/Ownable/ERC4626), `solmate@6` (ERC20/ERC4626), `uniswap-v2-core@1.0.0` (UniswapV2Pair/UniswapV2Factory/UniswapV2ERC20) — every entry prints `hash= ''`. Line 393 (`identify_forks`) and line 630 (`run_fork_delta`) both call `source_hash(text)` unconditionally. `tests/test_fork_delta_registry.py` never asserts a non-empty `sourceHash`.
```

**Suggested fix.** Populate `sourceHash` for the bases whose canonical source is vendored (derive it with `similarity_fingerprint.source_hash` at registry-build time and add a test asserting an unmodified snapshot matches at confidence 1.0), or drop the parameter and the per-file hashing until the registry supports it.


## 269. [P1 fork-delta] A removal at end-of-file is anchored to a line number past the end of the fork file

**File:** `src/audit_core/phases/p1_fingerprinting/fork_delta.py:512`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** For a `delete` opcode the hunk is anchored at `j1 + 1` ("the fork line that now follows the deletion"); when the deletion is at the end of the file there is no following line, so the locator points one past the last line.

**Failure scenario.** Base has 4 lines `a b c d`, fork has 2 lines `a b`. `diff_sources` emits `ForkHunk(start_line=3, end_line=3)` although the fork file only has 2 lines. `review_order` then emits the locator `f.sol:3-3`, which `render` prints and `automated_review_prep._fork_rank_index` consumes; an editor/CI annotation jumping to that locator lands nowhere. Concretely, a fork that deletes the trailing functions of a base contract (a real "removed surface" delta) always produces an out-of-range locator.

**Evidence.**

```
Executed:
` ` `
diff_sources('a\nb\nc\nd\n', 'a\nb\n', 'f.sol')
  -> [ForkHunk(file='f.sol', start_line=3, end_line=3, kind='removed', snippet='c d')]
` ` `
The fork text splits into 2 lines, so line 3 does not exist. `tests/test_fork_delta.py::test_pure_removal_uses_fork_side_line_number` only covers a mid-file removal.
```

**Suggested fix.** Clamp the anchor to the fork file's length: `start = end = min(j1 + 1, max(1, len(fork_norm)))`.


## 270. [P1 graph-analysis] longest_path_dag still returns 0 for a fully cyclic call graph, the case its own comment claims to have fixed

**File:** `src/audit_core/phases/p1_fingerprinting/graph_analysis.py:552`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** The comment at line 553-555 states the SCC-condensation replaced a fallback where "a fully-cyclic graph returned 0", but the condensation of a single-SCC graph is one node with no edges, so it still returns 0; the docstring's "Falls back to max BFS depth from entry points" is also stale.

**Failure scenario.** A mutually recursive pair `a -> b`, `b -> a` (e.g. a proxy/implementation pair or two contracts calling back into each other) gives `criticalPathDepth == 0`, reported as if the protocol has no call depth at all. `a->b, b->a, b->c, c->d` gives 2 where the longest simple path is 3.

**Evidence.**

```
Executed: `longest_path_dag(build_adjacency([('a','b'),('b','a')]))` → `0`; `longest_path_dag(build_adjacency([('a','b'),('b','a'),('b','c'),('c','d')]))` → `2` (true longest simple path `a→b→c→d` is 3). A 300-case randomized comparison against a brute-force longest-simple-path on DAGs found 0 mismatches, so the acyclic path is correct.
```

**Suggested fix.** Add the internal size of each SCC to the condensed node's weight (`len(scc) - 1`) and run a weighted longest-path DP, or at minimum document that `criticalPathDepth` is a condensation depth so 0 is not read as "no call chain".


## 271. [P1 graph-analysis] `require(msg.sender == …)` is counted as a reentrancy guard, downgrading unguarded hook sites

**File:** `src/audit_core/phases/p1_fingerprinting/graph_analysis.py:1970`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_detect_guards` appends "msg.sender check" for any `require(msg.sender == …)`; `_hook_risk` then takes the `if guards:` branch and returns 'low' (or 'medium'), even though a caller-identity check is an access-control guard and provides no reentrancy protection.

**Failure scenario.** `function repay(uint256 a) external { require(msg.sender == borrower); debt[msg.sender] -= a; token.transfer(borrower, a); }` — the hook site is classified `guards=['msg.sender check']` so `_hook_risk('token-transfer', guards, dirty, True)` returns 'medium' instead of the 'critical' the same site would get without the require, hiding a genuine reentrancy window behind an unrelated check.

**Evidence.**

```
Code path read end to end: `_detect_guards` (lines 1961-1972) → `guards` non-empty → `_hook_risk` (lines 2202-2215) `if guards: … return "low"` / `"medium"`. `_detect_guards` also takes a `contract_body` argument it never uses.
```

**Suggested fix.** Track caller checks in a separate `accessControl` list that does not feed `_hook_risk`'s guard branch, and drop the unused `contract_body` parameter.


## 272. [P1 graph-datalog] The `diamond` rule has no equivalence guard; test_public_find_diamonds_delegates is vacuous and the docstring's equivalence claim is false for diamonds

**File:** `src/audit_core/phases/p1_fingerprinting/graph_datalog.py:16`

**Severity:** low · **Category:** test-gap · **Verification:** reproduced (adversarially verified)

**Claim.** The docstring says these helpers are 'equivalence-tested against the hand-rolled algorithms', but `graph_analysis.find_diamonds` now *is* `find_diamonds_datalog`, so the only test relating them cannot fail and no hand-rolled reference for `diamond` exists.

**Failure scenario.** `graph_analysis.find_diamonds` (graph_analysis.py:587-605) has the body `return find_diamonds_datalog(adj)`. `tests/test_graph_datalog.py:103-107 test_public_find_diamonds_delegates` asserts `find_diamonds(adj) == find_diamonds_datalog(adj)` — literally `g(x) == g(x)`. It passes for any implementation, including a broken one, so it provides zero coverage while reading like the equivalence guard the module docstring (line 16-17) promises. `reachable_from`/`nodes_in_cycles` do have real differential tests against `bfs_reachable`/`tarjan_scc` (test_graph_datalog.py:56-77); `diamond` has only three small hand-written fixtures, none of which exercise the multi-common-ancestor case that produces the duplicate rows in finding #3 (`test_diamond_pairs_classic` asserts exactly one pair). A regression that changed which ancestors are emitted would be caught by nothing.

**Evidence.**

```
Read graph_analysis.py:600-605 (`return find_diamonds_datalog(adj)`) and tests/test_graph_datalog.py:103-107. `grep -rn 'find_diamonds' src/` shows no second implementation anywhere in the tree, so the docstring's 'equivalence-tested against the hand-rolled algorithms' cannot hold for the diamond relation.
```

**Suggested fix.** Replace the tautological test with a real oracle: a small brute-force reference (`for each descendant, for each unordered parent pair, intersect ancestor sets`) diffed against `diamond_pairs` on randomly generated DAGs — the same shape as the existing `test_reachability_equivalence_random`. Add a fixture for the OZ `Initializable`/`ContextUpgradeable` multi-ancestor case so its intended output is pinned.


## 273. [P1 graph-datalog] find_diamonds_datalog emits one row per *every* common ancestor, duplicating high-severity DiamondUpgradeRisk rows for the same contract

**File:** `src/audit_core/phases/p1_fingerprinting/graph_datalog.py:111`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The `diamond` relation yields a separate `(descendant, sharedAncestor)` row for every ancestor two parents have in common — including ancestors transitively implied by a nearer one — and each row becomes an independent `riskLevel="high"` cross-reference entry.

**Failure scenario.** A vanilla OpenZeppelin-upgradeable contract `contract MyToken is Initializable, ERC20Upgradeable, OwnableUpgradeable` (where `ERC20Upgradeable`/`OwnableUpgradeable` are `Initializable, ContextUpgradeable` and `ContextUpgradeable is Initializable`) produces **4** `DiamondPattern` rows, **2 of them for the same contract** (`MyToken`/`ContextUpgradeable` and `MyToken`/`Initializable`, the latter being an ancestor of the former). `_xref_diamond_upgrade` (graph_analysis.py:1486-1496) emits one `DiamondUpgradeRisk(riskLevel="high")` per row with no per-contract dedup, and `cross_reference` adds `diamondUpgradeRisks` straight into `summary.highCount` (graph_analysis.py:1294, 1309-1312). So a 4-contract stock-OZ project reports 4 "high" correlations for what is one (benign) linearisation shape — inflating `highCount` in `graph-analysis.json` and the audit's headline high count.

**Evidence.**

```
RAN:
` ` `
$ python3 -c "from audit_core.phases.p1_fingerprinting.graph_analysis import extract_inheritance_facts, _xref_diamond_upgrade; edges=[('Initializable','ContextUpgradeable'),('Initializable','ERC20Upgradeable'),('ContextUpgradeable','ERC20Upgradeable'),('Initializable','OwnableUpgradeable'),('ContextUpgradeable','OwnableUpgradeable'),('Initializable','MyToken'),('ERC20Upgradeable','MyToken'),('OwnableUpgradeable','MyToken')]; f=extract_inheritance_facts(edges); r=_xref_diamond_upgrade(f, {'upgradeModel':{'type':'uups'}}); print(len(r)); [print(' ',e.contract,e.sharedAncestor,e.riskLevel) for e in r]"
DiamondUpgradeRisk rows: 4
   ERC20Upgradeable Initializable high
   MyToken ContextUpgradeable high
   MyToken Initializable high
   OwnableUpgradeable Initializable high
` ` `
At scale the same effect gives 330 diamond rows for 122 contracts and 637 for 222 (scratchpad/bench5.py output above) — i.e. ~3 rows per multiply-inheriting contract.
```

**Suggested fix.** Reduce each descendant's ancestor set to the *minimal* (most-derived) common ancestors before emitting — drop any `A` for which another reported ancestor `A'` of the same descendant satisfies `up(A', A)` — or at minimum have `find_diamonds_datalog` collapse to one row per descendant carrying the ancestor list, so `_xref_diamond_upgrade` cannot count the same contract several times.


## 274. [P1 hardhat-coverage] npx unusable (rc 127) still consumes a repo-supplied coverage/coverage-final.json

**File:** `src/audit_core/phases/p1_fingerprinting/hardhat_coverage.py:314`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** The non-zero-exit fallback parses `coverage/coverage-final.json` regardless of *why* the run failed, including return code 127 (`npx` missing/not executable) — so a coverage report committed by the target, or left over from an earlier run, is reported as this run's measured coverage.

**Failure scenario.** Audit container has `npx` on PATH but node_modules absent, so `npx --no-install hardhat coverage` fails; `_run_hardhat_coverage` also returns 127 when npx cannot be executed at all. The target repo ships `coverage/coverage-final.json` in git (or it is stale from a prior successful run) claiming full coverage. `run_hardhat_coverage` parses it, reports `zeroCoverage: []`, and the audit records "no coverage gaps" from a file the untrusted target controls — the exact opposite of the graceful-degradation contract, which should no-op when the tool could not run. Note the forge sibling has no such hole (it requires `returncode == 0`).

**Evidence.**

```
Executed (scratchpad/t3.py, `hc.subprocess.run` raising FileNotFoundError, stale coverage-final.json claiming 100%):
` ` `
[1.5.2] hardhat coverage failed (exit 127)
[1.5.2] parsed 1 records from coverage-final.json (fallback)
result: CoverageAnalysis(zeroCoverage=[], lowBranchCoverage=[], ...)
` ` `
```

**Suggested fix.** Only use the JSON fallback when the run actually executed and produced it — check `result.returncode not in (124, 127)` and that `json_path.stat().st_mtime` is >= the run's start time; otherwise record no coverage data.


## 275. [P1 integration-packs-scan] integration packs: a scope.json with explicit null inScope/outOfScope crashes the phase

**File:** `src/audit_core/phases/p1_fingerprinting/integration_version_packs.py:243`

**Severity:** low · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** `scope.get("inScope", [])` / `scope.get("outOfScope", [])` return `None` when the key is present with a JSON `null`, and the `any(... for s in out_scope)` iteration then raises TypeError instead of degrading.

**Failure scenario.** `audit-core integration-packs-scan <repo> --scope my-scope.json` where `my-scope.json` contains `{"inScope": null, "outOfScope": null}` (a hand-written or partially-filled scope, which the CLI happily loads via `_load_json`) aborts with `TypeError: 'NoneType' object is not iterable` and no `integration-hazards.json` is written. `skeleton._in_scope` guards the same shape with `or []`.

**Evidence.**

```
Executed: `run_integration_packs_scan(repo, {"inScope": None, "outOfScope": None})` → `null scope CRASH TypeError 'NoneType' object is not iterable`.
```

**Suggested fix.** `in_scope = scope.get("inScope") or []` / `out_scope = scope.get("outOfScope") or []`, filtering non-str entries as `_in_scope` does.


## 276. [P1 integration-packs-scan] integration packs: dedup key omits the protocol, so a file importing both Aave v2 and v3 double-reports the same line

**File:** `src/audit_core/phases/p1_fingerprinting/integration_version_packs.py:274`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `seen` is keyed on `(file, version, line, hazard)` without `protocol`; the Aave v2 and v3 packs carry identical hazard text, so one `executeOperation` is emitted twice.

**Failure scenario.** A migration adapter importing both `ILendingPool` (v2) and `IPoolAddressesProvider` (v3) with a single `function executeOperation(...)` produces two identical `critical` hazards at the same file:line, inflating `summary.total` and `summary.critical` and making the report list the same bug twice.

**Evidence.**

```
Executed a file importing both interfaces with one `executeOperation`:

    DUP? aave v2 5 flash-loan executeOperation without initiator/pool validation
    DUP? aave v3 5 flash-loan executeOperation without initiator/pool validation
```

**Suggested fix.** Include `pack["protocol"]` in the `seen` key and, for packs that differ only by version, collapse to a single hazard listing both candidate versions.


## 277. [P1 integration-packs-scan] integration packs: `summary.protocols` is derived from hazards only, so detected integrations with no triggered hazard vanish

**File:** `src/audit_core/phases/p1_fingerprinting/integration_version_packs.py:311`

**Severity:** low · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** The module's documented job is "detects which external protocols (and versions) the target composes with, then emits ... hazards", but `detect_integrations` is never called by the runner and `protocols` is computed from the hazard list, so a composed protocol reports as absent whenever it happens to be guarded.

**Failure scenario.** A contract that reads Uniswap-v3 prices correctly via `pool.observe(...)` (no `slot0`, no callback) produces `summary.protocols == []` and `total == 0`, i.e. `integration-hazards.json` states the target composes with nothing — while `detect_integrations` on the same text returns `[('uniswap','v3')]`. Downstream consumers (composability_detectors.py:371, threat modeling) therefore see no Uniswap dependency at all.

**Evidence.**

```
Executed on the repo's own `UNIV3_GUARDED_SOL` fixture shape:

    summary.protocols: []   detect_integrations: [('uniswap', 'v3')]
```

**Suggested fix.** Populate `summary.protocols` (or a separate `integrations` key) from `detect_integrations` over each in-scope file's cleaned text, independently of whether any hazard trigger fired.


## 278. [P1 metadata-fingerprint] CBOR footer parser ignores `bzzr0` — solc 0.4.x contracts decode to entirely empty metadata

**File:** `src/audit_core/phases/p1_fingerprinting/metadata_fingerprint.py:130`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_parse_cbor_map` recognises only `solc`, `ipfs`, `bzzr1` and `experimental`; the `bzzr0` key emitted by solc 0.4.x (and early 0.5.x) falls into the generic skip branch, so the Swarm metadata hash — the only metadata those contracts carry — is silently discarded.

**Failure scenario.** A legacy in-scope contract compiled with solc 0.4.24 has the canonical footer `a1 65 'bzzr0' 58 20 <32-byte swarm hash> 00 29`. Expected: the metadata hash is recovered so it can be checked against the published source. Actual: `decode_cbor_metadata` returns `CborMetadata(solcVersion='', ipfsHash='', bzzr1Hash='', experimental=False)` — the fingerprint reports no compiler *and* no metadata hash, which downstream reads as "metadata stripped / unverifiable deployment" when the metadata is in fact present and parseable.

**Evidence.**

```
Ran (proof executed):
` ` `
body = "60806040"*8
footer = "a165627a7a72305820" + "ab"*32   # a1 65 'bzzr0' 58 20 <32 bytes>
print(decode_cbor_metadata(body + footer + "0029"))
# -> CborMetadata(solcVersion='', ipfsHash='', bzzr1Hash='', experimental=False)
` ` `
Control: the same script with a real solc-0.5.17 `bzzr1` footer and a real solc-0.8.20 `ipfs` footer both decode correctly, confirming the framing/length logic is right and only the `bzzr0` key is missing.
```

**Suggested fix.** Add a `bzzr0` branch alongside `bzzr1` (line 130) — e.g. `elif key in ("bzzr1", "bzzr0") and v_major == 2:` — and add a `bzzr0Hash` field to `CborMetadata`, or map both into the existing swarm-hash field with `metadataHashType` set from the key.


## 279. [P1 metadata-fingerprint] Foundry artifact discovery skips any contract whose filename contains "debug"

**File:** `src/audit_core/phases/p1_fingerprinting/metadata_fingerprint.py:339`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The filter `"debug" in p.name.lower()` is meant to drop Foundry/Hardhat debug sidecars but is a substring test on the whole filename, so any real in-scope contract whose name contains "debug" (case-insensitively) is excluded from `metadataFingerprints[]`.

**Failure scenario.** An in-scope contract `DebugToken.sol` compiles to `out/DebugToken.sol/DebugToken.json`. Expected: a `ContractMetadataFingerprint` with its compiler version / evm version / optimizer settings. Actual: `_find_foundry_artifacts` drops it, so the audit's compiler-metadata inventory silently omits that contract — including a compiler-version mismatch or optimizer-setting divergence that Phase 1.3.1 exists to surface. The same false negative hits `Debuggable.sol`, `SafeDebug.sol`, etc.

**Evidence.**

```
Ran (proof executed): created `out/DebugToken.sol/DebugToken.json` and `out/Vault.sol/Vault.json`, both valid artifacts; `_find_foundry_artifacts(Path('fd'))` returned `['Vault.json']` — DebugToken.json was dropped. The `.dbg.json` check on the same line already handles the genuine sidecar case, so the `"debug" in name` clause adds only false negatives.
```

**Suggested fix.** Remove the `"debug" in p.name.lower()` clause and rely on the precise `.dbg.` suffix check (and, if needed, an explicit `p.name.endswith(".dbg.json")`).


## 280. [P1 metadata-fingerprint] _extract_addresses crashes on a malformed scope.json chains entry (missing isinstance guard)

**File:** `src/audit_core/phases/p1_fingerprinting/metadata_fingerprint.py:363`

**Severity:** low · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** `for chain in chains: chain.get(...)` assumes every element of `scope["chains"]` is a dict; a string or null element raises an uncaught `AttributeError` that aborts Phase 1.3.1. The same gap exists in `bytecode_arch_viz._extract_addresses` (line 72).

**Failure scenario.** A hand-written or partially-migrated scope.json with `{"chains": ["0xdeadbeef"]}` (or `{"chains": [null]}`) — plausible because scope.json is user-editable and `/scope` accepts partial input. Expected: the malformed entry is skipped and the phase continues. Actual: `AttributeError: 'str' object has no attribute 'get'` propagates out of `run_metadata_fingerprint` / `run_bytecode_arch_viz`, killing the phase before any local build-artifact parsing (which does not depend on scope at all) can run.

**Evidence.**

```
Ran (proof executed):
` ` `
>>> metadata_fingerprint._extract_addresses({'chains': ['0xdeadbeef']})
AttributeError: 'str' object has no attribute 'get'
>>> bytecode_arch_viz._extract_addresses({'chains': ['0xdeadbeef']})
AttributeError: 'str' object has no attribute 'get'
` ` `
The sibling `abi_fingerprint._extract_addresses` (abi_fingerprint.py:465) has the guard: `for chain in chains: if not isinstance(chain, dict): continue`.
```

**Suggested fix.** Add `if not isinstance(chain, dict): continue` at the top of the loop in both modules, matching abi_fingerprint.py:465.


## 281. [P1 negative-space-rules] derive_negative_space hard-codes 4 of the 7 family predicates, silently dropping rules added to negative_space.dl

**File:** `src/audit_core/phases/p1_fingerprinting/negative_space_rules.py:80`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The module's stated design is 'adding a missing-mechanism template becomes adding a rule', but the query list and `NegativeSpaceFacts` fields are hard-coded, so the four rules `negative_space.dl` has since grown are never surfaced and their derived defects are dropped.

**Failure scenario.** `negative_space.dl` (the '#2071 family extension' block, lines 40-71) derives `read_never_written`, `unguarded_sink`, `oracle_no_staleness`, `unpausable_mutation`. `derive_negative_space` only queries `sink_no_drain`, `suppressed_sink`, `lock_never_cleared`, `write_only_mapping` (lines 80, 94, 107, 119), and `_TEMPLATE_SEVERITY` (line 27) only knows the three original templates. Worse, `read_never_written` fires from facts this module *does* feed: passing `NegativeSpaceFacts(reads=[('payout','owed')])` puts `read_never_written('owed')` in the model, but `derive_negative_space` returns `[]` — an uninitialized/mis-keyed storage read is derived and then discarded. `NegativeSpaceFacts` also has no fields at all for `sensitive_sink`/`has_guard`/`oracle_read`/`staleness_check`/`mutating_entry`/`has_pause_gate`, so the other three rules can never fire through this entry point. The promise in the docstring (lines 6-9) is therefore false: adding a rule to the ruleset has no effect here.

**Evidence.**

```
RAN:
` ` `
$ python3 -c "from audit_core.phases.p1_fingerprinting.negative_space_rules import NegativeSpaceFacts, derive_negative_space, _engine; f=NegativeSpaceFacts(reads=[('payout','owed')]); print(_engine(f).run().query('read_never_written')); print(derive_negative_space(f))"
read_never_written in model: [('owed',)]
derive_negative_space returns: []
` ` `
`src/audit_core/logic/negative_space.py:25-33` already has the generic `_FAMILY` table covering all seven predicates and `run_family()` drives them generically — this p1 module is the stale copy.
```

**Suggested fix.** Drive the query loop off a table (as `logic/negative_space.py::_FAMILY` does) instead of four hard-coded blocks, add the missing fact fields to `NegativeSpaceFacts`, and add a test that asserts every derived predicate in `negative_space.dl` is either surfaced or explicitly listed as out of scope — otherwise a new rule is silently dead.


## 282. [P1 selector-fingerprint] `_resolve_selector_openchain` and `_resolve_selector_etherface` raise uncaught AttributeError and abort the whole phase

**File:** `src/audit_core/phases/p1_fingerprinting/selector_fingerprint.py:198`

**Severity:** low · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** Both resolvers catch only `(json.JSONDecodeError, KeyError, TypeError)`; a JSON array response or a `null` `result` makes `.get` raise `AttributeError`, which propagates out of `run_selector_fingerprint` and kills Phase 1.3.2 — the identical bug was already fixed for `_resolve_selector_4byte_directory` (which does catch `AttributeError`).

**Failure scenario.** `curl -sf https://api.openchain.xyz/...` returns `{"ok":false,"result":null}` (a rate-limit / error payload) or a bare JSON array. `data.get("result", {})` yields `None`, then `.get("function", {})` raises `AttributeError: 'NoneType' object has no attribute 'get'`. Because the call at line 1429 is inside the per-selector loop with no try/except, the entire selector-fingerprint run aborts and `fingerprint.json` is never written. Same for etherface with a `[1,2,3]` body.

**Evidence.**

```
Executed with `run` monkeypatched to return the payload:
` ` `
openchain '[1,2,3]'                -> CRASH: AttributeError 'list' object has no attribute 'get'
openchain '{"ok":false,"result":null}' -> CRASH: AttributeError 'NoneType' object has no attribute 'get'
etherface '[1,2,3]'                -> CRASH: AttributeError 'int' object has no attribute 'get'
` ` `
Compare line 175, which does include `AttributeError`, and the regression test `tests/test_selector_fingerprint.py::TestResolve4byteDirectoryRobustness::test_json_array_response_no_crash` that pins it only for the 4byte resolver.
```

**Suggested fix.** Add `AttributeError` to both `except` tuples (lines 198 and 218) and guard the shapes: `res = data.get("result") or {}` in openchain, and `if isinstance(r, dict)` in the etherface comprehension.


## 283. [P1 selector-fingerprint] `resolve_selectors_offline` emits duplicate signatures for selectors shared by two interfaces

**File:** `src/audit_core/phases/p1_fingerprinting/selector_fingerprint.py:233`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** The reverse index appends per interface without de-duplicating identical signature strings, so a selector present in more than one `_KNOWN_INTERFACES` table with the same signature yields that signature twice in `DetectedSelector.signatures` and in the raw artifact.

**Failure scenario.** A contract exposing `approve(address,uint256)` (`095ea7b3`, in both `_ERC20_SELECTORS` and `_ERC721_SELECTORS`). `resolve_selectors_offline` returns `{'095ea7b3': ['approve(address,uint256)', 'approve(address,uint256)']}`, which lands verbatim in `fingerprint.json`'s `detectedSelectors[].signatures` and in the raw dump line `0x095ea7b3: approve(address,uint256), approve(address,uint256)` (line 1451). Same for `a22cb465`, `e985e9c5`, `70a08231`.

**Evidence.**

```
Executed `resolve_selectors_offline(["095ea7b3","a22cb465","e985e9c5","70a08231"])`:
` ` `
{'095ea7b3': ['approve(address,uint256)', 'approve(address,uint256)'],
 'a22cb465': ['setApprovalForAll(address,bool)', 'setApprovalForAll(address,bool)'],
 'e985e9c5': ['isApprovedForAll(address,address)', 'isApprovedForAll(address,address)'],
 '70a08231': ['balanceOf(address)', 'balanceOf(address)']}
` ` `
The existing test `TestOfflineResolution::test_shared_selectors` only asserts membership, so it does not catch this.
```

**Suggested fix.** Guard the append: `if sig not in all_known.setdefault(sel, []): all_known[sel].append(sig)` (keeps insertion order, so output stays deterministic).


## 284. [P1 selector-fingerprint] Non-UTF-8 Foundry artifact crashes `extract_selectors_from_foundry_artifact` (UnicodeDecodeError is not caught)

**File:** `src/audit_core/phases/p1_fingerprinting/selector_fingerprint.py:294`

**Severity:** low · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** `json.loads(artifact_path.read_text())` decodes with the platform default and the `except (json.JSONDecodeError, OSError)` clause does not cover `UnicodeDecodeError` (a `ValueError`, not an `OSError`), so a single malformed/binary `.json` under `out/` aborts the phase.

**Failure scenario.** `out/` contains a truncated or latin-1-encoded `.json` (a corrupt artifact, or any non-UTF-8 file that happens to end in `.json` — `_find_foundry_artifacts` globs `out/**/*.json` indiscriminately). `read_text()` raises `UnicodeDecodeError: 'utf-8' codec can't decode byte 0xe9…`, which escapes `extract_selectors_from_foundry_artifact` and then `run_selector_fingerprint` (line 1479 has no guard) — the whole 1.3.2 run dies and no fingerprint.json is emitted.

**Evidence.**

```
Executed: wrote `b'{"methodIdentifiers": {"tr\\xe9(address)": "a9059cbb"}}'` to `Weird.json` and called `extract_selectors_from_foundry_artifact(art)`:
` ` `
CRASH: UnicodeDecodeError 'utf-8' codec can't decode byte 0xe9 in position 26: invalid continuation byte
` ` `
Contrast `scan_erc_compliance_diff` line 1334, which correctly uses `f.read_text(errors="replace")`.
```

**Suggested fix.** Use `artifact_path.read_text(errors="replace")` and widen the handler to `except (ValueError, OSError)` (ValueError covers both JSONDecodeError and UnicodeDecodeError).


## 285. [P1 selector-fingerprint] `_extract_addresses` crashes with AttributeError on a non-dict `chains[]` entry

**File:** `src/audit_core/phases/p1_fingerprinting/selector_fingerprint.py:319`

**Severity:** low · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** The loop calls `chain.get(...)` without an `isinstance(chain, dict)` guard, so a hand-written or tool-written scope.json whose `chains` is a list of strings (or a dict) aborts the entire phase; the sibling copy in `abi_fingerprint.py` has exactly that guard.

**Failure scenario.** `scope.json` written as `{"chains": ["mainnet", "arbitrum"]}` (a plausible shorthand — `chains` is free-form JSON, not schema-validated at this point). `run_selector_fingerprint` -> `_extract_addresses` -> `"mainnet".get("chainId", 0)` -> `AttributeError: 'str' object has no attribute 'get'` -> phase 1.3.2 aborts before writing anything.

**Evidence.**

```
Executed side by side:
` ` `
selector_fingerprint._extract_addresses({"chains": ["mainnet"]}) -> CRASH: AttributeError 'str' object has no attribute 'get'
abi_fingerprint._extract_addresses({"chains": ["mainnet"]})      -> []
` ` `
`abi_fingerprint.py:463` has `if not isinstance(chain, dict): continue`; `selector_fingerprint.py:318-319` does not.
```

**Suggested fix.** Add `if not isinstance(chain, dict): continue` after line 318, matching abi_fingerprint.py:463.


## 286. [P1 selector-fingerprint] Every JSON under `out/` is read and json-parsed, including Foundry `out/build-info/*.json`

**File:** `src/audit_core/phases/p1_fingerprinting/selector_fingerprint.py:336`

**Severity:** low · **Category:** performance · **Verification:** reproduced (adversarially verified)

**Claim.** `_find_foundry_artifacts` globs `out/**/*.json` and only filters `.dbg.` / `debug` / `cache`; `extract_selectors_from_foundry_artifact` then fully reads and `json.loads` each one, including Foundry's build-info blobs (whole-project standard-JSON input + output, routinely tens to hundreds of MB) that contain no `methodIdentifiers` and are immediately discarded.

**Failure scenario.** A project built with `forge build --build-info` (standard for verification/CI) has `out/build-info/<hash>.json` at ~200 MB. `run_selector_fingerprint` calls `json.loads(p.read_text())` on it, spiking to several GB of peak RSS for a dict that is then thrown away because `data.get("methodIdentifiers", {})` is empty. On a memory-capped runner this OOM-kills the phase.

**Evidence.**

```
Line 333-343: `for p in out_dir.rglob("*.json"): if ".dbg." in p.name or "debug" in p.name.lower() or "cache" in p.parts: continue` — `build-info` matches none of these. Line 294: `data = json.loads(artifact_path.read_text())` reads the whole file before any key check. Confirmed the `methodIdentifiers`-absent path just `continue`s (line 1480-1481), so the parse is pure waste.
```

**Suggested fix.** Skip `build-info` in `_find_foundry_artifacts` (`if "build-info" in p.parts: continue`) and add a cheap size/prefix guard (e.g. skip files > a few MB, or stream-check for the `"methodIdentifiers"` substring) before `json.loads`.


## 287. [P1 selector-fingerprint] 48 full source-blanking passes per file: 3.4 s to scan a single 300 KB contract

**File:** `src/audit_core/phases/p1_fingerprinting/selector_fingerprint.py:481`

**Severity:** low · **Category:** performance · **Verification:** reproduced (adversarially verified)

**Claim.** `_extract_function_body` and `_has_return_bool` each re-run `_strip_comments` (a char-by-char `list(src)` rebuild in `skeleton._blank_noncode`) on the already-blanked source, and every checker calls them many times — the blanking cost is multiplied by ~50 per file.

**Failure scenario.** A repo with a flattened / large contract (300 KB) and `ercsDetected` covering the common standards: `scan_erc_compliance_diff` takes 3.37 s for that one file. A realistic 200-file, 6 MB target therefore spends minutes purely re-blanking text it already blanked at line 1338, and the blanking is O(len(src)) list allocation each time.

**Evidence.**

```
Executed: generated a 298 KB .sol file exercising all ten checkers, then
` ` `
one 298KB file, all 10 checkers: 3.37s, 29 diffs
_strip_comments calls for ONE file: 48
` ` `
(instrumented by wrapping `selector_fingerprint._strip_comments` with a counter).
```

**Suggested fix.** Blank once per file in `scan_erc_compliance_diff` and pass the blanked text down; make `_extract_function_body`/`_has_return_bool` accept pre-blanked source (or memoize `_strip_comments` per string id). Better still, parse declarations once into `{name: [bodies]}` and hand that map to the checkers.


## 288. [P1 selector-fingerprint] Inheriting a base that implements ERC-165 is reported as "missing supportsInterface implementation"

**File:** `src/audit_core/phases/p1_fingerprinting/selector_fingerprint.py:891`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `_detect_ercs_in_source` flags ERC-165 on any file mentioning `erc165`/`ierc165` (including via the inheritance list), and `_check_erc165` then requires the *same file* to define `function supportsInterface`, ignoring inherited implementations.

**Failure scenario.** `import "@openzeppelin/contracts/utils/introspection/ERC165.sol"; contract Vault is ERC165 { function foo() external {} }` — a perfectly valid ERC-165 consumer that inherits OZ's implementation — is reported as `risk="medium"` "missing supportsInterface implementation / MUST implement supportsInterface (EIP-165)".

**Evidence.**

```
Executed `_check_erc165("Vault.sol", _strip_comments(SRC))` on exactly that source:
` ` `
detected: {'ERC-165'}
medium | missing supportsInterface implementation
` ` `
```

**Suggested fix.** Only emit the "missing supportsInterface" diff when the file declares a contract that does *not* inherit anything ERC-165-shaped — e.g. skip when `re.search(r"\bcontract\s+\w+\s+is\b[^{]*\bERC165\b", src)` matches, mirroring the `\bsuper\.` escape hatches used by the other checkers.


## 289. [P1 selector-fingerprint] Advertised capability "function-selector collision & shadow detection" is not implemented anywhere in the module

**File:** `src/audit_core/phases/p1_fingerprinting/selector_fingerprint.py:1364`

**Severity:** low · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** The MCP tool and the generated reference describe this tool as "Phase 1.3.2 — Function-selector collision & shadow detection", but the module only extracts, resolves and interface-matches selectors — there is no code that compares selectors across contracts/proxy layers for collisions or shadowed functions.

**Failure scenario.** An auditor runs `/fingerprint` or `mcp__audit-core__selector_fingerprint` on a transparent proxy whose implementation exposes a function whose 4-byte selector collides with the proxy's `admin()` / `upgradeTo(address)` (the classic proxy selector-clash bug). The tool reports the selectors and candidate interfaces and emits no collision finding, and the phase checklist records the tool as "run" — so the checked-for bug class is silently marked covered while nothing looked for it. Reading `run_selector_fingerprint` end to end confirms the only cross-selector operation is `set` deduplication (line 122-128) and `match_candidate_interfaces` (line 245).

**Evidence.**

```
`src/audit_core/mcp_server.py:799`: `"""Phase 1.3.2 — Function selector collision & shadow detection."""`; `docs/mcp-reference.md:160`: `| selector_fingerprint | 1.3.2 — Function-selector collision & shadow detection |`. The module docstring (lines 2-7) and the CLI help (`cli.py:6536`, "selectors, interfaces → fingerprint.json") describe the *actual* behaviour, which contains no collision/shadow logic — `grep -n "collision\|shadow" selector_fingerprint.py` returns nothing.
```

**Suggested fix.** Either implement the collision pass (build `{selector: [signatures/contracts]}` across all `SelectorFingerprint` entries and emit an entry whenever one selector maps to >1 distinct signature, plus a proxy-vs-implementation cross-check) or correct the MCP docstring and regenerate `docs/mcp-reference.md` so the checklist does not claim coverage the code does not provide.


## 290. [P1 selector-fingerprint] Scope-supplied address name flows into the raw output filename: a `/` in the key crashes the phase and duplicate names silently overwrite

**File:** `src/audit_core/phases/p1_fingerprinting/selector_fingerprint.py:1454`

**Severity:** low · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** `save_raw(output_dir, f"selectors-{name or address}", …)` interpolates a scope.json-controlled key straight into a path; `runner.save_raw` only creates the `raw/` directory, so any `/` in the name raises `FileNotFoundError`, and two chains sharing an address label overwrite each other's raw dump.

**Failure scenario.** `scope.json` = `{"chains":[{"chainId":1,"addresses":{"vault/v2":"0xABC"}}]}` with bytecode successfully fetched. `save_raw` tries to write `<out>/p1_fingerprinting/raw/selectors-vault/v2.txt`; the `selectors-vault` directory does not exist -> `FileNotFoundError`, uncaught, aborting `run_selector_fingerprint` after the expensive selector resolution has already run. Separately, `{"chains":[{"chainId":1,"addresses":{"vault":"0xA"}},{"chainId":10,"addresses":{"vault":"0xB"}}]}` silently leaves only the chain-10 dump in `selectors-vault.txt`.

**Evidence.**

```
Executed with `which`/`_fetch_bytecode_cast`/resolvers monkeypatched and the `vault/v2` key:
` ` `
[1.3.2] processing vault/v2 (chain 1)
[1.3.2]   extracted 1 selectors from bytecode
CRASH: FileNotFoundError [Errno 2] No such file or directory: '/tmp/…/p1/raw/selectors-vault/v2.txt'
` ` `
`runner.save_raw` (runner.py:63-69) does `raw_dir.mkdir(parents=True, exist_ok=True)` then `(raw_dir / f"{name}.txt").write_text(content)` — no sanitisation of `name`.
```

**Suggested fix.** Sanitise before interpolating, e.g. `slug = re.sub(r"[^A-Za-z0-9._-]", "_", name or address)`, and disambiguate with the chain id: `f"selectors-{chain_id}-{slug}"`.


## 291. [P1 similarity-fingerprint] Artefact filter drops any contract whose artefact filename contains "debug"

**File:** `src/audit_core/phases/p1_fingerprinting/similarity_fingerprint.py:193`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The `.dbg.json` exclusion is implemented as `"debug" in p.name.lower()`, a substring test on the whole filename, so legitimately named contracts are silently removed from the clone registry.

**Failure scenario.** A target with `src/DebugToken.sol` and `src/SafeCastDebugger.sol` compiles to `out/DebugToken.sol/DebugToken.json` and `out/SafeCastDebugger.sol/SafeCastDebugger.json`. Both are dropped, so neither participates in clone/selector comparison — a `DebugToken` that is a byte-identical copy of an upstream contract is never flagged. The same helper is reused by `p9_remediation/automated_remediation.py:635` to build the expected-bytecode baseline, so a deployed `DebugToken` has no baseline and `_check_bytecode_match` degrades to `False` ("unverified").

**Evidence.**

```
Executed:
` ` `
$ python3 -c "... _find_foundry_artifacts(root) ..."   # root/out/{DebugToken,Vault,SafeCastDebugger}.sol/*.json
['repo8/out/Vault.sol/Vault.json']
['out/Vault.sol/Vault.json']
` ` `
Both `DebugToken.json` and `SafeCastDebugger.json` vanish. (`"cache" in p.parts` on the same line is also dead — Foundry's cache dir is `<repo>/cache`, never under `out/`.)
```

**Suggested fix.** Match the actual Hardhat debug-artefact convention only: `if p.name.endswith(".dbg.json")`. Drop the substring `"debug"` test entirely.


## 292. [P1 similarity-fingerprint] _find_hardhat_artifacts falls back to artifacts/ and ingests multi-hundred-MB build-info JSON

**File:** `src/audit_core/phases/p1_fingerprinting/similarity_fingerprint.py:202`

**Severity:** low · **Category:** performance · **Verification:** reproduced (adversarially verified)

**Claim.** When `artifacts/contracts` does not exist the finder rglobs all of `artifacts/`, which includes Hardhat's `artifacts/build-info/*.json`; those files are then fully `read_text()` + `json.loads()`d in `_build_local_registry` even though they contain no top-level `bytecode`/`deployedBytecode` key and are discarded immediately. Foundry's `out/build-info/` is likewise unfiltered.

**Failure scenario.** A Hardhat project configured with `paths: { sources: "./src" }` (common in Foundry/Hardhat hybrids) writes artefacts to `artifacts/src/…`, so `artifacts/contracts` is absent and the fallback at line 203 selects `artifacts/`. The rglob then returns `artifacts/build-info/<hash>.json` — a real one for a mid-size project is 50–500 MB — and line 315 does `json.loads(art.read_text())` on it, spiking RSS to several GB and stalling the phase for minutes, before `_extract_bytecode_from_data` returns "" and the entry is skipped.

**Evidence.**

```
Executed on a synthetic repo (`artifacts/src/Token.sol/Token.json` + a 4 MB `artifacts/build-info/deadbeef.json`):
` ` `
build-info size (bytes): 4058952
repo2/artifacts/build-info/deadbeef.json
repo2/artifacts/src/Token.sol/Token.json
` ` `
The build-info file is returned by the finder and therefore fully parsed. The existing `.dbg.`/`debug` filter does not exclude it.
```

**Suggested fix.** Add `if "build-info" in p.parts: continue` to both `_find_foundry_artifacts` and `_find_hardhat_artifacts`, and/or skip files above a size threshold (`p.stat().st_size > N`) before reading.


## 293. [P1 similarity-fingerprint] _extract_addresses crashes on a scope.json whose chains[] is not a list of dicts, unlike its hardened siblings

**File:** `src/audit_core/phases/p1_fingerprinting/similarity_fingerprint.py:265`

**Severity:** low · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** The loop calls `chain.get(...)` with no `isinstance` guard on the chain element and no guard that `chains` is a list, so a hand-edited or alternately-shaped scope.json aborts the phase; `abi_fingerprint` and `structural_fingerprint` both guard this exact spot.

**Failure scenario.** An auditor passes `--scope` a scope.json with `"chains": {"1": {"addresses": {...}}}` (map keyed by chain id) or the shorthand `"chains": ["0xabc"]` or `"chains": null`. `run_similarity_fingerprint` raises AttributeError / TypeError out of the orchestrator and phase 1.3.5 produces nothing.

**Evidence.**

```
Executed:
` ` `
{'chains': {'1': {...}}}  RAISED AttributeError 'str' object has no attribute 'get'
{'chains': ['0xabc']}     RAISED AttributeError 'str' object has no attribute 'get'
{'chains': None}          RAISED TypeError 'NoneType' object is not iterable
` ` `
Compare `abi_fingerprint.py:462-464` (`if not isinstance(chain, dict): continue`) and `structural_fingerprint.py:583-584` (`if not isinstance(chains, list): return entries`).
```

**Suggested fix.** Add the same two guards: `if not isinstance(chains, list): return entries` and `if not isinstance(chain, dict): continue`.


## 294. [P1 similarity-fingerprint] Interface/abstract artefacts (deployedBytecode == "0x") are registered and reported as ~0.86-similar to their own implementation

**File:** `src/audit_core/phases/p1_fingerprinting/similarity_fingerprint.py:319`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `_extract_bytecode_from_data` returns the truthy string "0x" for interfaces/abstract contracts, so `if not bc: continue` does not filter them; they enter the registry with `bytecodeHash=""`, `normHash=""`, `codeSize=0` but a full selector set, and then match their own implementation via selector overlap.

**Failure scenario.** A repo with `out/IERC20.sol/IERC20.json` (6 ERC-20 functions, `deployedBytecode.object == "0x"`) and `out/Token.sol/Token.json` (the same 6 + `mint`). similarityFingerprints reports `Token.json` as `selector-overlap` similar to `IERC20.json` at 0.8571 with `confidenceScore=0.6857`, and emits an `IERC20.json` entry with `bytecodeHash=""`/`codeSize=0`. Every real project therefore ships a batch of "this contract resembles a known contract" hits that are just its own interface declarations.

**Evidence.**

```
Executed:
` ` `
out/IERC20.sol/IERC20.json bytecodeHash= '' codeSize= 0 nsel= 6
out/Token.sol/Token.json bytecodeHash= '66c614…' codeSize= 120 nsel= 7
…
out/Token.sol/Token.json | cloneOf= '' | conf= 0.6857 | [('out/IERC20.sol/IERC20.json', 'selector-overlap', 0.8571)]
out/IERC20.sol/IERC20.json | cloneOf= '' | codeSize= 0 | conf= 0.6857 | [('out/Token.sol/Token.json', 'selector-overlap', 0.8571)]
` ` `
```

**Suggested fix.** After `raw = strip_0x(bc)` (line 321), `if not raw: continue` — an artefact with no deployed code is an interface/abstract contract and is not a clone candidate.


## 295. [P1 similarity-fingerprint] `_write_etherscan_source_to_disk` silently drops Etherscan's legacy multi-file source map; only one of its three documented formats is tested

**File:** `src/audit_core/phases/p1_fingerprinting/similarity_fingerprint.py:526`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The docstring at line 497 says "Handles three formats returned by `cast etherscan-source --json`" but enumerates and implements only two; the legacy multi-file shape `{"Path.sol": {"content": "..."}}` falls into the `isinstance(obj, dict)` branch, finds no `sources` key, and returns `[]` having written nothing. The single test for this function (`tests/test_similarity_fingerprint.py:33`) only exercises the standard-JSON `sources` shape.

**Failure scenario.** Input: a verified contract whose Etherscan `SourceCode` is the legacy multi-file map, e.g. `'{"Vault.sol": {"content": "contract V{}"}, "Lib.sol": {"content": "library L{}"}}'`. Expected: two files written under `repo/src/` so the source-clone comparison can run. Actual: `written == []`, no file on disk, no warning — `run_similarity_fingerprint` then finds no local source for that address and reports no source-clone match (silent false negative on the clone-detection detector).

**Evidence.**

```
Executed:
` ` `
$ python - <<'PY'
from ...similarity_fingerprint import _write_etherscan_source_to_disk
double-brace -> ['src/contracts/Vault.sol']      # standard-json, tested
legacy multifile -> []                            # UNTESTED, silently dropped
files on disk: []
plain -> ['src/Vault.sol']                        # UNTESTED branch (L563-579)
PY
` ` `
Full-suite coverage: similarity_fingerprint.py missing `511, 516, 521-522, 528, 533, 546-551, 563-579` — i.e. the double-brace strip, the empty-source guard and the entire plain-string branch are all unexecuted; only the `sources`-dict traversal is covered by the path-traversal test.
```

**Suggested fix.** Add an `elif` that treats a dict whose values are `{"content": ...}` maps as the legacy multi-file format (applying the same `dest.is_relative_to(src_root)` confinement), and extend `tests/test_similarity_fingerprint.py` with one test per format: `{{standard-json}}`, legacy multi-file, and plain Solidity string.


## 296. [P1 similarity-fingerprint] _write_etherscan_source_to_disk raises IsADirectoryError on an empty or "." sources key

**File:** `src/audit_core/phases/p1_fingerprinting/similarity_fingerprint.py:542`

**Severity:** low · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** A `sources` key that resolves to the `src/` directory itself passes the `is_relative_to(src_root)` containment check (a path is relative to itself), and `dest.write_text` then targets a directory, raising an uncaught IsADirectoryError that aborts the whole phase.

**Failure scenario.** An Etherscan `SourceCode` payload of `{"language":"Solidity","sources":{"":{"content":"…"},"Vault.sol":{"content":"…"}}}` (also `"."` or `"./"`). `run_similarity_fingerprint` propagates IsADirectoryError out of the p1.3.5 orchestrator; the CLI/MCP wrapper never writes `fingerprint.json`, losing the whole phase. This function is explicitly hardened against adversarial verified-source payloads (#932), so the gap sits inside the trust boundary that hardening established.

**Evidence.**

```
Executed:
` ` `
'' RAISED IsADirectoryError [Errno 21] Is a directory: '…/repo5/src'
'.' RAISED IsADirectoryError [Errno 21] Is a directory: '…/repo5/src'
'./' RAISED IsADirectoryError [Errno 21] Is a directory: '…/repo5/src'
` ` `
A related mis-write: `{"contracts/": {...}}` produced `['src/contracts', 'src/Vault.sol']` — a *file* named `contracts` where a directory was meant, which would then break any later `contracts/Foo.sol` key with NotADirectoryError.
```

**Suggested fix.** Reject keys that do not add a filename: `if dest == src_root or dest.is_dir() or not dest.name.endswith(".sol"): continue`, and wrap the write in `except OSError: continue` so one bad key cannot abort the phase.


## 297. [P1 similarity-fingerprint] _run_diffyscan writes its temp config into the audited repo and crashes the phase if the repo is not writable

**File:** `src/audit_core/phases/p1_fingerprinting/similarity_fingerprint.py:636`

**Severity:** low · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** `tempfile.NamedTemporaryFile(..., dir=str(repo))` creates a file inside the target repository rather than the audit output dir or the system temp dir, and the resulting OSError is not caught, unlike every other external-tool wrapper in this module which degrades gracefully.

**Failure scenario.** The target is checked out on a read-only mount or an immutable container layer (a normal way to guarantee an audit does not mutate the target). With `diffyscan` on PATH, an RPC configured and local sources present, `NamedTemporaryFile` raises PermissionError, which propagates out of `run_similarity_fingerprint` and aborts phase 1.3.5 — violating the graceful-degradation contract. On a writable repo it instead leaves a stray `tmpXXXX.json` in the repo root for the duration of the run, which can be picked up by `git status`/other detectors.

**Evidence.**

```
Line 636 `with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False, dir=str(repo)) as f:` sits outside the `try:` at line 642, so only the `run()` call and unlink are protected. Every other tool wrapper here (`_fetch_bytecode_cast`, `_run_sourcify_lookup`, `_run_etherscan_lookup`, `_run_slither_simil`) routes through `runner.run`, which is documented to never raise (runner.py:20-32).
```

**Suggested fix.** Create the config under `output_dir` (or the system temp dir) and wrap creation in `try/except OSError: _log(...); return ""`.


## 298. [P1 skeleton] skeleton: Rust nested block comments are not handled, so commented-out code is skeletonized as live code

**File:** `src/audit_core/phases/p1_fingerprinting/skeleton.py:139`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_blank_noncode` closes a `/* … */` at the first `*/`, but Rust (and Sway) block comments nest — everything after the inner comment's terminator is then scanned as code.

**Failure scenario.** A `.rs` file containing

    /* disabled for now
       /* nested note */
    fn backdoor(ctx: Context) -> Result<()> { transfer_all(ctx); Ok(()) }
    */

emits `fn backdoor(ctx: Context) -> Result<()> { /* 2 lines */ }` into the skeleton and counts it in `files[].functions`, so the reviewer sees a function that does not exist in the compiled program. In the mirror case (an unbalanced `{` located after the inner `*/` but still inside the outer comment) `_match_brace` runs to EOF and elides the rest of the file. The module explicitly handles FunC's nested `{- -}` (lines 114-131) but not Rust's.

**Evidence.**

```
Executed the snippet above through `skeletonize(RS, '.rs')`; output contains `fn backdoor(ctx: Context) -> Result<()> { /* 2 lines */ }` and the trailing `*/`. `_blank_noncode(RS, False, 'c')` shows the `fn backdoor` block left unblanked.
```

**Suggested fix.** Add a `nested_block_comments` flag to `_Lang` (true for `.rs`/`.sw`/`.cairo`/`.move`) and depth-count `/*`…`*/` the way the FunC `{- -}` branch already does.


## 299. [P1 skeleton] skeleton: every source file is blanked twice (once for elision, once for declarations)

**File:** `src/audit_core/phases/p1_fingerprinting/skeleton.py:271`

**Severity:** low · **Category:** efficiency · **Verification:** reproduced (adversarially verified)

**Claim.** `_declarations` recomputes `_blank_noncode(src, ...)` that `_skeletonize` already computed for the same file, doubling the cost of the module's hottest (per-character, pure-Python) loop.

**Failure scenario.** On a 2 MB Solidity tree `run_skeleton` spends ~0.85 s of its 1.02 s runtime inside `_blank_noncode`, half of it redundant; on a 50 MB monorepo that is ~10 s of pure waste on every p1 run, plus a second transient `list(src)` allocation (~8 bytes/char) per file.

**Evidence.**

```
Timed on a synthetic 2 080 000-char Solidity file: `_blank_noncode` alone = 0.42 s, full `run_skeleton` on the same file = 1.02 s (two blanking passes). Code read: `_skeletonize` line 187 and `_declarations` line 271 both call `_blank_noncode` with identical arguments.
```

**Suggested fix.** Blank once in `run_skeleton` and pass the blanked text into both `_skeletonize` and `_declarations` (keeping the current signatures as thin wrappers for the public API).


## 300. [P1 skeleton] skeleton: the engagement-scope filter is dead — neither the CLI nor the MCP tool passes `scope`

**File:** `src/audit_core/phases/p1_fingerprinting/skeleton.py:275`

**Severity:** low · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** `run_skeleton(repo, scope)` implements inScope/outOfScope filtering "using the same path-prefix shape the other p1 detectors use", but both entry points call `run_skeleton(r)` with no scope, so out-of-scope code is always skeletonized.

**Failure scenario.** An engagement whose `scope.json` lists `outOfScope: ["src/legacy/"]` still gets every `src/legacy/*.sol` file in `skeleton.json`/`skeleton.md` and in the totals, because `_cmd_skeleton` (cli.py:774) and the `skeleton` MCP tool (mcp_server.py:541) never load `p0_scoping/scope.json` — unlike every neighbouring p1 tool, which does `_upstream(o, "p0_scoping", "scope.json")`. The reviewer reads (and pays tokens for) code the client explicitly excluded, and the reduction stats describe the wrong file set.

**Evidence.**

```
`cli.py:774`: `data = run_skeleton(repo)`; `mcp_server.py:541`: `data = run_skeleton(r)`. `grep -n "run_skeleton" src/audit_core/{cli,mcp_server}.py` shows no other call site; only `tests/test_skeleton.py::test_scope_inscope_outofscope_honored` ever passes a scope.
```

**Suggested fix.** Load `scope.json` in `_cmd_skeleton` / the MCP `skeleton` tool (via `_load_json` / `_upstream`) and forward it, matching the other p1 producers.


## 301. [P1 skeleton] skeleton: `_SKIP_DIRS` matching is case-sensitive while `_SKIP_HINTS` is deliberately case-insensitive

**File:** `src/audit_core/phases/p1_fingerprinting/skeleton.py:285`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The dependency/build-output prune compares directory names exactly, so a capitalised vendored-dependency directory is walked and skeletonized, despite the module going out of its way (lines 251-254, plus a regression test) to make the test/mock hints case-insensitive.

**Failure scenario.** A repo that vendors dependencies under `Lib/` (or has `Target/`, `Node_modules/` — all the same directory as the lowercase name on macOS/Windows filesystems) includes `Lib/OZ.sol` in `skeleton.json`, so the skeleton, the token budget and the `reductionPct` totals all cover third-party code that is explicitly out of scope.

**Evidence.**

```
Executed: repo with `Lib/OZ.sol` and `src/A.sol` → `run_skeleton` returns `skeleton files: ['Lib/OZ.sol', 'src/A.sol']`, whereas the same tree with a lowercase `lib/` yields only `src/A.sol`.
```

**Suggested fix.** Compare lower-cased names in both the `os.walk` prune and `_in_scope` (`d.lower() not in _SKIP_DIRS`, `{p.lower() for p in path.parts} & _SKIP_DIRS`).


## 302. [P1 source-level-arch-viz] Per-file outputs are enumerated with unsorted `rglob`, making the artifact's entry order (and surya's argv) filesystem-dependent

**File:** `src/audit_core/phases/p1_fingerprinting/source_level_arch_viz.py:86`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_in_scope_sol_files` (86) and the three `list(source_root.rglob("*.sol"))` call sites (306, 340, 382) return files in `os.scandir` order, so `callGraphs`, `sequenceDiagrams` and `flattenedFiles` come out in a different order on a different checkout/filesystem, and the surya argv order changes — unlike the Rust helper `_collect_rs_source_files_viz` (460), which sorts.

**Failure scenario.** Clone the same commit on two machines and run Phase 1.7.1: `visualizations.json` differs only by list ordering, so a `git diff` of committed audit output, or the re-audit delta in Phase 10, reports a change where none exists. Observed order in a controlled test was `packages…, out…, node_modules…, lib…` — neither alphabetical nor depth-first-stable.

**Evidence.**

```
Executed (scratchpad/t5.py): `solgraph scopes: ['packages/core/contracts/Vault.sol', 'out/Vault.sol', 'out/Vault.sol/Vault.json.sol', 'node_modules/@openzeppelin/contracts/token/ERC20.sol', 'lib/forge-std/src/Test.sol']` — not sorted.
```

**Suggested fix.** Return `sorted(files)` from `_in_scope_sol_files` and sort the per-file loops, matching `_collect_rs_source_files_viz`.


## 303. [P1 source-level-arch-viz] An out-of-repo `sourceRoot` makes `source_root.relative_to(repo)` raise ValueError and abort the whole phase

**File:** `src/audit_core/phases/p1_fingerprinting/source_level_arch_viz.py:137`

**Severity:** low · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** `find_source_root` returns `repo / scope["sourceRoot"]`, which for an absolute value is the absolute path itself; `run_sol2uml_class` (137), `run_surya_graph` (174), `run_surya_inheritance` (211), `run_solgraph` (320) and `run_sol2seq` (355) then call `relative_to(repo)` unguarded, so the uncaught `ValueError` propagates out of `run_source_level_arch_viz` and kills Phase 1.7.1 — unlike `_in_scope_sol_files` (89), `_rel_out_stem` (107) and `run_forge_flatten` (402), which all guard it.

**Failure scenario.** `environment.json` hand-authored with `"sourceRoot": "/srv/monorepo/contracts"` (a checkout mounted outside the repo dir — the only way to use this knob, since no pipeline stage ever writes `sourceRoot` and `Environment` has no such field). With sol2uml installed, the tool runs and produces a diagram, then the entry construction raises `ValueError: '/srv/monorepo/contracts' is not in the subpath of '<repo>'`; visualizations.json is never written and the phase dies mid-way, leaving the generated SVG orphaned.

**Evidence.**

```
Executed (scratchpad/t7.py), `run`/`which` mocked to simulate an installed, succeeding sol2uml:
` ` `
[1.7.1] source root: /tmp/tmpk5yjlez8/shared
[1.7.1] sol2uml class diagram generated
CRASH: ValueError '/tmp/tmpk5yjlez8/shared' is not in the subpath of '/tmp/tmpk5yjlez8/repo' ...
` ` `
```

**Suggested fix.** Add a helper `_rel_or_str(path, repo)` wrapping `relative_to` in `try/except ValueError` and use it for every `scope=` field; and/or reject a `sourceRoot` that resolves outside the repo in `find_source_root` (as `target_profile._resolve_source_files` does for `inScope`, #1749).


## 304. [P1 source-level-arch-viz] `run_forge_flatten` accepts scope entries that escape the repo, copying out-of-repo file contents into the audit output

**File:** `src/audit_core/phases/p1_fingerprinting/source_level_arch_viz.py:380`

**Severity:** low · **Category:** security · **Verification:** reproduced (adversarially verified)

**Claim.** `sol_files = [repo / c for c in scope_contracts if c.endswith(".sol")]` performs no containment check, so an absolute path (`repo / "/x.sol" == "/x.sol"`) or a `../` entry in `scope.json`'s `inScope` is handed to `forge flatten`, and the flattened content is written into the artifact directory — the exact class of issue hardened in `target_profile._resolve_source_files` (#1749).

**Failure scenario.** A `scope.json` (fetched/authored from a competition page) lists `"../private/Secret.sol"`. Phase 1.7.1 runs `forge flatten <repo>/../private/Secret.sol --output <out>/flattened/.._private_Secret.flat.sol`, so a file the auditor never intended to include is copied verbatim into `audit-output/`, from where Phase 8 report assembly can surface it.

**Evidence.**

```
Executed (scratchpad/t10.py):
` ` `
cmd: [['forge', 'flatten', '/tmp/.../repo/../private/Secret.sol', '--output', '/tmp/.../viz/flattened/.._private_Secret.flat.sol']]
entries: [VisualizationEntry(tool='forge-flatten', scope='../private/Secret.sol', ...)]
` ` `
(The write target itself stays inside `flat_dir` because `_rel_out_stem` flattens separators, so this is a read/exfil issue, not a write-traversal one.)
```

**Suggested fix.** Mirror `target_profile._resolve_source_files`: `resolved = (repo / c).resolve()`, skip when `not resolved.is_relative_to(repo.resolve())`, and drop non-`str` entries.


## 305. [P1 source-level-arch-viz] `_RS_IMPL_FOR` / `_RS_IMPL_PLAIN` fail on nested generic bounds, silently dropping those impl relationships

**File:** `src/audit_core/phases/p1_fingerprinting/source_level_arch_viz.py:423`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The generic group `(?:<[^>]*>)?` cannot span a nested `>`; for `impl<T: Into<u32>> Foo for Bar<T>` the inner `>` terminates the class early, the following `\s+` fails, and the optional group is then skipped — leaving `impl` immediately followed by `<`, so nothing matches.

**Failure scenario.** A Soroban crate with `impl<T: Into<u32>> Vault for TokenVault<T> { … }` contributes no `Vault`/`TokenVault` nodes and no `TokenVault ..|> Vault` edge; the trait diagram omits a real implementation, and if these are the only impls in the repo the diagram is not emitted at all.

**Evidence.**

```
Executed (scratchpad/t4.py second half) on a file containing `impl<T: Into<u32>> Foo for Bar<T> { }` and `impl<T: Into<u32>> Baz<T> {\n}` — `_generate_soroban_mermaid_trait_diagram` returned `''`.
```

**Suggested fix.** Use a bounded nested-generic pattern, e.g. `<(?:[^<>]|<[^<>]*>)*>`, in `_RS_IMPL_FOR`, `_RS_IMPL_PLAIN` and `_RS_TRAIT_SUPER`.


## 306. [P1 source-level-arch-viz] Rust comment stripping only removes whole-line `//` comments, so commented-out or prose `impl X for Y` text creates phantom traits and inheritance edges

**File:** `src/audit_core/phases/p1_fingerprinting/source_level_arch_viz.py:434`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `_RS_COMMENT_LINE = r"^\s*//.*$"` only matches a comment that starts a line — trailing `// …` comments after code survive, and `/* … */` block comments are never stripped at all — yet `_strip_rs_comments` is documented as removing line comments so downstream regexes treat commented text as code.

**Failure scenario.** `src/x.rs`:
```rust
pub struct Foo;  // impl Ghost for Foo
/* impl Phantom for Foo */
```
The generated `soroban-trait-diagram.mmd` declares two traits that do not exist and asserts `Foo` implements both — the Phase-1 inheritance model the reviewer uses to reason about trait-dispatch/authorization is fabricated from comments.

**Evidence.**

```
Executed (scratchpad/t8.py part 3) — actual output:
` ` `
classDiagram
    class Ghost { <<trait>> }
    class Phantom { <<trait>> }
    class Foo
    Foo ..|> Ghost
    Foo ..|> Phantom
` ` `
```

**Suggested fix.** Strip trailing line comments (`(?<!:)//[^\n]*`, guarding `://` in URLs/strings) and block comments (`/\*.*?\*/` with `re.DOTALL`) — or, more robustly, replace comment spans with equal-length whitespace so offsets are preserved.


## 307. [P1 source-level-arch-viz] Soroban call-graph edges are resolved through a set-ordered dict, so the same repo produces different diagrams on different runs

**File:** `src/audit_core/phases/p1_fingerprinting/source_level_arch_viz.py:524`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `all_mods` is a `set` and `snake_to_mod` is built by iterating it, so the collapsed-name lookup (line 550) and the prefix-match tie-break (line 556-562, which uses a strict `>` and therefore keeps whichever candidate is seen first) depend on Python's string hash order; the emitted `.mmd` artifact is not reproducible.

**Failure scenario.** Repo with `src/router.rs` calling `PoolClient::new(&e,&a)` plus `src/pool_manager.rs` and `src/pool_registry.rs`. Both stems start with `pool`, both give `best_len = len("pool")`, so the winner is whichever the set iteration yields first: the artifact says `router --> pool_manager` on one run and `router --> pool_registry` on another, from byte-identical input. A re-audit diff (`reaudit_delta`) then reports a spurious architecture change, and one of the two edges is simply wrong.

**Evidence.**

```
Executed the same input under 8 hash seeds (scratchpad/t3.py, `for seed in 0..7; do PYTHONHASHSEED=$seed python3 t3.py`):
` ` `
... router --> pool_manager   (seeds 0,1,2,3,4,7)
... router --> pool_registry  (seeds 5,6)
` ` `
```

**Suggested fix.** Build `snake_to_mod` from a sorted list of stems and make the prefix tie-break deterministic (longest match, then lexicographic); better, refuse to resolve when more than one candidate ties instead of picking one arbitrarily.


## 308. [P1 source-level-arch-viz] `_generate_soroban_mermaid_trait_diagram` is only ever mocked, never exercised

**File:** `src/audit_core/phases/p1_fingerprinting/source_level_arch_viz.py:607`

**Severity:** low · **Category:** test-gap · **Verification:** reproduced (adversarially verified)

**Claim.** The 82-line trait/impl Mermaid generator (supertrait bound parsing, `impl Trait for Struct` edges, `_COMMON_WORDS` filtering, duplicate-edge suppression) is referenced only by `unittest.mock.patch` in tests/test_viz_arch_extraction.py; 49 of its 57 statements are unexecuted under the full suite.

**Failure scenario.** A regression in the supertrait split (e.g. forgetting `parent.rsplit("::",1)[-1]`, or dropping the `name[0].isupper()` filter) would emit `classDiagram` lines containing prose words or fully-qualified paths with `::`, producing an unparseable Mermaid diagram in `visualizations/soroban-trait-diagram.mmd`. Every existing test passes because all three call sites replace the function with a mock.

**Evidence.**

```
` ` `
$ grep -rn "_generate_soroban_mermaid_trait_diagram" tests/
tests/test_viz_arch_extraction.py:443:    @patch(f"{_MOD}._generate_soroban_mermaid_trait_diagram", return_value="")
tests/test_viz_arch_extraction.py:451:    @patch(f"{_MOD}._generate_soroban_mermaid_trait_diagram")
tests/test_viz_arch_extraction.py:599:             patch(f"{_MOD}._generate_soroban_mermaid_trait_diagram",
` ` `
Full-suite coverage: source_level_arch_viz.py missing `620-666, 671-691`. I ran the real function on a synthetic crate and it does work today (`classDiagram / class Upgradeable { <<trait>> } / class Vault / Vault ..|> Upgradeable`) — nothing pins that.
```

**Suggested fix.** Add a pure unit test on the real function with a fixture containing `trait A: B + core::fmt::Debug {}`, `impl A for S {}` and a doc-comment mentioning "implementation", asserting the exact `classDiagram` body (edges present, prose words absent, `::` stripped). Same treatment for `_generate_soroban_mermaid_call_graph._resolve_client` (24/25 statements uncovered).


## 309. [P1 storage-layout-viz] `_contract_names_from_files` raises ValueError when the configured source root is outside the repo

**File:** `src/audit_core/phases/p1_fingerprinting/storage_layout_viz.py:87`

**Severity:** low · **Category:** crash · **Verification:** reproduced (adversarially verified)

**Claim.** `_find_source_root` builds the candidate as `repo / env_root`, which yields an absolute path outside the repo when `environment.json` records an absolute `sourceRoot`; `sol.relative_to(repo)` at line 87 then raises an uncaught ValueError, aborting the whole phase instead of degrading.

**Failure scenario.** `environment.json = {"sourceRoot": "/work/monorepo/protocol"}` with the repo at `/work/checkout` and no `inScope` (so sol2uml auto-detect runs) -> `ValueError: '/work/monorepo/protocol/C.sol' is not in the subpath of '/work/checkout'` propagates out of `run_storage_layout_viz`.

**Evidence.**

```
Executed: `_contract_names_from_files(_find_source_root(repo, {'sourceRoot': '/tmp/tmppmhq_ylm'}), repo)` -> traceback `File .../storage_layout_viz.py, line 87, in _contract_names_from_files / rel = sol.relative_to(repo)` -> `ValueError: ... is not in the subpath of ...`. Note `_run_soroban_storage_viz` guards the same call with try/except at lines 453-456 but line 438 does not.
```

**Suggested fix.** Wrap the `relative_to` in try/except ValueError (falling back to `sol.parts`), and/or reject an absolute/escaping `sourceRoot` in `_find_source_root` by containment-checking it against `repo.resolve()` the way `_sol_path_to_names` does.


## 310. [P1 storage-layout-viz] Contract-name resolution explodes: interfaces, libraries and commented-out contracts each cost a 120 s subprocess

**File:** `src/audit_core/phases/p1_fingerprinting/storage_layout_viz.py:126`

**Severity:** low · **Category:** performance · **Verification:** reproduced (adversarially verified)

**Claim.** `_SOL_DECL_RE` returns every `contract`/`library`/`interface` declaration in a scoped file — including declarations inside block comments, and interfaces/libraries which have no storage at all — and each resulting name becomes one `sol2uml storage` invocation with a 120-second timeout (and one more for hardhat).

**Failure scenario.** A scope with 50 in-scope `.sol` files declaring ~3 types each yields ~150 names; on a repo where sol2uml hangs or errors slowly this is up to 150*120 s = 5 hours of wall clock for phase 1.7.2, most of it spent on interfaces that can never produce a storage diagram. A file containing `/*\ncontract LegacyVault {}\n*/` additionally spawns a run for a contract that does not exist.

**Evidence.**

```
Executed `_sol_path_to_names('V.sol', tmp)` on a file with a commented-out contract, an interface, a library, an abstract contract and a contract -> `['LegacyVault', 'IVault', 'Math', 'Base', 'Vault']` — the commented-out `LegacyVault` and the storage-less `IVault`/`Math` are all returned and all reach `run_sol2uml_storage` (line 170-176, timeout=120).
```

**Suggested fix.** Restrict `_SOL_DECL_RE` to `contract`/`abstract contract` (interfaces and libraries have no storage), and strip `/* … */` blocks before matching.


## 311. [P1 storage-layout-viz] hardhat storage-layout never runs when scope lists no contracts (no auto-detect fallback)

**File:** `src/audit_core/phases/p1_fingerprinting/storage_layout_viz.py:215`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `run_hardhat_storage_layout` iterates `contract_names` with no fallback, unlike `run_sol2uml_storage` which falls back to `_contract_names_from_files` (line 168); on a hardhat repo whose scope.json has an empty/absent `inScope`, the loop body never executes and the phase silently produces no hardhat storage layouts.

**Failure scenario.** A hardhat target with `hardhat.config.ts`, npx installed, and `scope.json = {}` (or an inScope of directory globs that resolve to nothing). `run_storage_layout_viz` logs "hardhat storage-layout produced no output" and `storageMaps` contains no hardhat entries even though every contract could have been enumerated from disk.

**Evidence.**

```
Line 215 `for name in contract_names:` — no `or _contract_names_from_files(...)`, in contrast to line 168 `targets = contract_names or _contract_names_from_files(source_root, repo)`. The orchestrator passes the possibly-empty `contract_names` straight through at line 1017.
```

**Suggested fix.** Mirror sol2uml: accept `source_root` and use `contract_names or _contract_names_from_files(source_root, repo)`.


## 312. [P1 storage-layout-viz] Failed/timed-out tool runs are recorded as successful storage maps and upgrade baselines

**File:** `src/audit_core/phases/p1_fingerprinting/storage_layout_viz.py:272`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `run_oz_upgrades_validate` and `run_slither_storage_order` ignore `result.returncode` and gate only on `combined.strip()`; since `run()` returns rc=127 with a `[runner] … could not be executed` note and rc=124 with a timeout note in stderr, and npm/slither write their errors to stderr, an error log is persisted and published as a `StorageMapEntry` (with `upgradeBaseline=True` for OZ).

**Failure scenario.** A repo without `@openzeppelin/upgrades-core` installed: `npx @openzeppelin/upgrades-core validate` prints `npm ERR! could not determine executable to run` to stderr and exits non-zero. The phase writes `oz-upgrades-validate.txt` containing that npm error and emits `StorageMapEntry(tool='oz-upgrades-core', contract='(all)', format='text', upgradeBaseline=True)` — the artifact asserts an upgrade baseline exists when validation never ran. Same for a slither compilation failure or a 300 s timeout.

**Evidence.**

```
Lines 264-283 and 298-316 only test `if combined.strip():`; `runner.run` (src/audit_core/runner.py:44-60) guarantees non-empty stderr on timeout (rc 124) and on a missing/non-executable binary (rc 127).
```

**Suggested fix.** Gate on `result.returncode == 0` (or record `skippedReason`/`ok=False` on the entry) before emitting a StorageMapEntry, per the graceful-degradation contract.


## 313. [P1 storage-layout-viz] A `}` inside a comment or string truncates Rust enum extraction, silently dropping the whole DataKey enum

**File:** `src/audit_core/phases/p1_fingerprinting/storage_layout_viz.py:350`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_extract_enum_variants` counts braces over the raw text and only strips `//` comments *afterwards* (line 360), so a closing brace appearing inside a comment or string literal ends the enum body at depth 0; the resulting body has no identifiers and the enum is skipped by the `if variants:` guard at line 461, disappearing from the Soroban storage map.

**Failure scenario.** `enum DataKey {\n    // note: closing } here\n    Admin,\n    Total,\n}` in a Soroban contract -> `_extract_enum_variants` returns `[]`, so the enum is never added to `data_keys` and the whole ledger-storage key set is missing from soroban-storage-layout.mmd (and if it is the only enum, no diagram and no raw artifact are produced at all).

**Evidence.**

```
Executed: `_extract_enum_variants(t2, t2.index('{')+1)` with the text above -> `brace-in-comment: []` (expected `['Admin','Total']`).
```

**Suggested fix.** Strip line comments (and block comments / string literals) from the text *before* the brace-counting loop, or skip characters that are inside a `//`…EOL / `/*`…`*/` / `"…"` region while counting.


## 314. [P1 storage-layout-viz] An attribute on a Rust enum variant swallows that variant

**File:** `src/audit_core/phases/p1_fingerprinting/storage_layout_viz.py:381`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** Segments are split on top-level commas, so an attribute line stays attached to the variant that follows it; the `segment.startswith("#")` filter then discards the segment — attribute *and* variant — instead of stripping only the attribute.

**Failure scenario.** `enum DataKey {\n    #[default]\n    Admin,\n    Balance(Address),\n}` -> the `Admin` storage key is missing from the generated storage diagram.

**Evidence.**

```
Executed: `_extract_enum_variants(t1, t1.index('{')+1)` -> `attr: ['Balance']` (expected `['Admin','Balance']`).
```

**Suggested fix.** Strip leading attribute lines from each segment (drop lines matching `^\s*#\[.*\]\s*$`) instead of skipping the whole segment; only skip when nothing identifier-like remains.


## 315. [P1 storage-layout-viz] Soroban path skips the raw summary and the completion log when no DataKey enum is found

**File:** `src/audit_core/phases/p1_fingerprinting/storage_layout_viz.py:468`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** The `if not data_keys:` early return at lines 468-475 returns before `save_raw(...)` (line 517) and `_log("done")`, so unlike every other exit path the phase leaves no `raw/storage-layout-viz.txt` evidence that it ran.

**Failure scenario.** A Soroban target whose storage keys are declared with a name the regex does not match (e.g. `pub enum State`, or a generic `enum DataKey<T> {`) -> `data_keys` is empty, `audit-output/p1_fingerprinting/raw/storage-layout-viz.txt` is never written, and the phase-completeness reconciliation cannot distinguish "ran and found nothing" from "never ran".

**Evidence.**

```
Lines 468-475 return `result` directly; the raw-summary block is at lines 508-517, after the return. Verified the regex gap separately: `_RS_DATAKEY_ENUM.search('enum DataKey<T> {\\n    A,\\n}')` -> `generic regex match: False`.
```

**Suggested fix.** Move the `save_raw` summary above the early return (or make the early return fall through to a shared tail) so the raw artifact is always written.


## 316. [P1 storage-layout-viz] `contract` falls back to the unstable `astId`, producing all-removed/all-added diffs and a TypeError crash on mixed layouts

**File:** `src/audit_core/phases/p1_fingerprinting/storage_layout_viz.py:559`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `item.get("contract", item.get("astId", ""))` uses a per-compilation integer AST id as the contract identity when the layout omits `contract`; that id differs between the base and head compilations, so every variable fails both `(contract,label)` and `(contract,slot,offset)` matching, and if only one side has the `contract` key the mixed int/str keys crash `diffs.sort`.

**Failure scenario.** (a) base `{"astId":12,"slot":"0","label":"owner","type":"t_address","offset":0}` vs head `{"astId":77, ...identical...}` -> the unchanged variable is reported as removed(high)+added(low), safe=False. (b) base entry has `"contract":"src/C.sol:C"` while head has only `astId` (e.g. forge output compared against a hardhat-plugin dump) -> uncaught `TypeError: '<' not supported between instances of 'int' and 'str'`, aborting the whole diff.

**Evidence.**

```
Executed (a): `B diffs= [('removed', 'high', 12), ('added', 'low', 77)] safe= False contracts= [12, 77]` — note `StorageSlotDiff.contract` and `contractsCompared` (declared `list[str]`) now hold ints. Executed (b): traceback `File .../storage_layout_viz.py, line 847, in diff_storage_layouts / diffs.sort(key=lambda d: (...)` -> `TypeError: '<' not supported between instances of 'int' and 'str'`.
```

**Suggested fix.** Drop the astId fallback and coerce to str: `"contract": str(item.get("contract") or "")`. astId is not a stable identity across compilations and must not be used as a matching key.


## 317. [P1 storage-layout-viz] ERC-7201 "namespace slot lands on sequential storage" check is unreachable dead code

**File:** `src/audit_core/phases/p1_fingerprinting/storage_layout_viz.py:700`

**Severity:** low · **Category:** dead-code · **Verification:** reproduced (adversarially verified)

**Claim.** `seq_slots` is populated only with slots below `_NAMESPACE_SLOT_THRESHOLD` (2**64, line 678-679) while `root = erc7201_slot(nid)` is a keccak-derived ~256-bit value that is always above that threshold, so `seq_slots.get(root)` can never hit — the third documented signal in the docstring (lines 632-635) never fires.

**Failure scenario.** detect_erc7201_collisions(layout={'storage':[{slot '0', owner, contract 'C'}]}, namespaces=['proto.storage.A']) returns [] and always will; any layout entry actually sitting at a namespaced slot is routed to `ns_by_slot`, never to `seq_slots`, so no input can reach line 702.

**Evidence.**

```
Executed: `detect_erc7201_collisions(lay, namespaces=['proto.storage.A'])` -> `D []`. By construction `si < 2**64` is the only condition under which `seq_slots.setdefault(si, e)` runs, and `root >= 2**64` holds for every keccak output except with probability 2**-192.
```

**Suggested fix.** Either remove the branch and the corresponding docstring claim, or compare against `ns_by_slot` (declared entries at namespaced slots) so the check has a reachable meaning.


## 318. [P1 storage-layout-viz] Any change to a `__gap`'s element type is invisible: layout halving reported as "no changes detected", safe=True

**File:** `src/audit_core/phases/p1_fingerprinting/storage_layout_viz.py:768`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** Pass 1 unconditionally `continue`s on any label containing `__gap`, so a gap's type is never compared, and `_gap_capacity` (line 587) returns the array *length* rather than the slot count — so a gap whose element type narrows keeps the same reported capacity and the footprint change is invisible.

**Failure scenario.** base `{slot 1, __gap, t_array(t_uint256)50_storage}` (50 slots reserved) vs head `{slot 1, __gap, t_array(t_uint128)50_storage}` (25 slots reserved). The contract's reserved footprint halves — every inheriting contract's storage shifts by 25 slots — and the report is empty.

**Evidence.**

```
Executed: `diff_storage_layouts(base, head)` -> `gap elem type change safe= True [] [] no changes detected`. Line 768 `if "__gap" in b["label"]: continue` fires before the type comparison; `_gap_capacity` matches `\)(\d+)_(?:dyn_)?storage`, returning 50 for both `t_array(t_uint256)50_storage` and `t_array(t_uint128)50_storage` (verified: `gap uint128: 50`).
```

**Suggested fix.** Keep the pass-1 gap exemption only for a length change of the *same* element type (compare the type with the array length stripped); and make `_gap_capacity` compute slots = length * ceil(elem_bytes/32) using the element type in the identifier (or the layout's `types` map `numberOfBytes`).


## 319. [P1 storage-layout-viz] Pass 2 has no `__gap` exemption — a layout-preserving gap rename/split is reported as a critical slot collision

**File:** `src/audit_core/phases/p1_fingerprinting/storage_layout_viz.py:806`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** Pass 1 exempts `__gap` from the type-changed path, but the leftover-reconciliation in pass 2 does not; when the gap is renamed or split while reserving exactly the same slots, base `__gap` and head `__gapA` match on (contract, slot, offset), their type strings differ in array length, and the diff is classified `type-changed`/`critical` with a `newSlotCollisions` entry.

**Failure scenario.** base = owner@0 + `__gap` uint256[50]@1; head = owner@0 + `__gapA` uint256[25]@1 + `__gapB` uint256[25]@26. The 50 reserved slots are byte-for-byte identical, yet the report says safe=False with a critical collision, blocking a safe upgrade.

**Evidence.**

```
Executed: -> `safe= False  diffs= [('type-changed', 'critical', '__gap', '__gapA'), ('added', 'low', '', '__gapB')]  collisions= ['C: slot 1 offset 0: __gap:t_array(t_uint256)50_storage -> __gapA:t_array(t_uint256)25_storage']  gapUndersized= []`. Note `gapUndersized` is empty, i.e. the footprint check correctly finds nothing wrong — only the un-exempted pass-2 comparison misfires.
```

**Suggested fix.** Apply the same gap rule in pass 2: when both `b['label']` and `hm['label']` contain `__gap`, downgrade to a non-critical `renamed`/informational diff and let the gap size-adequacy check adjudicate.


## 320. [P1 structural-fingerprint] Governance classification selectors are mislabeled and incomplete — Compound GovernorBravo classifies as "unknown"

**File:** `src/audit_core/phases/p1_fingerprinting/structural_fingerprint.py:113`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** In `_CLASSIFICATION_SELECTORS["governance"]`, `2656227d` is commented `# state` but is actually `execute(address[],uint256[],bytes[],bytes32)`, and `160cbed7` is commented `# execute` but is actually `queue(address[],uint256[],bytes[],bytes32)`; the real `state(uint256)` selector `3e4f49e6` is absent, and all four entries are OpenZeppelin-Governor-only, so a Compound-style GovernorBravo matches 1/4 and falls below the 0.3 threshold.

**Failure scenario.** A GovernorBravo-derived DAO contract exposes `propose(address[],uint256[],string[],bytes[],string)`=da95691a, `castVote(uint256,bool)`=15373e3d, `queue(uint256)`=ddf0b009, `execute(uint256)`=fe0d94c1, `state(uint256)`=3e4f49e6. Only `da95691a` is in the table → ratio 1/4 = 0.25 < 0.3 → `classify_contract` returns `"unknown"`, so the governance review lane is never routed to this contract.

**Evidence.**

```
Selector arithmetic verified with the repo's own `audit_core.keccak.function_selector`:
  state(uint256) -> 3e4f49e6 (table says 2656227d)
  execute(address[],uint256[],bytes[],bytes32) -> 2656227d
  queue(address[],uint256[],bytes[],bytes32) -> 160cbed7
All other 26 selectors in `_CLASSIFICATION_SELECTORS` verified correct.
Executed `classify_contract`:
  [governance] GovernorBravo (da95691a,15373e3d,ddf0b009,fe0d94c1,3e4f49e6) -> unknown
  [governance] OZ Governor -> governance
```

**Suggested fix.** Fix the two comments, add `3e4f49e6  # state(uint256)`, and add the Bravo spellings `15373e3d  # castVote(uint256,bool)`, `ddf0b009  # queue(uint256)`, `fe0d94c1  # execute(uint256)`. Since `ratio = len(overlap)/len(family_set)` divides by the family size, growing the list dilutes the ratio — score against the number of *matched-family* selectors present, or use a per-family threshold.


## 321. [P1 structural-fingerprint] `"debug" in p.name.lower()` drops legitimately-named contract artifacts

**File:** `src/audit_core/phases/p1_fingerprinting/structural_fingerprint.py:627`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The substring test intended to skip Hardhat `.dbg.json` files also matches any contract whose name contains "debug", excluding it from structural analysis entirely.

**Failure scenario.** A project ships `src/DebugToken.sol` (or `Debugger.sol`, `DebugRegistry.sol`). Its artifact `out/DebugToken.sol/DebugToken.json` is filtered out, so the contract never appears in `structuralFingerprints` — no CFG, no delegatecall detection, no entry points for p2 — with no log line saying it was skipped.

**Evidence.**

```
Executed in the scratchpad: after adding `out/DebugToken.sol/DebugToken.json` alongside `out/Token.sol/Token.json`,
  [debug-name] artifacts: ['Token.json']
Only `Token.json` survives. The `.dbg.` clause on the same line already covers Hardhat's real debug artifacts.
```

**Suggested fix.** Drop the `"debug" in p.name.lower()` clause (the `.dbg.` check is the correct one) or narrow it to `p.name.endswith(".debug.json")`.


## 322. [P1 structural-fingerprint] `_score_confidence` has no `foundry-artifact` branch, so every artifact-derived fingerprint is "low" even with fully recovered boundaries

**File:** `src/audit_core/phases/p1_fingerprinting/structural_fingerprint.py:690`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `run_structural_fingerprint` calls `_score_confidence("foundry-artifact", has_boundaries)` (line 891) but the function only special-cases `heimdall`/`ethpector`/`bytecode-analysis`, so the `has_boundaries` argument is discarded and the result is always `"low"` — for the only code path that currently produces any data at all.

**Failure scenario.** A Foundry artifact with a two-selector dispatcher is analysed: 3+ CFG blocks, 2 function boundaries, storage accesses, classification `erc20-token`. `sf.confidence == "low"`. The byte-identical bytecode fetched via the (currently dead) on-chain path would score `"medium"`. Any downstream filter or human triage that discounts "low"-confidence structural data therefore discards the entire, correctly-derived Foundry result set.

**Evidence.**

```
Executed in the scratchpad:
  [confidence] foundry-artifact w/ boundaries -> low
  [confidence] bytecode-analysis w/ boundaries -> medium
Both come from the identical `_analyze_bytecode` pipeline on the identical bytecode. Confirmed end-to-end: `run_structural_fingerprint` on a valid Foundry artifact returns `confidence='low' funcs=2 source='foundry-artifact'`.
```

**Suggested fix.** Add `if source in ("bytecode-analysis", "foundry-artifact"): return "medium" if has_boundaries else "low"` (a source-available artifact is at least as trustworthy as fetched runtime code).


## 323. [P1 structural-fingerprint] pyrometer raw outputs collide when two Solidity files share a basename

**File:** `src/audit_core/phases/p1_fingerprinting/structural_fingerprint.py:716`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_run_pyrometer` names its raw artifact from `Path(target).stem` only, so two files with the same basename in different directories overwrite each other's saved output.

**Failure scenario.** A repo containing `src/vault/Token.sol` and `src/staking/Token.sol` is analysed. Both write to `audit-output/p1_fingerprinting/raw/pyrometer-Token.txt`; the second `save_raw` overwrites the first, so the first file's pyrometer findings are silently lost from the audit record.

**Evidence.**

```
Line 716-717: `label = Path(target).stem` then `save_raw(output_dir, f"pyrometer-{label}", raw)`; `save_raw` (runner.py) does an unconditional `write_text`. Contrast line 888 in the same module, `safe_label = rel.replace("/", "_").replace("\\", "_")`, which does derive a collision-free label from the relative path.
```

**Suggested fix.** Use the same scheme as the Foundry path: `label = target.replace("/", "_").replace("\\", "_").removesuffix(".sol")`.


## 324. [P1 structural-fingerprint] On-chain address with no fetched bytecode is emitted as source="bytecode-analysis" with no skippedReason — absence of evidence recorded as evidence of absence

**File:** `src/audit_core/phases/p1_fingerprinting/structural_fingerprint.py:826`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** When `bytecode` is empty (no `cast`, `--skip-tools`, no RPC, or the fetch failed) the loop still appends an all-zero `StructuralFingerprint` and stamps `source="bytecode-analysis"`, `confidence="low"`, `notes=""` — indistinguishable from "analysed and found nothing dangerous".

**Failure scenario.** `audit-core structural-fingerprint --skip-tools` (or any run where `cast` is missing) with `scope.chains[0].addresses = {"vault": "0xAbc…"}` emits `{address: "0xAbc…", source: "bytecode-analysis", confidence: "low", creates: 0, selfdestructs: 0, dangerousOpcodes: [], delegatecalls: []}`. A reviewer or a downstream consumer reading `fingerprint.json` concludes the vault has no delegatecall/selfdestruct. This directly violates the repo's graceful-degradation contract ("no-op with a `skippedReason`"), and it is inconsistent with the sibling Foundry path, which was explicitly changed under #1777 to *skip* emitting empty fingerprints.

**Evidence.**

```
`tests/test_structural_fingerprint.py::test_run_addresses_skip_tools` pins exactly this behaviour (`len(sfs) == 1`, `cfg.totalBlocks == 0`) but asserts nothing about `source`/`confidence`/`notes`. Reading lines 798-830: `bytecode` stays `""`, the `if bytecode:` block is skipped, and `source` retains its initial `"bytecode-analysis"` value from line 784 before being written to `sf.source` at 826.
```

**Suggested fix.** When no bytecode was obtained, set `sf.source = ""`, `sf.confidence = ""` and `sf.notes = "bytecode not fetched (cast unavailable / no rpcUrl for chain N)"`, matching the framework's `skippedReason` convention.


## 325. [P1 structural-fingerprint] pyrometer target selection is nondeterministic: `rglob` is unsorted and then truncated to 20

**File:** `src/audit_core/phases/p1_fingerprinting/structural_fingerprint.py:910`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `sol_files = list(src_dir.rglob("*.sol"))` preserves `os.scandir` order (filesystem-dependent), and `sol_files[:20]` then keeps an arbitrary 20 of them, so which files get pyrometer analysis differs between machines, filesystems and clone orders.

**Failure scenario.** A repo with 60 `.sol` files under `src/` is audited twice — once on the auditor's ext4 laptop, once in a CI container (overlayfs). `rglob` yields different orders, so a different subset of 20 files is analysed and `audit-output/p1_fingerprinting/raw/pyrometer-*.txt` differs between the two runs; a range-analysis warning present in run A is absent in run B with no indication anything changed.

**Evidence.**

```
Read lines 905-917. `_find_foundry_artifacts` (line 630) deliberately `return sorted(artifacts)` for exactly this reason; this loop does not sort. `Path.rglob` is documented to yield entries in `os.scandir` order, which is arbitrary.
```

**Suggested fix.** `sol_files = sorted(src_dir.rglob("*.sol"))` before slicing, and log which files were dropped by the cap.


## 326. [P1 surface-scan] _derive_system_class labels an ECDSA/secp256k1 library as WebAuthn/passkey

**File:** `src/audit_core/phases/p1_fingerprinting/surface_scan.py:431`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The WebAuthn/passkey mixin token list contains the bare substring `P256`, which is a substring of the very common uppercase constant name `SECP256K1_*`, so a plain secp256k1 ECDSA library is described as using passkeys.

**Failure scenario.** ```solidity
library ECDSA { uint constant SECP256K1_N = 1157920892373161954235709850086879078528375642790749043826051631415181614943; }
```
`_derive_system_class([f])` returns 'WebAuthn/passkey', which becomes fp.compositionModel and — per the module docstring — is what the report's System Overview states the system IS. The report tells the client a secp256k1 signature library is a passkey/WebAuthn system.

**Evidence.**

```
Executed: `_derive_system_class([i])` -> `'WebAuthn/passkey'` for the snippet above.
```

**Suggested fix.** Use a discriminating token: replace `"P256"` with `"P256Verifier"` / `"p256Verify"` / `"RIP7212"`, or match with a word boundary that excludes a preceding `SEC`.


## 327. [P1 surface-scan] _derive_system_class re-reads every source file and concatenates the whole repo into one string

**File:** `src/audit_core/phases/p1_fingerprinting/surface_scan.py:446`

**Severity:** low · **Category:** performance · **Verification:** reproduced (adversarially verified)

**Claim.** run_surface_scan calls _scan_source_content (reads every file) and then _derive_system_class, which reads every file a second time and builds a single joined string of the entire in-scope source before doing 9 substring searches over it.

**Failure scenario.** A 500-file, 40 MB in-scope Solidity tree: the phase performs 2x the file I/O and materialises a ~40 MB `blobs` list plus a ~40 MB joined string simultaneously (~80 MB peak) purely to answer nine `token in text` questions that _scan_source_content's existing per-file loop could have answered for free. Violates the repo's own 'don't re-read the same file per detector' guidance.

**Evidence.**

```
Line 445-451 builds `blobs` from a second `f.read_text()` over the same `source_files` list already read at line 381, then `text = "\n".join(blobs)`; the only use of `text` is `_present()` substring checks.
```

**Suggested fix.** Fold the system-class token detection into the single pass in `_scan_source_content` (accumulate a `set[str]` of matched tokens per file), and have `_derive_system_class` be a pure function over that token set.


## 328. [P1 surface-scan] scope.target.framework fallback is unreachable whenever environment.json exists with an empty framework

**File:** `src/audit_core/phases/p1_fingerprinting/surface_scan.py:586`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `environment.get("framework", <scope fallback>)` only uses the fallback when the key is *absent*, but the shipped environment.json template always contains `"framework": ""`, so an empty-but-present value shadows the scope.json framework and a Soroban target is processed as Solidity.

**Failure scenario.** environment.json is created from src/audit_core/json/p1_fingerprinting/environment.json (framework: "") — e.g. a pack-driven or hand-seeded run where environment_setup has not completed — while scope.json records `target.framework: "soroban"`. `is_soroban` evaluates to False, `_classify_sol_files` finds no .sol files, and run_surface_scan emits a fingerprint with sourceContracts=0, nsloc=0, category='' for a real Rust codebase, with no error.

**Evidence.**

```
environment.json template dumped: `{"framework": "", "compilerVersions": [], ...}` — the key is always present. dict.get's default is only used on a missing key, not a falsy value.
```

**Suggested fix.** `framework = environment.get("framework") or (scope.get("target") or {}).get("framework", "")`


## 329. [P1 surface-scan] tokei "inner" compatibility fallback reads `code` off the language map and always yields 0

**File:** `src/audit_core/phases/p1_fingerprinting/surface_scan.py:640`

**Severity:** low · **Category:** dead-code · **Verification:** reproduced (adversarially verified)

**Claim.** `tokei_data.get(lang_key, tokei_data.get("inner", {}))` falls back to the value of the `inner` key, which is a *map of languages*, not a language entry, so the subsequent `.get("code", 0)` can only ever return 0 — the compatibility path it was written for does not work.

**Failure scenario.** Any tokei version whose JSON nests results under `inner` (`{"inner": {"Solidity": {"code": 12345}}}`): the code retrieves `{"Solidity": {...}}` and asks it for `"code"`, gets 0, and silently falls through to cloc/native. The intended fallback never fires; with tokei installed and cloc absent the phase does redundant work before landing on the native counter (which, per the block-comment finding, has its own defects).

**Evidence.**

```
Structural: at line 640 the fallback value is the container of language entries, and at line 642 `lang_data.get("code", 0)` is applied to it. No shape of `inner` places `code` at that level.
```

**Suggested fix.** `lang_data = tokei_data.get(lang_key) or (tokei_data.get("inner") or {}).get(lang_key) or {}`


## 330. [P1 surface-scan] Rust nSLOC can never come from cloc — the tool is invoked with --include-lang=Solidity but the result is read under "Rust"

**File:** `src/audit_core/phases/p1_fingerprinting/surface_scan.py:648`

**Severity:** low · **Category:** dead-code · **Verification:** reproduced (adversarially verified)

**Claim.** _run_cloc hardcodes `--include-lang=Solidity`, yet the caller reads `cloc_data["Rust"]` for Soroban targets, so the cloc fallback is a guaranteed miss on every Rust target — a wasted subprocess whose result can never be used.

**Failure scenario.** A Soroban repo with tokei absent and cloc installed: `_run_cloc(source_root)` spawns cloc restricted to Solidity, which reports no Solidity, so `"Rust" in cloc_data` is False, nsloc stays 0, and the code falls through to the native counter anyway. The raw cloc artifact saved to `raw/cloc.txt` also contains zero useful data for the engagement.

**Evidence.**

```
Line 270 `["cloc", str(source_root), "--include-lang=Solidity", "--json"]` vs. lines 648-650 `lang_key = "Rust" if is_soroban else "Solidity"; if lang_key in cloc_data:`.
```

**Suggested fix.** Pass the language through: `_run_cloc(source_root, lang)` with `f"--include-lang={lang}"`, or skip the cloc fallback entirely for Soroban.


## 331. [P1 surface-scan] environment.compilerVersions: null propagates None into Fingerprint.compiler.versions

**File:** `src/audit_core/phases/p1_fingerprinting/surface_scan.py:703`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `environment.get("compilerVersions", [])` returns None for an explicit JSON null, so Compiler.versions becomes None and fingerprint.json serialises `"versions": null` where every consumer expects a list.

**Failure scenario.** environment.json containing `"compilerVersions": null` (the same explicit-null class #1806 fixed for `target` and `optimizer` in this very function) yields `fp.compiler.versions is None`; the artifact then carries `compiler.versions: null` and any downstream `for v in compiler["versions"]` raises TypeError instead of iterating an empty list.

**Evidence.**

```
Executed: `run_surface_scan(d, {}, {"compilerVersions": None}, skip_tools=True)` -> `compilerVersions None -> None` (no crash here, but the null lands in the artifact).
```

**Suggested fix.** `versions=environment.get("compilerVersions") or []`


## 332. [P1 test-scan] Category regexes are unanchored substrings — `mev` matches "someVault", `reentr` matches an OZ import — so categoriesTested reports untested categories

**File:** `src/audit_core/phases/p1_fingerprinting/test_scan.py:51`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `_CATEGORY_PATTERNS` searches whole file text with case-insensitive, boundary-free alternations, so ordinary identifiers and imports mark a security category as "tested": `mev` matches the substring "meV" in `someVault`, and `reentr` matches the `ReentrancyGuard` import in any file that merely uses OZ's guard.

**Failure scenario.** A plain deposit test file:

    import {ReentrancyGuard} from "@openzeppelin/contracts/security/ReentrancyGuard.sol";
    contract VaultTest is Test { Vault someVault; function testDeposit() public { someVault.deposit(1); } }

yields `categoriesTested = ['frontrun', 'reentrancy']`, telling the auditor that MEV/front-running and reentrancy scenarios are already covered by the suite when no such test exists — a suppressed review lane.

**Evidence.**

```
Executed:

    _CATEGORY_PATTERNS['frontrun'].search('    Vault someVault;')  -> <Match span=(42,45) match='meV'>
    _CATEGORY_PATTERNS['reentrancy'].search('import {ReentrancyGuard} …') -> <Match match='Reentrancy'>

(Also note the alternation `(reentrancy|reentrant|reentr)` is fully subsumed by `reentr`, and `flashLoan` is redundant under `re.IGNORECASE`.)
```

**Suggested fix.** Anchor the tokens (`\b(?:mev|frontrun|frontrunning|sandwich)\b`, `\breentran(?:cy|t)\b`) and, better, evaluate categories against test *function names* (`scan.test_names`) rather than whole-file text, so an import or a variable name cannot claim a category as tested.


## 333. [P1 test-scan] _CERTORA_PATTERN is compiled but never used — in-source `@custom:certora` / rule annotations are never detected

**File:** `src/audit_core/phases/p1_fingerprinting/test_scan.py:56`

**Severity:** low · **Category:** dead-code · **Verification:** reproduced (adversarially verified)

**Claim.** `_CERTORA_PATTERN` sits in the "formal spec / invariant artifact patterns" block next to four patterns that `_detect_formal_specs` does apply, but it is referenced nowhere; Certora detection is therefore limited to `.spec`/`.cvl` files under a top-level `spec/` or `certora/` directory.

**Failure scenario.** Repo that keeps its Certora specs under `certora-specs/` or `formal/` (not `spec/`/`certora/`) and annotates sources with `/// @custom:certora rule noDoubleSpend()`: `_detect_formal_specs` returns `[]`, so `SuiteScan.formalSpecs` is empty and the audit concludes no formal verification artifacts exist, skipping the p5 formal lane.

**Evidence.**

```
`grep -rn "_CERTORA_PATTERN" --include=*.py .` returns exactly one hit — the definition at test_scan.py:56. The four sibling patterns (`_SCRIBBLE_PATTERN`, `_SMT_PATTERN`, `_HALMOS_PATTERN`, `_ECHIDNA_PATTERN`) are each used at lines 419-426.
```

**Suggested fix.** Either apply `_CERTORA_PATTERN` in the per-file loop of `_detect_formal_specs` (adding a `certora annotations (N files)` entry) and widen the spec-directory glob to `repo.rglob('*.spec')`/`*.cvl` minus dep dirs, or delete the unused pattern.


## 334. [P1 test-scan] bulloak parsing turns every line of tool output into a "missing branch", including error text and location lines

**File:** `src/audit_core/phases/p1_fingerprinting/test_scan.py:251`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `_run_bulloak_check` appends *every* non-empty stdout/stderr line as a missing branch whenever `bulloak check` exits non-zero, instead of filtering the lines that actually name a missing branch — so `bulloakMissingBranches` is inflated several-fold and is populated with pure diagnostics when bulloak fails for an unrelated reason.

**Failure scenario.** `bulloak check test/Vault.tree` reports one gap and prints:

    warn: function "test_RevertWhen_Zero" is missing in .sol
       --> /repo/test/Vault.tree:5
    warn: 1 check failed (run `bulloak check --fix <.tree files>` to apply 1 fix)

All three lines are appended, so `bulloakMissingBranches` has 3 entries for 1 real gap. Worse, if the .tree file fails to parse (`error: unexpected token …` + `   --> …`), bulloak exits non-zero with zero missing branches and the artifact reports 2 fabricated "missing branches".

**Evidence.**

```
test_scan.py:251-255 — `if result.returncode != 0 and raw.strip(): for line in raw.splitlines(): if stripped and not stripped.startswith("---"): missing.append(stripped)`. The only filter is `startswith("---")`, which can never fire because the `--- <file> ---` separators are appended to `lines` (the raw dump) and not to `raw`. The sibling implementation in the same repo does it correctly: `src/audit_core/phases/p2_threat_modeling/spec_reconstruction.py:135-138` keeps only lines containing "missing"/"not found". (bulloak is not installed here, so the exact output text is taken from bulloak's documented `check` output and the p2 parser's assumptions, not from a live run.)
```

**Suggested fix.** Mirror the p2 filter — keep only lines whose lowercase form contains "missing"/"not found" (and drop `-->` location continuation lines) — and record parse/CLI errors separately (e.g. in the raw dump / a skippedReason) instead of as missing branches.


## 335. [P1 test-scan] Test-file→contract matching uses only the file stem and requires a prefix/suffix, so nested per-function test layouts report every contract untested

**File:** `src/audit_core/phases/p1_fingerprinting/test_scan.py:365`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `_determine_untested` feeds `_camel_tokens(Path(scan.path).stem)` into `_file_names_contract`, discarding all directory components even though `_camel_tokens`' docstring says it takes a "path-ish identifier"; combined with the prefix/suffix-only rule, the common `test/unit/<contract>/<function>/<function>.t.sol` layout (Sablier/PRB style) matches nothing.

**Failure scenario.** Scope `['src/Vault.sol']`, test file `test/unit/vault/deposit/deposit.t.sol` with `test_Deposit` and `test_RevertWhen_ZeroAmount`. The heuristic path (no forge available / `--skip-tools`) returns `untestedPaths=['src/Vault.sol']`, and `fingerprinting_questions` promotes the fully-tested Vault as an attack-surface item with rationale "zero test coverage".

**Evidence.**

```
Executed:

    _determine_untested(['src/Vault.sol'], [], [_TestFileScan(path='test/unit/vault/deposit/deposit.t.sol', test_names=['test_Deposit','test_RevertWhen_ZeroAmount'])])
    -> ['src/Vault.sol']
    _camel_tokens('test/unit/vault/deposit/deposit.t') -> ['test','unit','vault','deposit','deposit','t']  # 'vault' is present, but only the stem is passed
```

**Suggested fix.** Pass the full relative path to `_camel_tokens` and accept a contiguous token-subsequence match (`_seq_contains`) against the directory-qualified token list, keeping the affix-tolerant prefix/suffix rule for the stem — `['vault']` then matches the path tokens above.


## 336. [P1 test-scan] _detect_formal_specs prunes only top-level lib/ and node_modules/, so vendored dependency .sol files are read and counted

**File:** `src/audit_core/phases/p1_fingerprinting/test_scan.py:403`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `dep_dirs` is built only from `repo/lib` and `repo/node_modules`; in a monorepo whose dependencies live under `packages/*/node_modules` (or any nested `lib/`), every dependency `.sol` file is fully read and scanned, both wasting I/O and attributing dependency annotations to the target.

**Failure scenario.** Monorepo with `packages/core/node_modules/@openzeppelin/contracts/*.sol` carrying scribble annotations and a clean `src/Vault.sol`: `_detect_formal_specs` returns `['scribble annotations (3 files)']`, so `SuiteScan.formalSpecs` claims the audited code ships scribble specs when it ships none.

**Evidence.**

```
Executed on a temp repo with 3 annotated `.sol` files under `packages/core/node_modules/@openzeppelin/contracts/` and a plain `src/Vault.sol`:

    _detect_formal_specs(d) -> ['scribble annotations (3 files)']
```

**Suggested fix.** Skip any path with `lib`, `node_modules`, `out`, `cache`, `artifacts`, or `.git` anywhere in `f.relative_to(repo).parts` (the same shape as `_RS_PRUNE_DIRS` used for Rust at line 660), instead of comparing against two top-level directories.


## 337. [P1 test-scan] `scope` parameter is accepted but never used — scope.json's contract list is silently ignored

**File:** `src/audit_core/phases/p1_fingerprinting/test_scan.py:445`

**Severity:** low · **Category:** dead-code · **Verification:** reproduced (adversarially verified)

**Claim.** `run_test_scan` (and `_run_soroban_test_scan`) take a `scope: dict` that is never read; the contract list comes solely from `fingerprint["scope"]["contracts"]`, so running `test-scan` before `surface-scan` has populated that block produces an empty `untestedPaths` with no indication that the check was a no-op.

**Failure scenario.** `audit-core test-scan <repo>` on a fresh output dir (no `fingerprint.json` yet, or one written by `intake` without a `scope` block): `scope_contracts = []`, so `_determine_untested` returns `[]` on the heuristic path and `untestedPaths` is empty — indistinguishable from "every contract is tested". The CLI has just loaded `scope.json` (cli.py:1136-1141) and passes it in, so a reader assumes it was used.

**Evidence.**

```
test_scan.py:443-451 and 697-704 declare `scope: dict`; the identifier `scope` appears nowhere else in the module except in the unused parameter (`grep -n "scope" test_scan.py` → only `scope_contracts`, `scope_set`, `scope.contracts` docstrings). `_determine_untested([], [], scans)` returns `[]` (pinned by tests/test_test_scan.py::test_determine_untested_no_coverage_no_scope).
```

**Suggested fix.** Fall back to the scope artifact when the fingerprint has no scope block (e.g. `scope_contracts = (fingerprint.get('scope') or {}).get('contracts') or _paths_from_scope(scope)`), or drop the parameter and log a note when the contract list is empty so an empty `untestedPaths` is a recorded decision.


## 338. [P1 test-scan] _RS_TOKIO_TEST can never match: `#[tokio::test]` is always applied to an `async fn`, which the regex rejects

**File:** `src/audit_core/phases/p1_fingerprinting/test_scan.py:603`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The regex requires `fn` immediately after the attribute list (`#\[tokio::test\]\s*(?:#\[.*\]\s*)*fn\s+(\w+)`), but `#[tokio::test]` only compiles on an `async fn`, so the `async ` keyword always sits between the attribute and `fn` and the pattern matches nothing — the whole tokio branch of Rust test counting is dead.

**Failure scenario.** Soroban/Rust target with `#[tokio::test]\nasync fn test_async_deposit() { … }`: `_scan_rs_test_file` returns `test_names=[]` for that test, so `SuiteScan.testCount` under-counts every async integration test; a crate whose only tests are tokio tests reports `testCount=0, adversarialTestsExist=False`.

**Evidence.**

```
Executed:

    src = '#[tokio::test]\nasync fn test_async_deposit() {}\n#[test]\nfn test_sync() {}\n#[tokio::test(flavor = "multi_thread")]\nasync fn test_two() {}'
    m._RS_TOKIO_TEST.findall(src)  -> []
    m._RS_TEST_FUNC.findall(src)   -> ['test_sync']

So both tokio tests are lost; only the plain `#[test]` is counted.
```

**Suggested fix.** Allow the optional `async` (and `pub`) keyword: `re.compile(r"#\[tokio::test[^\]]*\]\s*(?:#\[.*\]\s*)*(?:pub\s+)?(?:async\s+)?fn\s+(\w+)")`, and do the same for `_RS_TEST_FUNC` so `#[test] async fn` (async-std/futures-test style) is also covered.


## 339. [P1 test-scan] `_RS_TOKIO_TEST` regex can never match (tokio tests are `async fn`) — dead detector, no test

**File:** `src/audit_core/phases/p1_fingerprinting/test_scan.py:603`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_RS_TOKIO_TEST = re.compile(r"#\[tokio::test\]\s*(?:#\[.*\]\s*)*fn\s+(\w+)")` requires `fn` to follow the attribute directly, but every `#[tokio::test]` is applied to an `async fn`, so the alternation contributes zero names to `_scan_rs_test_file`'s `test_names`.

**Failure scenario.** Input file `src/lib.rs`:
```rust
#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn test_deposit_async() { }
    #[test]
    fn test_sync() { }
}
```
Expected `testCount == 2`. Actual `testCount == 1` — every async integration test is invisible, so a Soroban/Rust target's test suite is systematically under-counted and `untestedPaths`/`adversarialTestsExist` are skewed toward "untested".

**Evidence.**

```
Executed:
` ` `
$ python -c "from audit_core.phases.p1_fingerprinting.test_scan import _RS_TOKIO_TEST,_RS_TEST_FUNC,run_test_scan; ..."
tokio: []
test : ['test_sync']
[1.2.5] done: 1 tests, ...
testCount 1
` ` `
No test file references `_RS_TOKIO_TEST`, `_RS_TEST_FUNC`, `_RS_EXPECTED_ERR`, `_RS_SHOULD_PANIC`, `_RS_PROPTEST` or `_RS_CATEGORY_PATTERNS`:
` ` `
$ grep -rn "_RS_TOKIO_TEST\|_scan_rs_test_file" tests/
(no matches)
` ` `
```

**Suggested fix.** Change both Rust test regexes to allow an optional `async` (and `pub`) prefix, e.g. `r"#\[(?:tokio::)?test\]\s*(?:#\[.*\]\s*)*(?:pub\s+)?(?:async\s+)?fn\s+(\w+)"`, and add a `_scan_rs_test_file` unit test covering `#[test] fn`, `#[tokio::test] async fn`, `#[should_panic]` and `proptest!`.


## 340. [P1 test-scan] Rust category detectors fire on every file: `panic` matches any `.unwrap()`, `auth` matches the word "author"

**File:** `src/audit_core/phases/p1_fingerprinting/test_scan.py:615`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `_RS_CATEGORY_PATTERNS["panic"]` includes bare `unwrap` and `["auth"]` includes bare `auth` (no word boundaries, IGNORECASE), so essentially every Rust file marks "panic" as a tested category and any file containing "author"/"authority" marks "auth" — `categoriesTested` becomes noise for Soroban targets.

**Failure scenario.** Soroban crate whose only test is `#[test] fn t() { let x = env.storage().get(&k).unwrap(); }` → `categoriesTested` contains "panic", claiming panic behaviour is covered although no `#[should_panic]` test exists. A file with the header comment `// author: alice` gets "auth", claiming authorization is tested.

**Evidence.**

```
Executed:

    _RS_CATEGORY_PATTERNS['panic'].search('fn helper() { let x = foo().unwrap(); }') -> match
    _RS_CATEGORY_PATTERNS['auth'].search('// author: bob') -> match
```

**Suggested fix.** Drop bare `unwrap` from the panic pattern (keep `panic!`/`#[should_panic]`/`unwrap_err`) and word-bound the auth tokens (`\b(require_auth|auth(?:orize|orized)?|unauthorized|forbidden)\b` — and exclude `author`), or restrict category matching to test-function bodies/names.


## 341. [P1 value-flow-completeness] lock-never-cleared cannot fire on `bool locked;` — the most common Solidity reentrancy-guard declaration

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_completeness.py:62`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_LOCK_DECL_RE` requires an explicit `public|private|internal` keyword between `bool` and the name, but Solidity state variables default to `internal` when visibility is omitted, so `bool locked;` is never a candidate.

**Failure scenario.** ```solidity
contract G {
    bool locked;
    modifier nonReentrant() { require(!locked); locked = true; _; }   // never cleared
    function f() external nonReentrant { }
}
```
This is a genuine permanent-DoS bug (the guard is set and never released, so every call after the first reverts), and it is precisely what the template claims to detect. `_LOCK_DECL_RE` does not match the declaration, so the run emits zero findings.

**Evidence.**

```
Executed:
` ` `
default-visibility lock, never cleared -> []
` ` `
for the contract above, versus the module's own fixture `bool private locked;` which is flagged. Regex (lines 61-66): `\bbool\s+(?:public|private|internal)\s+(\w*(?:locked|_lock|entered|paused|frozen|halted|suspended|stopped)\w*)\s*(?:=[^;]*)?;`
```

**Suggested fix.** Make the visibility group optional and instead disambiguate state variables from locals by requiring the declaration to sit outside any function body (or by requiring column-0-ish indentation / a preceding `{` that is a contract brace): `\bbool\s+(?:(?:public|private|internal)\s+)?(\w*(?:locked|...)\w*)\s*(?:=[^;]*)?;` applied only to text outside `_func_bodies` spans.


## 342. [P1 value-flow-completeness] write-only-mapping goes silent whenever the write uses a nested index (`m[keys[i]] = v`)

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_completeness.py:140`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** Both `_reads_mapping` and `_writes_mapping` use `\[[^\]]*\]`, which stops at the first `]` and therefore cannot span a nested index expression; a pure write through a nested key is classified as a *read* and not as a write, so the template cannot fire.

**Failure scenario.** ```solidity
contract L {
    mapping(uint256 => address) public owners;
    mapping(address => uint256) private _ledger;   // written, NEVER read -> dead write
    function set(uint256 id, uint256 a) external { _ledger[owners[id]] = a; }
}
```
`\b_ledger\s*(\[[^\]]*\])+` matches only `_ledger[owners[id]` (the inner `]` closes the group), so the following character is `]`, which is none of `=`/`+=`/`-=` -> `_reads_mapping` returns True. `_writes_mapping` then fails because it requires `\s*=` immediately after the (truncated) index, so no `writes` fact is asserted. The mis-keyed dead write is never reported. The identical code with a flat key (`_ledger[msg.sender] = a;`) is reported.

**Evidence.**

```
Executed at unit level:
` ` `
reads (should be False, it is a pure write): True
writes (should be True): False
` ` `
and end-to-end:
` ` `
nested-index write -> []
flat-index write (control) -> [('write-only-mapping', '_ledger')]
` ` `
```

**Suggested fix.** Match balanced brackets rather than `[^\]]*` — e.g. scan forward from the identifier with a bracket-depth counter (the same technique `_func_bodies` already uses for braces) to find the end of the index expression, then inspect the following operator.


## 343. [P1 value-flow-completeness] `scope` is loaded from disk by both the CLI and the MCP tool and then never used

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_completeness.py:157`

**Severity:** low · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** `run_value_flow_completeness` accepts a `scope` parameter (and the CLI exposes `--scope`), but the body never references it; the analysed file set is unconditionally `gather_sources(repo)`, i.e. whatever `.sol` lives under `src/` and `contracts/`.

**Failure scenario.** `audit-core value-flow-completeness <repo> --scope out-of-scope-trimmed-scope.json` — the user restricts the engagement to, say, `src/core/**` and excludes vendored `src/vendor/**`. `_cmd_value_flow_completeness` (cli.py:938-941) reads and parses scope.json, passes it as `scope=scope or None` (cli.py:950), and the function silently ignores it: out-of-scope vendor contracts are still analysed (producing findings the client will reject) and their drains still clear in-scope sinks via the corpus-level egress backstop, hiding real in-scope stuck value. The MCP tool does the same (mcp_server.py:636-640).

**Evidence.**

```
`grep -n "scope" src/audit_core/phases/p1_fingerprinting/value_flow_completeness.py` returns only line 157 (the parameter) and the words "in scope"/"anywhere in scope" inside docstrings and rationale strings — no use of the value. Callers: cli.py:938-954, mcp_server.py:636-644.
```

**Suggested fix.** Filter `sources` by the scope artefact's in-scope file list (the same helper other p1 producers use), or — if scoping is genuinely out of design — delete the parameter, the `--scope` CLI flag, and the `_upstream(o, "p0_scoping", "scope.json")` read so the interface stops promising something it does not do.


## 344. [P1 value-flow-completeness] A repo whose Solidity is not under src/ or contracts/ yields an affirmative 'no gaps found' clean verdict

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_completeness.py:169`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `gather_sources` only scans `<repo>/src` and `<repo>/contracts`; when neither exists the producer still emits `status:"run"`, `findingCount:0` and the note "no negative-space gaps found", asserting cleanliness for source it never read.

**Failure scenario.** A monorepo laid out as `packages/core/contracts/Vault.sol` containing `uint256 public protocolFees;` credited with no drain. `gather_sources` returns `[]`, `corpus` is `''`, and the artifact is `{"status":"run","nodesAnalyzed":0,"findingCount":0,"notes":"no negative-space gaps found across 0 value node(s)"}`. A downstream consumer (or a reviewer reading the p1 artifact) reads that as "the negative-space analysis ran and found nothing", which is exactly the empty-!=-clean failure the sibling `zk_provenance` module is explicitly built to avoid.

**Evidence.**

```
Executed with sources at `packages/core/contracts/V.sol`:
` ` `
run 0 0 | no negative-space gaps found across 0 value node(s)
` ` `
(the identical contract under `src/` yields the `protocolFees` sink-no-drain finding).
```

**Suggested fix.** When `sources` is empty, set `status="degraded"` (or add a `skippedReason`) and a note such as "no Solidity found under src/ or contracts/ — result is UNKNOWN, not clean", mirroring the degradation-provenance wording `zk_provenance.run_zk_provenance` uses.


## 345. [P1 value-flow-completeness] Sink findings are anchored to a random usage line, reporting the wrong line and the wrong contract

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_completeness.py:227`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** The declaration locator regex `\b\w[\w\s()=>,]*\b<name>\s*;` matches any statement made of word/whitespace/`()=>,` characters, so an ordinary `return <name>;` or `uint x = <name>;` earlier in the file is picked as the declaration site, giving a wrong `line` and a wrong `contract` in the artifact.

**Failure scenario.** A file with an `abstract contract Base { function _read(uint256 protocolFees) internal pure returns (uint256) { return protocolFees; } }` followed by `contract Impl is Base { uint256 public protocolFees; function accrue(uint256 a) external { protocolFees += a; } }`. `re.search` finds `return protocolFees;` first, so the emitted NegativeSpaceFinding says `file=src/X.sol line=9 contract=Base` instead of `line=14 contract=Impl` — a reviewer opening the finding lands on an unrelated pure function in the wrong contract, and the artifact's `contract` field (consumed downstream for lane routing) names a contract that does not even declare the node.

**Evidence.**

```
Executed:
` ` `
sink-no-drain protocolFees file= src/X.sol line= 9 contract= Base
` ` `
while the actual declaration `uint256 public protocolFees;` is on line 14 inside `contract Impl`. Line 9 is `        return protocolFees;`.
```

**Suggested fix.** Reuse `stuck_value_scan._MAPPING_DECL_RE` / `_SCALAR_DECL_RE` (the same patterns `_candidate_names` used to find the node) to locate the declaration, e.g. search for `rf"\b(?:mapping\s*\(|uint\d*\s+)(?:[^;{{}}]*?)\b{re.escape(name)}\s*(?:=[^;]*)?;"`, and fall back to line 1 only when that fails.


## 346. [P1 value-flow-completeness] nodesAnalyzed counts sink candidates only, and counts them before they are filtered — the notes line reports '1 gap(s) across 0 value node(s)'

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_completeness.py:353`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `nodes_seen` is populated only in the sink-no-drain loop (and before the `if not inflow_fns: continue` filter), so lock and mapping candidates never contribute to `nodesAnalyzed`, producing a self-contradictory artifact field and note.

**Failure scenario.** `contract T { bool public unlocked; function openTrading() external { unlocked = true; } function trade() external { require(unlocked); } }` produces one `lock-never-cleared` finding but `nodesAnalyzed: 0` and `notes: "1 negative-space gap(s) across 0 value node(s)"`. A coverage dashboard or a reviewer using `nodesAnalyzed` to judge how much of the value surface was examined reads zero coverage for a run that did examine and flag something. Conversely, candidates dropped at line 214 for having no inflow are still counted, inflating the number for other repos.

**Evidence.**

```
Executed:
` ` `
[1-value-flow-completeness] 1 negative-space gap(s) across 0 value node(s)
` ` `
from the `unlocked` experiment. `nodes_seen.add(key)` appears only at line 203, inside the template-1 loop and above the `if not inflow_fns: continue` guard at line 214.
```

**Suggested fix.** Count analysed nodes across all three templates (add lock and mapping names to `nodes_seen`, or report `len(sink_records) + len(lock_records) + len(map_records)`), and move the sink `nodes_seen.add` below the inflow filter (or keep two counters: candidates seen vs. nodes with facts).


## 347. [P1 value-flow-scan] `.call{ value: x }` written with spaces is invisible to both the ETH-transfer and low-level-call detectors

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_scan.py:66`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `ETH_TRANSFER_PATTERN`'s first arm is the literal `\.call\{value:` — no tolerance for whitespace inside the call-options braces — and `LOW_LEVEL_CALL_PATTERN` requires `.call(`, which the value-carrying form never has.

**Failure scenario.** A payout contract whose only ETH egress is `(bool ok,) = to.call{ value: amt }("");` (a valid and used formatting) scans with `eth_transfers = 0` and `native_eth = False`, so `tokenSurface.nativeEth` is `false` and the whole native-ETH lane (force-sent ETH, receive/fallback reasoning, ETH-reentrancy prompts) is skipped downstream. `low_level_calls` is 0 for the same file.

**Evidence.**

```
Executed:
` ` `
'to.call{value: amt}("")'   -> ETH_TRANSFER: True   LOW_LEVEL: False
'to.call{ value: amt }("")' -> ETH_TRANSFER: False  LOW_LEVEL: False
'to.call{value : amt}("")'  -> ETH_TRANSFER: False  LOW_LEVEL: False
_scan_file(S.sol) -> eth_transfers: 0  native_eth: False
` ` `
```

**Suggested fix.** Use `\.call\s*\{\s*value\s*:` in `ETH_TRANSFER_PATTERN`, and let `LOW_LEVEL_CALL_PATTERN` accept optional call options: `\.(call|delegatecall|staticcall)\s*(?:\{[^}]*\}\s*)?\(`.


## 348. [P1 value-flow-scan] `BRIDGE_CUSTODY_PATTERN`'s `nonce++` alternative is dead (trailing `\b` after `++`)

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_scan.py:95`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The alternation ends with `)\b`, so the `nonce\s*\+\+` arm requires a *word* character immediately after `++`; in real Solidity `nonce++` is followed by `;`, `)` or whitespace, all non-word, so the boundary never holds.

**Failure scenario.** A bridge whose replay protection is `nonce++;` (and which uses none of the other listed identifiers) produces `bridge_custody_signals = []`, so `_build_value_custody` never records the file under `valueCustody.direct` as bridge custody, and the bridge lane loses its signal. This is the same trailing-`\b` defect the repo already fixed for `SOROBAN_PANIC_VALUE_PATTERN` (#1763, line 2271-2277) but did not fix here.

**Evidence.**

```
Executed:
` ` `
BRIDGE_CUSTODY_PATTERN.search('nonce++;')  -> None
BRIDGE_CUSTODY_PATTERN.search('nonce ++;') -> None
BRIDGE_CUSTODY_PATTERN.search('nonce++ ;') -> None
BRIDGE_CUSTODY_PATTERN.search('nonce++x')  -> <match 'nonce++'>   # only a word char after ++ works
` ` `
```

**Suggested fix.** Move the non-word-terminated alternative outside the `\b(...)\b` group, e.g. `r"\b(dailyLimit|…|processedNonces)\b|\bnonce\s*\+\+"`. Note `_scan_file` uses `m.group(1)`, so the new arm needs its own group or the loop must fall back to `m.group(0)`.


## 349. [P1 value-flow-scan] `MULTI_ENTRY_POINT_PATTERN`'s bare `\btarget\b` fires on unrelated code; `[A-Z]` is neutralised by IGNORECASE

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_scan.py:177`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The pattern flags the extremely common identifier `target` (case-insensitively) as evidence of a dual-address token, and the second arm's `token[A-Z]` — clearly written to catch camelCase `tokenA`/`tokenB` — matches lowercase too because the regex is compiled with `re.IGNORECASE`.

**Failure scenario.** A timelock/executor with `function execute(address target, bytes calldata data, address token)` that also does `IERC20(token).transfer(...)` yields `tokenSurface.multiEntryPointRisks = ["T2.sol: potential multi-entry-point token pattern"]` — a fabricated Sai/Synthetix-style dual-address warning for a contract that has nothing of the sort. Any comment containing the word "target" does it too.

**Evidence.**

```
Executed:
` ` `
_scan_file(Timelock.sol) -> multi_entry_point_risk: True
_build_multi_entry_point_risks -> ['T2.sol: potential multi-entry-point token pattern']
` ` `
```

**Suggested fix.** Drop the bare `target` alternative (keep `legacyToken|proxyToken|secondaryAddress`), and either remove `re.IGNORECASE` or spell the camelCase arm explicitly with `(?-i:token[A-Z])`.


## 350. [P1 value-flow-scan] `BLOCK_SENSITIVE_TIMING_PATTERN`'s `require(...)` arm is dead for normally-formatted code (trailing `\b` after the operator)

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_scan.py:233`

**Severity:** low · **Category:** dead-code · **Verification:** reproduced (adversarially verified)

**Claim.** `\brequire\s*\([^)]*block\.(?:number|timestamp)\s*[<>=]\b` ends with `\b` right after a single operator character, so it only matches when the operand follows the operator with no space and the operator is one character.

**Failure scenario.** `require(block.timestamp <= x);` and `require(block.number < y);` do not match this arm at all (only the unrelated `end|expir|deadline` arm can rescue the first). The arm fires only for the unusual spelling `require(block.timestamp <deadline);`, so it contributes nothing while implying coverage the detector does not have.

**Evidence.**

```
Executed:
` ` `
'require(block.timestamp < end);'      -> 'block.timestamp < end'   (matched by the *other* arm)
'require(block.timestamp <= x);'       -> None
'require(block.number < y);'           -> None
'require(block.timestamp <deadline);'  -> 'require(block.timestamp <'
` ` `
```

**Suggested fix.** Drop the trailing `\b` and allow multi-char operators: `\brequire\s*\([^)]*block\.(?:number|timestamp)\s*(?:<=|>=|<|>|==)`.


## 351. [P1 value-flow-scan] Oracle staleness binding fails on the `AggregatorV3Interface(oracle).latestRoundData()` cast idiom → false "missing staleness check"

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_scan.py:353`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `_LATEST_ROUND_DESTRUCTURE_RE` requires `[\w.]+\.latestRoundData\(\)`, which cannot match a cast receiver ending in `)`. The renamed-variable binding introduced by #948 therefore never engages for the cast spelling, and the literal-name fallback `ORACLE_STALENESS_PATTERN` only knows `updatedAt|time|updated_at`.

**Failure scenario.** ```solidity
(, int256 assetPrice, , uint256 lastUpdate, ) = AggregatorV3Interface(oracle).latestRoundData();
require(block.timestamp - lastUpdate <= 3600, "stale");
```
yields `oracleRisks.timeStalenessGaps = ["O.sol: latestRoundData without staleness check"]` even though the check is present and correct. Rewriting only the receiver to `priceFeed.latestRoundData()` makes the false positive disappear — proving the cast is the trigger. Chainlink integrations overwhelmingly use the cast form.

**Evidence.**

```
Executed:
` ` `
_latest_round_data_vars(cast_src) -> price_vars=set() updated_vars=set()
_scan_file -> has_oracle_staleness_check = False
_build_oracle_risks -> timeStalenessGaps: ['O.sol: latestRoundData without staleness check (block.timestamp - updatedAt)']
baseline (priceFeed.latestRoundData()) -> staleness = True
` ` `
```

**Suggested fix.** Allow an optional cast in the receiver, mirroring the `_EXT_CALL_PATTERN` fix: `r"\(\s*([^()]*?)\)\s*=\s*[\w.]+(?:\s*\([^()]*\))?\.latestRoundData\s*\(\s*\)"`.


## 352. [P1 value-flow-scan] Token-compatibility entries are deduped by (file, function), silently dropping overloads

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_scan.py:891`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_build_token_compatibility_matrix` keys on `(entry.file, entry.function)`, so only the first of several same-named functions in a file reaches the matrix.

**Failure scenario.** An ERC-4626 vault declaring both `deposit(uint256 assets, address receiver)` and `deposit(uint256 assets)` (or `withdraw` with and without an owner arg) gets one matrix row. If the analysed overload uses `safeTransfer` and the dropped one uses a raw `transfer`, the artifact reports `noReturnTransfer.safe = true` for a file that contains an unsafe raw transfer — a missed finding presented as a clean cell.

**Evidence.**

```
Line 891-897: `key = (entry.file, entry.function)`; `_scan_token_compatibility` emits one entry per `_FUNC_DECL_PATTERN` match (line 765), so overloads produce distinct entries that the aggregator then collapses.
```

**Suggested fix.** Include a disambiguator in the key — the entry's source offset or the matched declaration text — e.g. add a `signature`/`line` field to `TokenCompatibilityEntry` and key on `(file, function, line)`.


## 353. [P1 value-flow-scan] Any UUPS/Transparent-upgradeable contract marks every approval it makes as `spenderUpgradeable`, escalating infinite approvals to `critical`

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_scan.py:948`

**Severity:** low · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** `file_has_upgradeable = bool(UPGRADEABLE_TOKEN_PATTERN.search(cleaned))` detects the *scanned contract's own* upgradeability (`UUPSUpgradeable`, `upgradeTo`, `ERC1967Proxy`, `implementation()`), then attributes it to the *spender* at line 976, driving the risk ladder at line 984.

**Failure scenario.** ```solidity
contract Vault is UUPSUpgradeable, OwnableUpgradeable {
    function invest(address token, address strategy, uint256 amt) external {
        IERC20(token).approve(strategy, type(uint256).max);
    }
}
```
is emitted as `risk="critical", spenderUpgradeable=true, note="infinite approval to upgradeable strategy — implementation change can drain"` even when `strategy` is an immutable, non-upgradeable contract. Upgradeable vaults are the norm, so every such target gets fabricated criticals in `approvalExposure`. The same file-level flag also drives `Permit2Entry` risk at line 1131.

**Evidence.**

```
Executed:
` ` `
_scan_approval_exposure(uups_src, "Vault.sol")
  bounded amt : medium: bounded approval to upgradeable strategy  spenderUpgradeable=True
  type(uint256).max : critical: infinite approval to upgradeable strategy — implementation change can drain
` ` `
```

**Suggested fix.** Drop `file_has_upgradeable` from the spender determination (or restrict it to the case where the spender identifier itself resolves to a proxy/beacon variable). Keep `_UPGRADEABLE_SPENDER_PATTERN.search(spender)` as the only signal, and record the contract's own upgradeability as a separate note rather than as spender risk.


## 354. [P1 value-flow-scan] `_APPROVE_PERMIT2_PATTERN` misses the cast idiom and truncates the amount at the first `)`

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_scan.py:1053`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** Unlike `_APPROVAL_CALL_PATTERN` (fixed for casts at line 909) this pattern still requires a bare-identifier receiver `(\w+)\.`, and its amount group `([^)]+)` stops at the first `)`, so `type(uint256).max` is captured as `type(uint256`.

**Failure scenario.** `IERC20(token).approve(address(PERMIT2), type(uint256).max);` — the canonical way to fund Permit2 — produces no `kind="approve-permit2"` entry at all, so `permit2Usage` shows signature transfers with no record of where the underlying allowance came from. Even the matching form `token.approve(PERMIT2, type(uint256).max)` records `amount="type(uint256"` because `_INFINITE_AMOUNT_PATTERN` cannot match the truncated string.

**Evidence.**

```
Static: line 1054 `r"(\w+)\.(?:approve|safeApprove|forceApprove)\s*\(\s*"` has no optional `(?:\s*\([^()]*\))?` cast group; line 1057 `r"\s*,\s*([^)]+)\)"` cannot span the `)` inside `type(uint256).max`. Confirmed by the analogous executed case for `_APPROVE_PERMIT2`-shaped input in `_APPROVAL_CALL_PATTERN` (group 4 handling), where the unrolled nested-paren group is what makes `type(uint256).max` match.
```

**Suggested fix.** Add the optional cast group to the receiver and reuse the unrolled nested-paren amount group from `_APPROVAL_CALL_PATTERN`: `([^()]*(?:\([^)]*\)[^()]*)*)`.


## 355. [P1 value-flow-scan] Value-moving function names and low-level-call counts are computed but never reach the EVM artifact

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_scan.py:1488`

**Severity:** low · **Category:** dead-code · **Verification:** reproduced (adversarially verified)

**Claim.** `_scan_file` fills `result.value_functions` (via `VALUE_MOVE_PATTERN`) and `result.low_level_calls` (via `LOW_LEVEL_CALL_PATTERN`), but no builder in the EVM path reads either field, so the module docstring's promised "entry/exit points" never appear in `value-flow.json`.

**Failure scenario.** A vault exposing `deposit/withdraw/redeem/harvest` scans successfully, but the emitted `ValueFlow` contains no list of value-moving entry points anywhere — the downstream Phase-2/Phase-4 lanes that would consume "where does value enter and leave" get nothing. The Soroban branch does surface `value_functions` in its raw summary (line 2485), which makes the EVM omission clearly unintentional.

**Evidence.**

```
`grep -n low_level_calls value_flow_scan.py` → only 1372 (declaration) and 1488 (assignment); `grep -n value_functions` → 1369/1468/1469 (EVM, write-only) and 2288/2349/2350/2485 (Soroban, read). Also dead: `TWAP_CALL_PATTERN` (line 309) and `SOROBAN_UNCHECKED_ARITH_PATTERN` (line 2267) are defined and never referenced; `EconomicParams.thresholds`/`caps` (lines 2160-2161, 2178-2179) are always empty; `_find_source_root(repo)` (line 2530) is only logged; and the `any("ERC721" in str(r.external_protocols) …)` disjunct at line 1882 can never be true because `EXTERNAL_PROTOCOL_PATTERN` (lines 83-88) has no ERC721 alternative.
```

**Suggested fix.** Either add a `valueEntryPoints`/`lowLevelCallSites` field to `ValueFlow` and populate it, or delete the unused scans and patterns so the surface reflects what is actually emitted.


## 356. [P1 value-flow-scan] Scan output ordering is filesystem-dependent, so the hard result caps drop different findings on different machines

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_scan.py:1757`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_collect_source_files` returns `list(repo.rglob("*.sol"))` unsorted (same for `_collect_rs_source_files_vf`, line 2384), and every aggregator truncates (`[:200]`, `[:100]`, `[:50]`, `[:30]`, `[:20]`), so which findings survive depends on `os.scandir` order.

**Failure scenario.** A repo with 40 contracts each contributing approval-exposure entries produces a different 200-entry `approvalExposure` list — and a different 20-entry `roundingStrategy.sensitivePaths` — when the same commit is scanned on a different filesystem or after a re-clone. Re-audit/remediation diffing (Phase 9) then reports spurious appeared/disappeared findings. Sibling p1 modules (`graph_analysis.py:3225`, `fork_delta.py:664`, `environment_setup.py:584`) already sort for this reason.

**Evidence.**

```
`inspect.getsource(_collect_source_files)` contains no `sorted` (verified by running); `Path.rglob` yields `os.scandir` order, which is not guaranteed sorted on ext4/overlayfs. Caps at lines 898, 1036, 1200, 1355-1360, 2029, 2041, 2060, 2071, 2150, 2181, 2197.
```

**Suggested fix.** Return `sorted(source_files)` from both collectors.


## 357. [P1 zk-provenance] _find_circuit's directory skip uses substring matching, so 'latest/' and 'contest/' are treated as test directories

**File:** `src/audit_core/phases/p1_fingerprinting/zk_provenance.py:144`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `any(part in rel for part in ("node_modules/", "test/", "tests/"))` matches the substring `test/` anywhere in the relative path, which is a substring of `latest/`, `contest/`, `pretest/`, `smoketest/`, so legitimate circuit directories are skipped and the whole harness degrades to "circuit sources absent".

**Failure scenario.** A repo with the circuit at `circuits/latest/main.circom` (a common 'current version' layout) or, for a bounty engagement, `contest/circuits/main.circom`. `_find_circuit` returns `None`, `run_zk_provenance` takes the degraded branch and writes `notes: "...circuit sources absent..."` with `vkMatch: unknown` even though the toolchain is installed and the circuit is right there.

**Evidence.**

```
Executed:
` ` `
found: None      # circuits/latest/main.circom
found2: None     # contest/circuits/main.circom
` ` `
```

**Suggested fix.** Compare path components, not substrings: `parts = set(candidate.relative_to(repo).parts); if parts & {"node_modules", "test", "tests"}: continue` — the same fix `fork_delta.gather_sources` already applies (`_SKIP_DIRS & rel_parts`).


## 358. [P1 zk-provenance] _regenerate_vk writes circom/snarkjs build output into the audited repository when output_dir is None

**File:** `src/audit_core/phases/p1_fingerprinting/zk_provenance.py:238`

**Severity:** low · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `work = (output_dir or repo) / "raw" / "zk-vk"` falls back to the target repo, so `mkdir(parents=True)` plus `circom -o <work>` and `snarkjs groth16 setup ... <work>/final.zkey` create build artefacts inside the code under audit.

**Failure scenario.** A caller that invokes `run_zk_provenance(repo)` / `_regenerate_vk(repo, circuit, None, zkey)` without an `output_dir` (the module's own test suite does exactly this) creates `<repo>/raw/zk-vk/` and fills it with the compiled `.r1cs`, the `_js/` wasm witness generator, `final.zkey` and `verification_key.json`. On a git checkout that dirties the working tree, can shadow the project's own build outputs, and later phases such as `fork_delta`/`gather_sources` and the `*.r1cs`/`*.ptau` globs in this same module then see files the harness itself produced.

**Evidence.**

```
Line 238: `work = (output_dir or repo) / "raw" / "zk-vk"` followed by `work.mkdir(parents=True, exist_ok=True)` (line 239) and `run(["circom", str(circuit), "--r1cs", "--wasm", "-o", str(work)], ...)` (lines 241-244). `tests/test_zk_provenance.py::test_regenerate_vk_runs_groth16_setup_from_ptau` calls `zkp._regenerate_vk(tmp_path, circuit, None, None)` and the fake circom mkdirs `tmp_path/raw/zk-vk`, confirming the fallback path is live.
```

**Suggested fix.** Use a `tempfile.TemporaryDirectory()` when `output_dir` is None (and clean it up), or require `output_dir` and degrade to `unknown` with a `notes` explanation when it is absent — never write under the target repo.


## 359. [P1 zk-provenance] vkMatch is hard-wired to 'unknown' on every path; compare_vk is dead code and the documented VK diff is never performed

**File:** `src/audit_core/phases/p1_fingerprinting/zk_provenance.py:386`

**Severity:** low · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** Every branch of `run_zk_provenance` assigns `prov.vkMatch = UNKNOWN` (lines 343, 372, 386), so the harness can never report a VK match or mismatch, and `compare_vk` is referenced only by tests — yet the module docstring, the CLI help and the MCP tool docstring all describe the diff as the tool's function.

**Failure scenario.** An operator runs `/audit` on a ZK target with circom and snarkjs installed and a real ceremony zkey present. The MCP tool description promises it "diffs it against the VK constants embedded in the deployed verifier contract"; the CLI help says "diff regenerated VK vs deployed verifier". The artifact always comes back `"vkMatch": "unknown"`. A substituted on-chain verifying key — taxonomy row 16.6, the exact bug this Phase-1.9 harness exists for — is never detected by the tool, and the operator has to notice the `notes` text to learn that no comparison happened.

**Evidence.**

```
` ` `python
# line 343 (degraded)      prov.vkMatch = UNKNOWN
# line 372 (regen failed)  prov.vkMatch = UNKNOWN
# line 386 (regen ok)      prov.vkMatch = UNKNOWN
` ` `
`grep -rn compare_vk --include=*.py .` finds only the definition (zk_provenance.py:122) and four test call sites — no production caller. Module docstring line 8-11 and mcp_server.py:685-686 both describe the diff as performed.
```

**Suggested fix.** Either implement the domain-aligned comparison the code comment calls for (reduce both sides to the same affine field-element multiset and compare that), or make the gap explicit in the interface: rename `vkMatch` to something honest / add a `comparisonPerformed: false` field, delete `compare_vk`, and correct the module, CLI-help and MCP-tool docstrings so they stop promising a diff.


## 360. [P1 review-planning] p2 review_planning drops every unlabeled function boundary because `fb.get("name", default)` never falls back

**File:** `src/audit_core/phases/p2_threat_modeling/review_planning.py:128`

**Severity:** low · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** `structural_fingerprint` always serialises a `name` key (it is a dataclass field defaulting to `""`), so `fb.get("name", fb.get("selector", ""))` returns `""` rather than the selector, and the `if name:` guard silently discards the boundary.

**Failure scenario.** A Foundry artifact with no `abi` key (or an on-chain contract with no recovered ABI) produces `functionBoundaries: [{"offset":0,"selector":"a9059cbb","name":"","entryBlock":48,"exitBlocks":[]}]`. `review_planning` computes `name = ""` (the `dict.get` default is only used when the key is *absent*, and it is always present), so no entry point is recorded — the selector-only fallback the code was clearly written to provide never runs.

**Evidence.**

```
Executed: `fb = {'selector':'a9059cbb','name':'','entryBlock':48}; fb.get('name', fb.get('selector',''))` → `''`. Confirmed `FunctionBoundary` in models.py:739-744 declares `name: str = ""`, and cli.py serialises via `asdict`, so the key is always present.
```

**Suggested fix.** `name = fb.get("name") or fb.get("selector") or ""`.


## 361. [P1 fp-classification] fp_classification reads fingerprint.chainChecks / .lifecycle, which live on other artefacts

**File:** `src/audit_core/phases/p3_automated_triage/fp_classification.py:154`

**Severity:** low · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** `_has_transient_storage`, `_has_loop_bounds` and `_is_l2_target` read `fingerprint["chainChecks"]` and `fingerprint["lifecycle"]`; `chainChecks` is on environment.json (`Environment.chainChecks`) and `lifecycle` is on attack-surface.json, so those probes always return the default.

**Failure scenario.** `_has_loop_bounds` (line 169-173) iterates `fingerprint.get("lifecycle", [])` — `models.Fingerprint` has no `lifecycle` field, so it always returns False and the "bounded loop" false-positive suppression never fires. `_is_l2_target` (line 176-184) probes `chain_checks.get("sequencerDependency")` and `chain_checks.get("push0Support")` — not only is `fingerprint.chainChecks` absent, but neither key exists on `models.ChainChecks` either (which declares `sequencerAware` and `push0Risk`); L2 detection therefore degrades to keyword-matching `fingerprint.chains`. `_has_transient_storage` similarly falls back to `unusualPatterns` string matching only.

**Evidence.**

```
` ` `
$ python3 -c "import dataclasses; from audit_core.models import Fingerprint; F={f.name for f in dataclasses.fields(Fingerprint)}; print([k for k in ('chainChecks','lifecycle') if k in F])"
[]
` ` `
models.py:640-648 `ChainChecks` fields are `targetChains, evmVersion, push0Risk, blockPropertyUsage, sequencerAware, hardcodedAddresses, gasModelRisks, notes` — no `sequencerDependency`, no `push0Support`, no `transientStorage`.
```

**Suggested fix.** Pass `environment` and `attack_surface` into `extract_context` and read `environment['chainChecks']['sequencerAware']` / `['push0Risk']` and `attack_surface['lifecycle']`, matching the field names that actually exist.


## 362. [P1 artifacts] _render_recon drops gitHistory, specDrift and specDriftSources

**File:** `src/audit_core/render.py:756`

**Severity:** low · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** The recon renderer only emits previousAudits, relatedExploits and activeBountyProgram; `Recon.gitHistory` (recentChanges, contributorCount, todoFixmeHack), `specDrift` and `specDriftSources` are produced but never surfaced.

**Failure scenario.** `run_doc_recon` explicitly scans TODO/FIXME/HACK markers even when there is no `.git` directory (doc_recon.py:243-249, referencing #953 "a target delivered as a source snapshot must still surface developer-flagged concerns") and stores them in `recon.gitHistory.todoFixmeHack`. It also fills `recon.specDriftSources` with the README/whitepaper/frontend paths. Rendering recon.md drops all of it, so the human-readable recon deliverable never shows the developer-flagged concerns the code went out of its way to collect.

**Evidence.**

```
render.py:756-782 reads only `previousAudits`, `relatedExploits`, `activeBountyProgram` and `_notes(d)`. models.py:2417-2425 `Recon` also declares `specDriftSources`, `specDrift`, `gitHistory`. doc_recon.py:280-291 populates `gitHistory` and `specDriftSources`.
```

**Suggested fix.** Add sections for `gitHistory` (contributor count, recent changes, TODO/FIXME/HACK list) and a spec-drift table over `specDrift[]` with the `specDriftSources` paths.


## 363. [P1 artifacts] _render_graph_analysis reads three keys the GraphAnalysis model does not have

**File:** `src/audit_core/render.py:879`

**Severity:** low · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** The graph-analysis renderer reads `overrideDepth[].contract`/`.chain`, `callbackPatterns[].caller`/`.callee`/`.depth` and `sinks[].sinkType`, none of which exist on `OverrideDepthEntry`, `CallbackPattern` or `CallGraphSink`.

**Failure scenario.** `OverrideDepthEntry` is `(function, contracts, depth)`. With `OverrideDepthEntry(function='transfer', contracts=['A','B','C'], depth=3)` the "Deep Override Chains" table renders `|  | 3 |  |` — the function name and the chain are both blank. `CallbackPattern` is `(source, reEntrantParticipant, callChain)`; the renderer at line 889-891 produces `- **** →  → callback (depth: 0)` for every callback pattern found — the reentrancy-relevant participants are dropped. `CallGraphSink` has only `(function, contract)`, so the Sinks table's "Type" column is always empty.

**Evidence.**

```
models.py:1505-1508 `class OverrideDepthEntry: function/contracts/depth`; models.py:1544-1548 `class CallbackPattern: source/reEntrantParticipant/callChain`; models.py:1438-1441 `class CallGraphSink: function/contract`. render.py:879-880 reads `o.get("contract")` and `o.get("chain")`; render.py:889-891 reads `cb.get("caller")`, `cb.get("callee")`, `cb.get("depth")`; render.py:840 reads `s.get("sinkType")`.
```

**Suggested fix.** Read `o['function']` / `' → '.join(o['contracts'])`, `cb['source']` / `cb['reEntrantParticipant']` / `' → '.join(cb['callChain'])`, and drop the Type column from Sinks.


## 364. [P1 artifacts] zk-provenance.json is a declared p1 artefact with no renderer — no .md is ever produced

**File:** `src/audit_core/render.py:3862`

**Severity:** low · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** `_RENDERERS` has an entry for every p1 golden template except zk-provenance.json, so `render()` returns "" and `_emit`/`_write_and_return` silently skip writing zk-provenance.md.

**Failure scenario.** `audit-core zk-provenance ./target --markdown` writes zk-provenance.json but no sibling .md, contrary to the documented "All output lands under audit-output/p{N}_{phase}/ as .json (+ rendered .md)" contract. The degraded/vkMatch verdict — the whole point of the ZK verifier-key provenance check — is only readable as raw JSON. Only 5 of 76 templates lack a renderer, so this is a gap rather than a design choice; tests/test_render.py:56-104 pins the omission by hard-coding the current renderer set.

**Evidence.**

```
` ` `
$ python3 -c "...templates without a renderer..."
5
  p0_scoping/scope-conflicts.json
  p0_scoping/scope-signoff.json
  p10_monitoring/monitoring.json
  p1_fingerprinting/zk-provenance.json
  p9_remediation/remediation-review.json
` ` `
cli.py:564 `_emit(out_path, prov.to_dict(), markdown=...)` → render.py:17-20 returns "" → no .md written.
```

**Suggested fix.** Add `_render_zk_provenance` (circuit/regenerated/deployed VK hashes, vkMatch, ceremonyVerified, degraded, notes) and register it; extend the registry test to assert every shipped template has a renderer.


## 365. [P1 runner] `save_raw` writes without `encoding=`, so non-ASCII output crashes the phase under a non-UTF-8 locale

**File:** `src/audit_core/runner.py:69`

**Severity:** low · **Category:** crash · **Verification:** reproduced (adversarially verified) · independently re-reproduced in the main review thread

**Claim.** `save_raw` calls `(raw_dir / f"{name}.txt").write_text(content)` with no `encoding=`, so it uses `locale.getpreferredencoding(False)`. It is called from 21 of the 28 p1 modules, almost always right after a tool run or source read, and the exception is not a `skippedReason` degradation — it propagates out and aborts the phase.

**Failure scenario.** Under a non-UTF-8 locale, a README or tool output containing an em-dash raises `UnicodeEncodeError: 'ascii' codec can't encode character '\u2014'` out of `run_doc_recon` -> `save_raw`, aborting the phase with no artifact written. NOTE — narrower than first reported: PEP 538 C-locale coercion means plain `LC_ALL=C` is coerced to C.UTF-8 and does NOT trigger this. It reproduces under `PYTHONCOERCECLOCALE=0`, or on a genuinely non-UTF-8 non-C locale (e.g. an ISO-8859-1 LANG, or a non-UTF-8 Windows codepage). Severity assessed as low on that basis.

**Evidence.**

```
Reproduced in the main review thread:
  $ LC_ALL=C python3 ...          -> preferred encoding: utf-8 -> no crash (PEP 538 coercion)
  $ LC_ALL=C PYTHONCOERCECLOCALE=0 PYTHONUTF8=0 python3 ...
      preferred encoding: ANSI_X3.4-1968
      UnicodeEncodeError: 'ascii' codec can't encode character '\u2014' in position 6
The JSON write at cli.py:50 is unaffected (`json.dumps` defaults to `ensure_ascii=True`), which is why this hides until the raw/markdown path is hit.
```

**Suggested fix.** Pass `encoding="utf-8"` at runner.py:69 and at the markdown sibling `cli.py:55`. Repo-wide, audit `write_text`/`read_text` calls for a missing `encoding=` (Python 3.11 still honours the locale; PEP 686's UTF-8 default only lands in 3.15).


## 366. [P1 tests] test_run_with_proxy_artifact asserts a tautology and carries a stale comment

**File:** `tests/test_abi_fingerprint.py:694`

**Severity:** low · **Category:** test-gap · **Verification:** reproduced (adversarially verified)

**Claim.** The proxy-artefact orchestration test accepts either the correct verdict or the pre-#911 broken verdict, so it cannot fail if proxy detection regresses to "none".

**Failure scenario.** `assert afs[0].proxyPattern in ("transparent", "none")` passes both when detection works and when it is completely broken. If a future change makes `abi_to_entries` stop deriving real 4-byte selectors (exactly the #911 regression this file otherwise guards against), `proxyPattern` reverts to "none" and this test still passes green. The comment above it ("Proxy pattern detection uses selector text, which is the signature string ... proxy won't be detected from ABI signatures alone") describes behaviour that no longer exists and actively misleads a reader into thinking "none" is correct.

**Evidence.**

```
Executed:
$ python3 -c "import sys; sys.path.insert(0,'tests'); from test_abi_fingerprint import PROXY_ABI; from audit_core.phases.p1_fingerprinting.abi_fingerprint import abi_to_entries, detect_proxy_pattern; print(detect_proxy_pattern([e.selector for e in abi_to_entries(PROXY_ABI,'foundry-artifact') if e.selector]))"
transparent

The result is deterministic, so the disjunction is unnecessary.
```

**Suggested fix.** Tighten to `assert afs[0].proxyPattern == "transparent"` and delete the stale comment.


## 367. [P1 tests] Six token-compatibility / scope-filter tests in test_composability_detectors.py assert only inside `if`/`for` bodies

**File:** `tests/test_composability_detectors.py:195`

**Severity:** low · **Category:** test-gap · **Verification:** reproduced (adversarially verified)

**Claim.** `test_vault_deposit_fot_safe`, `test_vault_deposit_erc777_safe`, `test_vault_deposit_no_return_safe`, `test_manipulation_sensitive_oracle`, `test_scope_filtering`, `test_out_of_scope_excluded`, `test_scope_filter` and `test_scope_exclusion` contain no unguarded assertion — each either wraps its check in `if deposit:` / `if arithmetic:` or iterates a possibly-empty result list, so an empty result is indistinguishable from a passing one.

**Failure scenario.** Make `run_token_compatibility_matrix` return `{"tokenCompatibilityMatrix": [], "summary": {...}}` unconditionally (i.e. delete the detector). `test_vault_deposit_fot_safe`, `test_vault_deposit_erc777_safe` and `test_vault_deposit_no_return_safe` all still pass because `deposit == []` skips the `if`. Likewise make `run_return_value_assumptions` return zero findings: `test_scope_filtering`, `test_out_of_scope_excluded` and `test_manipulation_sensitive_oracle` still pass (empty `for`). Only `test_unsafe_vault_flags_issues` (which asserts `len(matrix) > 0`) would fail — and it says nothing about the per-check verdicts.

**Evidence.**

```
AST scan of the assigned test files:
` ` `
tests/test_composability_detectors.py:147 test_manipulation_sensitive_oracle: ALL asserts guarded by if/for at [152]
tests/test_composability_detectors.py:155 test_scope_filtering: ... [159]
tests/test_composability_detectors.py:162 test_out_of_scope_excluded: ... [166]
tests/test_composability_detectors.py:195 test_vault_deposit_fot_safe: ... [200]
tests/test_composability_detectors.py:203 test_vault_deposit_erc777_safe: ... [208]
tests/test_composability_detectors.py:211 test_vault_deposit_no_return_safe: ... [216]
tests/test_composability_detectors.py:237 test_scope_filter: ... [241]
tests/test_composability_detectors.py:309 test_scope_exclusion: ... [313]
` ` `
The underlying detectors do currently fire (`TCM funcs: ['deposit','withdraw']`, `RVA handling: [('discarded',...),('arithmetic',...)]` when run manually), so the guards are pure dead weight that only mask regressions.
```

**Suggested fix.** Replace each `if x:` with an unconditional `assert x, "<detector> produced no entry for <fixture>"` before the property assertions, and give the scope-filter tests a positive assertion (`assert result["summary"]["total"] > 0`) so a filter that drops everything is not mistaken for a filter that works.


## 368. [P1 tests] hardhat_coverage's actor cross-reference is only ever tested with `skip_tools=True`, so `untestedPrivilegedFunctions` is asserted empty by construction

**File:** `tests/test_hardhat_coverage.py:268`

**Severity:** low · **Category:** test-gap · **Verification:** reproduced (adversarially verified)

**Claim.** `test_cross_ref_with_actors` passes `skip_tools=True` (its own docstring admits "no coverage data → no untested flagged") and asserts `result.untestedPrivilegedFunctions == []`; no test drives `run_hardhat_coverage` with parseable coverage records, leaving the record→classify→actor cross-reference path (hardhat_coverage.py:290-317) unexecuted.

**Failure scenario.** Feed the orchestrator a real `coverage/coverage-final.json` in which `contracts/Admin.sol` has 0% coverage while `actors.json` lists `owner` with `powers: ["upgrade (contracts/Admin.sol)"]`. Expected: `untestedPrivilegedFunctions == ["upgrade (contracts/Admin.sol)"]`. If the wiring between `parse_hardhat_coverage_json` and `find_untested_privileged_functions` were broken (e.g. the JSON path checked before `mkdir`, or `records` shadowed), the field silently stays `[]` and the Phase-1 report claims no untested privileged functions on a Hardhat target — and every existing test still passes.

**Evidence.**

```
Full-suite coverage: `src/audit_core/phases/p1_fingerprinting/hardhat_coverage.py 135 16 88% 250, 290, 294-309, 316-317` — the entire non-empty-records tail of `run_hardhat_coverage`. The forge sibling has the same hole: `tests/test_forge_coverage.py:368 test_cross_ref_integration` also runs with `skip_tools=True` and asserts all three cross-reference outputs are `[]`.
```

**Suggested fix.** Add a test that writes `repo/coverage/coverage-final.json`, monkeypatches `hc.subprocess.run` to return rc=0, and asserts `zeroCoverage`, `lowBranchCoverage`, `untestedCriticalPaths` and `untestedPrivilegedFunctions` are all populated from that data.


## 369. [P1 tests] run_metadata_fingerprint's on-chain CBOR/Sourcify wiring is untested; only the pure decoders are covered

**File:** `tests/test_metadata_fingerprint.py:558`

**Severity:** low · **Category:** test-gap · **Verification:** reproduced (adversarially verified)

**Claim.** `decode_cbor_metadata` and `_sourcify_match_status` are well tested in isolation, but every test of the orchestrator passes `skip_tools=True`, so the block that assigns `fp.cbor`, `fp.compilerVersion`, `fp.metadataHash`, `fp.metadataHashType` and `fp.sourcifyMatch` from a fetched bytecode never runs.

**Failure scenario.** Swap the `ipfs`/`bzzr1` arms at metadata_fingerprint.py:432-437 so an IPFS hash is labelled `metadataHashType == "bzzr1"`. Every test passes: `test_run_with_addresses_skip_tools` only asserts `compilerVersion == ""`, and the decoder tests never touch the assignment. The mislabelled `metadata-fingerprint.json` then misleads the provenance check in Phase 0/9.

**Evidence.**

```
Full-suite coverage: metadata_fingerprint.py missing `418-419, 427-439, 452-461` — the `if bytecode:` CBOR-assignment block and the `if has_curl and chain_id:` Sourcify block. tests/test_metadata_fingerprint.py has no `monkeypatch` of `_fetch_bytecode_cast` / `_query_sourcify`, unlike tests/test_abi_fingerprint.py:1031 which does exactly that for the sibling module.
```

**Suggested fix.** Mirror `tests/test_abi_fingerprint.py::test_bytecode_sublayer_uses_scope_rpc`: monkeypatch `which`, `_fetch_bytecode_cast` (returning `BYTECODE_IPFS`) and `_query_sourcify`, then assert `fp.metadataHashType == "ipfs"`, `fp.compilerVersion == "0.8.20"` and `fp.sourcifyMatch == "perfect"`.


## 370. [P1 tests] `test_confidence_levels` guards its confidence assertion behind `if euler_matches:`

**File:** `tests/test_new_features.py:478`

**Severity:** low · **Category:** test-gap · **Verification:** reproduced (adversarially verified)

**Claim.** The only test asserting the `high` confidence tier of the known-exploit matcher wraps both assertions in `if euler_matches:`, so a matcher that stops producing Euler matches leaves the test green.

**Failure scenario.** If the Euler donation-attack pattern list were emptied or its keywords renamed, `match_known_exploits` would return no matches at all; `test_confidence_levels` still passes (empty `if`), and only the neighbouring `test_euler_pattern_match` — which uses a different, richer input — would catch it. The `report.highConfidenceCount >= 1` assertion, the sole coverage of the high tier, is never reached in that state.

**Evidence.**

```
tests/test_new_features.py:488-492:
` ` `python
        report = match_known_exploits(attack_surface, triage)
        euler_matches = [m for m in report.matches if "Euler" in m.exploitName]
        if euler_matches:
            assert euler_matches[0].confidence == "high"
            assert report.highConfidenceCount >= 1
` ` `
The detector does fire today, so the guard is unnecessary:
` ` `
$ python -c "...match_known_exploits({'fn':'donateToReserves eToken dToken collateral factor self-liquidation'},{})"
[('Euler Finance - Donation Attack', 'high')]
` ` `
```

**Suggested fix.** Drop the `if` and assert `euler_matches` unconditionally before checking `confidence == "high"`.


## 371. [P1 tests] `test_run_with_abi_fingerprints` never asserts that the cross-phase `abiFingerprints` input is used

**File:** `tests/test_structural_fingerprint.py:836`

**Severity:** low · **Category:** test-gap · **Verification:** reproduced (adversarially verified)

**Claim.** The test's docstring is "ABI data from 1.3.3 is used for function labelling", but its only assertion is `len(sfs) >= 1`, which the Foundry artifact alone already guarantees regardless of whether the `fingerprint["abiFingerprints"]` argument is read at all.

**Failure scenario.** Delete the `fingerprint.get("abiFingerprints")` lookup from `run_structural_fingerprint` so on-chain-address fingerprints lose all function names. `test_run_with_abi_fingerprints` still passes (the `out/Token.sol/Token.json` artifact yields one entry), and no other test covers the cross-phase path — `sf.functionBoundaries[*].name` for address-sourced entries silently becomes `""` in structural-fingerprint.json.

**Evidence.**

```
tests/test_structural_fingerprint.py:854-859:
` ` `python
    sfs = run_structural_fingerprint(
        tmp_path, scope=scope, fingerprint=fingerprint, environment={},
        skip_tools=True,
    )
    # At least the Foundry artifact result should exist
    assert len(sfs) >= 1
` ` `
The sibling `test_run_foundry_abi_labels_boundaries` (L960) does assert names, but only from the *same-artifact* ABI, not from `fingerprint["abiFingerprints"]`. Full-suite coverage leaves `run_structural_fingerprint` 29/97 statements uncovered.
```

**Suggested fix.** Assert on the address-sourced entry: `af = next(s for s in sfs if s.address == "0xABC"); assert {fb.selector: fb.name for fb in af.functionBoundaries}["a9059cbb"] == "transfer"`.


## 372. [P1 docs] value-flow-analyst (a Phase-1 agent) is told to cross-check against `expected-policies.json`, a Phase-2 artifact that does not exist during p1

**File:** `.claude/agents/value-flow-analyst.md:21`

**Severity:** info · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** Method step 3 instructs the p1 value-flow specialist to "cross-check the intent against `expected-policies.json` before promoting", but that file is written by the p2 `expected_policies` tool into `p2_threat_modeling/`, which has not run when the p1 fan-out happens.

**Failure scenario.** During `/fingerprint` (or `audit-core run`, which sweeps p0→p3 in order), `fingerprint-analyst` fans out to `value-flow-analyst`. The agent reaches step 3, tries to read `expected-policies.json`, and the file does not exist — the agent either reports a spurious failure or, worse, treats every flagged sink-no-drain as unverifiable and drops the negative-space leads it was spawned to confirm.

**Evidence.**

```
`grep -rn 'expected-policies.json' src/` → `src/audit_core/cli.py:944-945` and `:2357` write it to `output_dir / "p2_threat_modeling" / "expected-policies.json"`; `src/audit_core/mcp_server.py:637` reads it as an *optional* p1 upstream (`_upstream(o, "p2_threat_modeling", "expected-policies.json")`). The phase ordering is p1 → p2 (docs/phases.md, `run_pipeline` "phases 0→3"), so the file cannot be present in a first-pass p1.
```

**Suggested fix.** Qualify step 3: "cross-check against `p2_threat_modeling/expected-policies.json` **if it exists** (it will only on a re-run after p2); otherwise flag the sink as intent-unverified and hand it to p2/p4."


## 373. [P1 docs] Generated checklist preamble tells the p1 (and p0) checklist to route by "what p1 fingerprinting and the p2 threat model found" — phases that have not run

**File:** `.claude/skills/p1-fingerprint/checklist.md:5`

**Severity:** info · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `_generate_phase_checklists.py` emits one hard-coded routing sentence for every phase, so the p1 checklist instructs the agent to route p1's own tools by p1's and p2's findings — self-referential for p1 and impossible for p2 (which runs later).

**Failure scenario.** An agent loads `.claude/skills/p1-fingerprint/checklist.md` at the start of p1 (as `/fingerprint` step 0 directs), reads "route by what p1 fingerprinting and the p2 threat model found (protocol category, ERCs, upgrade model, …)", and has none of those inputs yet — the routing instruction is unactionable at the moment it is read, weakening the completeness contract the checklist exists to enforce.

**Evidence.**

```
.claude/skills/_generate_phase_checklists.py:188-196 emits the identical sentence for every SkillSpec. Verified the same text lands in the p0 checklist: `sed -n 5p .claude/skills/p0-scope/checklist.md` → "...route by what p1 fingerprinting and the p2 threat model found..." for `set_phase("p0")`.
```

**Suggested fix.** Make the routing clause phase-aware in `render_checklist` — for p0/p1 say "route by what the repo itself shows (framework, contracts, upgrade model)"; keep the p1/p2-derived wording for p2 onward.


## 374. [P1 artifacts] Shipped attack-surface.json template is missing the lifecycle `files` key the module now emits

**File:** `src/audit_core/json/p1_fingerprinting/attack-surface.json:1`

**Severity:** info · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** validate.py:3 calls the shipped templates "the canonical shape of each artefact", but the template's `lifecycle[0]` object is `{state, entryFunctions, exitFunctions}` while models.LifecycleState (and this module's output) also carries `files`, added by #1766.

**Failure scenario.** A consumer or reviewer using the template as the artefact contract will not know `lifecycle[].files` exists; `_check_template_shapes` only compares top-level key categories (validate.py:126-135), so the drift is never reported by `audit-core validate`. The same template lists no `livenessDeps` element shape either.

**Evidence.**

```
`python3 -c "import json; d=json.load(open('src/audit_core/json/p1_fingerprinting/attack-surface.json')); print(d['lifecycle'])"` -> `[{'state': '', 'entryFunctions': [], 'exitFunctions': []}]`, while models.py:1198-1205 defines LifecycleState with a `files` field and fingerprinting_questions.py:1502-1505 populates it.
```

**Suggested fix.** Add `"files": []` to the template's lifecycle element (and keep the templates regenerated from models.py whenever an artefact dataclass gains a field).


## 375. [P1 artifacts] value-flow.json / attack-surface.json golden templates omit ~30 nested model fields

**File:** `src/audit_core/json/p1_fingerprinting/value-flow.json:9`

**Severity:** info · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** The templates that doctor calls "the golden schema" declare only a subset of the nested objects' fields, so the template is not in fact the canonical shape for anything below the top level.

**Failure scenario.** value-flow.json's `tokenSurface` declares 8 keys while `models.TokenSurface` has 16 (missing callbackTriggers, pausableRisks, blocklistRisks, upgradeableTokenRisks, multiEntryPointRisks, flashMintRisks, forceSentEthRisks, hasReceive, hasFallback); `mevExposure` misses uselessDeadlines/blockStuffingRisks; `roundingStrategy` misses unsafeCasts/phantomOverflowSites/divisionZeroRisks; `oracleRisks` misses timeStalenessGaps/unvalidatedZeroPrice/l2GracePeriodMissing/hasOracleFallback. attack-surface.json's `lifecycle` element omits `files` (added by #1766 precisely so file paths stop being mislabelled as entry functions). A consumer written against the template — e.g. one reading `tokenSurface.hasReceive` from a scaffolded artefact — sees the key missing, and `doctor`/`validate` cannot detect nested drift because both compare only top-level keys.

**Evidence.**

```
` ` `
$ python3 -c "...artifact_io._model_key_paths(ValueFlow) - _data_key_paths(template)..."
value-flow.json MODEL paths missing from template: ['mevExposure.blockStuffingRisks', 'mevExposure.uselessDeadlines', 'oracleRisks.hasOracleFallback', 'oracleRisks.l2GracePeriodMissing', 'oracleRisks.timeStalenessGaps', 'oracleRisks.unvalidatedZeroPrice', 'roundingStrategy.divisionZeroRisks', 'roundingStrategy.phantomOverflowSites', 'roundingStrategy.unsafeCasts', 'tokenSurface.blocklistRisks', 'tokenSurface.callbackTriggers', 'tokenSurface.flashMintRisks', 'tokenSurface.forceSentEthRisks', 'tokenSurface.hasFallback', 'tokenSurface.hasReceive', 'tokenSurface.multiEntryPointRisks', 'tokenSurface.pausableRisks', 'tokenSurface.upgradeableTokenRisks']
attack-surface.json MODEL paths missing from template: ['lifecycle.files', ...]
` ` `
```

**Suggested fix.** Regenerate the templates mechanically from `dataclasses.asdict(Model())` and add a test asserting `schema_report(json.load(template), Model).missing_keys == []` for every (template, model) pair.


## 376. [P1 phase-inputs] phase_inputs._spec is dead code

**File:** `src/audit_core/phase_inputs.py:78`

**Severity:** info · **Category:** dead-code · **Verification:** reproduced (adversarially verified)

**Claim.** The identity helper `_spec(spec) -> spec` is defined but never called anywhere in src/ or tests/.

**Failure scenario.** No runtime impact; it reads as a leftover from a registration-decorator design that was never adopted, and a maintainer adding a new PhaseInputSpec may reasonably think they are required to wrap it in `_spec(...)`.

**Evidence.**

```
` ` `
$ grep -rn '_spec(' src/ tests/ | grep -v 'run_spec\|find_spec\|FlowSpec\|generate_cvl_spec\|get_spec\|_has_spec'
(no hits outside the definition at phase_inputs.py:78)
` ` `
```

**Suggested fix.** Delete `_spec`.


## 377. [P1 abi-fingerprint] Bytecode is disassembled twice per on-chain address

**File:** `src/audit_core/phases/p1_fingerprinting/abi_fingerprint.py:630`

**Severity:** info · **Category:** performance · **Verification:** reproduced (adversarially verified)

**Claim.** `infer_mutability_from_bytecode` (which fully disassembles the runtime bytecode) is invoked once inside `detect_proxy_pattern`'s delegatecall fallback (line 330) and again immediately afterwards at line 630 on the same string.

**Failure scenario.** For a 24 KB contract whose selectors do not match any proxy table (the common case, which reaches the line-329 fallback), `disassemble` walks ~24 000 bytes and materialises ~20 000 `(offset, opcode, bytes)` tuples twice per address, for a result that is otherwise identical. With N addresses in scope this is 2N full pure-Python disassembly passes.

**Evidence.**

```
Line 330: `info = infer_mutability_from_bytecode(bytecode_hex)` inside `detect_proxy_pattern`; line 630: `bytecode_info = infer_mutability_from_bytecode(bytecode)` in `run_abi_fingerprint`, on the same `bytecode` value just passed to `detect_proxy_pattern` at line 627. `infer_mutability_from_bytecode` calls `disassemble(bytecode_hex)` (structural_fingerprint.py:125) which builds the full instruction list.
```

**Suggested fix.** Compute `bytecode_info` once in `run_abi_fingerprint` and pass the precomputed dict (or the opcode set) into `detect_proxy_pattern` as an optional argument.


## 378. [P1 abi-fingerprint] Module docstring and source-priority table advertise sub-layers that are not implemented

**File:** `src/audit_core/phases/p1_fingerprinting/abi_fingerprint.py:742`

**Severity:** info · **Category:** dead-code · **Verification:** reproduced (adversarially verified)

**Claim.** The docstring claims four sub-layers including "Calldata/revert decoders (cast 4byte-decode)" and solc source extraction, but no code path in the module ever produces a `cast-4byte-decode`, `solc`, or `etherscan` entry — those keys in `_SOURCE_PRIORITY` and `_score_confidence`'s `authoritative` set are unreachable.

**Failure scenario.** An operator reading the module header (or the checklist derived from it) believes the phase decodes revert data / calldata via `cast 4byte-decode` and extracts ABIs via solc, and closes Phase 1 without running an equivalent step. Grepping the module confirms no call site: `cast` is only invoked as `cast code` (line 492), and `_extract_abi_solc` was deleted (pinned by tests/test_abi_fingerprint.py::test_dead_code_removed). Consequently the `cast-4byte-decode: 2` / `solc: 5` / `etherscan: 4` priority levels and the `"solc"`/`"etherscan"` members of `authoritative` (lines 530-533) can never be reached from this module.

**Evidence.**

```
$ grep -rn "cast-4byte-decode|'etherscan'|\"etherscan\"" src/audit_core/phases/p1_fingerprinting/*.py
abi_fingerprint.py:532: "etherscan",
abi_fingerprint.py:739: "etherscan": 4,
abi_fingerprint.py:742: "cast-4byte-decode": 2,
similarity_fingerprint.py:804: sf.source = "etherscan"   <- different module, different model
No producer of these sources exists in abi_fingerprint.py.
```

**Suggested fix.** Either implement the `cast 4byte-decode` sub-layer (decoding unresolved selectors/revert data into the same `AbiEntry` shape with `source="cast-4byte-decode"`) or correct the docstring to describe the three sub-layers that exist and drop the unreachable priority keys.


## 379. [P1 composability-scan] The three post-processing helpers are dead code, and the module/docs describe a surface that does not exist

**File:** `src/audit_core/phases/p1_fingerprinting/composability_detectors.py:435`

**Severity:** info · **Category:** dead-code · **Verification:** reproduced (adversarially verified)

**Claim.** `find_manipulation_sensitive_arithmetic`, `find_token_compatibility_gaps` and `score_ro_reentrancy_exposure` are referenced by nothing except their own tests, so the correlation they perform (custody cross-reference, risky-dependency scoring) never reaches any artifact; separately the module docstring lists only 3 analyses when 5 entry points exist, and docs/detectors.md attributes the reentrancy-lock-scope analysis to `read-only-reentrancy.json`, which does not contain it.

**Failure scenario.** An auditor following docs/detectors.md:717-719 opens `read-only-reentrancy.json` expecting "reentrancy-lock-scope analysis: cross-function / cross-contract lock gaps and TSTORE-bypass" and finds only `readOnlyReentrancy` + `summary` — the lock-scope data is emitted solely by `run_composability_scan` into `composability.json` (line 373/393). Likewise the module docstring (lines 9-11) never mentions `run_permit2_scan` -> permit2-usage.json or `run_composability_scan` -> composability.json.

**Evidence.**

```
`grep -rn 'find_manipulation_sensitive_arithmetic|find_token_compatibility_gaps|score_ro_reentrancy_exposure'` over the whole tree matches only this module and tests/test_composability_detectors.py (whose class is literally named `TestDeadHelperShapeGuards`). `grep 'reentrancy_lock_scope|reentrancyLockScope' src/**` shows the only producer is `run_composability_scan`.
```

**Suggested fix.** Either wire the three helpers into the aggregate summary (they are the only place custody/dependency correlation happens) or delete them; update the module docstring to list all five entry points and correct the docs/detectors.md claim about read-only-reentrancy.json.


## 380. [P1 control-plane-scan] `_FileScanResult` / `_RsFileScanResult` are mutable dataclasses without the required `# mutable builder:` marker

**File:** `src/audit_core/phases/p1_fingerprinting/control_plane_scan.py:200`

**Severity:** info · **Category:** convention · **Verification:** reproduced (adversarially verified)

**Claim.** AGENTS.md requires every dataclass to be either `@dataclass(frozen=True, slots=True)` or, if genuinely a mutable builder, a plain `@dataclass` carrying a `# mutable builder: <why>` marker so the mutability is a recorded decision; both accumulator records here are plain `@dataclass` with no marker.

**Failure scenario.** A reviewer (or the `tests/test_value_object_immutability.py` curation pass) cannot tell whether these were left mutable deliberately or by oversight; the records are mutated only inside `_scan_file`/`_scan_rs_file` and are read-only afterwards, so a future contributor may reasonably freeze them and break the accumulate-in-place scan, or may add a new mutating call site outside the scanner without noticing.

**Evidence.**

```
Lines 200-224 (`@dataclass class _FileScanResult`) and 910-923 (`@dataclass class _RsFileScanResult`) carry no marker; `grep -rn 'mutable builder' src/audit_core/phases/p1_fingerprinting/*.py` returns nothing, while AGENTS.md lines 33-41 state the rule explicitly.
```

**Suggested fix.** Add `# mutable builder: accumulated field-by-field while scanning one file` above each `@dataclass`, or freeze them and build via a local dict/lists then construct once.


## 381. [P1 dependency-scan] Hardcoded-address sweep only skips whole-line comments, so addresses inside trailing comments are reported as hardcoded

**File:** `src/audit_core/phases/p1_fingerprinting/dependency_scan.py:403`

**Severity:** info · **Category:** false-positive · **Verification:** reproduced (adversarially verified)

**Claim.** The comment filter tests `stripped.startswith("//")`/`"*"`, which misses trailing `//` comments and the opening `/*` line, so documented/decommissioned addresses are recorded in the hardcoded-addresses artifact as chain-specific assumptions.

**Failure scenario.** `address public feed; // mainnet was 0x5FbDB2315678afecb367f032d93F642f64180aa3` is emitted into `raw/hardcoded-addresses.txt` as a hardcoded address for that file, even though the source contains no address literal at all; an auditor triaging that artifact chases a chain-portability risk that does not exist.

**Evidence.**

```
Lines 401-408: only lines whose stripped form begins with `//` or `*` are skipped; `_HARDCODED_ADDR_PATTERN.finditer(stripped)` then runs over the entire remaining line, comment tail included. (Same root cause as the comment-matching finding above, but a separate code path.)
```

**Suggested fix.** Strip the comment tail (or reuse the shared `_strip_comments`) before running the address regex.


## 382. [P1 dependency-scan] `_find_source_root` result is computed, logged, and never used — the log line misstates what was scanned

**File:** `src/audit_core/phases/p1_fingerprinting/dependency_scan.py:797`

**Severity:** info · **Category:** dead-code · **Verification:** reproduced (adversarially verified)

**Claim.** run_dependency_scan computes `source_root` (a full rglob over each candidate dir) purely to log it, then calls `_collect_source_files(repo)` over the entire repository — unlike control_plane_scan.py, whose `_collect_source_files(repo, source_root)` actually honours it.

**Failure scenario.** A Hardhat repo with contracts in `contracts/` and an unrelated `examples/Legacy.sol` logs `[1.2.4] source root: contracts` while `examples/Legacy.sol` is nevertheless scanned and its dependencies merged into fingerprint.dependencies. The operator reading the log believes the scan was confined to `contracts/`.

**Evidence.**

```
Lines 797-798 are the only uses of `source_root`; `_collect_source_files` (line 481) takes only `repo`, whereas control_plane_scan.py:1132 calls `_collect_source_files(repo, source_root)`. Reading the module end to end confirms no other reference.
```

**Suggested fix.** Either pass `source_root` into `_collect_source_files` (matching control_plane_scan) or delete the call and log the actual scan root.


## 383. [P1 doc-recon] doc_recon: framework is read from a fingerprint key that fingerprint.json never contains

**File:** `src/audit_core/phases/p1_fingerprinting/doc_recon.py:238`

**Severity:** info · **Category:** dead-code · **Verification:** reproduced (adversarially verified)

**Claim.** `fingerprint.get("framework", "")` always yields `""` because the Fingerprint artefact has no top-level `framework` field, so the primary source for the Soroban routing decision is dead and only the scope.json fallback ever applies.

**Failure scenario.** Any run: `fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")` (mcp_server.py:766) supplies a dict whose keys are protocol/category/chains/scope/compiler/… — no `framework`. The lookup therefore never contributes, and a future change that sets the framework on the fingerprint (rather than on scope.target) would still be ignored.

**Evidence.**

```
`python3 -c "import json; print(list(json.load(open('src/audit_core/json/p1_fingerprinting/fingerprint.json'))))"` → `['protocol','category','chains','scope','compiler','upgradeModel','ercsDetected',…]`; `Fingerprint` in models.py:893 has no `framework` field, and `compiler` holds only versions/optimizer/viaIR.
```

**Suggested fix.** Drop the fingerprint lookup and read `scope["target"]["framework"]` directly, or add `framework` to the Fingerprint artefact if it is meant to live there.


## 384. [P1 erc-compliance] `ercConformance[]` is only ever produced for ERC-20/ERC-721 — 4626/1155/2612/4337 conformance is silently absent

**File:** `src/audit_core/phases/p1_fingerprinting/erc_compliance.py:387`

**Severity:** info · **Category:** test-gap · **Verification:** reproduced (adversarially verified)

**Claim.** `_INTERFACE_SPEC` holds no entry for ERC-4626, ERC-1155, ERC-2612 or ERC-4337, so `build_erc_conformance` returns None for them and the artefact's selector/event diff covers only two of the six detected standards.

**Failure scenario.** A repo whose only standard is ERC-4626 emits `detectedStandards: ['ERC-4626']` with `ercConformance: []`; a consumer reading `ercConformance` to establish interface completeness sees no signal at all and cannot distinguish "conformant" from "never checked" (a vault missing `maxDeposit`/`previewMint`/`asset` is never reported).

**Evidence.**

```
Lines 387-399 define specs for ERC-20 and ERC-721 only; line 528-530 returns `None` for anything else. Confirmed at runtime — `build_erc_conformance('ERC-4626', src, 'V')` returns `None`.
```

**Suggested fix.** Add `_INTERFACE_SPEC` entries for ERC-4626 (asset, totalAssets, convertToShares/Assets, maxDeposit/Mint/Withdraw/Redeem, previewDeposit/Mint/Withdraw/Redeem, deposit, mint, withdraw, redeem; events Deposit, Withdraw) and ERC-1155 (safeTransferFrom, safeBatchTransferFrom, balanceOf, balanceOfBatch, setApprovalForAll, isApprovedForAll, supportsInterface; events TransferSingle, TransferBatch, ApprovalForAll, URI), or emit an explicit `not-applicable` conformance record so consumers can tell unchecked from clean.


## 385. [P1 erc-compliance] `scope` and `fingerprint` parameters are accepted and never used; no CLI subcommand exists for this tool

**File:** `src/audit_core/phases/p1_fingerprinting/erc_compliance.py:600`

**Severity:** info · **Category:** dead-code · **Verification:** reproduced (adversarially verified)

**Claim.** `run_erc_compliance` requires `scope` and `fingerprint` dicts (the MCP wrapper loads both artefacts from disk to supply them) but the body never reads either, and unlike the rest of the surface there is no `audit-core erc-compliance` CLI subcommand.

**Failure scenario.** `mcp_server.erc_compliance` calls `_upstream(o, 'p0_scoping', 'scope.json')` and `_upstream(o, 'p1_fingerprinting', 'fingerprint.json')` on every invocation — two artefact reads whose results are discarded. Separately, `grep -n 'run_erc_compliance' src/audit_core/cli.py` returns nothing and `docs/cli-reference.md` has no entry, so the documented CLI↔MCP parity does not hold for this tool: a CLI-driven audit cannot produce `erc-compliance.json`.

**Evidence.**

```
`grep -n "run_erc_compliance\|erc-compliance" src/audit_core/cli.py` → no matches; `docs/mcp-reference.md:175` lists `erc_compliance` but `docs/cli-reference.md` does not. Body of `run_erc_compliance` (lines 610-687) never references `scope` or `fingerprint`.
```

**Suggested fix.** Either use `fingerprint['ercsDetected']` to route/seed detection (which would also fix the inheritance-detection gap) or drop the unused parameters; and register the CLI subcommand for parity.


## 386. [P1 erc-compliance] Unsorted `rglob` makes the emitted checks[]/ercConformance[] ordering filesystem-dependent

**File:** `src/audit_core/phases/p1_fingerprinting/erc_compliance.py:622`

**Severity:** info · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `source_root.rglob("*.sol")` yields directory-entry order, which is not stable across filesystems or re-clones, so two runs over identical sources can produce `erc-compliance.json` arrays in different orders (the counts are stable, the arrays are not).

**Failure scenario.** Re-running the phase on the same repo cloned onto a different filesystem (or after a checkout that changes inode order) reorders `checks` and `ercConformance`, producing a spurious diff in the committed/compared artefact and in any downstream `reaudit_delta`/report diff.

**Evidence.**

```
Line 622 `for sol in source_root.rglob("*.sol"):` with no `sorted()`; sibling p1 modules that do sort (`fork_delta.py:664`, `graph_analysis.py:3225`, `environment_setup.py:584`) show the intended convention.
```

**Suggested fix.** `for sol in sorted(source_root.rglob("*.sol")):`


## 387. [P1 erc-compliance] `output_dir` writes the artifact to `raw/erc-compliance.txt`, not `erc-compliance.json`

**File:** `src/audit_core/phases/p1_fingerprinting/erc_compliance.py:681`

**Severity:** info · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** `save_raw` is the helper for raw external-tool output (`<output_dir>/raw/<name>.txt`); dumping the full artefact JSON through it means the documented `audit-output/p1_fingerprinting/erc-compliance.json` is never produced by this function, and the MCP wrapper's separate write makes the raw copy a redundant duplicate.

**Failure scenario.** `run_erc_compliance(repo, {}, {}, output_dir=out)` produces only `out/raw/erc-compliance.txt`. Any caller other than `mcp_server.erc_compliance` (which writes the JSON itself via `_write_and_return`) gets no `erc-compliance.json`, and the JSON payload is silently duplicated on disk in every MCP run.

**Evidence.**

```
Executed:
` ` `
files written under out: ['raw', 'raw/erc-compliance.txt']
` ` `
```

**Suggested fix.** Write `output_dir / "erc-compliance.json"` directly (as the other artefact producers do), or drop the `save_raw` call and let the caller own the write.


## 388. [P1 fingerprinting-questions] _FileScan is a mutable builder without the required `# mutable builder:` marker

**File:** `src/audit_core/phases/p1_fingerprinting/fingerprinting_questions.py:555`

**Severity:** info · **Category:** convention · **Verification:** reproduced (adversarially verified)

**Claim.** AGENTS.md "Code Style" (#2046) requires every genuinely-mutable builder dataclass to carry a `# mutable builder: <why>` marker so the mutability is a decision; `_FileScan` is assembled field-by-field across ~120 assignments in `_scan_file`/`_scan_rs_file` and carries no marker.

**Failure scenario.** The convention exists so a reviewer can tell an intentional accumulator from a value object that was never frozen. `_FileScan` has 70+ mutable fields including 12 `list` fields shared by reference into `_unique(...)` outputs; without the marker a future contributor cannot tell whether it was meant to be `@dataclass(frozen=True, slots=True)` like the p3 detector records, and the curated guard in tests/test_value_object_immutability.py has nothing to key on.

**Evidence.**

```
`grep -rn "mutable builder" src/audit_core/phases/p1_fingerprinting/*.py` returns nothing; the same grep in p3 returns `taint.py:610: @dataclass  # mutable builder: memoizes fixpoint results after construction (#2046)`. AGENTS.md:33-40 states the rule.
```

**Suggested fix.** Annotate: `@dataclass  # mutable builder: per-file scan accumulator filled field-by-field by _scan_file/_scan_rs_file`.


## 389. [P1 fingerprinting-questions] _scan_file / _scan_rs_file mix file I/O with the analysis, violating the functional-core / imperative-shell rule

**File:** `src/audit_core/phases/p1_fingerprinting/fingerprinting_questions.py:658`

**Severity:** info · **Category:** convention · **Verification:** reproduced (adversarially verified)

**Claim.** AGENTS.md "Architecture Notes" (#2050) requires analysis logic to live in pure functions taking source text, with all I/O in the `run_*` shell; both scanners call `path.read_text()` themselves and swallow OSError, so the ~120 detector rules in this module cannot be exercised without touching the filesystem.

**Failure scenario.** Every one of the ~150 detector tests in tests/test_fingerprinting_questions.py must write a real .sol file to tmp_path before it can assert on a regex (e.g. `_write_sol(tmp_path, "Safe.sol", ...)` at test lines 1008, 1015, 1022, …). That is what let the dead `catch ()` regex (finding #3) survive: the test author wrote synthetic source to a file rather than exercising a pure `scan_text(text) -> _FileScan`, so nobody compared the pattern against a real Solidity corpus. The reference exemplar phases/p3_automated_triage/rounding_scan.py separates the two.

**Evidence.**

```
Lines 658-664: `def _scan_file(path: Path, rel: str) -> _FileScan: ... text = path.read_text(errors="replace")`; identical shape at lines 1003-1009 for `_scan_rs_file`. AGENTS.md:54-62 states the rule and names rounding_scan.py as the exemplar.
```

**Suggested fix.** Split into `scan_text(text: str, rel: str) -> _FileScan` (pure) and keep `read_text` in `run_fingerprinting_questions`, which already owns the file walk; port the tests to call the pure function with inline source.


## 390. [P1 fork-delta] `gather_sources` ValueError fallback is contradictory — the same call is repeated unguarded four lines later

**File:** `src/audit_core/phases/p1_fingerprinting/fork_delta.py:676`

**Severity:** info · **Category:** dead-code · **Verification:** reproduced (adversarially verified)

**Claim.** The `try/except ValueError` at lines 669-672 falls back to `set(p.parts)` when `p.relative_to(repo)` fails, but line 676 calls `p.relative_to(repo)` again inside a `try` that only catches `OSError`, so the fallback path cannot actually complete — it would raise the same `ValueError` and crash `gather_sources`.

**Failure scenario.** If `p.relative_to(repo)` ever raises (the condition the author explicitly defended against at line 669 while fixing the parent-directory bug), the skip check silently degrades to absolute parts and then line 676 raises `ValueError: <path> is not in the subpath of <repo>`, uncaught, aborting `gather_sources` — which is the shared source enumerator for ~30 detectors across p1/p3/p4/p5/p6, so the whole run dies rather than degrading.

**Evidence.**

```
Lines 669-678: the `except ValueError` at 671 covers only the `rel_parts` computation; the second `p.relative_to(repo)` at 676 is wrapped by `except OSError` (line 677), which does not catch `ValueError`. The two branches state contradictory assumptions about whether the call can fail.
```

**Suggested fix.** Compute `rel = p.relative_to(repo)` once inside the guarded block and reuse it (falling back to `p` / `str(p)` if it fails), or widen the second handler to `except (OSError, ValueError)`.


## 391. [P1 graph-analysis] Three module-level constants are defined and never used

**File:** `src/audit_core/phases/p1_fingerprinting/graph_analysis.py:1936`

**Severity:** info · **Category:** dead-code · **Verification:** reproduced (adversarially verified)

**Claim.** `_RE_GUARD` (1936), `_SOURCE_DIRS` (1534) and `_MERMAID_CLASS_ANNOTATION` (2259) have no references anywhere in `src/` or `tests/`; `_RE_GUARD` in particular reads as the intended guard detector while the live `_detect_guards` uses a different, narrower set of inline patterns, so the two can drift silently.

**Failure scenario.** A maintainer extending reentrancy-guard detection edits `_RE_GUARD` (adding e.g. `\bwhenNotPaused\b`) and observes no behaviour change at all, because `_detect_guards` never consults it.

**Evidence.**

```
`grep -n '_RE_GUARD\|_SOURCE_DIRS\|_MERMAID_CLASS_ANNOTATION' src/audit_core/phases/p1_fingerprinting/graph_analysis.py` returns only the three definition lines (1534, 1936, 2259); a repo-wide grep over `src/` and `tests/` finds no other reference to `_RE_GUARD` or `_MERMAID_CLASS_ANNOTATION` (other modules define their own unrelated `_SOURCE_DIRS`).
```

**Suggested fix.** Delete the three constants, or wire `_RE_GUARD` into `_detect_guards` as the single source of truth for guard patterns.


## 392. [P1 metadata-fingerprint] parse_hardhat_build_info shares one mutable Optimizer instance across every returned fingerprint

**File:** `src/audit_core/phases/p1_fingerprinting/metadata_fingerprint.py:293`

**Severity:** info · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** A single `Optimizer` object is constructed once and assigned to every `ContractMetadataFingerprint` built from the same build-info file; `Optimizer` is a plain (non-frozen) `@dataclass`, so all fingerprints alias one mutable value object.

**Failure scenario.** A Hardhat build-info with `output.contracts = {"a.sol": {"A": {}}, "b.sol": {"B": {}}}` yields `fps[0].optimizer is fps[1].optimizer`. Any downstream normalisation that writes through the object — e.g. Phase 7/8 code doing `fp.optimizer.runs = 0` to mark an unknown setting for one contract, or a per-contract override merged in later — silently rewrites the optimizer settings of every other contract from the same compilation unit, producing a wrong optimizer-runs value in the report for contracts that were never touched.

**Evidence.**

```
Ran (proof executed):
` ` `
fps = M.parse_hardhat_build_info(bi)          # 2 contracts, optimizer {enabled:true, runs:200}
print(fps[0].optimizer is fps[1].optimizer)   # -> True
fps[0].optimizer.runs = 1
print(fps[1].optimizer.runs)                  # -> 1
` ` `
`Optimizer` at models.py:617 is `@dataclass` (mutable, not `frozen=True`), and `ContractMetadataFingerprint` deliberately uses `field(default_factory=Optimizer)` to avoid exactly this sharing (models.py:681) — the sharing is reintroduced here.
```

**Suggested fix.** Construct the `Optimizer` inside the per-contract loop (or use `dataclasses.replace(optimizer)` per fingerprint); alternatively make `Optimizer` `@dataclass(frozen=True, slots=True)` per the repo's value-object convention.


## 393. [P1 negative-space-rules] NegativeSpaceFacts is a mutable value object with no `# mutable builder:` marker

**File:** `src/audit_core/phases/p1_fingerprinting/negative_space_rules.py:34`

**Severity:** info · **Category:** convention · **Verification:** reproduced (adversarially verified)

**Claim.** `NegativeSpaceFacts` is constructed then only read, but is a plain `@dataclass` with mutable `list` fields, no `frozen=True, slots=True`, and no `# mutable builder: <why>` marker.

**Failure scenario.** AGENTS.md 'Code Style' (#2046) requires: a dataclass that is *constructed then only read* must be `@dataclass(frozen=True, slots=True)`; a genuinely-mutable builder must carry a `# mutable builder: <why>` marker. `NegativeSpaceFacts` is read-only in every use — `_engine` (line 47-63) and `derive_negative_space` (line 74-76) only iterate its fields — so it is a value object, yet it is neither frozen/slotted nor marked. Concretely this leaves it unhashable-by-value, non-set-dedupable, and mutable after construction: `f = NegativeSpaceFacts(inflow=[('a','s')]); f.inflow.append(('b','s2'))` silently changes what a caller believes it already analysed. The sibling type for the same rule family, `logic/negative_space.py:36 NegativeSpaceDefect`, *is* `@dataclass(frozen=True, slots=True)` — so this is a direct in-family inconsistency, not an oversight of the convention's scope.

**Evidence.**

```
RAN: `python3 -c "from audit_core.phases.p1_fingerprinting.negative_space_rules import NegativeSpaceFacts; print(NegativeSpaceFacts.__dataclass_params__)"` -> `_DataclassParams(init=True,repr=True,eq=True,order=False,unsafe_hash=False,frozen=False)` and `'__slots__' in vars(NegativeSpaceFacts)` is False. `grep -rn 'mutable builder' src/audit_core/phases/p1_fingerprinting/negative_space_rules.py` returns nothing. The curated guard `tests/test_value_object_immutability.py` is an explicit registry (VALUE_OBJECTS list) and does not include it, so nothing catches this.
```

**Suggested fix.** Make it `@dataclass(frozen=True, slots=True)` with `tuple[...]` fields and `default_factory=tuple`, and register it in `tests/test_value_object_immutability.py::VALUE_OBJECTS`.


## 394. [P1 similarity-fingerprint] score_confidence docstring contradicts its implementation (normalised clone, weak-signal boosting)

**File:** `src/audit_core/phases/p1_fingerprinting/similarity_fingerprint.py:589`

**Severity:** info · **Category:** convention · **Verification:** reproduced (adversarially verified)

**Claim.** The docstring promises "Normalised clone → 0.9" and "Multiple weak signals with agreement → boosted"; the code returns 0.95 for a normalised clone and never boosts on agreement — the number of matches is not read at all.

**Failure scenario.** `score_confidence("Token", [SimilarityMatch(matchType="normalised-bytecode", similarity=0.95)])` returns 0.95, not the documented 0.9. `score_confidence("", [three independent selector-overlap matches at 0.6])` returns `0.6*0.8 = 0.48` — identical to the single-match case, so "agreement" never raises confidence. A severity/report reader calibrating against the docstring mis-reads the scale.

**Evidence.**

```
Lines 605-609: `if clone_of and max_sim >= 0.9: return 0.95` / `if max_sim > 0: return round(min(max_sim * 0.8, 0.95), 4)`. `len(similar_to)` is never used. The existing test `test_normalised_clone` only asserts `score >= 0.9`, so the discrepancy is unpinned.
```

**Suggested fix.** Either implement the boost (e.g. scale by the count of distinct match types) or correct the docstring to state 0.95 and drop the unimplemented bullet.


## 395. [P1 similarity-fingerprint] slither-simil results are computed and then discarded — bucket 2 of the module contributes nothing to the artifact

**File:** `src/audit_core/phases/p1_fingerprinting/similarity_fingerprint.py:876`

**Severity:** info · **Category:** dead-code · **Verification:** reproduced (adversarially verified)

**Claim.** The module docstring advertises "Function-level similarity" as one of its four tool buckets, but `_run_slither_simil`'s parsed results are only passed to `_log()`; no `SimilarityFingerprint` or `SimilarityMatch` is built from them, so nothing reaches `similarityFingerprints`.

**Failure scenario.** `slither-simil` is installed and returns 40 function-level matches for `src/Vault.sol`. The audit log prints `slither-simil: 40 matches for Vault.sol`, the raw JSON lands in `raw/slither-simil-Vault.sol.txt`, and `fingerprint.json["similarityFingerprints"]` is unchanged — every downstream phase, the p1 checklist reconciliation and the report see the tool as "run" while its output influences no verdict. `_run_diffyscan`'s return value at line 822 is discarded the same way.

**Evidence.**

```
Lines 876-882: `simil_results = _run_slither_simil(...)`; `if simil_results: _log(f"slither-simil: {len(simil_results)} matches …")` — `simil_results` is referenced nowhere else in the file (verified by reading the function end to end; `results.append` occurs only at lines 750, 839 and 865).
```

**Suggested fix.** Fold each slither-simil hit into a `SimilarityMatch(matchType="function-similarity", source="slither-simil")` on a per-file `SimilarityFingerprint`, or record an explicit `notes`/`skippedReason` so the phase reconciliation reflects that the bucket produces no structured output.


## 396. [P1 source-level-arch-viz] solgraph / sol2seq / forge-flatten discard the tool's stdout+stderr and record no skippedReason, so total failure is indistinguishable from nothing-to-do

**File:** `src/audit_core/phases/p1_fingerprinting/source_level_arch_viz.py:325`

**Severity:** info · **Category:** convention · **Verification:** reproduced (adversarially verified)

**Claim.** `save_raw(output_dir, "solgraph", f"generated {len(entries)} per-file call graphs")` (325) and the identical calls at 359 and 412 persist only a count, throwing away every diagnostic; and no runner in this module ever records a `skippedReason` (or a note) when its binary is absent — it only logs to stderr, which is not part of the artifact.

**Failure scenario.** solgraph is installed but errors on every file (e.g. an unsupported pragma), writing the reason to stderr. `raw/solgraph.txt` contains only `generated 0 per-file call graphs`, `callGraphs` is empty, and nothing in `visualizations.json` distinguishes this from "solgraph not installed" or "no .sol files". The phase-completeness reconciliation the CLAUDE.md contract requires (run / N/A / skipped) cannot be done from the artifacts.

**Evidence.**

```
Lines 315-327, 349-361, 391-414: the per-file `result.stdout`/`result.stderr` are never passed to `save_raw`; contrast with `run_sol2uml_class` (130) and `run_surya_graph` (165) which do save the combined output. `runner.tool_envelope`/`tool_skip_reason` exist precisely for the skip case and are unused here.
```

**Suggested fix.** Accumulate the per-file `stdout+stderr` and save it as the raw artifact, and record a `skippedReason` (via `runner.tool_skip_reason`) — e.g. appended to `Visualizations.notes` — for every absent binary.


## 397. [P1 source-level-arch-viz] Dead regexes and stale header comment in the module

**File:** `src/audit_core/phases/p1_fingerprinting/source_level_arch_viz.py:420`

**Severity:** info · **Category:** dead-code · **Verification:** reproduced (adversarially verified)

**Claim.** `_RS_FN_DEF` (420) and `_RS_USE_IMPORT` (428) are compiled but referenced nowhere in the repo; the module header comment (lines 20-22) documents a `(binary, output_kind, format, run_args_builder)` tuple table that does not exist; and `repo` is an unused parameter of `_generate_soroban_mermaid_call_graph` (497) and `_generate_soroban_mermaid_trait_diagram` (607), as are `scope`/`environment`/`fingerprint` in `_run_soroban_arch_viz`/`run_source_level_arch_viz`.

**Failure scenario.** No runtime impact. `_RS_FN_DEF`'s docstring in `_generate_soroban_mermaid_call_graph` ("and public entry points", echoed in viz_arch_extraction.py:100) advertises entry-point nodes that were never implemented, so a reader trusts the diagram to show public entry points it does not contain.

**Evidence.**

```
`grep -rn "_RS_FN_DEF\|_RS_USE_IMPORT" src tests` returns only the two definition lines; the p3.1.4 wrapper docstring at viz_arch_extraction.py:100-103 claims "cross-contract calls (`XxxxClient::new` invocations) and public entry points".
```

**Suggested fix.** Delete the unused regexes and the stale tuple comment, and correct the docstrings to describe only the edges actually produced (client calls + `invoke_contract`).


## 398. [P1 source-level-arch-viz] The `_COMMON_WORDS` prose filter is unreachable — every entry is lowercase but it is only consulted after an `isupper()` guard

**File:** `src/audit_core/phases/p1_fingerprinting/source_level_arch_viz.py:629`

**Severity:** info · **Category:** dead-code · **Verification:** reproduced (adversarially verified)

**Claim.** All four call sites test `name[0].isupper() and name not in _COMMON_WORDS`, and every member of `_COMMON_WORDS` starts with a lowercase letter, so the second clause can never be False; the intended "exclude English words captured from doc comments" behaviour does not exist.

**Failure scenario.** Any capitalized prose word matched by the trait/impl regexes (e.g. the trailing comment `// Implementation trait Notes for Reviewers` yielding trait `Notes`) passes the filter unchanged; conversely the 40-entry table gives future maintainers false confidence that prose is being filtered, so the real FP source (comment stripping, previous finding) goes unaddressed.

**Evidence.**

```
Executed (scratchpad/t8.py part 2):
` ` `
any uppercase-initial entry in _COMMON_WORDS: []
` ` `
Call sites: lines 629, 636, 644, 654-656, 665 — each is `name[0].isupper() and name not in _COMMON_WORDS`.
```

**Suggested fix.** Compare case-insensitively (`name.lower() not in _COMMON_WORDS`) or delete the table and its four uses.


## 399. [P1 storage-layout-viz] Soroban storage regexes are dead code; the docstring promises scanning the module never does

**File:** `src/audit_core/phases/p1_fingerprinting/storage_layout_viz.py:326`

**Severity:** info · **Category:** dead-code · **Verification:** reproduced (adversarially verified)

**Claim.** `_RS_PERSISTENT`, `_RS_TEMPORARY`, `_RS_INSTANCE`, `_RS_STORAGE_GET/SET/HAS/REMOVE`, `_RS_STORAGE_EXTEND_TTL` (lines 326-333) are compiled but never referenced, while `_run_soroban_storage_viz`'s docstring (line 423) claims it "Scans for persistent/temporary/instance storage usage and DataKey enums".

**Failure scenario.** A Soroban audit relying on phase 1.7.2 for the persistent-vs-temporary storage picture gets only DataKey enum names; nothing in the artifact reflects `.persistent()`/`.temporary()`/`.instance()` usage or TTL extension, contradicting the documented behaviour.

**Evidence.**

```
grep for each name in the file shows a single definition site and no use; the only regex used in the body is `_RS_DATAKEY_ENUM` (line 458). Comment at line 445 ("drop the file-listing approach") indicates the usage scan was removed without updating the docstring or deleting the patterns.
```

**Suggested fix.** Either implement the durability/TTL scan the docstring promises or delete the unused patterns and correct the docstring.


## 400. [P1 storage-layout-viz] `storage_layout_diff` is exposed as an MCP tool with no CLI counterpart

**File:** `src/audit_core/phases/p1_fingerprinting/storage_layout_viz.py:709`

**Severity:** info · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** `diff_storage_layouts` — the upgrade-safety verdict producer for `storage-layout-diff.json` — is reachable only through `mcp__audit-core__storage_layout_diff`; `cli.py` registers no `storage-layout-diff` subcommand, breaking the repo's CLI↔MCP parity convention and leaving the artifact unproducible from the CLI.

**Failure scenario.** An operator running the documented CLI pipeline (`docs/phases/p1-fingerprinting.md` lists `storage-layout-diff.json` as a phase-1 artifact) has no subcommand to produce it; `audit-core --help` offers only `storage-layout-viz` (`stv`).

**Evidence.**

```
`grep -rn 'storage-layout-diff' src/audit_core/cli.py` -> no match; `docs/mcp-reference.md:170` lists `storage_layout_diff` while `docs/cli-reference.md` lists only `storage-layout-viz` (line 129). `docs/artifacts.md:273` documents the artifact.
```

**Suggested fix.** Add a `storage-layout-diff` CLI subcommand (base/head layout JSON paths, base/head commit, `--output-dir`) that calls `diff_storage_layouts` and emits `p1_fingerprinting/storage-layout-diff.json`, then re-run the sync-references generator.


## 401. [P1 structural-fingerprint] `_DANGEROUS_OPCODES` mapping is dead code and drifts from the list `analyze_opcodes` actually builds

**File:** `src/audit_core/phases/p1_fingerprinting/structural_fingerprint.py:65`

**Severity:** info · **Category:** dead-code · **Verification:** reproduced (adversarially verified)

**Claim.** The module-level `_DANGEROUS_OPCODES` dict is never referenced; `analyze_opcodes` re-derives the same set with hand-written `if name not in dangerous: dangerous.append(name)` branches.

**Failure scenario.** A maintainer adding a new dangerous opcode (e.g. `EXTCODECOPY` or `TSTORE`) edits `_DANGEROUS_OPCODES`, runs the tests (all 81 pass), and ships — but the detector's output is unchanged because nothing reads that dict.

**Evidence.**

```
`grep -rn "_DANGEROUS_OPCODES" --include=*.py src/` returns only the definition at line 65 (no read site anywhere in the package, including cli.py and mcp_server.py).
```

**Suggested fix.** Either drive the `dangerous` list from the dict (`if op in _DANGEROUS_OPCODES: name = _DANGEROUS_OPCODES[op]; ...`) or delete the constant.


## 402. [P1 structural-fingerprint] Last CFG block's `end` offset is short by the trailing PUSH's immediate size

**File:** `src/audit_core/phases/p1_fingerprinting/structural_fingerprint.py:204`

**Severity:** info · **Category:** correctness · **Verification:** reproduced (adversarially verified)

**Claim.** `end = instructions[-1][0] + 1` assumes the final instruction is one byte; for bytecode ending in a PUSH<n> the block's declared `end` is `n` bytes short of the true end.

**Failure scenario.** Bytecode ending `... PUSH32 <32 bytes>` (offset 100): the last block is reported as `{"start": …, "end": 101}` instead of `end: 133`. The returned `blocks` list is currently discarded by `_analyze_bytecode` (only `cfg_summary` is used), so today this has no downstream effect — but `build_cfg` is a public function and the `blocks` payload is part of its documented return contract.

**Evidence.**

```
Read lines 203-207 and compared with the PUSH-aware advance in `disassemble` (lines 144-148, `i += 1 + n`). `_reference_build_cfg_output` in the test file reproduces the same expression, so the lock-in test cannot catch it.
```

**Suggested fix.** `last_off, last_op, last_imm = instructions[-1]; end = last_off + 1 + len(last_imm)`.


## 403. [P1 surface-scan] ERC_PATTERNS omits ERC-2612, ERC-4337 and ERC-1271 although the module detects those exact constructs elsewhere

**File:** `src/audit_core/phases/p1_fingerprinting/surface_scan.py:78`

**Severity:** info · **Category:** false-negative · **Verification:** reproduced (adversarially verified)

**Claim.** The router's ERC table covers only 20/721/1155/4626/2771/1967; permit (2612), account abstraction (4337) and contract signatures (1271) are recognised by _SYSTEM_CLASS_* in the same file and by BUCKET_SIGNALS, but never reach fp.ercsDetected, which is the field every downstream phase routes on.

**Failure scenario.** A permit-enabled token (`function permit(address owner, address spender, uint value, uint deadline, uint8 v, bytes32 r, bytes32 s)` + `DOMAIN_SEPARATOR`) yields `ercsDetected == []`, and an ERC-4337 account (`validateUserOp`, `IAccount`) also yields `[]` — even though `_derive_system_class` correctly labels the latter 'ERC-4337 smart-account wallet'. Consumers keyed on ercsDetected (p3 custom_pattern_matching signature rules, p5 mock selection, p2 corpus ERC axis) get nothing from this tool. Impact is mitigated because selector_fingerprint.py:427 detects ERC-2612 separately and merges into the same field, so the gap only bites when surface_scan's output is consumed before selector_fingerprint runs.

**Evidence.**

```
Executed: permit contract -> `permit ercs: []`; IAccount/validateUserOp contract -> `4337 ercs: []`. Cross-checked selector_fingerprint.py:426-430 which does implement ERC-2612 detection.
```

**Suggested fix.** Add `"ERC-2612": re.compile(r"permit\\s*\\(|DOMAIN_SEPARATOR|ERC2612|EIP2612", re.I)`, `"ERC-4337": re.compile(r"validateUserOp|IEntryPoint|UserOperation|PackedUserOperation", re.I)`, `"ERC-1271": re.compile(r"isValidSignature|ERC1271", re.I)` — the tokens are already listed in _SYSTEM_CLASS_PRIMARY/_MIXINS.


## 404. [P1 value-flow-scan] `_FileScanResult` / `_RsValueFlowResult` are mutable dataclasses without the required `# mutable builder:` marker

**File:** `src/audit_core/phases/p1_fingerprinting/value_flow_scan.py:1366`

**Severity:** info · **Category:** convention · **Verification:** reproduced (adversarially verified)

**Claim.** AGENTS.md requires value objects to be `@dataclass(frozen=True, slots=True)` and genuinely-mutable builders to carry a `# mutable builder: <why>` marker; both accumulators here are plain `@dataclass` with no marker.

**Failure scenario.** Neither type is frozen and both are mutated field-by-field in `_scan_file` / `_scan_rs_value_flow`, so they are legitimate builders — but with no marker a future reader cannot tell an intentional accumulator from an un-migrated value object, and the repo's own guard (`tests/test_value_object_immutability.py`) has no signal to key on. The only marker in the entire `src/` tree is `p3_automated_triage/taint.py:610`.

**Evidence.**

```
Lines 1366 (`@dataclass class _FileScanResult`) and 2285 (`@dataclass class _RsValueFlowResult`); `grep -rn "# mutable builder" src/` returns exactly one hit, in `taint.py`.
```

**Suggested fix.** Annotate both as `@dataclass  # mutable builder: per-file scan accumulator filled field-by-field in _scan_file`.


## 405. [P1 artifacts] _render_visualizations never renders the `dfgs` section

**File:** `src/audit_core/render.py:803`

**Severity:** info · **Category:** dead-code · **Verification:** reproduced (adversarially verified)

**Claim.** `Visualizations.dfgs` is declared in the model and in the golden template, but neither of the two rendering loops includes it, and no producer preserves it across the three viz writers.

**Failure scenario.** If any tool ever writes `dfgs` entries into visualizations.json, they are invisible in visualizations.md and are wiped by the next viz producer (see the merge finding). Today `dfgs` is a declared-but-dead field: `grep -rn 'dfgs' src/audit_core/phases/p1_fingerprinting/` shows no producer, and render.py's second loop lists only `storageMaps`, `cfgs`, `decompilations`.

**Evidence.**

```
render.py:803-807:
` ` `
    for section, label in [
        ("storageMaps", "Storage Maps"),
        ("cfgs", "CFGs"),
        ("decompilations", "Decompilations"),
    ]:
` ` `
models.py:1334 `dfgs: list[DfgEntry] = field(default_factory=list)`; json/p1_fingerprinting/visualizations.json declares `"dfgs": [...]`.
```

**Suggested fix.** Add `("dfgs", "DFGs")` to the second loop, or remove `dfgs` from the model and template if nothing will ever produce it.


## 406. [P1 tests] `recon.specDrift` is never populated by the p1 producer, and its only test asserts the empty default (dead test class left behind)

**File:** `tests/test_doc_recon.py:483`

**Severity:** info · **Category:** contract-break · **Verification:** reproduced (adversarially verified)

**Claim.** `class TestGenerateSpecDriftLLM` declares a `_setup_repo` helper and no test methods (lines 483-508 are blank), and the surviving `TestRunDocReconLLM::test_orchestrator_default_no_llm` asserts `result.specDrift == []` — which is trivially true because `run_doc_recon` never assigns `recon.specDrift` at all.

**Failure scenario.** `src/audit_core/json/p1_fingerprinting/recon.json` declares `specDrift[]` and `src/audit_core/phases/p4_manual_review/business_logic_review.py:460` reads `recon.get("specDrift")` to drive the business-logic review lane. Because p1 never writes the key, Phase 4's spec-drift lane always gets zero items on any pipeline run, and the only test covering it would pass identically if the entire `_collect_docs`/spec-drift plumbing were deleted. The empty test class is a silent marker that the tests that used to cover this were removed.

**Evidence.**

```
` ` `
$ grep -n "^def \|specDrift" src/audit_core/phases/p1_fingerprinting/doc_recon.py
287:    recon.specDriftSources = _detect_spec_drift_sources(repo)   # only *Sources*
(no assignment to recon.specDrift anywhere)
$ grep -rn "specDrift\b" src/ | grep -v Sources
src/audit_core/json/p1_fingerprinting/recon.json:29:  "specDrift": [
src/audit_core/phases/p4_manual_review/business_logic_review.py:460:  _drift_items(recon.get("specDrift"))
src/audit_core/models.py:2422:  specDrift: list[SpecDriftItem] = field(default_factory=list)
` ` `
AST scan: `tests/test_doc_recon.py:483 class TestGenerateSpecDriftLLM: NO TEST METHODS`.
```

**Suggested fix.** Either delete the empty `TestGenerateSpecDriftLLM` class and document in `docs/artifacts.md` that `recon.specDrift` is agent-authored (not producer-populated), or restore tests that assert a populated `specDrift[]` reaching `business_logic_review`. As written the class is dead code that reads as coverage.


## 407. [P1 tests] `test_ecrecover_present_ok` contains no assertion at all — its body is a comment and `pass`

**File:** `tests/test_selector_fingerprint.py:1472`

**Severity:** info · **Category:** test-gap · **Verification:** reproduced (adversarially verified)

**Claim.** The test calls `_check_erc2612("Good.sol", ERC2612_PERMIT_SOL)`, discards the result, and ends with `pass`, so the compliant-permit (false-positive) side of the ERC-2612 ecrecover check is unasserted.

**Failure scenario.** If `_check_erc2612`'s ecrecover check inverted its condition and started emitting a `critical` "missing ecrecover" diff for a compliant permit implementation, this test would still pass; only `test_missing_ecrecover` (the positive case) would remain green too, so a 100%-false-positive ERC-2612 detector ships undetected on every permit-bearing target.

**Evidence.**

```
tests/test_selector_fingerprint.py:1472-1477:
` ` `python
    def test_ecrecover_present_ok(self):
        _check_erc2612("Good.sol", ERC2612_PERMIT_SOL)
        # Compliant permit has ecrecover comment; the check looks for ecrecover keyword
        # In the fixture, the body doesn't have ecrecover (it has a comment)
        # so this might flag — that's intentional, the checker needs actual ecrecover
        pass  # covered by existing test_compliant_permit
` ` `
AST scan over all assigned test files flagged this and `tests/test_metadata_fingerprint.py:617` as the only zero-assertion tests.
```

**Suggested fix.** Give the fixture a real `ecrecover(...)` call in the permit body and assert `[d for d in diffs if "ecrecover" in d.issue] == []`; if the intent really is "the checker needs an actual ecrecover", delete the test rather than leaving a green no-op.


---

## Appendix — refuted at verification

Reviewer claims the adversarial pass killed. Recorded so they are not re-raised.

- `src/audit_core/phases/p1_fingerprinting/dependency_scan.py:32` — Value-object dataclasses are not frozen/slotted and the mutable builder carries no marker
  - *refuted:* No failure occurs, and the finding concedes it: I verified every consumer copies — lines 529, 546 (`list(dep_def.bugFamilies)`), 720 (`list(adv.bugFamilies)`), 1156 and 1170 — so no shared-list aliasing exists today; the scenario is purely a hypothetical future edit. The convention is also an explicitly curated, incremental migration, not a per-file invariant: AGENTS.md says 'The curated guard in tests/test_value_object_immutability.py asserts the *migrated* value objects stay frozen; add new ones there', and repo-wide counts are 564 bare `@dataclass` vs 99 `@dataclass(frozen=True, slots=True)` with exactly 1 `# mutable builder:` marker in all of src/audit_core (12 bare ones in p1_fingerprinting alone). These four dataclasses pre-date the migration and are indistinguishable from 465 others, so flagging this file is not a defect report.
- `src/audit_core/phases/p1_fingerprinting/test_scan.py:543` — forge coverage can be executed twice at 600 s each when the first run fails or genuinely reports 0%
  - *refuted:* test_scan.py:522-553: the second `forge coverage` is the module's documented '# Fallback: summary table (regex-based)' path, and the case the finding calls a bug — the lcov run returning non-zero — is precisely the case the fallback exists to cover (a forge build/reporter that cannot emit lcov.info can still print the summary table, which is parsed by _parse_forge_coverage). The proposed fix ('skip the fallback when the first rc != 0') would disable the fallback in its primary scenario. Nothing is functionally wrong: the artifact contract (graceful degradation, per CLAUDE.md) is preserved either way. The only genuine waste is the two narrow sub-cases of a true 0%-coverage repo and a timed-out first run, which is a minor cost, not a defect.
- `src/audit_core/phases/p1_fingerprinting/test_scan.py:66` — _TestFileScan / _RsTestFileScan are mutable value objects without the required `# mutable builder:` marker
  - *refuted:* The AGENTS.md rule (lines 33-41) is enforced by a *curated* guard — tests/test_value_object_immutability.py:32-44 lists 11 explicitly migrated classes and asserts only those stay frozen; it is not a repo-wide scan. Counting the repo: 564 plain `@dataclass` vs 285 `@dataclass(frozen=True…)` and only 2 `# mutable builder:` markers in src/, so these two module-private scan records are indistinguishable from the un-migrated majority, not a violation of an enforced rule. The concrete failure claim is also wrong: `frozen=True` would not stop a caller sorting `scan.test_names` in place — freezing blocks attribute rebinding, not list mutation; only switching the fields to tuples would, which is a separate change. No failure occurs today (verified: nothing mutates a _TestFileScan/_RsTestFileScan after construction).
- `src/audit_core/phases/p1_fingerprinting/bytecode_arch_viz.py:118` — Missing external binaries produce no skippedReason in either module's artifact
  - *refuted:* The claimed convention violation does not exist for this artifact family. Visualizations/CfgEntry/DecompilationEntry (models.py:1303-1336) and ContractMetadataFingerprint (models.py:676-688) have no skippedReason field at all — runner.tool_skip_reason/tool_envelope (runner.py:81-113) feed the StaticAnalysisRun-style envelopes, not these. Both sibling p1 visualization producers behave identically: source_level_arch_viz.py lines 121/151/188/235/303/337/375 and storage_layout_viz.py lines 164/201/261/295 all do `_log("<tool> not found, skipping")` and record nothing in the artifact. So bytecode_arch_viz.py:118-120/172-174/238-240/319-321 follows the established pattern; adding provenance here is a cross-cutting model enhancement request, not a defect in these two files.
- `src/audit_core/phases/p1_fingerprinting/forge_coverage.py:216` — records_to_test_coverage classifies zero-coverage files as low-branch, contradicting classify_low_branch
  - *refuted:* The behaviour is pinned by tests as intentional, not an omission. tests/test_forge_coverage.py:568-574 (TestRecordsToTestCoverage.test_basic_conversion) asserts BOTH `'src/Strategy.sol' in zero_cov` and `'src/Strategy.sol' in low_branch` for exactly this function, and the independent sibling producer of the same SuiteCoverage shape, test_scan._parse_forge_coverage (test_scan.py:197-199 `if b_pct < 50.0: low_branch.append(fname)` with no zero-exclusion), is pinned identically by tests/test_test_scan.py:295-303. So SuiteCoverage.lowBranchCoverage deliberately means 'branch% < 50' while CoverageAnalysis.lowBranchCoverage (classify_low_branch, docstring 'but not at pure zero (those go to zeroCoverage instead)') is a different field of a different type consumed by different code. I did reproduce the divergent outputs, but 'the two functions disagree' is the documented split, and no consumer sums the two lists.
- `src/audit_core/phases/p1_fingerprinting/forge_coverage.py:409` — Summary fallback re-runs the entire compile+test suite whenever the LCOV path yields zero records
  - *refuted:* `if not records:` at line 409 is the fallback's trigger condition, not a bug: I confirmed by execution that when the LCOV run returns records the second invocation is never made (my rc=1 harness recorded two invocations only because the first produced nothing). The premise 'even when the first run already succeeded' is therefore false — every case the finding lists (a/b/c) is one where the first run produced zero usable records, and in case (b) the summary re-run is exactly what rescues the phase. The same lcov-then-summary two-invocation structure is the repo-wide convention (p3 coverage_analysis.py:795-833 `_try_forge_coverage`, test_scan.py:526-549). The 600s-per-invocation bound is a deliberate per-call timeout; combining reports into one `forge coverage --report lcov --report summary` call is a reasonable optimisation suggestion, not a defect.
- `src/audit_core/phases/p1_fingerprinting/negative_space_rules.py:94` — derive_negative_space reports policy-suppressed intentional sinks as high-severity findings, unlike the #1980 producer it claims to be a drop-in for
  - *refuted:* Three independent refutations. (1) The behaviour is explicitly documented at the point of return, not accidental: derive_negative_space's own docstring (negative_space_rules.py:69-71) says it 'Returns findings (and, with ``intentSuppressed=True``, the deliberate sinks a policy marks) in the #1980 shape' — the flat list carrying the flag IS the stated contract, and tests/test_negative_space_rules.py:36-44 pins it. (2) The 'drop-in alternative producer' claim in the module docstring (:12-14) is about the NegativeSpaceFinding *shape*, which is identical; and value_flow_completeness.py:281-299 also stamps severity='high' on suppressed sinks before routing them, so severity is not the differentiator — only list partitioning is. (3) Zero blast radius: `grep -rn 'derive_negative_space|negative_space_rules' --include=*.py` over the whole repo returns only tests/test_negative_space_rules.py and tests/test_negative_space_family.py — there is no CLI/MCP registration and no production consumer, so the postulated 'any consumer that swaps producers' does not exist and cannot report a burn address at high severity today.
- `src/audit_core/validate.py:112` — validate + manifest report a scaffold-only run as 100% complete and clean
  - *refuted:* The output reproduces (I ran init_output(tmp) then format_report(validate_audit_output(tmp)) → "Artefacts present: 55/55 / No schema or cross-phase issues found. ✓"), but the behaviour is intentional and explicitly test-pinned: tests/test_validate.py:27 `test_fresh_init_has_no_issues` asserts `artefactsPresent == artefactsExpected` and zero issues on a fresh init, and tests/test_manifest.py:73 `test_scaffolded_output_dir_is_all_present` asserts a scaffolded tree is all-present. Both messages are also literally accurate for what they measure: validate.py's module docstring scopes it to "schema drift and cross-phase drift" (not completeness), and `present` is defined as the file existing (validate.py:106-108 `if not out_path.exists(): continue`). The models.py:14-18 "empty ≠ clean" guarantee is implemented by RunProvenance stamped per artefact, not by validate's present count, so it is not defeated. Residual: manifest.collect_phase_artefacts' docstring ("record whether the run produced it") overstates what `present` means — a wording nit.

---

## Appendix — completeness critic

All 29 files verified present and covered. Three concrete new defects found and reproduced. Writing up.

---

## (A) Coverage gaps in file reading

**None.** `ls` shows exactly 29 entries (`__init__.py` + 28 modules, excluding `__pycache__`), and every one appears in some unit's `files_read`:

`__init__.py`, `graph_datalog.py`, `negative_space_rules.py` (small_modules); `doc_recon.py`, `skeleton.py`, `integration_version_packs.py` (doc_skeleton_packs); `zk_provenance.py`, `value_flow_completeness.py` (zk_and_completeness); `forge_coverage.py`, `hardhat_coverage.py` (coverage_tools); `bytecode_arch_viz.py`, `metadata_fingerprint.py` (bytecode_metadata); plus the 17 single-file units. Line counts match the units' claims (graph_analysis 3912, value_flow_scan 2598, fingerprinting_questions 2278, selector_fingerprint 1510 — all read end to end).

The file-level sweep is genuinely complete. **Every gap below is at the layer *above* the files** — the code that sequences, wires, and persists them. No unit was assigned `run_pipeline.py`, `artifact_io.py` (read only as a verification helper by xcut_artifacts, never audited), `incremental.py`, `pack_bridge.py`, or the read-modify-write merge blocks in `cli.py` — and three of the four units that noticed something there explicitly deferred it as "out of unit" (fingerprinting_questions on the `cli.py:2002` attack-surface overwrite; doc_skeleton_packs on `save_raw`'s locale-dependent `write_text`; bytecode_metadata on cross-module `visualizations.json` clobbering). Those deferrals compounded into a blind spot no one owned.

---

## (B) Unexamined behaviours worth a follow-up pass

1. **Phase orchestration / `run_pipeline.py`.** Never read by any unit. The p1 leg of `PIPELINE` (`run_pipeline.py:29-51`) contains 21 of the 31 p1 tools. See defect C1.

2. **Multi-writer shared artifacts + write atomicity.** Eight p1 CLI commands read-modify-write the *same* `fingerprint.json`, three write `visualizations.json`, two write `attack-surface.json`. No unit examined the merge protocol as a system. There is no atomic write anywhere (`grep` for `os.replace|rename|NamedTemporaryFile|fsync|flock` across `cli.py`, `runner.py`, `mcp_server.py` returns nothing) — `_emit` (`cli.py:50`) truncates-then-writes, so a Ctrl-C or OOM mid-write leaves partial JSON that every downstream `_load_json` (`cli.py:31-33`) silently swallows into `{}`. See defect C2.

3. **Concurrency under the documented fan-out.** `.claude/agents/fingerprint-analyst.md:31` instructs "Fan out to the Phase 1 specialists (in parallel)", and `fork-lineage-analyst.md:6` grants that specialist `surface_scan` + `similarity_fingerprint` — both `fingerprint.json` writers. Nobody checked whether concurrent p1 tools are safe. They are not (C2).

4. **Encoding / locale.** Four units independently noticed `read_text()` without `encoding=` and each dismissed it as "repo-wide convention". Nobody tested the *write* side under a non-UTF-8 locale. See defect C3.

5. **Degradation provenance on p1 artifacts.** `RunProvenance` exists in `models.py:31-44` with `toolsRun/toolsSkipped/degraded/completeness`, but I confirmed via `dataclasses.fields` that **no** p1 artefact model carries it (`Fingerprint`, `Environment`, `Actors`, `ValueFlow`, `AttackSurface`, `Visualizations`, `GraphAnalysis`, `Recon`, `SuiteScan` — all `provenance: False`); only the p8 report artefact has it. So a p1 run with zero binaries installed is byte-indistinguishable from a complete one, which contradicts CLAUDE.md's "graceful degradation is the contract" and the repo's own "empty ≠ clean" doctrine (`models.py:2797`).

6. **`artifact_io.py` is dead infrastructure.** `load_artifact` / `schema_report` / `ArtifactSchemaError` were built specifically to stop consumers reaching for "plausibleButWrongKey" (its own docstring). `grep` for its consumers across `src/` returns **zero** production call sites. That is the root cause of ~15 findings this sweep produced independently (`_xref_entry_points`, `_xref_value_cycles`, `_xref_external_calls`, `_xref_fan_in_auth`, the five `render.py` key mismatches, `fp_classification`). A follow-up should ask why the guard exists and is unwired, rather than patching each drift site.

7. **Pack / non-EVM routing through p1.** `grep p1_fingerprinting` in `pack_bridge.py` and the pack packages returns nothing — confirming Soroban is the *only* non-Solidity lane inside p1 and every other ecosystem skips p1 entirely. The fingerprinting_questions unit suspected this and declined to report; it should be confirmed as intended design or as a hole (the `/pack-audit` flow reuses p7-p10 only, so packs get no actors/value-flow/attack-surface).

8. **Determinism harness.** Many per-module nondeterminism findings (set iteration, unsorted `rglob`), but no unit checked artifact stability as a property. My 2-run × `PYTHONHASHSEED` comparison over six p1 commands came back `IDENTICAL` — but on a 2-file repo that exercises none of the flagged set-ordering paths. **Inconclusive**; a real fixture is still needed, especially because `reaudit_delta.py` and `incremental.py` diff these artifacts.

9. **`incremental.py`** (content-hash caching, `#2050`) — never examined for p1. If any p1 detector is wired to it, the mutable-builder findings (`_FileScanResult` etc. lacking `# mutable builder:` markers) become correctness bugs rather than style nits.

10. **Unredacted artifact echo.** `_emit` (`cli.py:51`) `print`s the full artifact to stdout with no redaction pass, including `environment.json`, which the environment_setup unit proved carries unredacted secrets in `buildWarnings`. CLAUDE.md's redaction guard is only applied to reports.

---

## (C) Concrete new defects

### C1 — `audit-core run` omits 10 of 31 p1 tools, including all three `visualizations.json` producers, so `graph-analysis` is structurally vacuous in every pipeline run
**`src/audit_core/run_pipeline.py:29-51`**

The p1 leg of `PIPELINE` lists 21 subcommands. Missing: `skeleton`, `erc-compliance`, `source-level-arch-viz`, `storage-layout-viz`, `bytecode-arch-viz`, `forge-coverage`, `hardhat-coverage`, `value-flow-completeness`, `zk-provenance`, `storage-layout-diff`.

Critically, `source-level-arch-viz` / `storage-layout-viz` / `bytecode-arch-viz` are the **only** producers of `visualizations.json`, and `graph-analysis` (`run_pipeline.py:43`) consumes exactly that file — `graph_analysis.py:3031/3069/3095/3124/3152/3189` iterate `visualizations.get("callGraphs"/"inheritanceGraphs"/"sequenceDiagrams"/"cfgs"/"dfgs")`. `cli.py:1608-1618` loads it via `_load_json`, which returns `{}` when absent.

There is a source-level regex fallback for **call** edges only (`graph_analysis.py:3223`, gated `if not all_call_edges`). There is **no** fallback for inheritance, sequence, CFG or DFG edges.

Failure scenario — reproduced:
```
run_pipeline(demo, out, only=1, skip_tools=True)
→ out/p1_fingerprinting/ contains NO visualizations.json
→ graph-analysis.json: parsedGraphs: []
   inheritanceGraph: {diamondPatterns: [], overrideDepth: [],
                      rootContracts: [], leafContracts: [], multiParent: []}
```
Every diamond-inheritance risk, override-depth entry, C3-linearization hazard, CFG hotspot and DFG taint flow is reported as **absent** on every target audited via `audit-core run` — an affirmative "no findings" produced from an input that was never generated. This also explains why so many `graph_analysis` `_xref_*` defects survived undetected: the phase's real inputs never arrive in the automated path.

### C2 — `surface-scan` writes `fingerprint.json` wholesale, silently zeroing eight keys merged by other p1 tools (and fabricating a "no tests, no coverage" verdict)
**`src/audit_core/cli.py:819-821`** vs the merge pattern at **`cli.py:1108-1116`** (and 1165, 1216, 1276, 1338, 1397, 1449)

Seven p1 commands do a careful read-modify-write:
```python
fp_data = json.loads(fp_path.read_text())    # cli.py:1110
fp_data["dependencies"] = [asdict(d) for d in deps]
_emit(fp_path, fp_data, ...)
```
`_cmd_surface_scan` does not — it emits a fresh `Fingerprint`:
```python
out_path = output_dir / "p1_fingerprinting" / "fingerprint.json"   # cli.py:819
_emit(out_path, fp.to_dict(), markdown=...)                        # cli.py:821
```
`Fingerprint` declares all eight merge targets (`dependencies`, `testScan`, `metadataFingerprints`, `selectorFingerprints`, `abiFingerprints`, `structuralFingerprints`, `similarityFingerprints`, `ercComplianceDiff`), so `to_dict()` re-emits them as **populated empty defaults** — not missing keys, but positive zero-values.

Failure scenario — reproduced end-to-end:
```
$ audit-core test-scan demo --output-dir out --skip-tools
  fingerprint.json → testScan.testCount = 2, adversarialTestsExist = True
$ audit-core surface-scan demo --output-dir out --skip-tools
  fingerprint.json → testScan.testCount = 0, adversarialTestsExist = False
```
`testCoverage.linePercent/branchPercent` likewise reset to `0.0`. Phase 2 `review_planning.py` and `render.py` then read these as ground truth and report a fully-tested protocol as having zero tests, zero coverage and no adversarial testing.

Two live trigger paths, neither hypothetical: (a) any re-run or targeted re-invocation of `surface_scan` after the phase has progressed — and `.claude/agents/fork-lineage-analyst.md:6` grants exactly that tool to a specialist the lead fans out to **in parallel** (`fingerprint-analyst.md:31`); (b) even for the merge-style writers, the read-modify-write is non-atomic and unlocked, so two concurrent specialists produce a classic lost update — each snapshots `fingerprint.json` before the other's write, and the later writer's `_emit` discards the earlier one's key entirely.

### C3 — `save_raw` crashes the entire p1 phase on any non-ASCII byte when the process locale is not UTF-8
**`src/audit_core/runner.py:69`** (`(raw_dir / f"{name}.txt").write_text(content)` — no `encoding=`)

`Path.write_text` without `encoding` uses `locale.getpreferredencoding(False)`. Under `LANG=C` / `LC_ALL=C` — the default in minimal Docker images, many CI runners, cron and systemd units — that resolves to `ANSI_X3.4-1968` (ASCII). `save_raw` is called **135 times across 21 of the 28 p1 modules**, essentially always immediately after a tool run or a source read, and only one call site anywhere in p1 has a nearby `try`.

Failure scenario — reproduced, with traceback:
```
$ LC_ALL=C python3 -c "run_doc_recon(repo_with_utf8_readme, {}, {}, output_dir=out)"
  File ".../p1_fingerprinting/doc_recon.py", line 297, in run_doc_recon
    save_raw(output_dir, "collected-docs", docs)
  File ".../runner.py", line 69, in save_raw
    (raw_dir / f"{name}.txt").write_text(content)
UnicodeEncodeError: 'ascii' codec can't encode characters in position 20-21
```
The trigger is a README containing an em-dash or an accented character — near-universal in real audit targets. The exception is not a `skippedReason` degradation: it propagates out of `run_doc_recon`, past the CLI handler, and aborts the phase with no artifact written, directly violating the "every tool no-ops with a `skippedReason`" contract. The same class applies to `solc`/`forge` output containing box-drawing characters routed through `save_raw`, and to `_emit`'s markdown sibling (`cli.py:55`, `write_text(md + "\n")`) whenever a rendered `.md` embeds a non-ASCII source snippet. Note `_emit`'s JSON write at `cli.py:50` is *not* affected — `json.dumps` defaults to `ensure_ascii=True` — which is precisely why this hides until the raw/markdown path is hit.

Fix is one line per site (`encoding="utf-8"`), but the systemic version is enabling UTF-8 mode or auditing all `write_text`/`read_text` calls repo-wide; Python 3.11 here still honours the locale (PEP 686's UTF-8 default lands in 3.15).

---

## Appendix — filed issues

All 407 findings above are filed as individual issues on `KrasForge/audit-core`, labelled `bug`, one per section.

| § | Issue | Severity | File |
|--:|---|---|---|
| 1 | #2625 | critical | `graph_analysis.py:1555` |
| 2 | #2636 | critical | `graph_analysis.py:1562` |
| 3 | #2641 | high | `cli.py:819` |
| 4 | #2646 | high | `abi_fingerprint.py:656` |
| 5 | #2651 | high | `composability_detectors.py:233` |
| 6 | #2656 | high | `erc_compliance.py:30` |
| 7 | #2661 | high | `erc_compliance.py:64` |
| 8 | #2664 | high | `erc_compliance.py:209` |
| 9 | #2667 | high | `erc_compliance.py:501` |
| 10 | #2672 | high | `fork_delta.py:480` |
| 11 | #2677 | high | `fork_delta.py:515` |
| 12 | #2682 | high | `fork_delta.py:540` |
| 13 | #2686 | high | `graph_analysis.py:1338` |
| 14 | #2691 | high | `graph_analysis.py:1378` |
| 15 | #2696 | high | `graph_analysis.py:1405` |
| 16 | #2698 | high | `graph_analysis.py:1434` |
| 17 | #2703 | high | `graph_analysis.py:2756` |
| 18 | #2708 | high | `graph_analysis.py:3051` |
| 19 | #2712 | high | `graph_analysis.py:3441` |
| 20 | #2717 | high | `graph_analysis.py:3480` |
| 21 | #2723 | high | `graph_datalog.py:66` |
| 22 | #2728 | high | `integration_version_packs.py:214` |
| 23 | #2732 | high | `metadata_fingerprint.py:395` |
| 24 | #2737 | high | `selector_fingerprint.py:359` |
| 25 | #2639 | high | `selector_fingerprint.py:482` |
| 26 | #2644 | high | `selector_fingerprint.py:1141` |
| 27 | #2650 | high | `selector_fingerprint.py:1348` |
| 28 | #2655 | high | `similarity_fingerprint.py:676` |
| 29 | #2660 | high | `source_level_arch_viz.py:727` |
| 30 | #2665 | high | `structural_fingerprint.py:762` |
| 31 | #2669 | high | `structural_fingerprint.py:931` |
| 32 | #2674 | high | `surface_scan.py:134` |
| 33 | #2679 | high | `value_flow_scan.py:913` |
| 34 | #2684 | high | `value_flow_scan.py:1258` |
| 35 | #2689 | high | `run_pipeline.py:29` |
| 36 | #2695 | high | `test_composability_detectors.py:272` |
| 37 | #2699 | medium | `cli-reference.md:116` |
| 38 | #2704 | medium | `mcp-reference.md:141` |
| 39 | #2709 | medium | `phases.md:161` |
| 40 | #2715 | medium | `p1-fingerprinting.md:113` |
| 41 | #2720 | medium | `p1-fingerprinting.md:114` |
| 42 | #2725 | medium | `cli.py:6853` |
| 43 | #2729 | medium | `mcp_server.py:41` |
| 44 | #2733 | medium | `mcp_server.py:4694` |
| 45 | #2738 | medium | `mcp_server.py:4796` |
| 46 | #2742 | medium | `models.py:894` |
| 47 | #2747 | medium | `abi_fingerprint.py:233` |
| 48 | #2753 | medium | `abi_fingerprint.py:325` |
| 49 | #2746 | medium | `abi_fingerprint.py:430` |
| 50 | #2751 | medium | `abi_fingerprint.py:651` |
| 51 | #2757 | medium | `abi_fingerprint.py:675` |
| 52 | #2761 | medium | `bytecode_arch_viz.py:126` |
| 53 | #2765 | medium | `composability_detectors.py:73` |
| 54 | #2771 | medium | `composability_detectors.py:154` |
| 55 | #2775 | medium | `composability_detectors.py:372` |
| 56 | #2780 | medium | `control_plane_scan.py:59` |
| 57 | #2785 | medium | `control_plane_scan.py:81` |
| 58 | #2789 | medium | `control_plane_scan.py:234` |
| 59 | #2793 | medium | `control_plane_scan.py:382` |
| 60 | #2796 | medium | `control_plane_scan.py:478` |
| 61 | #2801 | medium | `control_plane_scan.py:588` |
| 62 | #2806 | medium | `control_plane_scan.py:788` |
| 63 | #2811 | medium | `control_plane_scan.py:905` |
| 64 | #2816 | medium | `control_plane_scan.py:1034` |
| 65 | #2821 | medium | `dependency_scan.py:313` |
| 66 | #2826 | medium | `dependency_scan.py:325` |
| 67 | #2828 | medium | `dependency_scan.py:501` |
| 68 | #2831 | medium | `dependency_scan.py:1145` |
| 69 | #2834 | medium | `environment_setup.py:136` |
| 70 | #2837 | medium | `environment_setup.py:146` |
| 71 | #2840 | medium | `environment_setup.py:221` |
| 72 | #2842 | medium | `environment_setup.py:360` |
| 73 | #2760 | medium | `environment_setup.py:544` |
| 74 | #2764 | medium | `environment_setup.py:633` |
| 75 | #2768 | medium | `environment_setup.py:730` |
| 76 | #2772 | medium | `erc_compliance.py:147` |
| 77 | #2778 | medium | `erc_compliance.py:208` |
| 78 | #2782 | medium | `erc_compliance.py:212` |
| 79 | #2787 | medium | `erc_compliance.py:214` |
| 80 | #2791 | medium | `erc_compliance.py:262` |
| 81 | #2795 | medium | `erc_compliance.py:306` |
| 82 | #2798 | medium | `erc_compliance.py:368` |
| 83 | #2802 | medium | `erc_compliance.py:436` |
| 84 | #2805 | medium | `erc_compliance.py:508` |
| 85 | #2810 | medium | `fingerprinting_questions.py:194` |
| 86 | #2815 | medium | `fingerprinting_questions.py:199` |
| 87 | #2820 | medium | `fingerprinting_questions.py:433` |
| 88 | #2824 | medium | `fingerprinting_questions.py:539` |
| 89 | #2827 | medium | `fingerprinting_questions.py:706` |
| 90 | #2830 | medium | `fingerprinting_questions.py:1165` |
| 91 | #2833 | medium | `fingerprinting_questions.py:1590` |
| 92 | #2836 | medium | `fingerprinting_questions.py:1806` |
| 93 | #2839 | medium | `fingerprinting_questions.py:1873` |
| 94 | #2843 | medium | `fingerprinting_questions.py:2121` |
| 95 | #2845 | medium | `forge_coverage.py:247` |
| 96 | #2847 | medium | `forge_coverage.py:402` |
| 97 | #2846 | medium | `fork_delta.py:143` |
| 98 | #2849 | medium | `fork_delta.py:281` |
| 99 | #2851 | medium | `fork_delta.py:323` |
| 100 | #2854 | medium | `fork_delta.py:334` |
| 101 | #2857 | medium | `fork_delta.py:373` |
| 102 | #2860 | medium | `fork_delta.py:629` |
| 103 | #2863 | medium | `graph_analysis.py:685` |
| 104 | #2865 | medium | `graph_analysis.py:855` |
| 105 | #2868 | medium | `graph_analysis.py:1180` |
| 106 | #2870 | medium | `graph_analysis.py:1482` |
| 107 | #2873 | medium | `graph_analysis.py:1586` |
| 108 | #2876 | medium | `graph_analysis.py:1598` |
| 109 | #2880 | medium | `graph_analysis.py:3031` |
| 110 | #2882 | medium | `graph_analysis.py:3176` |
| 111 | #2888 | medium | `graph_analysis.py:3451` |
| 112 | #2891 | medium | `graph_analysis.py:3480` |
| 113 | #2894 | medium | `graph_datalog.py:35` |
| 114 | #2895 | medium | `hardhat_coverage.py:101` |
| 115 | #2898 | medium | `hardhat_coverage.py:183` |
| 116 | #2899 | medium | `integration_version_packs.py:68` |
| 117 | #2902 | medium | `integration_version_packs.py:83` |
| 118 | #2905 | medium | `integration_version_packs.py:90` |
| 119 | #2907 | medium | `integration_version_packs.py:129` |
| 120 | #2908 | medium | `integration_version_packs.py:256` |
| 121 | #2852 | medium | `integration_version_packs.py:312` |
| 122 | #2855 | medium | `metadata_fingerprint.py:419` |
| 123 | #2858 | medium | `selector_fingerprint.py:383` |
| 124 | #2861 | medium | `selector_fingerprint.py:654` |
| 125 | #2864 | medium | `selector_fingerprint.py:767` |
| 126 | #2867 | medium | `selector_fingerprint.py:790` |
| 127 | #2871 | medium | `selector_fingerprint.py:1382` |
| 128 | #2874 | medium | `similarity_fingerprint.py:165` |
| 129 | #2879 | medium | `similarity_fingerprint.py:251` |
| 130 | #2883 | medium | `similarity_fingerprint.py:387` |
| 131 | #2886 | medium | `similarity_fingerprint.py:842` |
| 132 | #2889 | medium | `skeleton.py:209` |
| 133 | #2892 | medium | `source_level_arch_viz.py:132` |
| 134 | #2893 | medium | `source_level_arch_viz.py:306` |
| 135 | #2896 | medium | `source_level_arch_viz.py:514` |
| 136 | #2897 | medium | `source_level_arch_viz.py:556` |
| 137 | #2900 | medium | `source_level_arch_viz.py:639` |
| 138 | #2903 | medium | `source_level_arch_viz.py:727` |
| 139 | #2906 | medium | `source_level_arch_viz.py:873` |
| 140 | #2909 | medium | `source_level_arch_viz.py:873` |
| 141 | #2910 | medium | `storage_layout_viz.py:771` |
| 142 | #2911 | medium | `storage_layout_viz.py:917` |
| 143 | #2913 | medium | `storage_layout_viz.py:1044` |
| 144 | #2916 | medium | `structural_fingerprint.py:435` |
| 145 | #2912 | medium | `structural_fingerprint.py:627` |
| 146 | #2914 | medium | `structural_fingerprint.py:833` |
| 147 | #2917 | medium | `structural_fingerprint.py:932` |
| 148 | #2919 | medium | `surface_scan.py:74` |
| 149 | #2920 | medium | `surface_scan.py:83` |
| 150 | #2922 | medium | `surface_scan.py:95` |
| 151 | #2925 | medium | `surface_scan.py:105` |
| 152 | #2928 | medium | `surface_scan.py:215` |
| 153 | #2931 | medium | `surface_scan.py:228` |
| 154 | #2933 | medium | `surface_scan.py:562` |
| 155 | #2936 | medium | `surface_scan.py:635` |
| 156 | #2939 | medium | `surface_scan.py:680` |
| 157 | #2942 | medium | `surface_scan.py:711` |
| 158 | #2943 | medium | `surface_scan.py:724` |
| 159 | #2948 | medium | `test_scan.py:115` |
| 160 | #2950 | medium | `test_scan.py:351` |
| 161 | #2953 | medium | `test_scan.py:697` |
| 162 | #2956 | medium | `value_flow_completeness.py:63` |
| 163 | #2960 | medium | `value_flow_completeness.py:132` |
| 164 | #2963 | medium | `value_flow_completeness.py:207` |
| 165 | #2966 | medium | `value_flow_completeness.py:208` |
| 166 | #2968 | medium | `value_flow_scan.py:223` |
| 167 | #2971 | medium | `value_flow_scan.py:244` |
| 168 | #2974 | medium | `value_flow_scan.py:485` |
| 169 | #2921 | medium | `value_flow_scan.py:585` |
| 170 | #2924 | medium | `value_flow_scan.py:638` |
| 171 | #2927 | medium | `value_flow_scan.py:944` |
| 172 | #2929 | medium | `value_flow_scan.py:1662` |
| 173 | #2932 | medium | `value_flow_scan.py:1758` |
| 174 | #2935 | medium | `zk_provenance.py:75` |
| 175 | #2938 | medium | `zk_provenance.py:155` |
| 176 | #2940 | medium | `zk_provenance.py:281` |
| 177 | #2944 | medium | `zk_provenance.py:291` |
| 178 | #2946 | medium | `render.py:524` |
| 179 | #2949 | medium | `render.py:527` |
| 180 | #2951 | medium | `render.py:560` |
| 181 | #2955 | medium | `render.py:587` |
| 182 | #2957 | medium | `render.py:621` |
| 183 | #2959 | medium | `render.py:654` |
| 184 | #2962 | medium | `render.py:655` |
| 185 | #2965 | medium | `render.py:714` |
| 186 | #2969 | medium | `render.py:714` |
| 187 | #2970 | medium | `validate.py:106` |
| 188 | #2973 | medium | `test_abi_fingerprint.py:682` |
| 189 | #2976 | low | `checklist.md:29` |
| 190 | #2977 | low | `mcp-reference.md:3` |
| 191 | #2980 | low | `p1-fingerprinting.md:113` |
| 192 | #2982 | low | `cli.py:774` |
| 193 | #2979 | low | `cli.py:1416` |
| 194 | #2981 | low | `cli.py:6379` |
| 195 | #2984 | low | `actors.json:3` |
| 196 | #2987 | low | `mcp_server.py:43` |
| 197 | #2990 | low | `mcp_server.py:515` |
| 198 | #2992 | low | `abi_fingerprint.py:176` |
| 199 | #2995 | low | `abi_fingerprint.py:431` |
| 200 | #2998 | low | `abi_fingerprint.py:603` |
| 201 | #3000 | low | `abi_fingerprint.py:754` |
| 202 | #3003 | low | `abi_fingerprint.py:786` |
| 203 | #3006 | low | `bytecode_arch_viz.py:76` |
| 204 | #3009 | low | `bytecode_arch_viz.py:100` |
| 205 | #3012 | low | `bytecode_arch_viz.py:206` |
| 206 | #3015 | low | `bytecode_arch_viz.py:347` |
| 207 | #3018 | low | `bytecode_arch_viz.py:376` |
| 208 | #3021 | low | `bytecode_arch_viz.py:434` |
| 209 | #3024 | low | `bytecode_arch_viz.py:476` |
| 210 | #3028 | low | `bytecode_arch_viz.py:493` |
| 211 | #3030 | low | `composability_detectors.py:85` |
| 212 | #3033 | low | `composability_detectors.py:93` |
| 213 | #3036 | low | `composability_detectors.py:255` |
| 214 | #3038 | low | `composability_detectors.py:367` |
| 215 | #3042 | low | `composability_detectors.py:379` |
| 216 | #3045 | low | `composability_detectors.py:468` |
| 217 | #2986 | low | `composability_detectors.py:572` |
| 218 | #2989 | low | `control_plane_scan.py:112` |
| 219 | #2991 | low | `control_plane_scan.py:195` |
| 220 | #2993 | low | `control_plane_scan.py:373` |
| 221 | #2996 | low | `control_plane_scan.py:644` |
| 222 | #2999 | low | `control_plane_scan.py:740` |
| 223 | #3002 | low | `control_plane_scan.py:779` |
| 224 | #3004 | low | `control_plane_scan.py:792` |
| 225 | #3007 | low | `control_plane_scan.py:1218` |
| 226 | #3010 | low | `dependency_scan.py:390` |
| 227 | #3013 | low | `dependency_scan.py:489` |
| 228 | #3014 | low | `dependency_scan.py:693` |
| 229 | #3017 | low | `dependency_scan.py:821` |
| 230 | #3020 | low | `dependency_scan.py:983` |
| 231 | #3023 | low | `dependency_scan.py:1085` |
| 232 | #3025 | low | `dependency_scan.py:1108` |
| 233 | #3027 | low | `doc_recon.py:55` |
| 234 | #3031 | low | `doc_recon.py:63` |
| 235 | #3034 | low | `doc_recon.py:199` |
| 236 | #3035 | low | `doc_recon.py:246` |
| 237 | #3039 | low | `doc_recon.py:253` |
| 238 | #3041 | low | `environment_setup.py:47` |
| 239 | #3044 | low | `environment_setup.py:123` |
| 240 | #3046 | low | `environment_setup.py:130` |
| 241 | #3048 | low | `environment_setup.py:192` |
| 242 | #3050 | low | `environment_setup.py:271` |
| 243 | #3053 | low | `environment_setup.py:325` |
| 244 | #3055 | low | `environment_setup.py:328` |
| 245 | #3058 | low | `environment_setup.py:340` |
| 246 | #3103 | low | `environment_setup.py:383` |
| 247 | #3125 | low | `environment_setup.py:764` |
| 248 | #3127 | low | `environment_setup.py:802` |
| 249 | #3129 | low | `erc_compliance.py:182` |
| 250 | #3131 | low | `erc_compliance.py:209` |
| 251 | #3133 | low | `erc_compliance.py:373` |
| 252 | #3134 | low | `erc_compliance.py:627` |
| 253 | #3136 | low | `fingerprinting_questions.py:182` |
| 254 | #3138 | low | `fingerprinting_questions.py:189` |
| 255 | #3140 | low | `fingerprinting_questions.py:255` |
| 256 | #3142 | low | `fingerprinting_questions.py:333` |
| 257 | #3144 | low | `fingerprinting_questions.py:402` |
| 258 | #3146 | low | `fingerprinting_questions.py:519` |
| 259 | #3148 | low | `fingerprinting_questions.py:537` |
| 260 | #3150 | low | `fingerprinting_questions.py:1702` |
| 261 | #3152 | low | `forge_coverage.py:37` |
| 262 | #3154 | low | `forge_coverage.py:137` |
| 263 | #3156 | low | `forge_coverage.py:168` |
| 264 | #3158 | low | `forge_coverage.py:223` |
| 265 | #3051 | low | `forge_coverage.py:348` |
| 266 | #3054 | low | `fork_delta.py:36` |
| 267 | #3056 | low | `fork_delta.py:303` |
| 268 | #3059 | low | `fork_delta.py:354` |
| 269 | #3060 | low | `fork_delta.py:512` |
| 270 | #3061 | low | `graph_analysis.py:552` |
| 271 | #3062 | low | `graph_analysis.py:1970` |
| 272 | #3063 | low | `graph_datalog.py:16` |
| 273 | #3064 | low | `graph_datalog.py:111` |
| 274 | #3065 | low | `hardhat_coverage.py:314` |
| 275 | #3066 | low | `integration_version_packs.py:243` |
| 276 | #3067 | low | `integration_version_packs.py:274` |
| 277 | #3068 | low | `integration_version_packs.py:311` |
| 278 | #3069 | low | `metadata_fingerprint.py:130` |
| 279 | #3070 | low | `metadata_fingerprint.py:339` |
| 280 | #3071 | low | `metadata_fingerprint.py:363` |
| 281 | #3072 | low | `negative_space_rules.py:80` |
| 282 | #3073 | low | `selector_fingerprint.py:198` |
| 283 | #3074 | low | `selector_fingerprint.py:233` |
| 284 | #3075 | low | `selector_fingerprint.py:294` |
| 285 | #3077 | low | `selector_fingerprint.py:319` |
| 286 | #3082 | low | `selector_fingerprint.py:336` |
| 287 | #3088 | low | `selector_fingerprint.py:481` |
| 288 | #3094 | low | `selector_fingerprint.py:891` |
| 289 | #3160 | low | `selector_fingerprint.py:1364` |
| 290 | #3162 | low | `selector_fingerprint.py:1454` |
| 291 | #3124 | low | `similarity_fingerprint.py:193` |
| 292 | #3128 | low | `similarity_fingerprint.py:202` |
| 293 | #3130 | low | `similarity_fingerprint.py:265` |
| 294 | #3132 | low | `similarity_fingerprint.py:319` |
| 295 | #3135 | low | `similarity_fingerprint.py:526` |
| 296 | #3137 | low | `similarity_fingerprint.py:542` |
| 297 | #3139 | low | `similarity_fingerprint.py:636` |
| 298 | #3141 | low | `skeleton.py:139` |
| 299 | #3143 | low | `skeleton.py:271` |
| 300 | #3145 | low | `skeleton.py:275` |
| 301 | #3147 | low | `skeleton.py:285` |
| 302 | #3149 | low | `source_level_arch_viz.py:86` |
| 303 | #3151 | low | `source_level_arch_viz.py:137` |
| 304 | #3153 | low | `source_level_arch_viz.py:380` |
| 305 | #3155 | low | `source_level_arch_viz.py:423` |
| 306 | #3157 | low | `source_level_arch_viz.py:434` |
| 307 | #3159 | low | `source_level_arch_viz.py:524` |
| 308 | #3161 | low | `source_level_arch_viz.py:607` |
| 309 | #3163 | low | `storage_layout_viz.py:87` |
| 310 | #3164 | low | `storage_layout_viz.py:126` |
| 311 | #3165 | low | `storage_layout_viz.py:215` |
| 312 | #3166 | low | `storage_layout_viz.py:272` |
| 313 | #3168 | low | `storage_layout_viz.py:350` |
| 314 | #3170 | low | `storage_layout_viz.py:381` |
| 315 | #3172 | low | `storage_layout_viz.py:468` |
| 316 | #3174 | low | `storage_layout_viz.py:559` |
| 317 | #3175 | low | `storage_layout_viz.py:700` |
| 318 | #3177 | low | `storage_layout_viz.py:768` |
| 319 | #3179 | low | `storage_layout_viz.py:806` |
| 320 | #3181 | low | `structural_fingerprint.py:113` |
| 321 | #3183 | low | `structural_fingerprint.py:627` |
| 322 | #3185 | low | `structural_fingerprint.py:690` |
| 323 | #3187 | low | `structural_fingerprint.py:716` |
| 324 | #3189 | low | `structural_fingerprint.py:826` |
| 325 | #3191 | low | `structural_fingerprint.py:910` |
| 326 | #3193 | low | `surface_scan.py:431` |
| 327 | #3195 | low | `surface_scan.py:446` |
| 328 | #3197 | low | `surface_scan.py:586` |
| 329 | #3198 | low | `surface_scan.py:640` |
| 330 | #3200 | low | `surface_scan.py:648` |
| 331 | #3167 | low | `surface_scan.py:703` |
| 332 | #3169 | low | `test_scan.py:51` |
| 333 | #3171 | low | `test_scan.py:56` |
| 334 | #3173 | low | `test_scan.py:251` |
| 335 | #3176 | low | `test_scan.py:365` |
| 336 | #3178 | low | `test_scan.py:403` |
| 337 | #3180 | low | `test_scan.py:445` |
| 338 | #3182 | low | `test_scan.py:603` |
| 339 | #3184 | low | `test_scan.py:603` |
| 340 | #3186 | low | `test_scan.py:615` |
| 341 | #3188 | low | `value_flow_completeness.py:62` |
| 342 | #3190 | low | `value_flow_completeness.py:140` |
| 343 | #3192 | low | `value_flow_completeness.py:157` |
| 344 | #3194 | low | `value_flow_completeness.py:169` |
| 345 | #3196 | low | `value_flow_completeness.py:227` |
| 346 | #3199 | low | `value_flow_completeness.py:353` |
| 347 | #3201 | low | `value_flow_scan.py:66` |
| 348 | #3202 | low | `value_flow_scan.py:95` |
| 349 | #3204 | low | `value_flow_scan.py:177` |
| 350 | #3206 | low | `value_flow_scan.py:233` |
| 351 | #3203 | low | `value_flow_scan.py:353` |
| 352 | #3205 | low | `value_flow_scan.py:891` |
| 353 | #3207 | low | `value_flow_scan.py:948` |
| 354 | #3209 | low | `value_flow_scan.py:1053` |
| 355 | #3211 | low | `value_flow_scan.py:1488` |
| 356 | #3213 | low | `value_flow_scan.py:1757` |
| 357 | #3215 | low | `zk_provenance.py:144` |
| 358 | #3217 | low | `zk_provenance.py:238` |
| 359 | #3219 | low | `zk_provenance.py:386` |
| 360 | #3221 | low | `review_planning.py:128` |
| 361 | #3223 | low | `fp_classification.py:154` |
| 362 | #3225 | low | `render.py:756` |
| 363 | #3228 | low | `render.py:879` |
| 364 | #3230 | low | `render.py:3862` |
| 365 | #3232 | low | `runner.py:69` |
| 366 | #3234 | low | `test_abi_fingerprint.py:694` |
| 367 | #3236 | low | `test_composability_detectors.py:195` |
| 368 | #3238 | low | `test_hardhat_coverage.py:268` |
| 369 | #3241 | low | `test_metadata_fingerprint.py:558` |
| 370 | #3242 | low | `test_new_features.py:478` |
| 371 | #3208 | low | `test_structural_fingerprint.py:836` |
| 372 | #3210 | info | `value-flow-analyst.md:21` |
| 373 | #3212 | info | `checklist.md:5` |
| 374 | #3214 | info | `attack-surface.json:1` |
| 375 | #3216 | info | `value-flow.json:9` |
| 376 | #3218 | info | `phase_inputs.py:78` |
| 377 | #3220 | info | `abi_fingerprint.py:630` |
| 378 | #3222 | info | `abi_fingerprint.py:742` |
| 379 | #3224 | info | `composability_detectors.py:435` |
| 380 | #3226 | info | `control_plane_scan.py:200` |
| 381 | #3227 | info | `dependency_scan.py:403` |
| 382 | #3229 | info | `dependency_scan.py:797` |
| 383 | #3231 | info | `doc_recon.py:238` |
| 384 | #3233 | info | `erc_compliance.py:387` |
| 385 | #3235 | info | `erc_compliance.py:600` |
| 386 | #3237 | info | `erc_compliance.py:622` |
| 387 | #3239 | info | `erc_compliance.py:681` |
| 388 | #3240 | info | `fingerprinting_questions.py:555` |
| 389 | #3243 | info | `fingerprinting_questions.py:658` |
| 390 | #3244 | info | `fork_delta.py:676` |
| 391 | #3245 | info | `graph_analysis.py:1936` |
| 392 | #3246 | info | `metadata_fingerprint.py:293` |
| 393 | #3247 | info | `negative_space_rules.py:34` |
| 394 | #3248 | info | `similarity_fingerprint.py:589` |
| 395 | #3249 | info | `similarity_fingerprint.py:876` |
| 396 | #3250 | info | `source_level_arch_viz.py:325` |
| 397 | #3251 | info | `source_level_arch_viz.py:420` |
| 398 | #3252 | info | `source_level_arch_viz.py:629` |
| 399 | #3253 | info | `storage_layout_viz.py:326` |
| 400 | #3254 | info | `storage_layout_viz.py:709` |
| 401 | #3255 | info | `structural_fingerprint.py:65` |
| 402 | #3256 | info | `structural_fingerprint.py:204` |
| 403 | #3257 | info | `surface_scan.py:78` |
| 404 | #3258 | info | `value_flow_scan.py:1366` |
| 405 | #3259 | info | `render.py:803` |
| 406 | #3260 | info | `test_doc_recon.py:483` |
| 407 | #3261 | info | `test_selector_fingerprint.py:1472` |
