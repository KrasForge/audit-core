# Phase 3 (automated triage) — comprehensive review

Complete review of `src/audit_core/phases/p3_automated_triage/` (88 modules,
~32k LOC) plus its registration wiring, skills, commands, docs, tests and
artifacts.

**Baseline:** full suite green — 13,412 passed, 32 skipped. Every defect below is
therefore a *gap in coverage*, not a failing test.

**Totals:** 132 confirmed findings (77 verified from the first pass, 55 new),
1 refuted. Full machine-readable inventory: `phase-3-findings.json`
(consolidated) and `phase-3-raw-findings.json` (first-pass raw).

---

## 1. Coverage — complete

All 18 planned areas were reviewed across two agent fleets (42 agents,
~3.9M tokens) plus direct verification.

| Area | Files | Status |
|---|---|---|
| bytecode_evm_analysis | 1 | ✅ reviewed + verified |
| standard_static_analyzers | 1 | ✅ reviewed + verified |
| cross_referencing / correlation / known_exploit | 3 | ✅ reviewed + verified |
| coverage_analysis / viz / benchmark | 4 | ✅ reviewed + verified |
| taint / reentrancy / signature_replay / effect / conservation | 6 | ✅ reviewed + verified |
| triage_workflow / triage_output / fp_classification | 3 | ✅ reviewed + verified |
| patterns substrate (`_solparse`, `p3_facts`, `scan_all`, …) | 8 | ✅ reviewed + verified |
| oracle / rounding / slippage / mev / vault / accrual | 7 | ✅ reviewed + verified |
| lowlevel / encoding / storage / gas | 10 | ✅ reviewed + verified |
| crypto / randomness / transient / l2 / bridge / intent | 9 | ✅ reviewed + verified |
| account abstraction | 9 | ✅ reviewed + verified |
| tokens (erc20/2771/3009/permit/nft/checkpoint/…) | 10 | ✅ reviewed |
| access / proxy / validation / governance / pause / hook | 8 | ✅ reviewed |
| hygiene (pragma/identifier/unicode/arithmetic/…) | 8 | ✅ reviewed |
| registration & CLI↔MCP parity | — | ✅ direct |
| skills / checklists / commands / docs | — | ✅ reviewed |
| test-coverage audit | — | ✅ reviewed |
| artifacts / models / schema | — | ✅ reviewed |

**Verification status.** The 78 first-pass findings went through a dedicated
adversarial verify stage: 77 confirmed, 1 refuted as a duplicate. Verifiers
recalibrated severity sharply downward (final: 2 high / 37 medium / 38 low), so
they were doing real work rather than rubber-stamping. The 55 findings from the
final six areas did **not** get a separate verify pass; each carries agent-run
evidence, and the highest-impact ones were re-verified directly (§2).

---

## 2. The headline: the zero-false-positive floor is broken

`scan_all` is documented as "a curated zero-false-positive vulnerability sweep",
and `tests/test_evm_precision.py` runs it over `tests/evm_clean.py::CLEAN` and
asserts **zero** findings.

Against a 15-contract corpus of textbook-clean canonical code
(`phase-3-clean-corpus.py`, written in `CLEAN`'s format so it can be dropped
straight in): **9 of 60 registered passes fire 15 findings, 7 of them HIGH.**
Counting every corpus tested, **at least 14 distinct detectors** fire on clean
code.

### Verified directly

| Detector | Sev | Fires on | Root cause |
|---|---|---|---|
| `signature-scan` | high ×2 | OZ-style `ERC20Permit.permit` | `_NONCE_RE = r"\bnonce"` — `\b` fails after `_`, so `_nonces` / `_useNonce` never match → `missing-nonce`. Separately `_hashTypedDataV4` is matched by neither `_CHAINID_RE` nor `_DS_REBUILD_RE` → `missing-chainid`. |
| `nft-scan` | high | **plain ERC-20 vault, no NFT code at all** | `_SAFE_HOOK_RE` treats every `safeTransferFrom(` as an ERC-721 receiver hook, so `SafeERC20.safeTransferFrom` in a pull-then-credit deposit → `erc721-safemint-reentrancy`. No NFT scope gate exists. |
| `access-scan` | high | OZ v5 `AccessManaged`, solady/solmate `Auth` | `_AUTH_GUARD_RE` is a closed `only*` whitelist; `restricted` and `requiresAuth` read as unguarded → `unprotected-setter`. (`onlyOwner` control is clean.) |
| `encoding-scan` | high ×2 | canonical OZ `EIP712` | `eip712-dynamic-member-unhashed` reads `string name`/`string version` from the *type string* while OZ passes pre-hashed `_hashedName`/`_hashedVersion`. |
| `encoding-scan` | medium | canonical EIP-712 digest | `encodepacked-collision` on `abi.encodePacked("\x19\x01", domainSeparator, structHash)` — all operands fixed-length. |
| `transient-scan` | high ×2 | Uniswap V4 `Lock.sol` | a clear is recognised only as the literal `"0"`; the Yul `false` reads as a *set*. Substituting `0` → 0 findings. |
| `randomness-scan` | high | OZ EIP-712 `_buildDomainSeparator` | `keccak256(… block.chainid …)` read as block-derived entropy. |
| `async-vault-scan` | high | canonical ERC-7540 vault | reset regexes cannot match a two-key mapping (`claimable[requestId][controller] = 0`). |
| `l2-scan` | high | plain L1 OTC escrow | `l2-alias-check-missing` has no `has_l2_context` gate and matches any identifier containing `counterpart`. |
| `oracle-guard-scan` | medium + low | textbook Chainlink consumer | fires despite the contract validating `answer > 0`, staleness *and* `answeredInRound >= roundId`; `missing-sequencer-uptime` fires on a non-L2 contract. |
| `rounding-scan` | medium | EIP-4626 `convertToShares` | `convertToShares` is in `_PROTOCOL_CREDIT`, so the spec-*mandated* round-down is reported as "the caller underpays". |
| `validation-scan` | medium ×3 | OZ `Ownable`, UUPS `initialize`, flash borrower | `missing-zero-address-check` on every constructor/initializer address arg. |
| `identifier-scan` | medium | constructor param shadowing an immutable | a constructor param cannot corrupt state the way a setter's can. |
| `stuck-value-scan` | medium | escrow crediting `deposits` | outflow analysis is per-file (see §4). |

### Agent-verified, same "guard is one call away" root cause

A recurring structural defect: several detectors search only the entry point's
own body, so a canonical reference implementation that delegates to a helper is
flagged.

- `permit-scan` → 4× HIGH on Uniswap's own `SignatureTransfer.sol` (nonce
  consumed in the private `_permitTransferFrom`); 2× on `AllowanceTransfer.permit`.
- `erc3009-scan` → 4× on Circle's `FiatTokenV2` (**USDC**).
- `xerc20-scan` → the defi-wonderland ERC-7281 reference implementation.
- `checkpoint-scan` → OZ v5 `Votes.sol`, the canonical ERC-5805 base.
- `erc2771-scan` → OZ v5.x `ERC2771Context` (guard compares against a variable,
  `_LENGTH_GUARD_RE` only accepts a numeric literal).
- `governance-scan` → OZ Governor v5 `_executeOperations`.
- `nft-scan` → all four OZ v5 `ERC1155` batch entry points.
- `restaking-scan` → Lido `WstETH.sol`.

**The assertion in `test_evm_precision.py` is correct; the corpus is too narrow.**
The test-coverage audit independently found its `REQUIRED ∪ UNEXERCISED`
bookkeeping accounts for only **33 of the 60** `_PASSES` detectors, with no test
asserting the two sets partition `registered_tools()` — so 27 detectors are
outside the floor's accounting entirely.

**Fix order:** adopt `phase-3-clean-corpus.py` into `tests/evm_clean.py` (this
turns the precision test red), assert the partition, then repair each detector.

---

## 3. Correctness defects outside the floor

### 3.1 `Triage.degraded` is destroyed before it reaches `triage.json` (high)

`triage_workflow.py:734` sets it; `fp_classification.py:706` (3.2.3) and
`triage_output.py:369` (3.2.4) each rebuild the `Triage` **without passing
`degraded=`**, so it resets to `False`. Neither file contains the string
`degraded=`. Verified: `Triage(degraded=True)` → rebuilt → `False`.

An audit where every analyzer binary was missing ships `triage.json` with
`degraded: false` — indistinguishable from a clean codebase, defeating the exact
guarantee the flag exists for. `render.py:1480` independently drops the same
flag plus `StaticAnalysisRun.status`/`error`, so the Markdown renders identically
too.

### 3.2 Mappings are invisible to the semantics layer (high)

`frontend.py:294` `_parse_state_vars` skips every line starting with `mapping(`.
Verified: for a contract with `mapping(address => uint256) balances` and
`uint256 total`, `state_vars` parses as `['total']` only.

Consequence: `conservation_scan` reports bogus `inflation` whenever a debit is
written to a mapping, and `effect_scan` misses the flagship CEI violation
`balances[msg.sender] -= amt` after an external call — the single most important
case each is meant to catch.

### 3.3 `vyper_scan` silently gathers nothing under common paths (high)

`vyper_scan.py:145` intersects `_SKIP_DIRS` with the **absolute** `p.parts`
instead of the repo-relative parts. Verified empirically:

```
checkout under .../clean/myrepo -> 1 .vy source gathered
checkout under .../test/myrepo  -> 0 .vy sources gathered
```

Any checkout whose *ancestor* path contains `test`, `tests`, `lib`, `libs`, `out`,
`cache`, `artifacts`, `vendor`, `venv`, `.venv`, `node_modules` or `.git` yields
zero Vyper sources — a silent total skip, not an error.

### 3.4 Five aggregate detectors never strip comments/strings (high)

Verified by scanning all 60 `_PASSES` modules for `strip_noncode`:

```
['unicode-scan', 'identifier-scan', 'token-scan', 'signature-scan', 'hook-scan']
```

`unicode-scan` is legitimate — it must see raw bytes to find Trojan-Source
controls. The other four match commented-out declarations and string literals as
live code, in both directions (false positives *and* false negatives when a
brace inside a literal unbalances the parse).

### 3.5 `conservation_scan` / `effect_scan` are unreachable (medium)

Neither has `scan_repo`; neither appears in `scan_all._PASSES`,
`cli._SCAN_SPECS` or `mcp_server._SCAN_TOOL_SPECS`. Confirmed:
`conservation-scan` and `effect-scan` are not among the 345 registered CLI
subcommands. `tests/test_scan_all.py::_INTENTIONALLY_UNREGISTERED` describes them
as "opt-in standalone" — **no opt-in path exists.** The other five allowlisted
exclusions all do have CLI entry points. Both also hardcode `file=""` on every
finding, so results are unlocatable and collapse across a multi-file repo.

### 3.6 `p3_facts` substrate (low / info)

`func_bodies` truncates a body at a `}` inside a string literal (verified: 2
lines captured instead of 4). Latent — all 12 adopters strip first — but the
docstring states no precondition and `account_sig_scan` passes
`strip_noncode(raw, strings=False)`, which preserves literals. The migration is
also half-done: 12 detectors import the shared extractor, 12 still carry local
`_func_bodies` copies, against a docstring promising fixes land in one place.

---

## 4. Systemic patterns worth fixing once

Four root causes account for a large share of the 132 findings:

1. **Body-local analysis.** A detector examines only the entry point's own body,
   so any reference implementation that delegates to a helper is flagged (§2).
   Fixing this once — follow one call depth within the file — clears ~8 HIGH FPs.
2. **Per-file analysis.** `stuck_value_scan` builds a fresh Datalog engine per
   source file, so an outflow in another file is invisible.
3. **`fingerprint["framework"]` is a key nothing writes.** It silently disables
   the entire Soroban/Rust branch of `coverage_analysis` and
   `viz_arch_extraction`, and the whole `_SOROBAN_STATIC_FP_RULES` table in
   `fp_classification`. Sibling instances: `fingerprint["sourceFiles"]`,
   `chainChecks` (lives on environment.json), `lifecycle`.
4. **Regex over raw source.** §3.4, plus `spec_conformance_scan` matching
   function declarations against raw lines.

---

## 5. Docs, skills and tests

- **Detector count is stated five different ways** across README / CLAUDE.md /
  docs / commands (58, ~58, 63, ~54, ~53); none matches the live **66**.
- **`scan_all` completeness claim is wrong**: the p3-triage skill asserts it runs
  every checklist detector, but 6 of 66 are deliberately excluded.
- **The subphase skills are unusable as written**: all three instruct
  `set_phase("p3-scan:<group>")` then `scan_all`, but `scan_all` is gated to `p3`
  and is not visible under any `p3-scan:*` phase.
- **Sub-group drift**: `tba-scan` and `erc2771-scan` are documented `p3-scan:aa`
  but gated elsewhere; `taint_scan` is listed in the `p3` table but gated
  `p3-scan:core`; `docs/phases.md` lists 4 of the 6 real exclusions.
- **Test gaps**: nine registered detectors have a `scan_repo` shell no test ever
  executes; six public functions in `bytecode_evm_analysis.py` (142 statements)
  are never executed and never named in a test; the only guard for the
  imperative-shell half of the core/shell contract is vacuous.
- **`validate.py` has no Phase-3 rules at all** — `static-analysis.json` and
  `triage.json` get only the top-level JSON-category check, so an empty `file`,
  `line: 0`, or an arbitrary severity string all pass validation.

---

## 6. Verified clean

- **MCP factory contract holds** for all 63 registered scans — running
  `mod.fold_into_static_analysis(None, mod.scan_repo(repo))` gives zero failures.
- **CLI↔MCP parity holds** (`rounding_scan`/`scan_all` have explicit non-uniform
  CLI handlers).
- **No duplicate** subcommands, fold labels, or `_PASSES` run-tool names.
- **`_solparse.strip_noncode`** is length-preserving and EOF-tolerant as
  documented; line-number fidelity is intact.
- **`scan_all` per-pass isolation** works — one failing pass degrades to an empty
  run without sinking the aggregate.
- **`bytecode_evm_analysis` opcode tables** are correct against the current EVM
  set (PUSH0 `0x5f`, MCOPY `0x5e`, TLOAD/TSTORE `0x5c`/`0x5d`, BLOBHASH `0x49`,
  BLOBBASEFEE `0x4a`), and PUSH-immediate handling never mistakes a data byte for
  a JUMPDEST — checked against real solc 0.8.26 output.
- **`standard_static_analyzers` severity normalisation** routes every wrapper
  through `_normalize_severity` with `rawSeverity` preserved, and every wrapper is
  `which()`-guarded.

---

## 7. Refuted

- `rounding_scan.py:163` "previewWithdraw direction inverted" — neither the
  round-up nor the round-down variant produces any finding, and the named
  `_CALLER_PAYOUT` constant does not exist.
- `effect_scan.py:67` `file=""` — real, but a duplicate of §3.5.

---

## 8. Recommended order

1. Adopt `phase-3-clean-corpus.py` into `tests/evm_clean.py`; assert
   `REQUIRED ∪ UNEXERCISED == registered_tools()`. This makes the floor honest and
   turns the precision test red.
2. Fix the body-local analysis pattern once (§4.1) — clears ~8 HIGH FPs across
   permit / erc3009 / xerc20 / checkpoint / erc2771 / governance / nft.
3. Fix the individually-rooted HIGH FPs: `nft-scan` scope gate, `access-scan`
   guard whitelist, `signature-scan` `\bnonce`, `transient-scan` `false`,
   `randomness-scan` chainid, `async-vault-scan` two-key mappings, `l2-scan` gate.
4. Thread `degraded` through 3.2.3 / 3.2.4 and the renderer (§3.1); pin with a test.
5. Parse mappings in `frontend._parse_state_vars` (§3.2) — unblocks both
   semantics-track passes.
6. Fix `vyper_scan` path handling (§3.3) and add `strip_noncode` to the four
   detectors that need it (§3.4).
7. Reconcile the counts and subphase-skill instructions (§5); add Phase-3 rules
   to `validate.py`.
