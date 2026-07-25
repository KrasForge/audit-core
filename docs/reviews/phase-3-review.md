# Phase 3 (automated triage) — comprehensive review

Review of `src/audit_core/phases/p3_automated_triage/` (88 modules, ~32k LOC) plus
its registration wiring, skills, tests and artifacts.

**Baseline:** full test suite green — 13,412 passed, 32 skipped (`python -m pytest tests/`).
Every defect below is therefore a *gap in coverage*, not a failing test.

---

## 1. Coverage of this review

Reviewed by a 29-agent fleet plus direct verification. The fleet exhausted its
session budget partway, so coverage is uneven and is stated honestly here.

| Area | Files | Reviewed | Findings verified |
|---|---|---|---|
| bytecode_evm_analysis | 1 | ✅ | inventory only |
| standard_static_analyzers | 1 | ✅ | inventory only |
| cross_referencing / correlation / known_exploit | 3 | ✅ | inventory only |
| coverage_analysis / viz / benchmark | 4 | ✅ | inventory only |
| taint / reentrancy / signature_replay / effect / conservation | 6 | ✅ | ✅ partly |
| triage_workflow / triage_output / fp_classification | 3 | ✅ | ✅ |
| patterns substrate (`_solparse`, `p3_facts`, `scan_all`, …) | 8 | ✅ | ✅ |
| oracle / rounding / slippage / mev / vault / accrual | 7 | ✅ | ✅ partly |
| lowlevel / encoding / storage / gas | 10 | ✅ | inventory only |
| crypto / randomness / transient / l2 / bridge / intent | 9 | ✅ | ✅ partly |
| account abstraction | 9 | ✅ | ✅ partly |
| **tokens (erc20/2771/3009/permit/nft/checkpoint/…)** | 10 | ❌ not reached | — |
| **access / proxy / validation / governance / pause / hook** | 8 | ❌ not reached | — |
| **hygiene (pragma/identifier/unicode/arithmetic/…)** | 8 | ❌ not reached | — |
| registration & CLI↔MCP parity | — | ✅ (direct) | ✅ |
| **skills / checklists / docs** | — | ❌ not reached | — |
| **test-coverage audit** | — | ❌ not reached | — |
| **artifacts / models / schema** | — | ❌ not reached | — |

The three unreached *code* batches are still partially covered by the
zero-false-positive sweep in §2.1, which exercises all 60 aggregate detectors.

`docs/reviews/phase-3-raw-findings.json` holds all **89 raw agent findings**.
Only the ones marked verified below were reproduced; **the rest are unverified
leads** — the adversarial verification stage never ran.

---

## 2. Verified findings

### 2.1 HIGH — the zero-false-positive floor is broken

`scan_all` is documented as "a curated zero-false-positive vulnerability sweep",
and `tests/test_evm_precision.py` asserts zero findings on clean contracts. Run
against five *textbook-clean, canonical* contracts, **7 of 60 detectors fire 10
findings, 5 of them HIGH**:

| Detector | Sev | Fires on | Root cause |
|---|---|---|---|
| `signature-scan` | high ×2 | OpenZeppelin-style `ERC20Permit.permit` | `_NONCE_RE = r"\bnonce"` — `\b` fails after `_`, so `_nonces` / `_useNonce` / `userNonce` never match → `missing-nonce`. Separately `_hashTypedDataV4` is matched by neither `_CHAINID_RE` nor `_DS_REBUILD_RE` → `missing-chainid`. |
| `encoding-scan` | high ×2 | canonical OZ `EIP712` domain separator | `eip712-dynamic-member-unhashed` reads `string name` / `string version` from the *type string* while OZ passes pre-hashed `_hashedName` / `_hashedVersion`. |
| `transient-scan` | high ×2 | Uniswap V4 `Lock.sol` | a transient clear is recognised only when the literal argument is `"0"`; the Yul `false` reads as a *set*. Replacing `false` with `0` drops it to 0 findings. |
| `randomness-scan` | high | OZ EIP-712 `_buildDomainSeparator` | `keccak256(… block.chainid …)` is read as block-derived entropy → `weak-randomness`. |
| `l2-scan` | high | plain L1 OTC escrow | `l2-alias-check-missing` has no `has_l2_context` gate and matches any identifier containing `counterpart`, so `msg.sender == counterparty` fires. |
| `async-vault-scan` | high ×2 | canonical ERC-7540 vault | reset regexes can't match a two-key mapping (`claimable[requestId][controller] = 0`) → `double-claim` + `unauthorized-controller`. |
| `rounding-scan` | medium | EIP-4626 `convertToShares` | `convertToShares` is in `_PROTOCOL_CREDIT`, so the spec-*mandated* round-down is reported as "the caller underpays". |
| `identifier-scan` | medium ×2 | constructor param shadowing an immutable | advisory noise |
| `validation-scan` | medium | `Ownable(address initialOwner)` | advisory noise |
| `stuck-value-scan` | medium | escrow crediting `deposits` | advisory noise |

**The assertion in `test_evm_precision.py` is correct; the corpus is too narrow.**
`tests/evm_clean.py` holds 21 clean contracts but none of these shapes: OZ EIP-712,
EIP-1153 transient locks, ERC-4626 conversion, ERC-7540 two-key request mappings,
or ERC-2612 permits using `_useNonce`.

Reproduce: run `scan_all.run_findings` over OZ `Ownable`, a `SafeERC20` escrow, an
ERC-4626 `convertToShares`/`convertToAssets` pair, the OZ EIP-712 domain separator,
and the V4 `Lock` library.

**Fix direction:** add these five shapes to `tests/evm_clean.py::CLEAN` (which will
turn the precision test red), then repair each detector.

### 2.2 HIGH — the `degraded` flag is destroyed before it reaches `triage.json`

`Triage.degraded` exists precisely to distinguish "the scanners found nothing"
from "the scanners never ran" (#1279). `triage_workflow.py:734` sets it correctly:

```python
degraded=_static_analysis_degraded(static_analysis) and not deduped,
```

But both downstream stages rebuild the `Triage` field-by-field **without passing
`degraded=`**, so it silently resets to its `False` default:

- `fp_classification.py:706` (phase 3.2.3)
- `triage_output.py:369` (phase 3.2.4)

Verified: `Triage(degraded=True)` → rebuilt → `degraded == False`.
Neither file contains the string `degraded=` at all.

**Consequence:** an audit where every analyzer binary was missing ships
`triage.json` with `degraded: false` — indistinguishable from a clean codebase.
This defeats the guarantee the flag was added for.

**Fix:** thread `degraded=triage.get("degraded", False)` / `degraded=degraded_in`
through both reconstructions, and add a test asserting the flag survives 3.2.1 →
3.2.4.

### 2.3 MEDIUM — `conservation_scan` and `effect_scan` are unreachable

Both expose `scan_findings` / `build_run` / `fold_into_static_analysis` but have
**no `scan_repo`**, and appear in none of `scan_all._PASSES`, `cli._SCAN_SPECS`, or
`mcp_server._SCAN_TOOL_SPECS`. Confirmed: `conservation-scan` and `effect-scan` are
not among the 345 registered CLI subcommands.

`tests/test_scan_all.py::_INTENTIONALLY_UNREGISTERED` describes them as "opt-in
standalone, folded into static-analysis via `fold_into_static_analysis`" — but
**no opt-in path exists.** The only way to run either is a direct Python import.
The other five allowlisted exclusions (`vyper_scan`, `code_hygiene_scan`,
`process_defect_scan`, `pause_coverage_scan`, `spec_conformance_scan`) *do* all
have CLI entry points, so these two are the outliers, not the pattern.

**Fix:** give each a `scan_repo` and a `_SCAN_SPECS` + `_SCAN_TOOL_SPECS` row, or
state in the allowlist comment that they are library-only.

Related, also verified: both hardcode `file=""` on every emitted finding even
though `parse_sources` carries the source path — so findings are unlocatable and
collapse together across a multi-file repo.

### 2.4 LOW — `p3_facts.func_bodies` truncates at a `}` inside a string literal

```
raw source   → f's body captured as 2 lines (truncated at the `}` in "}")
stripped src → f's body captured as 4 lines (correct)
```

Latent, not live: all 12 current adopters call `strip_noncode` first. But the
docstring states no precondition, and `account_sig_scan` passes
`strip_noncode(raw, strings=False)`, which *preserves* string literals.

**Fix:** document the precondition, or make `func_bodies` skip string spans itself.

### 2.5 INFO — the `p3_facts` migration is half-finished

`p3_facts` bills itself as "the single p3 fact base" so "a parsing fix lands in one
place". In practice 12 detectors import it and **12 still carry their own local
`_func_bodies`** — so a fix to the shared extractor reaches only half the phase.

---

## 3. Verified as clean

- **MCP factory contract holds.** Running the exact factory sequence
  `mod.fold_into_static_analysis(None, mod.scan_repo(repo))` against all **63**
  MCP-registered scans: zero failures.
- **CLI↔MCP parity holds.** `rounding_scan` and `scan_all` look MCP-only by module
  name but have explicit non-uniform CLI handlers (`rounding-scan`, `scan-all`).
- **No duplicate** CLI subcommands, fold labels, or `_PASSES` run-tool names.
- **`_solparse.strip_noncode`** is length-preserving and EOF-tolerant as documented;
  line-number fidelity is intact.
- **`scan_all` per-pass isolation** works — one failing pass degrades to an empty
  run without sinking the aggregate.

---

## 4. Unverified leads

`docs/reviews/phase-3-raw-findings.json` — 89 findings across 11 areas, including
~19 more rated high by the reporting agent. Notable unverified claims worth
triaging first:

- `standard_static_analyzers.py:1420` — `_RE_FUNC_SIG` nested-quantifier
  catastrophic backtracking on bodiless declarations (abstract contracts).
- `standard_static_analyzers.py:1462` — `_strip_comments` is not string-literal
  aware, unbalancing braces and dropping whole contracts from reentrancy analysis.
- `correlation_rules.py:85` — `_files_of` reads keys `threat-model.json` never
  contains, making the whole `in_threat_scope` half of `correlation.dl` dead.
- `cross_referencing.py:383` — `is_zero_coverage` raises `TypeError` on a
  dict-shaped entry.
- `coverage_analysis.py:912` / `viz_arch_extraction.py:335` — Soroban/Rust branches
  unreachable because `fingerprint["framework"]` is a key nothing writes.
- `fp_classification.py:635` — blanket static FP rules applied with no severity
  gate, dismissing Medium findings 3.2.1 deliberately kept.
- `reentrancy_pass.py:205` — cross-function reentrancy on `.call` dropped in the
  graph-backed (default) path.
- `slippage_scan.py:275` — shared `seen` set mutated during unordered set
  iteration makes `spoofable-slippage` order-dependent across processes.

One claim was **refuted**: `rounding_scan.py:163` "previewWithdraw direction is
inverted" — neither the round-up nor the round-down variant produces any finding,
and the named `_CALLER_PAYOUT` constant does not exist.

---

## 5. Recommended order of work

1. Add the five clean shapes to `tests/evm_clean.py`, then fix the 5 HIGH
   false positives in §2.1 — they are what an auditor sees on real client code.
2. Thread `degraded` through 3.2.3/3.2.4 (§2.2) and pin it with a test.
3. Triage the unverified high leads in §4, starting with the two
   `standard_static_analyzers` regex defects.
4. Resolve the `conservation_scan` / `effect_scan` registration gap (§2.3).
5. Complete the review of the three unreached batches (tokens, access, hygiene)
   and the four cross-cutting areas (skills, tests, artifacts, docs).
