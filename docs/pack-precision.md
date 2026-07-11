# Per-pack precision benchmark

Every ecosystem pack already proves each detector fires on its own bad fixture
and stays quiet on its own good fixture (`tests/<pack>_golden.py`,
`test_<pack>_fixtures.py`). That answers "does the detector work on the case it
was written for?" — but a golden good fixture is deliberately minimal and
**single-axis**: it is safe only on *its* category and may legitimately still
contain another category's unsafe pattern (a good `access-control` fixture
doesn't bother to also use checked arithmetic). Running the full registry over
those fixtures is not a clean signal.

This benchmark answers the harder, breadth question: **when every detector in a
pack runs over a contract that is defensive on _all_ axes at once, does anything
fire?** Any hit is a genuine cross-detector false positive — either the
contract is missing a defensive measure, or a detector's heuristic is too
aggressive. It is the "make the packs good, not just many" guard: it stops the
per-ecosystem detector count from growing at the expense of noise.

## What it measures

For each pack, `tests/<pack>_clean.py` exposes `CLEAN: list[str]` — a small
corpus of self-contained, idiomatic contracts written to be safe on every
applicable axis simultaneously (caller/signer checks, checked arithmetic,
guarded division, bounded loops and collections, oracle-staleness checks,
replay-safe signatures, snapshot-based voting power, inflation-safe share math,
checks-effects-interactions ordering, zero-address/zero-amount guards, capped
storage growth, and so on).

`tests/test_pack_precision.py` runs the pack's **entire** detector registry over
each clean contract and asserts **zero** findings. It also asserts that every
pack ships at least three clean contracts and that none of them is a trivial or
empty stub (a benchmark over empty strings would be green for the wrong reason).

## Why it earns its keep

The benchmark is not theoretical — standing it up surfaced real precision bugs
that the single-axis golden fixtures could never expose, because each is a
*cross-detector* interaction:

- **A systemic string-literal false positive in the shared Rust overflow
  scanner** (`rust_wasm/overflow.py`, used by seven packs): amount-like words
  and arithmetic operators inside string literals and comments — a panic
  message like `"fee must be non-negative"`, an oracle pair `"ETH/USD"` — were
  scanned as if they were code, so a contract with no unchecked arithmetic at
  all still tripped the detector. Fixed by stripping string/comment contents
  before the operator scan; the fix improved every scanner-using pack at once.
- The same class of literal-in-string false positive in the Cairo
  arithmetic-precision pass and the Sway pack.
- A cross-test registry-pollution bug in several packs' `test_register_run`
  tests, where detectors registered by one test leaked into another.

None of these were found by weakening a detector to pass — the fixes were either
contract-side (add the missing guard) or narrow detector tightening that
provably still flags the golden bad fixture.

## Scope

All shipped ecosystem packs are benchmarked: Solana, Cairo, Move, CosmWasm,
ink!, Rust/WASM, Soroban, Stylus, Sway, TON (FunC/Tact) and Cardano/Aiken. Each
pack's context builder mirrors its real `from_sources` seam, including TON's
per-file FunC-vs-Tact parser selection.

## The EVM `scan-all` side has the same floor

The EVM source-level passes get the identical all-axes-clean guard, one layer up
from the [`detector-benchmark`](detector-benchmark.md). The labeled
`detector-benchmark` corpus proves precision and recall per shape, but every
"clean" case there is deliberately minimal and single-axis. `tests/evm_clean.py`
(`CLEAN: list[str]`) instead holds a handful of fully-defensive, idiomatic
Solidity contracts -- a token vault, an oracle-priced lending market, a
staking-rewards contract, a snapshot governor with a timelock, an
inflation-safe ERC4626 wrapper, and an upgradeable EIP-712 signature escrow --
each written to be safe on every axis the ~35 `scan_all` passes check at once
(access control, checked/SafeCast arithmetic, full Chainlink oracle validation,
bounded loops, CEI + reentrancy guards, SafeERC20, slippage/deadline swaps,
storage gaps + `_disableInitializers`, ERC4626 virtual-shares inflation guards,
chain-id-bound EIP-712 signatures with a consumed nonce, and an EIP-1271 path).
`tests/test_evm_precision.py` runs the full `scan_all` pass set over each and
asserts **zero** findings, with a per-pass summary, a vacuous-corpus guard, and a
positive control (an unsafe companion still trips several passes). The same
fix-the-contract-before-the-detector rule applies, and any pass tightened must
keep its `detector-benchmark` labels green (`test_seed_corpus_full_recall`).

## The rule when a clean contract trips a detector

1. **Prefer fixing the contract.** A firing usually means the "clean" contract
   is missing a defensive measure that idiomatic code would have; add the guard,
   bound, or ordering that mirrors the golden good fixture.
2. **Only then consider tightening the detector**, and only if it fires on
   unambiguously-safe idiomatic code (a genuine precision gap). Any detector
   change must keep flagging that detector's golden bad fixture —
   `test_<pack>_fixtures.py` is the gate. Never relax a heuristic merely to make
   the corpus pass.

## Running it

```
python -m pytest tests/test_pack_precision.py -q
```

`test_precision_summary` prints a live per-pack table (detector count, clean-
corpus size, total findings) so a regression is easy to localize:

```
pack-precision summary (detectors, clean-corpus size, findings):
  solana     detectors= 26  clean_corpus= 7  findings=0
  cairo      detectors= 23  clean_corpus= 7  findings=0
  move_lang  detectors= 23  clean_corpus= 7  findings=0
  cosmwasm   detectors= 23  clean_corpus= 7  findings=0
  ink        detectors= 24  clean_corpus= 7  findings=0
  rust_wasm  detectors= 22  clean_corpus= 7  findings=0
  soroban    detectors= 24  clean_corpus= 7  findings=0
  stylus     detectors= 24  clean_corpus= 7  findings=0
  sway       detectors= 24  clean_corpus= 7  findings=0
  ton        detectors= 24  clean_corpus= 7  findings=0
  cardano    detectors= 23  clean_corpus= 7  findings=0
```

The whole-suite assertion is simply that the grand total of findings across
every pack's clean corpus is zero.

## Extending it

- **A new clean contract**: append an all-axes-defensive contract string to the
  target pack's `CLEAN` list. Keep it substantive (a real declaration block, not
  a stub) — the harness rejects trivial entries.
- **A new pack**: add `tests/<pack>_clean.py` with `CLEAN`, then register a
  `PackSpec(name, all_detectors, ctx_builder, CLEAN)` in
  `tests/test_pack_precision.py`. The `ctx_builder` must mirror the pack's real
  `DetectorContext.from_sources` seam.
