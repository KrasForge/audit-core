# Runnable per-protocol invariant fuzz harness

Fuzzing finds accounting and state-machine bugs manual review misses, and most
contestants skip per-protocol invariant setup because it is tedious. This
generator emits a ready-to-run Foundry invariant suite seeded with the
protocol's real functions, actors, and invariants, so the tedious part is done.

It is a Phase 5 capability. Phase 2 discovers invariants and Phase 5 scaffolds
handlers; this makes them compile and run.

## Supported inputs

- The target repository (in-scope Solidity under `src/` and `contracts/`).
- The run's `invariants.json` (accounting, authorization, lifecycle, economic).
- Optionally a named target contract; otherwise the contract with the most
  state-changing entry points is chosen.

## Commands

| Command | Purpose |
|---|---|
| `audit-core gen-invariants <repo>` | Generate the suite, record it in `test-workspace.json`. Add `--run` to run it. |
| MCP `gen_invariants` | Same, with `run_forge` to run. |

## What is generated

Two files under `<repo>/test/audit-core/`:

- `Handler.sol`: extends forge-std `Test`, holds the target and a shared actor
  set. Each state-changing entry point gets a handler function that selects a
  pranked actor, bounds its uint inputs, fills address parameters with the actor
  and other types with safe defaults, and calls the target. View and pure
  functions are skipped.
- `Invariants.t.sol`: a setUp that deploys the target, wires the handler as the
  fuzz target, funds the actors with `vm.deal`, and restricts the fuzzer to the
  handler's state-changing selectors via `targetSelector`. Each discovered
  invariant that carries a Solidity expression is asserted; expressionless
  invariants become clearly-marked TODO stubs so the suite stays compilable.

## Invariant template library

So the suite carries real assertions even without an `invariants.json`, the
generator seeds protocol-type invariant templates detected from the target's own
source (`invariant_library.library_invariants`). Each template is a Solidity bool
expression over standard getters, and detection is gated on the getters actually
present in the target, so every emitted expression compiles:

| Protocol | Detected by | Invariant |
|---|---|---|
| ERC20 | `ERC20`, or `totalSupply` + `balanceOf` | `balanceOf(address(this)) <= totalSupply()` (no balance exceeds supply) |
| ERC4626 | `ERC4626` / `convertToAssets` / `convertToShares` | `convertToAssets(totalSupply()) <= totalAssets()` (share solvency) and `convertToShares(convertToAssets(1e18)) <= 1e18` (a round trip creates no value) |
| AMM | `reserve0` + `reserve1` + `kLast` | `reserve0() * reserve1() >= kLast()` (the constant product only grows) |
| Lending | `totalBorrows` / `totalBorrow` + `totalSupply` / `getCash` | `totalBorrows() <= totalSupply()` (borrows do not exceed supplied principal) |
| Staking rewards | `accRewardPerShare` / `rewardPerTokenStored` + `rewardDebt` / `userRewardPerTokenPaid` | the reward index is monotonic non-decreasing across interactions (`rewardPerToken() >= _lastRewardPerToken`) — a decrease is a reward-accounting error — and `earned()` summed over holders `<= rewardsFunded` (conservation; see [bug class 23](bug%20classes/23-reward-emissions-accounting.md)) |
| Governance / ve | `ERC20Votes` / `checkpoints` / `getPastVotes` / `getPastTotalSupply` | `getPastVotes(a, b) <= getPastTotalSupply(b)` (no account's snapshot power exceeds the snapshot supply) and checkpoint block numbers are strictly increasing (see [rows 10.6–10.8](bug%20classes/10-governance-and-voting.md)) |
| Lending / liquidation | `totalCollateral` / `totalDebt` / `getAccountLiquidity` / `healthFactor` | aggregate collateral value `>=` aggregate debt (no protocol-level bad debt) and a liquidation never leaves the target *less* healthy than before (liquidation-monotonicity; see [class 24](bug%20classes/24-liquidation-and-bad-debt.md)) |
| Perps / derivatives | `openInterestLong` / `openInterestShort` / `maxOpenInterest` + a vault/collateral getter | `openInterestLong() + openInterestShort() <= maxOpenInterest()` (caps hold) and `vaultBalance() >= traderCollateral() + insuranceFund()` (solvency; see [class 25](bug%20classes/25-perpetuals-derivatives.md)) |

A vault, being an ERC20, gets both the ERC4626 and the ERC20 invariants. The
library invariants are appended to any artefact-supplied invariants and
deduplicated by both expression and id, so a template an `invariants.json`
already provides is not emitted twice. Seeding can be turned off with
`seed_library=False` on `generate_from_repo`.

## Running and ingestion

With `--run`, the suite is executed with `forge test` when Foundry is present.
Failing invariants are parsed and folded into `test-results.json` as violations
(property, method, tool, counterexample, high severity) plus a summary test run,
matching the dynamic-results shape the Phase 5 pipeline already ingests. When
Foundry is absent the run skips gracefully; the failure parser is covered
directly, so a seeded violation is caught without the toolchain.

The generated files are recorded in `test-workspace.json` (a handler scaffold
entry plus the file paths under `invariantHarnesses`).

## Testing

Each stage has fixtures: the handler and invariant generators; the realistic
setup wiring; the failure parser and run integration; the file writing and
manifest; and a self-contained `MiniVault` with a seeded accounting bug that
asserts the emitted suite is structurally compile-ready and that the seeded
violation is caught. A `forge build` plus `forge test` integration test runs
when Foundry is installed and skips otherwise.
