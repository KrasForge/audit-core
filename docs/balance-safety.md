# Balance-assumption and forced-ether pass

A contract cannot refuse ether. `selfdestruct` forces a transfer with no code
run, a miner can direct a block reward to any address, an address can be pre-funded
before its code is deployed, and any token holder can donate. Code that reads
`address(this).balance` (or a `balanceOf` reading) and treats it as a trustworthy
accounting figure is therefore manipulable. A Phase 3 source-level pass that folds
findings into the triage flow.

## Detectors

- `self-balance-accounting`: `address(this).balance` used adjacent to a
  comparison (`<` `>` `<=` `>=`) or an arithmetic operator (`+ - * /`), for
  example `require(address(this).balance >= totalDeposits)` or a profit computed
  as `address(this).balance - totalDeposits`. A bare sweep
  (`payable(x).transfer(address(this).balance)`), a plain `return
  address(this).balance;`, and a simple assignment are not flagged.
- `strict-balance-equality`: a strict `==` / `!=` equality against
  `address(this).balance` or a `balanceOf(...)` reading, such as
  `token.balanceOf(address(this)) == 0`. An inequality bound is not flagged here;
  it belongs to the accounting shape.

## Why it matters

Any invariant of the form "the contract's balance equals (or is at least) what I
think I am holding" can be pushed off by an attacker who force-sends a single wei.
A strict equality is the most brittle: a `require(balance == expected)` gate can
be bricked permanently by a one-wei donation, and share-price or reward math keyed
on a raw `balanceOf(address(this))` can be inflated by a donation (the classic
first-depositor and vault-inflation setups). Trusting the live balance also
undermines "sweep the difference" refund logic, letting an attacker skim forced
ether that the accounting never expected.

## Safe patterns

- Track credited amounts in a state variable updated on every deposit and
  withdrawal, and reconcile against that internal figure rather than the live
  balance.
- Replace strict equality with a bound (`>=` / `<=`) over the tracked amount, and
  treat any excess as unaccounted (sweepable) rather than as a correctness signal.
- For vault share math, cache the accounted total assets instead of reading
  `balanceOf(address(this))` at valuation time, or apply a virtual-shares / dead-
  shares mitigation.

## Commands

| Command | Purpose |
|---|---|
| `audit-core balance-scan <repo>` | Fold balance-assumption findings into `static-analysis.json`. |
| MCP `balance_scan` | Same, returning the merged artefact. |

The pass also runs as part of `audit-core scan-all`.

## Output

`StaticAnalysisFinding`s tagged `balance-safety`: `self-balance-accounting` at
medium severity and medium confidence, `strict-balance-equality` at medium
severity and low confidence (equality is occasionally intentional in view
helpers), appended as a `balance-scan` run so they flow through the triage and
severity pipeline.

## Testing

Golden fixtures cover a self-balance comparison, self-balance arithmetic, a strict
equality against `address(this).balance`, a strict equality against
`balanceOf(address(this))`, and the quiet cases (a sweep, a bare read, and an
assignment). The CLI and MCP paths are covered end to end.

## Limitations

The pass is line-oriented and heuristic. It reports at most one shape per line and
keys on an operator being adjacent to the balance token, so a balance read into a
local and compared several lines later, or a comparison split across lines, is
missed. It does not distinguish a genuine forced-ether risk from an intentional
design that accounts for donations, so confidence is deliberately conservative.
