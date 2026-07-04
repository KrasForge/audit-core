# Rounding and precision-direction analyzer

A large share of DeFi highs are rounding-direction bugs: a division that rounds
in the caller's favour lets an attacker skim dust repeatedly, precision loss lets
shares mint for free, or a first depositor inflates the share price. Slither does
not report these. This analyzer is a Phase 3 static pass (regex plus light
structural parsing, no compiler) that locates rounding sites, decides who the
rounding benefits, and flags the caller-favourable cases and the known-bad
precision shapes.

## Supported inputs

- A target repository. The analyzer reads the in-scope Solidity under `src/` and
  `contracts/`, skipping vendored libraries and test directories.

## Commands

| Command | Purpose |
|---|---|
| `audit-core rounding-scan <repo>` | Scan and fold findings into `static-analysis.json`. |
| MCP `rounding_scan` | Same, returning the merged artefact. |

Both merge a `rounding-scan` run into the existing static-analysis artefact, so
the findings flow through the triage and severity pipeline like any other run.

## How it works

1. Rounding sites. Every division, mul-div-style helper call (`mulDiv`,
   `mulDivUp`, `ceilDiv`, ...), and share/asset conversion is located, skipping
   comments, imports, and pragmas.
2. Direction. Plain integer division and a default `mulDiv` round floor;
   `mulDivUp` / `ceilDiv` / `divUp`, an explicit `Math.Rounding.Up`, and the
   `+ denominator - 1` idiom round ceil; `mulDivDown` / `Rounding.Down` round
   floor.
3. Who benefits. Each site is attributed to its enclosing function. The function
   name decides whether its value credits the caller (mint, withdraw, redeem,
   quote-out, convertToAssets) or the protocol (fee, debt, collateral, borrow,
   previewMint, convertToShares); protocol keywords win ties, so `withdrawFee`
   is protocol income. Rounding should favour the protocol: a value credited to
   the caller must round down and a value owed to the protocol must round up. A
   caller-credit that rounds up, or a protocol-credit that rounds down, is
   flagged with a rationale.
4. Known-bad shapes. Four precision-loss patterns are detected directly:
   division before multiplication (`a / b * c`); an `unchecked` block mixing
   division and subtraction; a zero-supply first-deposit branch with no
   minimum-shares or decimals-offset mitigation; and a round-trip
   assets-to-shares-to-assets conversion within one function.

## Output

Findings are `StaticAnalysisFinding`s appended to `static-analysis.json`:

- Each is tagged DASP-3 (Arithmetic) in its description with a one-line rationale
  for why the rounding favours the attacker.
- Severity reflects impact (first-depositor inflation is high; the rest medium).
- Confidence is set so the high-signal shapes promote and the noisier ones are
  demoted rather than dropped. Division-before-multiplication uses the
  `divide-before-multiply` detector name, which the triage pipeline already
  treats as a promotion-eligible high-signal detector.

## Testing

Precision is the product, so every heuristic has fixtures: direction inference
over each helper and idiom; the beneficiary classification and its flag rule;
each known-bad shape flagging on a bad fixture and staying silent on the safe
variant; and a golden good/bad corpus (ERC4626 payout rounding, fee math,
first-depositor inflation, division ordering, round-trip conversion) asserting
that only the bad contracts flag.
