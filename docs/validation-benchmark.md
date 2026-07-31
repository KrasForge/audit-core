# Validation benchmark — 4 contest targets

audit-core is validated against four published contests with graded ground
truth. The headline is counter-intuitive and drives the roadmap: **detection is
far better than assumed; the recall bottleneck is severity calibration and
promotion/consolidation, not detection capability.** (#1978)

Each target ran through the pipeline, and we adjudicated the results against the
graded High/Medium set **at the mechanism level**, not by title or theme.

## Targets & results

| Target | Ecosystem | Graded | Result |
|---|---|---|---|
| Coinbase Smart Wallet (C4 2024-03) | AA / smart wallet | 1H + 2M | 1 substance match, **0 severity-correct**; H-01 scattered across 2 lower-rated findings |
| Karak Restaking (C4 2024-07) | restaking / vault | 4H + 5M | **1/9** clean (F-005 High + PoC); H-03/M-02 captured in suspicious-sites but not promoted |
| Revert Lend (C4 2024-03) | Uniswap-v3 LP lending | 6H + 25M | **1/6 H** (R-01=H-04, PoC); R-03 argued a theft down to griefing |
| LEND / tenfinance Lend-V2 (Sherlock 2025-05) | cross-chain lending | 24H | **18/24 detected at mechanism level; only 5 rated High; 13 demoted; 6 missed** |

## The key finding — LEND overturns the "needs a world model" thesis

We expected the cross-chain target to score near zero without a structured
multi-instance model. Instead the agent layer improvised the cross-chain
reasoning and **detected 18 of 24 Highs**, including deeply cross-chain ones:
wrong seize exchange rate across chains, liquidate-without-paying, the `srcEid`
gate, seize-as-borrow, and same-chain-storage-on-cross-chain-repay. But it
demoted **13 correct Highs** to Medium, Low or Informational, so the report
*surfaced* only 5. Fixing severity and promotion converts that report from 5 to
about 18 Highs **with zero new detection**.

The 6 genuine misses (H-2 / H-11 / H-12 / H-13 / H-15 / H-17) are subtle
accounting-**order** and tracking bugs. They are enumeration and depth gaps, not
cross-chain-representation gaps.

## Prioritised fixes (and where they landed)

1. **Severity calibration** (#1972 / #1964) — highest ROI, because one target
   buried 13 Highs. Anchor severity to impact × reachability from the confirmed
   mechanism rather than to PoC-presence or confidence hedges, and wire
   trust-boundary and impact context into p7.
2. **Promotion / consolidation** (#1973 / #1965) — surface and dedupe the
   captured-but-buried findings. Promote each distinct `(file, mechanism,
   impact)` suspicious-site to a candidate finding with its own severity.
3. **Depth ≫ breadth + self-refutation** (#1976) — the "argued-benign" Highs. Add
   a refutation pass that tries to falsify each safe or benign conclusion.
4. **Negative-space / spec-conformance** (#1980 / #1979) — the missing-mechanism
   and wrong-policy misses (H-2 stuck reward; H-12/H-17 wrong basis or ignored
   liquidation).
5. **Cross-chain world model** (#1977) — a consistency and completeness
   enhancement, **deferred** because detection is not the gap: structured
   deployment set, message catalog, cross-instance invariants, two-instance
   harness.

## Regression fixtures

The four targets are encoded as regression fixtures in
[`tests/validation_targets.py`](../tests/validation_targets.py), exercised by
[`tests/test_validation_benchmark.py`](../tests/test_validation_benchmark.py).
They pin one invariant: **a mechanism found at any confidence must be surfaced at
≥ its graded severity.** Given the correct classification, the severity model
never calibrates a graded High below High. This guards #1972 and #1964 together,
so the buried-High regression cannot recur silently. Cross-chain and single-chain
findings are scored as separate cohorts.

The fixtures assert **calibration floors, not detection**, so the leakage caveat
below does not affect them.

### Leakage caveat

The three 2024 C4 targets are pre-cutoff, and LEND (2025-05) is lower-leakage.
Prefer post-cutoff targets such as Fluid DEX v2 for future *detection*
measurement, once their findings publish. Because the shipped fixtures measure
calibration floors rather than detection recall, leakage does not affect what
they guard.
