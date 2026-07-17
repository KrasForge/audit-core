# Validation benchmark — 4 contest targets

audit-core is validated against four published contests with graded ground
truth. The headline is counter-intuitive and drives the roadmap: **detection is
far better than assumed; the recall bottleneck is severity calibration and
promotion/consolidation, not detection capability.** (#1978)

Each target was run through the pipeline and adjudicated against the graded
High/Medium set **at the mechanism level** (not by title/theme).

## Targets & results

| Target | Ecosystem | Graded | Result |
|---|---|---|---|
| Coinbase Smart Wallet (C4 2024-03) | AA / smart wallet | 1H + 2M | 1 substance match, **0 severity-correct**; H-01 scattered across 2 lower-rated findings |
| Karak Restaking (C4 2024-07) | restaking / vault | 4H + 5M | **1/9** clean (F-005 High + PoC); H-03/M-02 captured in suspicious-sites but not promoted |
| Revert Lend (C4 2024-03) | Uniswap-v3 LP lending | 6H + 25M | **1/6 H** (R-01=H-04, PoC); R-03 argued a theft down to griefing |
| LEND / tenfinance Lend-V2 (Sherlock 2025-05) | cross-chain lending | 24H | **18/24 detected at mechanism level; only 5 rated High; 13 demoted; 6 missed** |

## The key finding — LEND overturns the "needs a world model" thesis

The cross-chain target was expected to score near-zero without a structured
multi-instance model. Instead the agent layer improvised the cross-chain
reasoning and **detected 18 of 24 Highs** — including deeply cross-chain ones
(wrong seize exchange rate across chains, liquidate-without-paying, `srcEid`
gate, seize-as-borrow, same-chain-storage-on-cross-chain-repay). But **13
correct Highs were demoted** to Medium/Low/Informational, so the report
*surfaced* only 5. Fixing severity + promotion converts that report from 5 → ~18
Highs **with zero new detection**.

The 6 genuine misses (H-2 / H-11 / H-12 / H-13 / H-15 / H-17) are subtle
accounting-**order** / tracking bugs — enumeration/depth gaps, not
cross-chain-representation gaps.

## Prioritised fixes (and where they landed)

1. **Severity calibration** (#1972 / #1964) — highest ROI (13 buried Highs on one
   target). Anchor severity to impact × reachability from the confirmed
   mechanism, not to PoC-presence / confidence hedges; wire trust-boundary /
   impact context into p7.
2. **Promotion / consolidation** (#1973 / #1965) — surface + dedupe the
   captured-but-buried findings; promote each distinct `(file, mechanism,
   impact)` suspicious-site to a candidate finding with its own severity.
3. **Depth ≫ breadth + self-refutation** (#1976) — the "argued-benign" Highs; a
   refutation pass that tries to falsify each safe/benign conclusion.
4. **Negative-space / spec-conformance** (#1980 / #1979) — the missing-mechanism
   and wrong-policy misses (H-2 stuck reward; H-12/H-17 wrong basis / ignored
   liquidation).
5. **Cross-chain world model** (#1977) — a consistency/completeness enhancement,
   **deferred** (detection isn't the gap): structured deployment set, message
   catalog, cross-instance invariants, two-instance harness.

## Regression fixtures

The four targets are encoded as regression fixtures in
[`tests/validation_targets.py`](../tests/validation_targets.py), exercised by
[`tests/test_validation_benchmark.py`](../tests/test_validation_benchmark.py).
The invariant they pin: **a mechanism found at any confidence must be surfaced at
≥ its graded severity** — i.e. the severity model, given the correct
classification, never calibrates a graded High below High. This guards #1972 and
#1964 together, so the buried-High regression can't recur silently. Cross-chain
and single-chain findings are scored as separate cohorts.

The fixtures assert **calibration floors, not detection**, so they are immune to
the leakage caveat below.

### Leakage caveat

The three 2024 C4 targets are pre-cutoff; LEND (2025-05) is lower-leakage. Prefer
post-cutoff targets (e.g. Fluid DEX v2) for future *detection* measurement once
their findings publish. Because the shipped fixtures measure calibration floors
rather than detection recall, leakage does not affect what they guard.
