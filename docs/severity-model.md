# Severity model

Phase 7 calibrates each confirmed finding to a defensible, consistent severity —
**impact × likelihood** — not gut feel. The machinery lives in
`src/audit_core/phases/p7_severity_triage/`; this is the rubric it applies.

## Impact

What a successful exploit costs: funds at risk (and whose), protocol solvency, governance
capture, griefing/DoS, or data/soundness. Use the value-flow map from fingerprinting to
size it concretely.

## Likelihood

Preconditions, attacker capital required, whether the attack is **net-profitable** (weight
the economics from Phase 6 — an explicit "not profitable" verdict genuinely lowers
severity; an *absent* economics block does not), repeatability, and whether a working PoC
exists.

## The ladder

Map to Critical / High / Medium / Low / Informational. Prefer the pipeline's calibrated
confidence score as a prior; override only with an explicit, written reason.

## Rules

- Be consistent: two findings with the same impact and likelihood get the same severity.
  State the rubric you applied.
- A finding with **no reproducing PoC** and only a lone detector hit is not High — say what
  evidence would raise it.
- Never inflate an unknown into Medium/High; when uncertain, assign the lower band and list
  what would confirm the higher one.
- Distinguish **trusted-by-design** (documented admin power) from a **trust bug**
  (unintended). Record trusted-admin assumptions so platform disputes are defensible.

## Platform rubrics

`severity_calibration` applies the target platform's conventions (Immunefi payout bands,
Sherlock loss floors, Code4rena severity rules) and scores duplicate-likelihood against
the historical-findings corpus, so submissions are framed the way the platform expects.

Output: per finding — severity, confidence, the impact/likelihood reasoning in a sentence
or two, and the single biggest factor that would move it up or down →
`triaged-findings.json`.
