# Phase 3 subphase — Automated triage — cryptography & cross-chain detectors · tool checklist

> **Generated** from the live MCP + external-tool registries by `.claude/skills/_generate_phase_checklists.py`. Do not edit by hand — re-run the generator after changing the tool surface, then commit.

Call `set_phase("p3-scan:crypto")` first. **Run every tool below whose precondition the target meets** — route by what p1 fingerprinting and the p2 threat model found (protocol category, ERCs, upgrade model, cross-chain/bridge surface, oracle/AMM usage). A tool is left unrun only when it is genuinely **N/A** for the target (record why) or its external binary is **absent** (it no-ops with a `skippedReason`). Close the subphase by reconciling **run / N/A / skipped**. Lead: `triage-analyst` · command: `/triage`.

> **Subphase of `p3-triage`.** These are the `p3-scan:crypto` gated detectors. They already run as part of `scan_all` in the parent `p3-triage` skill — opt into this group with `set_phase("p3-scan:crypto")` only for a **targeted re-run** of just these detectors. **Applies when** the target does on-chain cryptography or cross-domain composition — crypto precompiles / ZK verifiers / Fiat-Shamir, cross-chain messaging, Uniswap-V4 hooks, restaking, intents, transient storage, Vyper.

## MCP tools (11)

- [ ] `attested_settlement_scan` — Phase 3.1.49 — off-chain-attested reward settlement / Merkle-distributor safety (live root swappable with no timelock/delay → retroactive dilution/redirect, claim payout to msg.sender/arbitrary `to` instead of the proof-committed earner, index-only nullifier replayable across root updates, deadline-less unclaimed-funds sweep seizing valid claims).
- [ ] `checkpoint_scan` — Phase 3.1.46a — governance checkpoint accounting (hand-rolled checkpoint binary-search off-by-one vs OZ Checkpoints; ERC20Votes transfer hook that never moves delegated voting power).
- [ ] `code_hygiene_scan` — Phase 3.1 — code-hygiene class 34 dedicated pattern-matches: evaluation-order-dependent statements (34.3) and hardcoded constants / magic numbers (34.6). Low severity. The wrapped-tool rows (34.1/34.2/34.4/34.5/34.7/34.8) are normalized inside standard_static_analyzers.
- [ ] `fiat_shamir_scan` — Phase 3.1.50 — Fiat-Shamir transcript-completeness (taxonomy 16.7, the "Frozen Heart" class). For a PLONK / Halo2 / Nova / Bulletproofs verifier, enumerate the values the challenge transcript should absorb (all public inputs + every prover commitment / round message) and flag any not absorbed before its challenge is drawn (fiat-shamir-incomplete-transcript). When the transcript can't be statically reconstructed, emit a fiat-shamir-review-checklist (absorbed-vs-expected) for 4.19 / 5.12 expert review rather than a false pass. Groth16 has no Fiat-Shamir transform → no finding. Maps to zk-proof-forgery.
- [ ] `hook_scan` — Phase 3.1.35 — Uniswap V4 / singleton-AMM hook safety (callback auth, unsettled deltas, permission mismatch).
- [ ] `intent_scan` — Phase 3.1.40 — ERC-7683 cross-chain intent settlement safety (unvalidated filler data, unbound settlement oracle, missing deadline enforcement, filler-controlled repayment).
- [ ] `precompile_crypto_scan` — Phase 3.1.49 — crypto-precompile / on-chain-verifier missing guards (BN254 0x06/0x07/0x08 unchecked success flag / pairing not required == 1 / point not on-curve, BLS12-381 EIP-2537 subgroup check missing, P-256 RIP-7212 low-s / pubkey not validated, WebAuthn challenge not bound, ZK proof with no nullifier / public input not context-bound). The soundness half (correct pairing equation / Fiat-Shamir / trusted setup) stays 4.19 review.
- [ ] `process_defect_scan` — Phase 3.1 — Process-defect class 36 folded into static-analysis.json.
- [ ] `restaking_scan` — Phase 3.1.39 — restaking / LST-LRT safety (withdrawal-queue accounting, exchange-rate donation, slashing rounding, delegation share math, collateral depeg).
- [ ] `transient_scan` — Phase 3.1.48 — Transient-storage (EIP-1153) failure modes (TSTORE lock/flag not cleared on every exit path so it persists within the tx, transient approval/auth surviving intra-tx).
- [ ] `vyper_scan` — Phase 3.1.47 — Vyper compiler version-advisory (known-bad @nonreentrant range 0.2.15-0.3.0, floating version pragma).

## External binaries this phase invokes (0)

From `tools_report` / the Phase-0 pre-flight. A missing binary degrades gracefully (its tool records a `skippedReason`); install it to un-degrade.

_(none — these are pure source-level detectors; no external binary)_
