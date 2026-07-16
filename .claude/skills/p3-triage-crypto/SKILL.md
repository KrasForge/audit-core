---
name: p3-triage-crypto
description: Phase 3 subphase — the cryptography & cross-chain static detectors (the p3-scan:crypto gating group). Covers crypto precompiles / ZK verifiers / Fiat-Shamir transcripts, cross-chain messaging, Uniswap-V4 hooks, restaking, intents, transient storage, and Vyper-specific checks. Use for a targeted re-run of just these detectors on a target that does on-chain crypto or cross-domain composition; the full triage runs them via scan_all in p3-triage.
---

# Phase 3 subphase — cryptography & cross-chain detectors

The `p3-scan:crypto` gated detectors: on-chain-cryptography and cross-domain-composition bug
classes (precompiles/ZK/Fiat-Shamir, cross-chain messaging, V4 hooks, restaking, intents,
transient storage, Vyper).

**These already run as part of `scan_all` in the parent [`p3-triage`](../p3-triage/SKILL.md).**
Reach for this subphase only to **re-run just this group** on a crypto/cross-chain target —
`set_phase("p3-scan:crypto")`, then run the detectors (or `scan_all` for the whole surface).
Findings fold into `p3_automated_triage/static-analysis.json`; triage via the
**`triage-analyst`** lead.

## Applies when

The target does on-chain cryptography or cross-domain composition — crypto precompiles /
ZK verifiers / Fiat-Shamir, cross-chain messaging, Uniswap-V4 hooks, restaking, intents,
transient storage, Vyper. If none are in the fingerprint, this group is N/A (record why).

## Completeness

Run **every** detector in [`checklist.md`](checklist.md) whose precondition the target
meets; a detector is unrun only when N/A or its binary is absent (these are pure
source-level passes, so absence is rare). Full playbook:
[`../../../docs/phases.md`](../../../docs/phases.md) (p3 section).
