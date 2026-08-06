---
name: p3-triage-crypto
description: Phase 3 subphase — the cryptography & cross-chain static detectors (the p3-scan:crypto gating group). Covers crypto precompiles / ZK verifiers / Fiat-Shamir transcripts, cross-chain messaging, Uniswap-V4 hooks, restaking, intents, transient storage, EIP-4844 blob opcodes, and Vyper-specific checks. Use for a targeted re-run of just these detectors on a target that does on-chain crypto or cross-domain composition; the full triage runs them via scan_all in p3-triage.
---

# Phase 3 subphase — cryptography & cross-chain detectors

The `p3-scan:crypto` gated detectors: on-chain-cryptography and cross-domain-composition bug
classes (precompiles/ZK/Fiat-Shamir, cross-chain messaging, V4 hooks, restaking, intents,
transient storage, Vyper).

**These already run as part of `scan_all` in the parent [`p3-triage`](../p3-triage/SKILL.md).**
Reach for this subphase only to **re-run just this group** on a crypto/cross-chain target —
`set_phase("p3-scan:crypto")`, then run the detectors. **`scan_all` is gated to `p3`, so it is not visible under `p3-scan:crypto`** — to run the whole surface instead, go back to `set_phase("p3")` first. (#2658)
Findings fold into `p3_automated_triage/static-analysis.json`; triage via the
**`triage-analyst`** lead.

## Applies when

The target does on-chain cryptography or cross-domain composition — crypto precompiles /
ZK verifiers / Fiat-Shamir, cross-chain messaging, Uniswap-V4 hooks, restaking, intents,
transient storage, EIP-4844 blob opcodes, Vyper. If none are in the fingerprint, this group is N/A (record why).

> **Cross-chain messaging is not in this group.** The two cross-chain-messaging
> detectors — `bridge_scan` and `l2_scan` — are gated to **`p3-scan:core`**, so they
> are invisible under `set_phase("p3-scan:crypto")`. For a bridge / L2 target run
> `set_phase("p3-scan:core")` (or `set_phase("p3")` + `scan_all`) instead; this
> group covers the crypto-primitive side — precompiles, ZK verifiers, Fiat-Shamir,
> hooks, restaking, intents, transient storage, EIP-4844 blob opcodes, Vyper. (#2812)


## Completeness

Run **every** detector in [`checklist.md`](checklist.md) whose precondition the target
meets; a detector is unrun only when N/A or its binary is absent (these are pure
source-level passes, so absence is rare). Full playbook:
[`../../../docs/phases.md`](../../../docs/phases.md) (p3 section).
