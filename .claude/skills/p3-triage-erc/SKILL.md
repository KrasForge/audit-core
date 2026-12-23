---
name: p3-triage-erc
description: Phase 3 subphase — the ERC & token-standard static detectors (the p3-scan:erc gating group). Covers ERC-20 return-value safety, EIP-2612/Permit2 permits, ERC-4626 vaults, NFTs (721/1155), ERC-3009, ERC-2771 forwarders, ERC-777 hook reentrancy, xERC20, token-bound accounts, and signature flows. Use for a targeted re-run of just the token-standard detectors on a target that implements ERCs; the full triage runs them via scan_all in p3-triage.
---

# Phase 3 subphase — ERC & token-standard detectors

The `p3-scan:erc` gated detectors: token-standard bug classes (ERC-20/permit/4626/NFT/
2612/3009/2771/777/xERC20/TBA/signature).

**These already run as part of `scan_all` in the parent [`p3-triage`](../p3-triage/SKILL.md).**
Reach for this subphase only to **re-run just this group** on a token-standard target —
`set_phase("p3-scan:erc")`, then run the detectors. **`scan_all` is gated to `p3`, so it is not visible under `p3-scan:erc`** — to run the whole surface instead, go back to `set_phase("p3")` first. (#2658)
Findings fold into `p3_automated_triage/static-analysis.json`; triage via the
**`triage-analyst`** lead.

## Applies when

The target implements token standards — ERC-20 / permit / EIP-2612 / ERC-4626 vaults /
NFTs (721/1155) / ERC-3009 / ERC-2771 / ERC-777 / xERC20 / token-bound accounts /
signature flows.
If none of these are in the fingerprint, this group is N/A (record why).

## Completeness

Run **every** detector in [`checklist.md`](checklist.md) whose precondition the target
meets; a detector is unrun only when N/A or its binary is absent (these are pure
source-level passes, so absence is rare). Full playbook:
[`../../../openwiki/pipeline/phases.md`](../../../openwiki/pipeline/phases.md) (p3 section).

## Phases run in order

One phase at a time, and each finishes before the next begins. The phase-order
gate enforces this at the tool boundary, but only against *skipping* a phase —
it has no notion of a phase being IN PROGRESS in another session, so nothing
stops a later phase opening alongside a running one. Do not recommend or start a
later phase "in parallel" with this one; the parallelism this pipeline wants is
fanning out lanes and specialists WITHIN a phase.

The cost is not theoretical. A p6 that starts before p5 finishes does not fail:
`exploit_prep` declares p5's `test-results.json` with `gate: "degrade"`, so it
self-stamps `degraded`, `degraded` is accounted for, and the phase closes on a
run that never saw p5's counterexamples.

And a waiver is never the way past a phase that has not finished. It is for a
tool that does not apply to this target. Waiving another session's open tools
closes out its in-flight work, and it is not told. (#3590)
