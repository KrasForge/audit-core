# 10. Governance & Voting

Canonical bug class IDs: `governance-attack`

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 10.1 | Flash-loan governance attack | Borrow governance tokens → vote/propose → return in same block | ✅ | `governance-attack` + `flash-loan` categories |
| 10.2 | Proposal front-running | Attacker sees proposal in mempool, buys tokens before snapshot block | ✅ | `build_governance_risks` — snapshot-at-creation vs future-block detection |
| 10.3 | Quorum manipulation | Delegating / undelegating to artificially reach or block quorum threshold | ✅ | `build_governance_risks` — quorum totalSupply vs snapshot detection |
| 10.4 | Execution delay bypass | Emergency function or propose-execute in same block without timelock | ✅ | `build_governance_risks` — execute-without-timelock detection |
| 10.5 | Vote double-counting | Delegation + direct vote counted twice, or cross-chain governance double-vote | ✅ | `build_governance_risks` — delegate+vote co-occurrence, cross-chain vote detection |
| 10.6 | Checkpoint binary-search off-by-one | `getPastVotes` / `balanceOfAt` returns the wrong checkpoint at a block boundary (`>=` vs `>`, `lower`/`upper` bound, empty-history default) → voting power is read from the wrong block | ❌ | Manual — accounting review `4.2` + business-logic `4.15`; LLM (2.1.4) |
| 10.7 | ve-token decay / lock math | Voting power fails to decay as designed — slope/bias checkpoint drift, `unlockTime` rounded to the week the wrong way, or a re-lock/extend path that under- or over-counts escrow power | ❌ | Manual — accounting review `4.2`; boundary-fuzz (5B) |
| 10.8 | Delegation checkpoint not moved on transfer | Transferring the underlying token doesn't move the delegatee's checkpoint (missing `_moveVotingPower` on `_afterTokenTransfer`) → stale or double-counted delegated power | ❌ | Manual — accounting review `4.2` + business-logic `4.15`; LLM (2.1.4) |

## Detection Approach for Gaps

**10.2–10.5:** These are largely logic-level bugs that depend on the governance implementation's design. Static detection is limited to:
- **10.2**: Check if snapshot is taken at proposal creation (`proposalSnapshot`) or at a future block
- **10.3**: Check if quorum is computed from `totalSupply` (manipulable via burns) or from a snapshot
- **10.4**: Check if privileged functions bypass the timelock queue; detect `executeTransaction` without delay check
- **10.5**: Check if vote counting deduplicates delegated votes; detect cross-chain vote aggregation without dedup

These are strong candidates for the deterministic threat-hypothesis generation pass (Phase-2.1.7 `adversary-hypotheses`).

**10.6–10.8 — Checkpoint / ve accounting:** The `ERC20Votes` / `ERC20Snapshot` / vote-escrow checkpoint machinery (Curve/Compound-style `checkpoints[]`, `getPastVotes`, `balanceOfAt`, slope/bias) is a recurring source of findings and has no dedicated detector — reviewed in `4.2 accounting` and `4.15 business-logic`. Confirm the binary search returns the checkpoint *at or before* the queried block with the intended boundary, that every mint/burn/transfer moves the delegatee's checkpoint, and that escrow power decays on the intended schedule. The Phase-5 vote-checkpoint invariant template (`gen-invariants`) asserts `getPastVotes(a, b) <= getPastTotalSupply(b)` and monotonic checkpoint blocks under the fuzzer.
