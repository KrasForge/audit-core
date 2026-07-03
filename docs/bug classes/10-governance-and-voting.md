# 10. Governance & Voting

Canonical bug class IDs: `governance-attack`

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 10.1 | Flash-loan governance attack | Borrow governance tokens → vote/propose → return in same block | ✅ | `governance-attack` + `flash-loan` categories |
| 10.2 | Proposal front-running | Attacker sees proposal in mempool, buys tokens before snapshot block | ✅ | `build_governance_risks` — snapshot-at-creation vs future-block detection |
| 10.3 | Quorum manipulation | Delegating / undelegating to artificially reach or block quorum threshold | ✅ | `build_governance_risks` — quorum totalSupply vs snapshot detection |
| 10.4 | Execution delay bypass | Emergency function or propose-execute in same block without timelock | ✅ | `build_governance_risks` — execute-without-timelock detection |
| 10.5 | Vote double-counting | Delegation + direct vote counted twice, or cross-chain governance double-vote | ✅ | `build_governance_risks` — delegate+vote co-occurrence, cross-chain vote detection |

## Detection Approach for Gaps

**10.2–10.5:** These are largely logic-level bugs that depend on the governance implementation's design. Static detection is limited to:
- **10.2**: Check if snapshot is taken at proposal creation (`proposalSnapshot`) or at a future block
- **10.3**: Check if quorum is computed from `totalSupply` (manipulable via burns) or from a snapshot
- **10.4**: Check if privileged functions bypass the timelock queue; detect `executeTransaction` without delay check
- **10.5**: Check if vote counting deduplicates delegated votes; detect cross-chain vote aggregation without dedup

These are strong candidates for LLM-assisted threat hypothesis generation (Phase 2.1.4 `--llm`).
