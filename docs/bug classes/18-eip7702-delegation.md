# 18. EIP-7702 Delegated EOA

Canonical bug class IDs: `eip7702-delegation`

Bugs rooted in EIP-7702, which lets an externally-owned account set its code to a
delegate contract — so an "EOA" can now have code and execute contract logic. This
breaks a pile of long-standing EOA assumptions. Backed by the `eip7702-scan`
detector (see [eip7702-safety.md](../eip7702-safety.md)); reviewed alongside the
rest of the account-abstraction family in the Phase-4
[account-abstraction & delegation lane](../4.%20manual-review/4C/4.20%20account%20abstraction%20and%20delegation%20review.md).
(ERC-4337 accounts are class 17.)

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 18.1 | Broken is-EOA check | `extcodesize(a) == 0` / `a.code.length == 0` / `msg.sender == tx.origin` used to assert "is an EOA", but a 7702-delegated EOA has code — the check resolves wrongly and an EOA-only gate is bypassed | ✅ | `eip7702-scan` (`eip7702-safety.md`) — broken is-EOA check |
| 18.2 | Re-delegation storage collision | A new delegate reuses storage slots written by a prior delegate on the same EOA → stale or attacker-controlled state persists across a re-delegation | ✅ | `eip7702-scan` — re-delegation storage collision |
| 18.3 | Unprotected delegation init | The delegated account's initializer / setup is callable by anyone (no `_disableInitializers`-equivalent) → an attacker seizes the delegated EOA | ✅ | `eip7702-scan` — unprotected delegation init |
| 18.4 | `tx.origin` / EOA assumptions under delegation | Logic assuming `tx.origin` is a plain EOA, or that an EOA cannot make a contract call, breaks once the EOA delegates to code | ✅ | `eip7702-scan`; `account-compat-scan` |
| 18.5 | Delegate-target trust | The EOA delegates to an upgradeable / attacker-influenced implementation, or a shared delegate that many EOAs point at (shared-storage assumptions) | ✅ | `eip7702-scan` — delegate-target trust |

## Detection Approach for Gaps

**18.1–18.5 — EIP-7702 (`eip7702-scan`):** Flags is-EOA checks that a delegated EOA defeats (`extcodesize`/`code.length`/`tx.origin == msg.sender` as an EOA gate), storage slots reused across a re-delegation, delegation initializers callable by anyone, `tx.origin`/EOA-only assumptions, and trust in a mutable or shared delegate target. Treat a 7702 EOA as *code that can also originate a transaction* — neither purely an EOA nor a standard contract.
