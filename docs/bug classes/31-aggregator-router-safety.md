# 31. Aggregator / Swap-Router Safety

Canonical bug class IDs: `router-safety`, `approval-exposure`

DEX aggregators and swap routers (1inch, 0x / Matcha, Paraswap, Odos, KyberSwap, the
Uniswap Universal Router, and their thousands of forks) pull user funds through a standing
`approve` / Permit2 allowance and forward them to caller-chosen venues. The recurring
real-world exploit is the *combination* of two things the router does at once: it **holds
standing approvals** from many users, and it **executes arbitrary external calls** supplied
in calldata. Crafted calldata then drains a third party's approved balance, or sweeps funds
another user left on the router. This is distinct from the raw `delegatecall` / low-level
hazards in [class 13](13-evm-level-low-level.md) (which corrupt *storage*): here the router's
own logic is "correct", but the approval-plus-arbitrary-call surface is the vulnerability.
Backed by the Phase-4 [aggregator / router & approval-exposure review](../4.%20manual-review/4C/4.31%20aggregator%20router%20and%20approval-exposure%20review.md)
lane (4.31) and the `lowlevel-scan` / `accounting` / `rounding-scan` categories; the
permit rows cross-ref [class 9](09-signature-and-cryptography.md) and slippage cross-refs
[class 5](05-mev-and-transaction-ordering.md).

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 31.1 | Arbitrary external call against standing approvals | A router that executes a user-/caller-supplied `(target, calldata)` (the "execute arbitrary swap" pattern) while holding `approve` / Permit2 allowances from other users: crafted calldata calls `transferFrom` (or a malicious pool) to move a *different* user's approved balance, or hits an arbitrary target that drains the router's held funds → third-party approval drain, the recurring aggregator-drainer incident | ✅ | `lowlevel-scan` `router-approval-arbitrary-call`; review `4.31`; cross-ref 13.1 |
| 31.2 | Swap target / selector not allowlisted | The router forwards to a caller-chosen DEX / pool / callback / spender address with no allowlist of approved targets or function selectors, so an attacker routes through a malicious "pool" that simply keeps the input, or names the token itself as the target to invoke `transferFrom` → the router's pulled funds are stolen mid-swap | ✅ | `lowlevel-scan` `router-approval-arbitrary-call` (target/selector allow-list); review `4.31` |
| 31.3 | Leftover / dust balance sweepable | The router assumes it holds zero balance between calls, but funds can be left on it (fee-on-transfer remainder, over-estimated pull, a failed refund, an airdrop); a permissionless `sweep` / `rescueTokens`, or a swap that credits the caller with the router's whole balance → anyone drains funds left by prior users | ✅ | `lowlevel-scan` `router-permissionless-sweep`; `accounting`; review `4.31` (cross-ref 14.2, 11.19) |
| 31.4 | Permit / Permit2 pull front-running | The router pulls funds via a user-signed `permit` / Permit2 `permitTransferFrom` passed in calldata; the signature is front-runnable or replayable, or the pulled amount / spender isn't bound to the specific swap → an attacker submits the permit to move the funds outside the intended route | ✅ | Review `4.31`; cross-ref 9.1 (signature replay), 9.10–9.12 (Permit2) |
| 31.5 | Multi-hop min-out & fee-on-transfer accounting | Slippage / `amountOutMin` is checked only on the final leg (not against the true received amount), or a fee-on-transfer / rebasing token in a hop makes the router's expected-vs-actual balance diverge, or an intermediate leg's output is mis-measured → value leaks along the route or the min-out guard is bypassable | ✅ | Review `4.31`; `rounding-scan` + `accounting` (cross-ref 6.1–6.6, 5.5 slippage) |

## Detection Approach for Gaps

No open detection gaps — every row rides the 4.31 review lane plus the `lowlevel-scan` /
`accounting` / `rounding-scan` categories. The class is code-correctness of a fund-custody
router, distinct from the storage-corruption low-level rows (class 13) and the MEV / slippage
surface (class 5).

**31.1–31.2 — Arbitrary call + targets:** In 4.31, enumerate every path where the router
makes an external call to a caller-influenced address. The safe shapes are (a) the router
never holds a standing approval it doesn't consume in the same call, and (b) targets /
selectors are allowlisted so calldata can't name a token's `transferFrom` or a malicious
pool. `lowlevel-scan` surfaces the raw-call-to-user-target sites; the semantic check —
"can this call move a *third party's* approved balance?" — is the lane's core question.

**31.3 — Leftover sweep:** Confirm the router is designed to end every call with zero
balance, and that any `sweep` / `rescue` is owner-gated (not permissionless) and can't be
folded into a normal swap to hand the caller funds left by others. Cross-ref the
internal-vs-external accounting row (14.2).

**31.4 — Permit pulls:** The pulled amount and spender must be bound to the exact swap;
confirm a signed `permit` / Permit2 witness can't be replayed or front-run to pull funds
into a different route (cross-ref 9.1, 9.10–9.12).

**31.5 — Route accounting:** Confirm slippage is enforced against the *actually received*
amount (measure balance delta, don't trust the quoted output), and that a fee-on-transfer or
rebasing token in any hop doesn't break the router's expected-vs-actual balance (class 6).
