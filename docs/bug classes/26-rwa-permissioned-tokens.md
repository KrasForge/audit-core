# 26. RWA / Permissioned Tokens

Canonical bug class IDs: `rwa-compliance`, `permissioned-token`

Tokenized real-world-asset and permissioned-token protocols (ERC-3643 / T-REX,
on-chain identity registries, ERC-1400/1404 security tokens) invert an assumption the
rest of DeFi is built on: transfers are *not* free. A transfer only succeeds if the
compliance layer allows it, an agent can freeze or seize a holder's balance, and the
set of who may hold is gated by an identity registry. That inversion creates a class of
bugs both inside the token (the compliance path can be bypassed or bricked) and at
every protocol that integrates one (it assumes free transferability and breaks). This
class is backed by the Phase-4 [RWA / compliance review](../4.%20manual-review/4C/4.25%20rwa%20and%20compliance%20review.md)
lane (4.25) and the `token` category; the revert-on-transfer behaviour is the
by-design cousin of the blocklist / pausable token rows (6.7–6.8).

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 26.1 | Compliance-gated transfer revert | A permissioned token reverts `transfer` when the recipient isn't verified or is frozen; a protocol that holds, escrows, or routes the token — and assumes the transfer always succeeds — bricks the flow (funds stuck, liquidation blocked). The by-design, protocol-wide version of blocklist (6.8) | ✅ | Review `4.25 rwa and compliance review`; `token` category (cross-ref 6.7–6.8) |
| 26.2 | Forced transfer / clawback | An agent can move tokens from any holder (`forcedTransfer`), so a balance a protocol holds on a user's behalf can be seized out from under it, or the protocol's internal accounting diverges from the real token balance after a forced move | ✅ | Review `4.25`; `token` category |
| 26.3 | Freeze / address recovery | An agent freezes an address (partial or full) or recovers a lost wallet to a new one; escrowed / staked funds become unmovable, or `recoveryAddress` re-issues balance and double-counts against internal shares | ✅ | Review `4.25` |
| 26.4 | Identity registry / issuer trust | The identity / claim registry, or its set of trusted claim issuers, is unbounded or mutable with weak control → a revoked identity still transacts, or a rogue / compromised issuer whitelists an attacker to receive restricted assets | ✅ | Review `4.25` |
| 26.5 | Compliance-module bypass / ordering | The modular compliance rules (max-holders, country restriction, lock-up, max-balance) are bypassable via a path that skips `canTransfer`, or `mint` / `burn` / `transferFrom` / a batch path isn't gated by the same checks as `transfer` | ✅ | Review `4.25` |

## Detection Approach for Gaps

No open detection gaps — every row rides the 4.25 review lane, with the `token`
category surfacing the revert-on-transfer surface. RWA compliance is protocol-specific
logic, so the lane is manual-but-structured.

**26.1 — Integration hazard:** The highest-frequency finding is *external*: a lending
market, AMM, or vault lists a permissioned token and assumes a transfer never reverts.
Treat a permissioned token like a blocklist token with the block applied protocol-wide
and by default — every push transfer needs a pull-over-push fallback or a rescue path
(cross-ref 6.7–6.8).

**26.2–26.3 — Agent powers vs held balances:** Enumerate the agent role's powers
(force-transfer, freeze, recover) and, for each, ask what breaks if it fires on a
balance the protocol is custodying — does internal accounting still reconcile with the
token balance, and can a user or the protocol recover? A protocol that trusts its own
`balanceOf` snapshot after a forced move mis-accounts.

**26.4–26.5 — Compliance completeness:** Confirm *every* balance-moving entry point
(`transfer`, `transferFrom`, `mint`, `burn`, batch, and any module path) routes through
the same `canTransfer` / compliance check, and that the identity registry and its
trusted issuers can only be changed by the intended authority. A single ungated path
defeats the whole compliance model.
