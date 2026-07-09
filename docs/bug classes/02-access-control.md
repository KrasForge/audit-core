# 2. Access Control

Canonical bug class IDs: `access-control-bypass`, `upgrade-safety`

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 2.1 | Missing access control | Public/external function lacks modifier or `msg.sender` check | ✅ | `access-control-bypass` (SWC-100); Slither `missing-zero-check`, Aderyn access-control detectors |
| 2.2 | Unprotected initializer | `initialize()` callable by anyone, multiple times, or after deployment | ✅ | `upgrade-safety` (partial); Slither `uninitialized-state` |
| 2.3 | `tx.origin` authentication | Auth via `tx.origin` instead of `msg.sender` — phishable | ✅ | SWC-115 mapped under `governance-attack`; Slither `tx-origin` |
| 2.4 | Default function visibility | Function visibility defaults to `public` in Solidity <0.5.0 | ✅ | `access-control-bypass` (SWC-100) |
| 2.5 | Privilege escalation via delegatecall | Low-privilege path reaches high-privilege function through delegation chain | ✅ | `composability` (SWC-112) |
| 2.6 | Role misconfiguration | Incorrect role assignment in constructor/initializer, role admin set to wrong address, or DEFAULT_ADMIN_ROLE left unassigned | ✅ | Control-plane scan (1.2.2) detects `_grantRole`/`_setupRole` in init and flags missing `DEFAULT_ADMIN_ROLE`; boundary analysis maps to `access-control-bypass` |
| 2.7 | Timelock bypass | Governance action doesn't go through timelock, or timelock delay can be set to 0 | ✅ | Control-plane scan (1.2.2) detects `MINIMUM_DELAY = 0`, `setDelay`/`updateDelay` exposure; boundary analysis maps to `governance-attack` |
| 2.8 | Signature-gated function with weak validation | `ecrecover` returns `address(0)` on invalid signature, returned address not checked against zero | ✅ | Control-plane scan (1.2.2) detects raw `ecrecover` without zero-address check; safe ECDSA library usage excluded; boundary analysis maps to `signature-replay` |
| 2.9 | Two-step ownership / renounce-to-zero | Single-step `transferOwnership` hands control to a wrong/zero address with no accept step; `renounceOwnership` sets the owner to `address(0)`, permanently bricking every `onlyOwner` path | ✅ | Control-plane scan (1.2.2) flags single-step transfer and `renounceOwnership` exposure; review `4.3 authorization review` |
| 2.10 | Missing input validation (zero-address / bounds) | A privileged setter or user-facing input accepts a zero address or an out-of-range value with no check → a critical address set to zero, bricking, or an unbounded parameter | ✅ | `validation-scan` (`input-validation.md`) |

## Detection Approach for Gaps

No open detection gaps remain in this bug class.
