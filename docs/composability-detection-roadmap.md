# Composability Bug Detection Roadmap

Features to detect composability-specific vulnerability classes that arise when a protocol interacts with external contracts, tokens, oracles, and DeFi primitives.

## Status: ✅ delivered

All features below (1–12, across both waves) have shipped — each is marked ✅ at
its heading with an "Implementation Notes" block naming the module it landed in.
The aggregate `composability-scan` command (Feature 10) runs them all in one shot.
The "Implementation Priority" and per-phase integration sections are retained as
design rationale.

---

## Current Coverage

The pipeline already touches composability in several places:

| Phase | What It Detects |
|---|---|
| 1.2.3 Value-Flow Scan | External protocol interfaces (`IPool`, `IUniswapV3`, …), fee-on-transfer, rebasing, ERC-4626, MEV/sandwich, slippage params |
| 1.7.5 Graph Analysis | Cross-contract call chains, callback patterns in sequence diagrams, external call trust, value cycles |
| 2.1.1 Trust Boundaries | Composition boundaries (vault↔strategy, router↔DEX, bridge↔endpoint), ERC-777/1363 callback risks |
| 2.1.2 Boundary Analysis | Maps boundaries to DeFiHackLabs exploit categories — covers `composability`, `read-only-reentrancy`, `token-behaviour`, `flash-loan-manipulation` |
| 5B.3 Adversarial Mocks | Generates fee-on-transfer, rebasing, callback, and weird-decimal token mocks |

The features below add composability-specific detections on top of that base; all
are now implemented (see the per-feature ✅ / Implementation Notes).

---

## Feature 1 — Return Value Assumption Analysis ✅

**Phase:** 1.2.3 (value-flow) or new 1.2.6  
**Output:** `composability-assumptions.json` or merged into `value-flow.json`

### Problem

The pipeline doesn't track what assumptions a function makes about the return values of external calls. Classic composability bugs from wrong assumptions:

- Ignoring `bool` return from `ERC20.transfer()` (some tokens return nothing)
- Assuming `balanceOf` is monotonic (rebasing tokens violate this)
- Assuming `decimals()` returns 18
- Assuming `totalAssets()` or `convertToAssets()` from an external ERC-4626 vault is manipulation-resistant within the same transaction

### Approach

Regex + AST-level scan that pairs each external call site with how its return value is consumed:

1. **Discarded** — `token.transfer(to, amount);` with no return check → flag
2. **Checked** — `require(token.transfer(…))` or `if (!token.transfer(…))` → safe
3. **Stored and used in arithmetic** — `uint256 bal = vault.convertToAssets(shares); … bal / something` → flag as manipulation-sensitive
4. **Used as control flow input** — `if (oracle.latestAnswer() > threshold)` → flag as externally influenceable

### Output Schema

```json
{
  "returnValueAssumptions": [
    {
      "file": "src/Vault.sol",
      "line": 142,
      "externalCall": "token.transfer(to, amount)",
      "returnHandling": "discarded",
      "risk": "high",
      "note": "ERC-20 transfer return value not checked — silent failure with non-compliant tokens"
    }
  ]
}
```

### Existing Data to Build On

- Value-flow scan already identifies `token_transfers`, `external_protocols`, `approval_patterns`
- Selector fingerprint already knows which ERCs are in play

---

## Feature 2 — Read-Only Reentrancy Surface Map ✅

**Phase:** 1.7.5 (graph analysis) or new 1.7.6  
**Output:** merged into `graph-analysis.json` → `readOnlyReentrancy`

### Problem

Phase 2.1.2 flags read-only reentrancy as a risk cluster but doesn't identify the specific view functions that composing protocols are likely to read. The Curve, Balancer, and Euler exploits all follow the same pattern: a view function returns stale state during a callback because a state-mutating function made an external call before finalizing its state update.

### Approach

1. Find all `public`/`external` `view`/`pure` functions that return values derived from mutable state (`totalSupply`, `getReserves`, `exchangeRate`, `pricePerShare`, `convertToAssets`, `totalAssets`)
2. Cross-reference against the call graph: which state-mutating functions modify the same storage slots these view functions read?
3. For each state-mutating function, check whether it makes an external call **between** the storage mutation and the function's end — that external call is the reentrancy window where composing protocols reading the view function see inconsistent state
4. Flag any view function whose backing storage is dirty during an external call window

### Output Schema

```json
{
  "readOnlyReentrancy": [
    {
      "viewFunction": "Vault.convertToAssets(uint256)",
      "readsSlots": ["totalAssets", "totalSupply"],
      "dirtyDuring": {
        "mutatingFunction": "Vault.withdraw(uint256,address,address)",
        "externalCallInWindow": ".safeTransfer(receiver, assets)",
        "slotsModifiedBeforeCall": ["totalAssets"],
        "slotsModifiedAfterCall": ["totalSupply"]
      },
      "risk": "critical",
      "note": "composing protocol calling convertToAssets during withdraw callback sees stale totalSupply"
    }
  ]
}
```

### Existing Data to Build On

- Storage layout viz (Phase 1.7.2) has slot-to-variable mappings
- Graph analysis (Phase 1.7.5) has call graph edges and external call identification
- Value-flow scan (Phase 1.2.3) identifies which functions move value

---

## Feature 3 — Token Integration Compatibility Matrix ✅

**Phase:** 1.2.3 (value-flow) extension  
**Output:** merged into `value-flow.json` → `tokenCompatibilityMatrix`

### Problem

The pipeline detects "fee-on-transfer: true/false" per file but doesn't answer the real question: **does each value-moving function handle each token weird behavior correctly?**

### Approach

For each value-moving function (deposit, withdraw, swap, …), check whether it handles each token property:

| Check | Safe Pattern | Unsafe Pattern |
|---|---|---|
| Fee-on-transfer | `balanceBefore`/`balanceAfter` diff | Uses `amount` directly after `transferFrom` |
| Rebasing | Wraps to non-rebasing before accounting | Stores `balanceOf` and compares later |
| ERC-777 callback | `nonReentrant` guard on the function | No reentrancy guard + state dirty during transfer |
| Zero-decimal token | No precision assumptions or explicit `decimals()` call | Hardcoded `1e18` scaling |
| No-return `transfer` | Uses `SafeERC20.safeTransfer` | Direct `.transfer()` call |
| Pausable token | Handles transfer revert gracefully | Unbounded retry or bricked state on revert |
| Blocklist token | Handles transfer revert for blocked addresses | User funds locked if blocklisted |

### Output Schema

```json
{
  "tokenCompatibilityMatrix": [
    {
      "function": "Vault.deposit(uint256,address)",
      "file": "src/Vault.sol",
      "feeOnTransfer": { "safe": true, "pattern": "balanceBefore/balanceAfter" },
      "rebasing": { "safe": false, "pattern": "stores raw balanceOf" },
      "erc777Callback": { "safe": true, "pattern": "nonReentrant" },
      "zeroDecimals": { "safe": false, "pattern": "hardcoded 1e18" },
      "noReturnTransfer": { "safe": true, "pattern": "SafeERC20" },
      "pausable": { "safe": false, "pattern": "no revert handling" },
      "blocklist": { "safe": false, "pattern": "no revert handling" }
    }
  ]
}
```

### Existing Data to Build On

- Value-flow scan already detects `feeOnTransfer`, `rebasing`, `erc4626`, `approval_patterns` per file
- Surface scan detects ERC standards in use
- Adversarial mock generation (Phase 5B.3) already has templates for these token types

---

## Feature 4 — Approval Exposure Graph ✅

**Phase:** 1.2.3 (value-flow) extension or new 1.2.7  
**Output:** `value-flow.json` → `approvalExposure`

### Problem

Token approvals are trust boundaries. The pipeline detects approval patterns but doesn't map the full graph: which contracts approve which tokens to which spenders, under what conditions, and with what limits.

### Composability Bugs

- **Infinite approvals to upgradeable contracts** — implementation changes, drain becomes possible
- **Approval chain attacks** — Contract A approves Contract B, which has an external call path to Contract C, which can call `transferFrom` on Contract A's token
- **Leftover approvals after strategy migration** — old strategy still has unlimited approval
- **Approval to self-destructible or metamorphic contract** — approved address can be replaced

### Approach

Scan for `approve`, `safeApprove`, `forceApprove`, `increaseAllowance` calls. For each, extract:
- The token being approved
- The spender address/contract
- The amount (infinite vs bounded)
- Whether the spender is upgradeable (cross-reference with `upgradeModel`)
- Whether there's a corresponding revocation path

### Output Schema

```json
{
  "approvalExposure": [
    {
      "file": "src/Strategy.sol",
      "line": 45,
      "token": "asset",
      "spender": "lendingPool",
      "amount": "type(uint256).max",
      "spenderUpgradeable": true,
      "revocationExists": false,
      "risk": "high",
      "note": "infinite approval to upgradeable lending pool — implementation change can drain"
    }
  ]
}
```

---

## Feature 5 — External State Dependency Tracking ✅

**Phase:** 2.1.3 (environment audit) extension  
**Output:** `threat-model.json` → `externalStateDependencies`

### Problem

Functions that make decisions based on state read from external contracts have implicit composability assumptions. The pipeline needs to track what external state each function depends on and whether that dependency is validated.

### Dependency Types and Risks

| External Read | In-Tx Manipulable? | Validation |
|---|---|---|
| `oracle.latestAnswer()` | Flash-loan manipulable for spot oracles | Staleness check, TWAP, multi-source |
| `pool.getReserves()` | Sandwichable | Should not be used for pricing |
| `vault.totalAssets()` | Donation-attackable | Time-weighted or multi-block |
| `token.balanceOf(addr)` | Force-send ETH, airdrop tokens | Don't use for accounting invariants |
| `registry.getAddress(key)` | Governance-mutable | Check if address is a contract, verify interface |

### Approach

1. Find all external `view`/`pure` calls (already partially captured by graph analysis `externalCalls`)
2. Classify each by the dependency type above
3. Check for validation patterns near the call site (staleness check, TWAP aggregation, multi-block delay)
4. Flag unvalidated dependencies as composability assumptions

### Output Schema

```json
{
  "externalStateDependencies": [
    {
      "file": "src/Liquidator.sol",
      "function": "liquidate(address)",
      "externalCall": "oracle.latestAnswer()",
      "dependencyType": "price-feed",
      "inTxManipulable": true,
      "validationFound": false,
      "risk": "critical",
      "note": "spot price from single oracle — flash-loan manipulable, no staleness check"
    }
  ]
}
```

---

## Feature 6 — Hook & Callback Inventory ✅

**Phase:** 1.7.5 (graph analysis) extension or new 1.7.6  
**Output:** `graph-analysis.json` → `hookInventory`

### Problem

The pipeline needs to enumerate every code path where an external contract gains execution control during this protocol's state transition. Phase 1.7.5 detects callback patterns in sequence diagrams, but that requires pre-existing sequence diagrams. This feature works directly from source.

### Known Hook / Callback Surfaces

| Hook Type | Trigger | Examples |
|---|---|---|
| Token transfer hooks | ERC-777 `tokensReceived`, ERC-1155 `onERC1155Received`, ERC-721 `onERC721Received` | Receiver gets execution during transfer |
| DEX callbacks | `uniswapV3SwapCallback`, `uniswapV3MintCallback`, `uniswapV4` hooks | Protocol gets callback during swap |
| Flash loan callbacks | `onFlashLoan` (ERC-3156), `executeOperation` (Aave), `receiveFlashLoan` (Balancer) | Borrower gets execution with borrowed funds |
| Protocol-specific callbacks | Balancer `afterSwap`, Morpho `onRepay`, Euler `checkVault` | Composing protocol triggers callback |
| Low-level calls to user address | `.call(data)` where target is user-supplied | Arbitrary execution |
| Fallback / receive | ETH transfer to contract with `receive()` | Receiver gets execution on ETH transfer |

### For Each Hook, Record

1. **What state is dirty** when the callback fires (which storage slots have been modified but not finalized)
2. **What locks/guards are active** (`nonReentrant`, transient storage lock, `msg.sender` check)
3. **What the callee can call back into** (which functions are reachable from the callback context)
4. **Whether value is at risk** (cross-reference with value-flow: is there uncommitted value during the callback?)

### Output Schema

```json
{
  "hookInventory": [
    {
      "file": "src/Vault.sol",
      "function": "withdraw(uint256,address,address)",
      "hookType": "token-transfer",
      "hookSite": "asset.safeTransfer(receiver, assets)",
      "line": 187,
      "dirtyState": ["totalAssets (decremented)", "totalSupply (not yet decremented)"],
      "guards": ["nonReentrant"],
      "callbackReach": ["deposit()", "mint()", "convertToAssets()"],
      "valueAtRisk": true,
      "risk": "medium",
      "note": "reentrancy guard present but composing protocols reading convertToAssets see stale totalSupply"
    }
  ]
}
```

### Existing Data to Build On

- Graph analysis callback patterns (Phase 1.7.5 `sequenceDiagrams.callbackPatterns`)
- Trust boundaries (Phase 2.1.1) identifies ERC-777/1363 callback risks
- Value-flow scan (Phase 1.2.3) identifies all transfer sites

---

## Feature 7 — ERC Standard Compliance Diff ✅

**Phase:** 1.3.2 (selector fingerprint) extension or new 1.3.6  
**Output:** `fingerprint.json` → `ercComplianceDiff`

### Problem

Composability bugs often arise from non-compliance with the ERC standard a contract claims to implement. Selector fingerprinting confirms function signatures exist, but doesn't verify behavioral compliance.

### Common Non-Compliance Bugs

| Standard | Non-Compliance | Composability Impact |
|---|---|---|
| ERC-20 | `transfer` doesn't return `bool` | Composing contracts using `SafeERC20` revert; those not using it silently fail |
| ERC-20 | `approve` doesn't set to 0 first (USDT-style) | Composing contracts that `approve(newAmount)` directly get reverts |
| ERC-4626 | `maxDeposit` returns `type(uint256).max` when vault is capped | Router deposits too much, transaction reverts or user loses funds |
| ERC-4626 | `convertToAssets` rounds differently than `previewRedeem` | Arbitrage between preview and actual execution |
| ERC-4626 | `deposit`/`mint`/`withdraw`/`redeem` don't follow spec rounding | Share inflation or dust extraction |
| ERC-2612 | `permit` doesn't check `deadline` | Signature valid forever, replay risk |
| ERC-165 | Missing `supportsInterface` | Composing protocol can't detect capabilities, falls back to wrong path |

### Approach

1. Identify which ERCs the contract claims (from selector fingerprint + `ercsDetected`)
2. For each claimed ERC, check behavioral patterns beyond selector presence:
   - Return types match spec
   - Required reverts are present (e.g., ERC-4626 must revert on `deposit` when paused)
   - Rounding direction follows spec (ERC-4626: `convertToAssets` rounds down, `previewMint` rounds up)
   - Required events are emitted
3. Diff against spec and flag deviations

### Output Schema

```json
{
  "ercComplianceDiff": [
    {
      "contract": "src/Vault.sol",
      "standard": "ERC-4626",
      "function": "convertToAssets(uint256)",
      "issue": "rounds up instead of down",
      "specRequirement": "MUST round down (EIP-4626 security considerations)",
      "composabilityImpact": "composing routers over-estimate withdrawal amounts",
      "risk": "medium"
    }
  ]
}
```

### Implementation Notes

Implemented in `selector_fingerprint.py` via `scan_erc_compliance_diff()` with per-standard checker functions. Beyond selector/return-type heuristics, the following deep behavioral checks are now included:

| Standard | Behavioral Check | Risk |
|---|---|---|
| ERC-20 | Transfer/Approval event emission (delegates to `_transfer`/`_approve` excluded) | medium |
| ERC-20 | Hardcoded `1e18`/`10**18` without `decimals()` call | medium |
| ERC-4626 | Deposit/Withdraw event emission | medium |
| ERC-4626 | Converter function purity — flags external state calls (e.g. `oracle.latestAnswer()`) | medium |
| ERC-4626 | First-depositor inflation attack protection (virtual shares / `_DECIMALS_OFFSET` / min deposit) | high |
| ERC-2612 | `ecrecover` / `ECDSA.recover` presence | critical |
| ERC-2612 | `DOMAIN_SEPARATOR` includes `block.chainid` | medium |
| ERC-2612 | Immutable `DOMAIN_SEPARATOR` without fork protection | medium |
| ERC-721 | Hook return selector verification (`onERC721Received` returns `0x150b7a02`) | medium |
| ERC-721 | Transfer/Approval event emission | medium |
| ERC-1155 | Hook return selector verification (single: `0xf23a6e61`, batch: `0xbc197c81`) | medium |
| ERC-1155 | TransferSingle/TransferBatch event emission | medium |
| ERC-165 | `0xffffffff` must-return-false check (excludes `super.supportsInterface` delegation) | medium |

---

## Feature 8 — Reentrancy Lock Scope Analysis ✅

**Phase:** 3.1 (static analysis) or 1.2.2 (control-plane scan) extension  
**Output:** `static-analysis.json` → `reentrancyLockScope`

### Problem

Detecting that `nonReentrant` exists is not enough. The real question is: **what is the scope of each lock, and are there gaps?**

### Gap Patterns

| Pattern | Risk |
|---|---|
| Function A has `nonReentrant`, function B doesn't, both modify the same state variable | Cross-function reentrancy |
| Lock is per-contract, but Protocol has 2+ contracts sharing state via `delegatecall` or direct writes | Cross-contract reentrancy |
| `TSTORE`-based lock used, but callback fires within a `try/catch` that clears the lock on revert | Lock bypass via controlled revert |
| Some functions in a batch have the guard, others don't | Selective reentrancy through unguarded paths |
| Lock uses `bool` storage slot but contract is upgradeable | New implementation can skip the lock check |

### Approach

1. Identify all reentrancy guard patterns (`nonReentrant`, `ReentrancyGuard`, `_status`, `TSTORE`-based locks)
2. Map which functions have the guard vs which don't
3. Build a state-variable write map: for each storage slot, which functions write it?
4. Cross-reference: functions that write the same slots should have the same lock — flag mismatches
5. For multi-contract protocols, check whether the lock is shared or per-contract

### Output Schema

```json
{
  "reentrancyLockScope": {
    "lockType": "OpenZeppelin ReentrancyGuard (storage)",
    "lockScope": "per-contract",
    "guarded": ["deposit()", "withdraw()", "redeem()"],
    "unguarded": ["mint()", "claim()"],
    "sharedStateConflicts": [
      {
        "slot": "totalAssets",
        "guardedWriters": ["deposit()", "withdraw()"],
        "unguardedWriters": ["claim()"],
        "risk": "high",
        "note": "claim() modifies totalAssets without reentrancy guard — cross-function reentrancy via callback in claim"
      }
    ],
    "crossContractGaps": [
      {
        "contractA": "Vault.sol",
        "contractB": "Strategy.sol",
        "sharedState": "totalDebt",
        "lockShared": false,
        "risk": "high",
        "note": "Vault and Strategy both write totalDebt but use separate reentrancy locks"
      }
    ],
    "lockVulnerabilities": [
      {
        "pattern": "TSTORE-try-catch-bypass",
        "contract": "Vault",
        "function": "deposit()",
        "risk": "high",
        "note": "Vault.deposit() uses TSTORE lock with try/catch around external call — callback within try block may bypass transient storage lock via controlled revert"
      }
    ]
  }
}
```

### Implementation Notes

Implemented in `standard_static_analyzers.py` via `scan_reentrancy_lock_scope()`. Beyond guard-level detection (guarded/unguarded mapping, cross-function and cross-contract conflict detection), the following deep behavioral checks are now included via the `lockVulnerabilities` output:

| Pattern | Detection | Risk |
|---|---|---|
| TSTORE + try/catch bypass | Guarded function with TSTORE lock containing `try { } catch { }` — controlled revert may bypass transient storage lock | high |
| Upgradeable + storage lock | Contract uses proxy/upgradeable pattern with storage-based lock (bool, _status) — new implementation can omit lock; TSTORE locks are safe | medium |
| Unguarded external call | Unguarded state-writing function that also makes an external call — highest-risk reentrancy vector | critical |

---

## Implementation Priority

```
Priority 1:  Feature 2 (Read-Only Reentrancy Map)     — catches Curve/Balancer-class bugs
             Feature 6 (Hook & Callback Inventory)     — catches Euler-class bugs

Priority 2:  Feature 8 (Reentrancy Lock Scope)         — cross-function reentrancy
             Feature 1 (Return Value Assumptions)       — silent-failure token bugs

Priority 3:  Feature 3 (Token Compatibility Matrix)     — weird-token integration
             Feature 5 (External State Dependencies)    — oracle/price manipulation

Priority 4:  Feature 7 (ERC Compliance Diff)            — spec non-compliance
             Feature 4 (Approval Exposure Graph)        — approval chain attacks
```

Features 2 and 6 are highest leverage — they catch the vulnerability classes behind the largest DeFi exploits and the raw data is already partially collected across the existing phases. Implementation mostly connects the dots between value-flow scan, storage layout viz, and graph analysis.

---

## Per-Phase Integration Points

| Feature | Primary Phase | Reads From | Writes To |
|---|---|---|---|
| 1 — Return Value Assumptions | 1.2.3 or 1.2.6 | source files, `fingerprint.json` | `value-flow.json` |
| 2 — Read-Only Reentrancy Map | 1.7.5 or 1.7.6 | storage layout, call graph, value-flow | `graph-analysis.json` |
| 3 — Token Compatibility Matrix | 1.2.3 | source files, `fingerprint.json` | `value-flow.json` |
| 4 — Approval Exposure Graph | 1.2.3 or 1.2.7 | source files, `fingerprint.json` | `value-flow.json` |
| 5 — External State Dependencies | 2.1.3 | source files, `graph-analysis.json`, `actors.json` | `threat-model.json` |
| 6 — Hook & Callback Inventory | 1.7.5 or 1.7.6 | source files, call graph, value-flow, trust boundaries | `graph-analysis.json` |
| 7 — ERC Compliance Diff | 1.3.2 or 1.3.6 | source files, selector fingerprint | `fingerprint.json` |
| 8 — Reentrancy Lock Scope | 3.1 or 1.2.2 | source files, `graph-analysis.json`, storage layout | `static-analysis.json` |

---

## Wave 2 — Emerging & cross-cutting features (9–12)

Follow-on features tracked as GitHub issues #527–#530. Numbering continues from
Features 1–8 above.

## Feature 11 — Emerging-standard composability surfaces ✅

**Phase:** 1.3.2 (selector / ERC-compliance diff)
**Output:** `fingerprint.json → ercComplianceDiff`

The ERC-compliance diff (Feature 7) now covers four newer composability-heavy
standards in addition to ERC-20/4626/2612/721/1155/165. Implemented in
`selector_fingerprint.py` via per-standard checkers registered in `_ERC_CHECKERS`
and detected by `_detect_ercs_in_source`:

| Standard | Behavioral checks | Risk |
|---|---|---|
| ERC-7540 (async vault) | request/claim without operator/controller authorization; missing `pendingDepositRequest`/`pendingRedeemRequest` accounting | high / medium |
| ERC-6909 (multi-token) | `transferFrom` honoring neither per-id allowance nor operator; operator-only without allowance consumption | high / medium |
| ERC-7683 (cross-chain intents) | order flow with no `fillDeadline`/`openDeadline`; gasless `openFor`/`resolveFor` without a bound nonce (replay) | high |
| ERC-2771 (meta-tx) | `_msgSender()`/forwarding without `isTrustedForwarder` validation; raw `msg.sender` used for auth in a 2771 context | high / medium |

## Feature 9 — Permit2 approval & signature-transfer detection ✅

**Phase:** 1.2.6 (value-flow / composability)
**Command:** `permit2-scan` (alias `permit2`) → `permit2-usage.json`; also folded into `value-flow.json → permit2Usage`
**Output:** `Permit2Entry[]`

Extends the approval-exposure model (Feature 4) with Permit2's two transfer
paths. Implemented in `value_flow_scan.py::_scan_permit2_usage`, exposed as a
standalone runner in `composability_detectors.py::run_permit2_scan`, and wired
into the value-flow scan, CLI, and MCP server.

| Detected | Flag | Risk |
|---|---|---|
| `token.approve(PERMIT2, …)` | Permit2 intermediary allowance granted (review downstream spenders) | low |
| `IAllowanceTransfer.approve(token, spender, amount, expiration)` | unbounded (`type(uint160).max`) / non-expiring allowance; upgradeable spender | medium / high |
| `permitTransferFrom` / `permitWitnessTransferFrom` | SignatureTransfer without a visible deadline/nonce check (replay); witness scope-confusion | high / medium |

## Feature 12 — Cross-block manipulability + integration version packs ✅

**Phase:** 2.1.3 (external-state dependencies) + 1.2.6 (integration packs)

**Part A — temporal manipulability axis.** `ExternalStateDependency` now carries
`temporalWindow` (`in-tx` | `cross-block` | `validated`) and `multiBlockProtected`.
`environment_audit.py` classifies each external read and flags cross-block-manipulable
reads that lack multi-block protection (TWAP / commit-reveal / staleness). Guard
detection via `_MULTIBLOCK_PATTERNS` / `_has_multiblock_protection`.

**Part B — integration version packs.** `integration_version_packs.py` detects the
external protocols+versions the target composes with and emits version-specific
hazards (`integration-hazards.json`, `IntegrationHazard[]`). Command
`integration-packs-scan` (alias `integration-packs`) + MCP tool.

| Protocol | Version | Example hazard |
|---|---|---|
| Uniswap | v2 | `getReserves()` priced spot (sandwichable) |
| Uniswap | v3 | `slot0()` spot price; `uniswapV3SwapCallback` caller not verified |
| Uniswap | v4 | `unlockCallback`/hook not gated to PoolManager |
| Aave | v2 / v3 | `executeOperation` flash-loan callback without initiator/pool check |
| Balancer | v2 | pool read without read-only-reentrancy guard |
| Morpho | blue | callback caller not restricted to Morpho |
| Compound | v2 | `exchangeRateStored()` read without accrual |

## Feature 10 — Aggregate `composability-scan` command ✅

**Phase:** 1.2.6
**Command:** `composability-scan` (alias `composability`) → `composability.json`; MCP tool `composability_scan`

Umbrella runner (`composability_detectors.py::run_composability_scan`) that
executes every composability detector in one shot and writes a consolidated
artifact with a rolled-up summary:

- return-value assumptions (Feature 1)
- token-compatibility matrix (Feature 3)
- read-only reentrancy (Feature 2)
- Permit2 usage (Feature 9)
- integration version packs (Feature 12)
- ERC-compliance diff (Features 7 + 11)
- reentrancy-lock-scope (Feature 8)

Each detector still ships as its own standalone command; `composability-scan`
is the "run everything" convenience, analogous to [`scan-all`](scan-all.md) for
the source-level detector passes.
