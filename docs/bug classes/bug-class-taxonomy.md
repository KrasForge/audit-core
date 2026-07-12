# Smart Contract Bug Class Taxonomy

Comprehensive catalogue of vulnerability classes relevant to EVM smart contract auditing. Each bug class is mapped to its pipeline detection status, relevant phases, and tooling.

---

## How This Document Is Used

1. **Phase 2.1.2 (Boundary Analysis)** promotes recurring patterns to `topBugClasses[]` in `threat-model.json` — the canonical identifiers below are the values that field accepts.
2. **Phase 3.1.2 (Custom Pattern Matching)** activates Semgrep rule categories based on bug class tokens.
3. **Phase 6A (Exploit Prep)** classifies findings into impact categories for PoC scaffolding.
4. **Phase 7A (Severity Prep)** maps classifications to impact categories and typical severities.

### Classification Systems in the Pipeline

| System | Where Used | Purpose |
|---|---|---|
| **Bug Class** (canonical ID) | `threat-model.json → topBugClasses[].bugClass` | Root-cause classification for threat modeling |
| **Impact Category** | `exploit-prep.json`, `severity-prep.json` | Effect-based classification for severity triage |
| **Rule Category** | `custom_pattern_matching.py → CATEGORY_TRIGGERS` | Activates static analysis rule sets |

Bug classes describe **how** the vulnerability works (root cause).  
Impact categories describe **what happens** when it's exploited (effect).  
A single bug class can produce different impact categories depending on context.

---

## Coverage Summary

| Category | Total | Tracked | Gaps |
|---|---|---|---|
| 1. Reentrancy | 7 | 7 | 0 |
| 2. Access Control | 13 | 13 | 0 |
| 3. Arithmetic & Precision | 10 | 10 | 0 |
| 4. Oracle & Price Manipulation | 16 | 16 | 0 |
| 5. MEV & Transaction Ordering | 6 | 6 | 0 |
| 6. Token Standard Issues | 20 | 20 | 0 |
| 7. Upgrade & Proxy | 12 | 12 | 0 |
| 8. Denial of Service / Griefing | 12 | 12 | 0 |
| 9. Signature & Cryptography | 30 | 30 | 0 |
| 10. Governance & Voting | 8 | 8 | 0 |
| 11. Cross-Chain / Bridge | 23 | 23 | 0 |
| 12. Flash Loan & Composability | 10 | 10 | 0 |
| 13. EVM-Level / Low-Level | 14 | 14 | 0 |
| 14. Logic Errors (Protocol-Specific) | 15 | 15 | 0 |
| 15. Information Disclosure | 3 | 3 | 0 |
| 16. ZK / Circuit Verifier | 8 | 8 | 0 |
| 17. Account Abstraction (ERC-4337) | 14 | 14 | 0 |
| 18. EIP-7702 Delegated EOA | 6 | 6 | 0 |
| 19. Compiler & Pragma Safety | 5 | 5 | 0 |
| 20. Source Integrity | 5 | 5 | 0 |
| 21. Restaking / LST-LRT | 7 | 7 | 0 |
| 22. Economic / Game-Theoretic | 11 | 11 | 0 |
| 23. Reward / Emissions Accounting | 8 | 8 | 0 |
| 24. Liquidation & Bad Debt | 10 | 10 | 0 |
| 25. Perpetuals & Derivatives | 9 | 9 | 0 |
| 26. RWA / Permissioned Tokens | 5 | 5 | 0 |
| 27. NFT Marketplace / Order Settlement | 6 | 6 | 0 |
| 28. Auction & Mechanism Settlement | 6 | 6 | 0 |
| 29. Bonding Curve / Launchpad / Token Sale | 5 | 5 | 0 |
| 30. Yield Tokenization / Rate Derivatives | 5 | 5 | 0 |
| 31. Aggregator / Swap-Router Safety | 5 | 5 | 0 |
| 32. Lending / Money-Market Accounting | 8 | 8 | 0 |
| 33. Prediction Market / Conditional-Token Settlement | 6 | 6 | 0 |
| 34. Code Hygiene & Linting | 8 | 8 | 0 |
| 35. Compiler Miscompilation Advisories (SOL-ID) | 10 | 10 | 0 |
| 36. Process / Specification Defects | 6 | 6 | 0 |
| **Total** | **352** | **352** | **0** |

> Counts are the real bug-class rows in each class file; class 14 additionally carries one reserved placeholder (14.8) that is not counted. All 352 catalogued bug-class rows are now **tracked** (✅) — 0 open detection gaps. The last six to close were the Fiat–Shamir weakness (16.7) in ZK/circuit and the economic / game-theoretic rows 22.1, 22.3, 22.6, 22.8, 22.9. Be honest about what "tracked" means for the class-22 economic / game-theoretic rows and 16.7: these are covered by *analysis that surfaces candidates, structured hypotheses, or an expert checklist routed to the human review lanes* (4.5 economic / game-theoretic review, 4.19 crypto-primitives review), not by a machine proof of exploitability. Concretely: 16.7 is a `fiat-shamir-scan` transcript-completeness analyzer that flags an unabsorbed public input / commitment and emits a review-checklist to 4.19 / 5.12; within class 22 the closed-form cost-vs-profit inequalities are priced by the Phase-6.3 `profitability-ledger` quantitative estimators (bribery / vote-buying 22.2, cost-of-corruption 22.7), the dynamic and strategic rows — first-mover exit (22.4), reflexivity / death-spiral (22.5), reward / fee gaming (22.10), unsustainable tokenomics (22.11), general rational-deviation (22.1), auction / mechanism gaming (22.9) — are covered by the Phase-5D incentive-simulation engine (abstract best-response search + a Foundry economic-race harness scaffold + gated fork-validation, plus the `equilibrium` solver — IESDS + pure-strategy Nash — for 22.1 / 22.9), and collusion (22.3), sybil (22.6), and principal-agent (22.8) are covered by the Phase-2.1.7 `adversary-hypotheses` elicitation (deterministic hypothesis skeleton). The pipeline now produces structured evidence for every one of these rows, but final severity on the economic / crypto-soundness rows is still confirmed by an auditor in the 4.5 / 4.19 lanes after fork reproduction — not claimed as a fully automated proof. The liquidation (24), perpetuals (25), RWA (26), NFT-marketplace (27), auction (28), bonding-curve (29), yield-tokenization (30), aggregator/router (31), lending/money-market (32), and prediction-market/conditional-token (33) classes are tracked-via-lane (4.23 / 4.24 / 4.25 / 4.27 / 4.28 / 4.29 / 4.30 / 4.31 / 4.32 / 4.33), not detector-backed. Classes **34–36** are catalog-completeness entries added for parity with OWASP SCWE and EEA EthTrust v3; all 24 rows are now **tracked** (✅) — code hygiene via the `code-hygiene` category (wrapped Slither / Solhint / SMTChecker passes normalized inside `standard_static_analyzers`, plus `code-hygiene-scan` for 34.3/34.6), the SOL-ID compiler-miscompilation matrix via `pragma-scan` (`compiler-miscompilation` label family), and the process / specification defects via `process-defect-scan` (Phase 0 intake gate, the 4.15 lane, and NatSpec coverage). Lanes: [4.5](../4.%20manual-review/4C/4.5%20economic%20game-theoretic%20review.md), [4.17](../4.%20manual-review/4C/4.17%20oracle%20manipulation%20review.md), [4.18](../4.%20manual-review/4C/4.18%20signature%20and%20replay%20review.md), [4.19](../4.%20manual-review/4C/4.19%20cryptographic%20primitives%20review.md), [4.20](../4.%20manual-review/4C/4.20%20account%20abstraction%20and%20delegation%20review.md), [4.21](../4.%20manual-review/4C/4.21%20reward%20and%20emissions%20accounting%20review.md), [4.22](../4.%20manual-review/4C/4.22%20randomness%20and%20vrf%20review.md), [4.23](../4.%20manual-review/4C/4.23%20liquidation%20and%20bad-debt%20review.md), [4.24](../4.%20manual-review/4C/4.24%20perpetuals%20and%20derivatives%20review.md), [4.25](../4.%20manual-review/4C/4.25%20rwa%20and%20compliance%20review.md), [4.26](../4.%20manual-review/4C/4.26%20amm%20invariant%20and%20pool-math%20review.md), [4.27](../4.%20manual-review/4C/4.27%20nft%20marketplace%20and%20order-settlement%20review.md), [4.28](../4.%20manual-review/4C/4.28%20auction%20and%20mechanism-settlement%20review.md), [4.29](../4.%20manual-review/4C/4.29%20bonding%20curve%20and%20launchpad%20review.md), [4.30](../4.%20manual-review/4C/4.30%20yield%20tokenization%20and%20rate-derivative%20review.md), [4.31](../4.%20manual-review/4C/4.31%20aggregator%20router%20and%20approval-exposure%20review.md), [4.32](../4.%20manual-review/4C/4.32%20lending%20and%20money-market%20review.md), [4.33](../4.%20manual-review/4C/4.33%20prediction%20market%20and%20conditional-token%20settlement%20review.md), [5.12](../5.%20dynamic-analysis/5C/5.12%20zk%20circuit%20analysis.md), [6.3](../6.%20exploit-development/6C/6.3%20incentive-to-exploit%20check.md).

Legend:
- ✅ Tracked — the pipeline has an explicit detector, classification, pattern-match, **or a structured review / assumption lane** for this bug class
- ❌ Gap — no structured coverage; relies on manual auditor recognition or LLM-assisted reasoning

---

## 1. Reentrancy

Canonical bug class IDs: `reentrancy`, `read-only-reentrancy`, `transient-storage-misuse`

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 1.1 | Same-function reentrancy | Re-enter the same function via external call before state is settled | ✅ | `reentrancy` in SWC mapping, Slither `reentrancy-eth` / `reentrancy-no-eth` |
| 1.2 | Cross-function reentrancy | Re-enter a different function on the same contract that shares state | ✅ | `reentrancy` — same key; graph analysis `crossContractChains` helps identify paths |
| 1.3 | Cross-contract reentrancy | Re-enter via Contract B back into Contract A through a different external path | ✅ | `read-only-reentrancy` rule category; graph analysis cross-contract chains |
| 1.4 | Read-only reentrancy | View function returns stale state during callback; composing protocol reads it | ✅ | `read-only-reentrancy` SWC mapping + rule category |
| 1.5 | Transient storage reentrancy | `TSTORE`-based lock bypassed via `try/catch` revert or cross-tx edge case | ✅ | `transient-storage-misuse`; trust boundaries detects `tload`/`tstore` |
| 1.6 | ERC-777 / ERC-1363 callback reentrancy | Token hook grants execution control before transfer completes | ✅ | Trust boundaries (2.1.1) creates boundary for ERC-777/1363; boundary analysis maps to `reentrancy` |
| 1.7 | ERC-721 / ERC-1155 callback reentrancy | `onERC721Received` / `onERC1155Received` grants execution to receiver during mint/transfer | ✅ | Trust boundaries (2.1.1) creates boundary for ERC-721/1155; value-flow scan detects `_safeMint`, `safeTransferFrom`, `safeBatchTransferFrom` trigger sites; boundary analysis maps to `reentrancy` |

### Detection Approach for Gaps

No open detection gaps remain in this bug class.

---

## 2. Access Control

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
| 2.11 | Trusted-forwarder / ERC-2771 context spoofing | `_msgSender()` reads the last 20 bytes of calldata that a trusted forwarder appends; if the forwarder is over-trusted, attacker-controllable, or the is-trusted-forwarder gate is wrong, a caller spoofs an arbitrary `from`. Mixing the ERC-2771 sender with a raw `msg.sender` check, or mishandling `_msgData()` length, opens the same hole | ✅ | `erc2771-scan` — mixed `_msgSender()`/`msg.sender` identity, settable forwarder, unguarded override; review `4.3` |
| 2.12 | Safe module over-privilege / unguarded install | A Safe module with `execTransactionFromModule` moves funds bypassing the owner threshold; `enableModule` reachable by a low-privilege path, an over-scoped module (e.g. Zodiac Roles mis-configured), or a module left enabled after its purpose ends → a standing bypass of the multisig | ✅ | `safe-module-scan`; review `4.3` |
| 2.13 | Transaction-guard bypass / brick | A Safe `guard` that checks the outer `execTransaction` but not inner calls of a delegatecall batch (guard bypass), or a malicious/buggy guard that reverts every transaction and permanently bricks the Safe (no removal path) | ✅ | `safe-module-scan`; review `4.3` |

### Detection Approach for Gaps

**2.11 — ERC-2771 context spoofing:** Implemented in `erc2771-scan` — flags mixed `_msgSender()`/`msg.sender` identity, a settable / over-trusted forwarder, and an unguarded `_msgSender()` override. Confirm the un-forwarded call path stays safe when called directly (the appended-sender bytes are then attacker calldata), and that `isTrustedForwarder` gates exactly one audited forwarder that itself verifies the meta-tx signature; review follow-up in `4.3`.

**2.12–2.13 — Safe module / transaction-guard:** Implemented in `safe-module-scan` — flags a Safe module with `execTransactionFromModule` that bypasses the owner threshold, an `enableModule` reachable by a low-privilege path or an over-scoped / stale module (2.12), and a `guard` that checks only the outer `execTransaction` (delegatecall-batch bypass) or a malicious/buggy guard that reverts every transaction with no removal path (2.13); review follow-up in `4.3`.

---

## 3. Arithmetic & Precision

Canonical bug class IDs: `accounting`

Rule categories: `defi-math`, `accumulation`, `erc4626`

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 3.1 | Integer overflow / underflow | Pre-0.8.0 unchecked overflow; post-0.8.0 explicit `unchecked{}` blocks | ✅ | `accounting` (SWC-101); Slither `unchecked-transfer` |
| 3.2 | Rounding error / precision loss | Division before multiplication, wrong rounding direction, dust accumulation | ✅ | `defi-math` + `accumulation` categories; value-flow `rounding_sites` |
| 3.3 | First depositor / vault inflation attack | Attacker donates to inflate share price, rounding steals from next depositor | ✅ | `erc4626` rule category; boundary analysis `donation-attack` |
| 3.4 | Unsafe casting / truncation | `uint256` → `uint128` silently truncates; `int256` → `uint256` loses sign | ✅ | Value-flow scan (1.2.3) `UNSAFE_CAST_PATTERN` detects raw narrowing casts; `SAFE_CAST_PATTERN` excludes SafeCast usage; surfaced in `RoundingStrategy.unsafeCasts` |
| 3.5 | Phantom overflow in intermediate product | `a * b / c` where `a * b` overflows even though `a * b / c` fits in `uint256` | ✅ | Value-flow scan (1.2.3) `PHANTOM_OVERFLOW_PATTERN` detects `a * b / c` without `mulDiv`/`FullMath`; surfaced in `RoundingStrategy.phantomOverflowSites` |
| 3.6 | Division by zero | Denominator can be zero in edge cases (empty pool, zero total supply, first/last user) | ✅ | Value-flow scan (1.2.3) `DIVISION_ZERO_RISK_PATTERN` detects division by `totalSupply`, `totalShares`, `totalStaked`, `length`, etc.; surfaced in `RoundingStrategy.divisionZeroRisks` |
| 3.7 | Accumulator rounding drift | Reward-per-token index accumulates rounding error over many small updates | ✅ | `accumulation` rule category |
| 3.8 | Counter-transfer variable mismatch | Storage counter decremented by variable A but transfer uses different variable B — accounting divergence | ✅ | `accounting` rule category; Semgrep `counter-transfer-variable-mismatch` |
| 3.9 | Signed/unsigned confusion | An `int`↔`uint` boundary flips sign: a negative intermediate is read as a huge `uint256` (or a large `uint` as negative), so a subtraction that should revert wraps to a value that passes a non-negativity / balance check | ✅ | Value-flow scan (1.2.3) `UNSAFE_CAST_PATTERN` (sign-changing casts); `arithmetic-scan`; semantic cases auditor/fuzz-driven |
| 3.10 | Fixed-point exponentiation precision | Compound-interest `rpow`/`exp`/`pow` fixed-point routines accumulate rounding across iterations or truncate the mantissa, so long-dated or high-rate positions drift from the intended value (favouring one side) | ✅ | `defi-math` + `accumulation` categories; `arithmetic-scan` / `rounding-scan`; boundary-fuzz candidate (5B) |

### Detection Approach for Gaps

**3.9 — Signed/unsigned confusion:** Extends 3.4's cast detection to sign-sensitive comparisons and arithmetic — an `int`↔`uint` boundary where a negative intermediate reads as a large unsigned value and passes a non-negativity or balance check. `arithmetic-scan` flags mixed signed/unsigned arithmetic; the semantic cases are auditor/fuzz-driven.

**3.10 — Fixed-point exponentiation precision:** Detect `rpow` / `exp` / `pow` fixed-point routines (WAD/RAY). Boundary-fuzz them across long horizons and high rates (Phase 5B) to bound the drift and confirm its direction.

---

## 4. Oracle & Price Manipulation

Canonical bug class IDs: `price-manipulation`

Rule categories: `oracle`

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 4.1 | Spot price manipulation | Using AMM reserves or spot price as valuation source — flash-loan manipulable | ✅ | `price-manipulation`; `oracle` rule category |
| 4.2 | Stale oracle data | No staleness check on Chainlink `latestRoundData()` (`updatedAt` not verified) | ✅ | `oracle` rule category; Slither plugin detectors |
| 4.3 | Oracle sequencer downtime | L2 sequencer goes down, oracle still returns cached price | ✅ | Value-flow `sequencer_risk`; trust boundaries `sequencerAware` |
| 4.4 | Multi-oracle inconsistency | Fallback oracle disagrees with primary, no arbitration logic or deviation threshold | ✅ | Value-flow `oracleRisks.multiOracleNoDeviation`; boundary analysis `multi-oracle` |
| 4.5 | Oracle decimal mismatch | Assuming all Chainlink feeds return 8 decimals (USD feeds = 8, ETH feeds = 18) | ✅ | Value-flow `oracleRisks.decimalMismatches`; boundary analysis `decimal mismatch` |
| 4.6 | TWAP manipulation | TWAP window too short (<30min), attackable with sustained multi-block manipulation | ✅ | Value-flow `oracleRisks.twapShortWindows`; boundary analysis `twap` |
| 4.7 | Oracle round completeness | Not checking `answeredInRound >= roundId` on `latestRoundData()` | ✅ | Value-flow `oracleRisks.roundCompletenessGaps`; boundary analysis `round completeness` |
| 4.8 | Donation attack on price observation | Donating tokens to inflate `totalAssets` / deflate share price used as oracle by composing protocol | ✅ | `erc4626` category; `donation-attack` in boundary analysis |
| 4.9 | Oracle min/max-answer floor | Chainlink aggregators clamp the reported price to `minAnswer`/`maxAnswer`; when a listed asset trades below the floor the feed keeps returning `minAnswer`, so collapsing collateral is valued far above its real worth (LUNA → Venus / Blizz) | ✅ | `oracle_guard_scan.py` (`oracle-guard-scan`); doc `oracle-validation.md`; review `4.17` |
| 4.10 | Deprecated `latestAnswer()` / `latestRound()` | Reading price through the deprecated `latestAnswer()` / `latestRound()` API returns no round metadata (`updatedAt`, `answeredInRound`), so the staleness (4.2) and round-completeness (4.7) guards cannot be applied at all | ✅ | `oracle_guard_scan.py` (`oracle-scan`); review `4.17` |
| 4.11 | Pull-oracle confidence interval ignored | A pull oracle's price (Pyth) is consumed without checking its confidence band `conf`, or via `getPriceUnsafe`, so a wide / uncertain price is treated as exact | ✅ | `oracle-scan` `pull-oracle-unsafe-read` / `pull-oracle-confidence-ignored`; review `4.17` |
| 4.12 | Non-atomic pull update-then-read | `updatePriceFeeds` and the price read are separate steps, so a stale or attacker-chosen update is consumed (or the update is skipped) | ✅ | `oracle-scan` `pull-oracle-nonatomic-update`; review `4.17` |
| 4.13 | Pull-oracle update-fee griefing | `updatePriceFeeds` fee / refund handling lets an attacker grief updates or force a stale read by making the update revert | ✅ | `oracle-scan` `pull-oracle-update-fee-griefing`; review `4.17` |
| 4.14 | Pull-oracle exponent / publisher trust | Signed `expo` scaling mis-applied, or the per-publisher trust set (RedStone signers, API3 dAPI mapping) is unbounded / unverified | ✅ | `oracle-scan` `pull-oracle-expo-mishandled` / `pull-oracle-publisher-trust-unbounded`; review `4.17` |
| 4.15 | Optimistic-oracle liveness / dispute handling | An assert-and-dispute oracle integration (UMA Optimistic Oracle / OOv3 — Polymarket, Across, Cozy) reads or settles before the liveness window closes, treats a *disputed* assertion as resolved, or mishandles the DVM-escalated outcome → a wrong or premature value settles | ✅ | `oracle-scan` `optimistic-oracle-unsettled-read`; review `4.17` (optimistic-oracle sub-section) |
| 4.16 | Optimistic-oracle bond / dispute economics | The dispute bond is smaller than the profit from a false assertion (cost-to-dispute < profit), the bond/reward accounting is wrong, or the liveness window is griefable → an incorrect assertion goes unchallenged or resolution is delayed | ✅ | Phase-6.3 `profitability-ledger` (`OptimisticOracleBondEstimator`: bond + opportunity cost vs value settled); review `4.17`/`4.5` (cross-ref 22.7) |

### Detection Approach for Gaps

**4.4 — Multi-oracle inconsistency:** Detect contracts that import 2+ `AggregatorV3Interface` or similar. Check for deviation comparison logic between feeds. Flag when fallback oracle is used but no deviation check exists.

**4.5 — Oracle decimal mismatch:** Detect `latestRoundData()` calls where the result is used in arithmetic with hardcoded `1e8` or `1e18` without a `decimals()` call on the feed.

**4.6 — TWAP manipulation:** Detect Uniswap V3 `observe()` or `consult()` calls. Extract the observation window parameter. Flag windows under 1800 seconds.

**4.7 — Round completeness:** Pattern match `latestRoundData()` destructuring where `answeredInRound` is not compared against `roundId`. Simple Semgrep rule.

**4.9 — Oracle min/max-answer floor:** `oracle_guard_scan.py` flags feed consumers that never compare the answer against the feed's `minAnswer` / `maxAnswer` bounds. Exploitable whenever a listed collateral can trade below `minAnswer` — the protocol reads the clamped floor instead of the true price.

**4.10 — Deprecated `latestAnswer()`:** Flag `latestAnswer()` / `latestRound()` calls; they carry no `updatedAt` / `answeredInRound`, so neither staleness (4.2) nor round-completeness (4.7) can be checked. Recommend `latestRoundData()`.

**4.11–4.14 — Pull-based oracles (Pyth / RedStone / API3):** Implemented in `oracle-scan` — confidence-band / unsafe-read (4.11), non-atomic update-then-read (4.12), update-fee griefing (`pull-oracle-update-fee-griefing`, 4.13), and signed-`expo` / publisher-trust (`pull-oracle-expo-mishandled` / `pull-oracle-publisher-trust-unbounded`, 4.14); reviewed in the `4.17` pull-oracle sub-section. (Optimistic-oracle bond economics 4.16 remains a review/economic gap.)

**4.15–4.16 — Optimistic (assert-and-dispute) oracles (UMA-style):** A distinct oracle type — the value is asserted and only final once the liveness window passes undisputed (or the DVM resolves a dispute). Reviewed in the `4.17` optimistic-oracle sub-section: settle only after liveness with no open dispute, never treat a disputed assertion as resolved, size the bond so cost-to-dispute exceeds the profit from a false assertion (price it in 4.5, cross-ref 22.7), and confirm the liveness window can't be griefed into settling a wrong value.

---

## 5. MEV & Transaction Ordering

Canonical bug class IDs: `mev-extraction`, `temporal-manipulation`

| #   | Bug Class                            | Description                                                                                | Status | Pipeline Reference                                                 |
| --- | ------------------------------------ | ------------------------------------------------------------------------------------------ | ------ | ------------------------------------------------------------------ |
| 5.1 | Sandwich attack                      | Swap without slippage protection or with stale deadline                                    | ✅      | `mev-extraction`; value-flow `sandwich_targets`, `slippage_params` |
| 5.2 | Front-running                        | First-come first-served claim, liquidation, or initialization race                         | ✅      | `mev-extraction`; value-flow `frontrun_targets`                    |
| 5.3 | Back-running                         | Extracting value after a large trade or oracle update                                      | ✅      | Value-flow `backrun_targets`                                       |
| 5.4 | Missing / useless deadline           | Swap `deadline` set to `block.timestamp` (always passes) or `type(uint256).max`            | ✅      | Value-flow `mevExposure.uselessDeadlines`; boundary analysis `useless deadline` |
| 5.5 | Missing slippage protection          | `amountOutMin = 0` or no minimum return check on swap                                      | ✅      | Value-flow detects presence of slippage params; absence is flagged |
| 5.6 | Block stuffing / censorship griefing | Attacker fills blocks to delay time-sensitive operations (auction end, liquidation window) | ✅      | Value-flow `mevExposure.blockStuffingRisks`; boundary analysis `block stuffing` |

### Detection Approach for Gaps

**5.4 — Missing/useless deadline:** Detect swap calls where `deadline` parameter is `block.timestamp` or `type(uint256).max`. Pattern: function has `deadline` parameter but passes it as `block.timestamp` in the external call.

**5.6 — Block stuffing:** Flag time-sensitive operations (auctions with hard end blocks, liquidation windows with block number thresholds) that don't have a grace period or extension mechanism.

---

## 6. Token Standard Issues

Canonical bug class IDs: `token-behaviour`

Rule categories: `token`

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 6.1 | Fee-on-transfer tokens | Protocol uses `amount` parameter instead of actual received balance | ✅ | `token` category; value-flow `fee_on_transfer`; adversarial mocks |
| 6.2 | Rebasing tokens | Balance changes between reads without transfer | ✅ | `token` category; value-flow `rebasing`; adversarial mocks |
| 6.3 | ERC-20 `transfer()` no return value | Some tokens (USDT) don't return `bool` — requires `SafeERC20` | ✅ | `token-behaviour` (SWC-130) |
| 6.4 | ERC-20 `approve` race condition | USDT requires approve to 0 before setting new non-zero value | ✅ | Value-flow `approval_patterns`; adversarial mocks |
| 6.5 | Non-standard decimals | Tokens with 2, 6, 8, or 36 decimals break hardcoded `1e18` scaling | ✅ | Adversarial mocks (weird-decimal template) |
| 6.6 | ERC-777 hooks without reentrancy guard | `tokensToSend` / `tokensReceived` hooks grant external control flow | ✅ | Trust boundaries ERC-777 detection |
| 6.7 | Pausable tokens | Token paused → protocol functions that transfer revert → user funds locked | ✅ | Value-flow `tokenSurface.pausableRisks`; boundary analysis `pausable` |
| 6.8 | Blocklist tokens (USDC, USDT) | Blocklisted address → `transfer` reverts → funds locked in protocol | ✅ | Value-flow `tokenSurface.blocklistRisks`; boundary analysis `blocklist` |
| 6.9 | Upgradeable tokens | Token implementation can change behavior post-deployment (USDC, USDT) | ✅ | Value-flow `tokenSurface.upgradeableTokenRisks`; boundary analysis `upgradeable token` |
| 6.10 | Multiple entry-point tokens | Tokens with two addresses (legacy proxy pattern, e.g., old SNX/sETH) → double-counting | ✅ | Value-flow `tokenSurface.multiEntryPointRisks`; boundary analysis `multi-entry` |
| 6.11 | Flash-mintable tokens | Token supply inflatable within a single tx → breaks supply-based invariants | ✅ | Value-flow `tokenSurface.flashMintRisks`; boundary analysis `flash mint` |
| 6.12 | Revert-on-zero-value transfer | Some tokens (e.g. LEND) revert on a `transfer`/`transferFrom` of `0` instead of succeeding; a flow that legitimately moves zero — fee sweep, zero-amount settlement, full-withdrawal remainder — then reverts and bricks the operation | ✅ | `token` category; adversarial mocks (revert-on-zero template); value-flow `tokenSurface` |
| 6.13 | Async-vault double-claim (ERC-7540) | A claim (`deposit`/`mint`/`redeem`/`withdraw`) pays out from a `claimableDepositRequest`/`claimableRedeemRequest` balance without zeroing or decrementing it → the same fulfilled request is claimed repeatedly | ✅ | `async-vault-scan` `double-claim` (`erc7540-async-vault.md`) |
| 6.14 | Async-vault controller authorization | A `requestDeposit` / `requestRedeem` / claim acts on a `controller` / `owner` operand without checking the caller is that controller or an approved operator | ✅ | `async-vault-scan` `unauthorized-controller` |
| 6.15 | Async pending/claimable double-count | A fulfil/claim moves value into `claimable` without decrementing the matching `pending` → pending and claimable double-count the same request | ✅ | `async-vault-scan` `pending-claimable-accounting` |
| 6.16 | Async price-at-claim manipulation | A claim converts the request at the *live* rate (`convertToShares`/`totalAssets`) instead of a rate fixed at request time → a manipulation window between request and claim | ✅ | `async-vault-scan` `price-at-claim` |
| 6.17 | ERC-6909 operator / allowance model | The minimal multi-token standard (used by Uniswap v4 for claim tokens): an over-broad `setOperator(true)` grants transfer rights over *all* ids, or `transferFrom` confuses per-id `allowance` with operator approval → an unauthorized transfer of another holder's balance | ✅ | `token-standard-scan`; review `4.3` |
| 6.18 | ERC-2981 royalty assumed enforced | `royaltyInfo` is advisory metadata, not an on-chain transfer hook; code that assumes marketplaces enforce it, or that doesn't bound `royaltyAmount <= salePrice`, mis-handles or over-charges royalties | ✅ | `token-standard-scan` |
| 6.19 | ERC-4907 rental expiry | `userOf` / `setUser` expiry not honored (an expired renter keeps access to a gated function), or `setUser` lacks an owner/approved check → rental rights leak | ✅ | `token-standard-scan`; review `4.3` |
| 6.20 | ERC-7674 transient approval lifetime | An EIP-1153 transient (tx-scoped) approval set via `temporaryApprove` stays live until the end of the transaction; an approve-then-external-call in one function leaves the allowance spendable by a reentrant callee before it clears | ✅ | `aa-ext-scan` (`aa-extensions.md`) — transient-approval-live-callout |

### Detection Approach for Gaps

**6.7 — Pausable tokens:** Detect if protocol interacts with known pausable tokens (USDC, USDT, DAI) or if imported interfaces include `paused()` / `whenNotPaused`. Check whether the protocol handles transfer reverts from paused tokens (try/catch or pull-over-push pattern).

**6.8 — Blocklist tokens:** Same approach as 6.7. Check if addresses can be blocklisted by the token contract. Flag when the protocol has no rescue path for blocklisted user funds.

**6.9 — Upgradeable tokens:** Cross-reference token addresses with known upgradeable token list. Flag when protocol stores token addresses as `immutable` but the token itself is upgradeable.

**6.10 — Multiple entry-point tokens:** Detect when protocol interacts with known dual-address tokens, or when two different token variables point to the same underlying asset.

**6.11 — Flash-mintable tokens:** Detect `flashMint` or `ERC3156FlashLender` in token contracts. Flag protocols that use `totalSupply()` as an invariant when interacting with flash-mintable tokens.

**6.12 — Revert-on-zero-value transfer:** Flag protocol paths that can call `transfer` / `transferFrom` with a possibly-zero amount (fee splits, remainder sweeps, batch settlements) without a `amount == 0` guard. Exercise with a revert-on-zero adversarial mock (Phase 5B).

**6.13–6.16 — ERC-7540 async vaults (`async-vault-scan`):** Flags a claim that doesn't zero the claimable balance, a request/claim without a `controller`/operator check, `claimable` incremented without decrementing `pending`, and conversion at the live rate instead of the request-time rate.

---

## 7. Upgrade & Proxy

Canonical bug class IDs: `upgrade-safety`, `metamorphic-deploy`

Rule categories: `evm-edge`

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 7.1 | Storage collision | New implementation has different storage layout → slot corruption | ✅ | `upgrade-safety` (SWC-124); storage layout viz (1.7.2) |
| 7.2 | Uninitialized implementation | Implementation not initialized → attacker calls `initialize()` and takes ownership | ✅ | `upgrade-safety`; detectable via Slither |
| 7.3 | UUPS missing upgrade guard | `_authorizeUpgrade()` not restricted → anyone can upgrade implementation | ✅ | `upgrade-safety` |
| 7.4 | Function selector clashing (transparent proxy) | Admin function selector collides with implementation function selector | ✅ | `build_upgrade_proxy_risks` — transparent proxy without ProxyAdmin isolation |
| 7.5 | Beacon proxy shared vulnerability | One beacon upgrade breaks all proxies simultaneously; no canary deployment | ✅ | `build_upgrade_proxy_risks` — beacon proxy without staged/canary rollout |
| 7.6 | Diamond storage collision | Multiple facets write to same storage namespace without layout separation | ✅ | Graph analysis `diamondUpgradeRisks` |
| 7.7 | Immutable variable loss on upgrade | `immutable` values baked into bytecode are lost when proxy points to new implementation | ✅ | `build_upgrade_proxy_risks` — immutable vars + upgradeable pattern co-occurrence |
| 7.8 | `delegatecall` to self-destructible target | Target calls `selfdestruct` → proxy bricked (pre-Dencun) or state-reset (post-Dencun) | ✅ | `metamorphic-deploy` |
| 7.9 | Implementation left initializable (missing `_disableInitializers`) | An upgradeable contract's constructor omits `_disableInitializers()`, so the logic contract itself is initializable by anyone; on UUPS the attacker then `upgradeToAndCall`s into a malicious / `selfdestruct` implementation | ✅ | `proxy-scan` (`proxy-safety.md`); review `4.7 upgradeability review`; Slither `unprotected-upgrade` |
| 7.10 | Missing storage `__gap` in upgradeable base | An inherited upgradeable base reserves no trailing `uint256[…] __gap`; appending state to the base in a later version shifts every child contract's storage slots → layout corruption on upgrade | ✅ | Storage-layout viz (1.7.2); review `4.7 upgradeability review` |
| 7.11 | ERC-7201 namespaced-storage misuse | The modern `erc7201:` namespaced-storage layout used with the wrong or duplicated namespace string, a namespace collision between two modules / facets, or an `erc7201:` struct mixed with sequential (non-namespaced) state → the computed storage slot overlaps another's on upgrade. Replaces `__gap` (7.10) and fails differently — a hash mismatch, not a shifted slot | ✅ | Storage-layout viz (1.7.2); review `4.7 upgradeability review` |
| 7.12 | Upgrade state-migration logic | Beyond storage *layout* (7.1 / 7.10 / 7.11): the migration *logic* that runs on an upgrade — a reinitializer / `migrate()` that transforms old state to the new schema — is not atomic (a half-migrated state is observable or usable), not idempotent or re-run-guarded, not access-gated, or mis-maps old values → corrupted or partially-migrated state after the upgrade | ✅ | Review `4.7 upgradeability review`; `proxy-scan` (reinitializer gate) |

### Detection Approach for Gaps

**7.4 — Selector clashing:** Extract all 4-byte selectors from proxy admin functions and implementation functions. Check for collision. The selector fingerprint phase (1.3.2) already computes selectors — add a cross-check between proxy and implementation selectors.

**7.5 — Beacon proxy risk:** Detect `BeaconProxy` usage. Flag when beacon controls multiple proxies with no staged rollout mechanism. This is an operational risk more than a code bug — flag for auditor review.

**7.7 — Immutable loss on upgrade:** Detect `immutable` variable declarations in implementation contracts that sit behind proxies. Cross-reference `upgradeModel` from fingerprint. Immutable values set in the implementation constructor are baked into the implementation bytecode, not the proxy — on upgrade they reset to the new implementation's constructor values.

**7.9 — Missing `_disableInitializers`:** Flag `Initializable` / UUPS contracts whose constructor does not call `_disableInitializers()`. The implementation stays initializable; combined with the UUPS `_authorizeUpgrade` path this lets an attacker brick or hijack every proxy pointing at it.

**7.10 — Missing storage `__gap`:** Flag upgradeable base contracts (inherited by others) that declare state but reserve no trailing `uint256[N] __gap`. Any state appended to the base in a later version then overlaps the child's slots — silent storage corruption on upgrade.

**7.12 — State-migration logic:** Distinct from layout (7.1 / 7.10 / 7.11) — this is the code that *runs* on upgrade. Confirm the `reinitializer(n)` / `migrate()` is access-gated, runs exactly once (version-guarded, not re-runnable), and leaves no observable half-migrated state (no user-reachable function reads the new schema before migration completes). Diff the old→new field mapping for values dropped or mis-scaled during the transform.

---

## 8. Denial of Service / Griefing

Canonical bug class IDs: `dos-griefing`, `liveness`

Rule categories: `dos-griefing`

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 8.1 | Unbounded loop over user-controlled array | Array grows unboundedly → function exceeds block gas limit | ✅ | `dos-griefing`; Slither `costly-loop` |
| 8.2 | Reverting external call in loop | One failing `transfer` in batch blocks entire operation | ✅ | `liveness` (SWC-113); Slither `calls-loop` |
| 8.3 | Return bomb | Returning huge `bytes` from external call → `returndatacopy` consumes caller's gas | ✅ | `dos-griefing` rule category |
| 8.4 | Gas griefing (63/64 rule) | Caller provides just enough gas for external call to succeed but not enough for post-call logic | ✅ | Pattern scan: `.call{gas: gasleft() * 63 / 64}` |
| 8.5 | Dust spam / micro-deposit griefing | Attacker creates many tiny positions exhausting storage or loop iterations | ✅ | `accumulation` + `dos-griefing` categories |
| 8.6 | Self-destruct ETH forcing | Sending ETH via `selfdestruct` to break `address(this).balance`-based accounting | ✅ | Value-flow `force_sent_eth_risk` |
| 8.7 | Storage slot griefing | Filling mappings/arrays to increase gas costs for legitimate users | ✅ | Pattern scan: public mapping/array with user-controlled keys |
| 8.8 | Block gas limit DoS | Transaction permanently exceeds block gas limit (unbounded loop + large state) | ✅ | `dos-griefing` |
| 8.9 | Swallowed / unhandled external-call failure | A `try/catch` whose `catch` ignores a critical failure, or an unchecked low-level `.call`, so the flow proceeds as if the call succeeded — a payout booked that never landed, a state transition on a reverted effect | ✅ | `lowlevel-scan` (`lowlevel-call-safety.md`); review `4.16 reentrancy and external-call review` |
| 8.10 | Griefable `try/catch` via gas / returndata | The 63/64 gas rule (8.4) or a returndata bomb (8.3) makes the sub-call fail while the outer `try` continues, or exhausts the caller's remaining gas mid-`catch` — the callee grief-controls whether the outer flow observes success | ✅ | `dos-griefing` + `gas-scan` (`gas-griefing.md`); cross-ref 8.3 / 8.4 |
| 8.11 | Locked ETH / no withdrawal path | A contract accepts ETH (`payable` / `receive` / `fallback`) but exposes no reachable path to send it back out → funds permanently frozen | ✅ | `ethvalue-scan` (`eth-accounting.md`) — locked-ether detection |
| 8.12 | Keeper / automation liveness dependency | A time-critical action (liquidation, rebalance, oracle push, epoch roll, funding settle) is delegated to an off-chain keeper / automation (Chainlink Automation, Gelato, a bot); if the upkeep is unfunded, grief-reverted, or its trigger condition is mis-specified, the action never fires → stale state, missed liquidations, bad debt. The protocol exposes no permissionless fallback to perform the action itself | ✅ | Review `4.11 off-chain operator review` + `4.13`; cross-ref 22.1 / 24.3 |

### Detection Approach for Gaps

**8.4 — Gas griefing (63/64 rule):** Detect low-level `.call()` sites followed by state changes that depend on the call succeeding. If exactly `gasleft() * 63/64` is forwarded and the remaining 1/64 is insufficient for the post-call code, the external call may succeed but the caller reverts.

**8.7 — Storage slot griefing:** Detect mappings or arrays where the key/index is user-controlled and there's no minimum deposit/size check. Particularly relevant for withdrawal queues and position arrays.

**8.12 — Keeper / automation dependency:** Enumerate every action the protocol relies on an off-chain keeper / automation to perform on time (liquidation, rebalance, oracle push, epoch / period roll, funding settlement). For each, ask what breaks if the keeper stalls, is unfunded, or is grief-reverted, and confirm a permissionless fallback exists so any actor can perform the action when the keeper doesn't (cross-ref the off-chain operator review 4.11, rational non-participation 22.1, liquidation-blocked 24.3).

---

## 9. Signature & Cryptography

Canonical bug class IDs: `signature-replay`

Rule categories: `signature`

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 9.1 | Signature replay (missing nonce) | Same signature valid multiple times — no nonce consumed | ✅ | `signature-replay` (SWC-117) |
| 9.2 | Cross-chain signature replay | Missing `chainId` in EIP-712 domain separator — valid on forked chain | ✅ | `signature` rule category |
| 9.3 | Signature malleability | ECDSA `s`-value in upper half → second valid signature for same message | ✅ | `signature-replay` (SWC-117) |
| 9.4 | Missing deadline on permit | Permit signature valid forever if `deadline` is `type(uint256).max` or not checked | ✅ | `signature` rule category |
| 9.5 | `ecrecover` returns `address(0)` | Invalid signature → `ecrecover` returns zero address → passes `require(signer == address(0))` check if signer slot is unset | ✅ | Partially covered via `signature-replay` SWC mapping |
| 9.6 | Hash collision with `abi.encodePacked` | Dynamic types packed without length prefix → attacker crafts different inputs with same hash (SWC-133) | ✅ | Pattern scan: `abi.encodePacked` with multiple dynamic types (SWC-133) |
| 9.7 | Weak randomness | `block.timestamp`, `block.prevrandao`, `blockhash` used as randomness source | ✅ | `temporal-manipulation` (SWC-116) |
| 9.8 | Merkle proof / tree verification | Second-preimage (leaf vs internal-node) confusion from unprefixed hashing, sorted-pair vs positional assumptions, missing per-leaf nullifier → proof replay, `processMultiProof` flag/leaf forgery, and stale / not-yet-active / expired-root acceptance | ✅ | Pattern scan (`custom_pattern_matching.py` "Merkle leaf collision"), `encoding_scan.py`; deeper checks in the `4.19` cryptographic-primitives review lane |
| 9.9 | EIP-1271 contract-signature validation | `isValidSignature` must return the magic value `0x1626ba7e` only for valid signatures; bugs include no replay/nonce binding, trusting a signer the wallet can mutate mid-flight, mishandling ERC-2098 compact sigs, and mixing EOA `ecrecover` with the ERC-1271 path so a contract signs as another account | ✅ | Review `4.18 signature and replay review`; `account-compat-scan` (`account-compatibility.md`); crypto-primitives lane `4.19` |
| 9.10 | Permit2 signature-transfer replay / nonce | `permitTransferFrom` (SignatureTransfer) fails to consume its unordered nonce, or the signed spender / amount / deadline isn't enforced → a Permit2 signature is replayed or applied to a different transfer | ✅ | `permit-scan`; review `4.18` / `4.20` |
| 9.11 | Permit2 allowance expiration | AllowanceTransfer `permit` allowance consumed without honoring `expiration` / `nonce`, or an unlimited allowance left standing → a stale or over-broad approval is reused | ✅ | `permit-scan`; review `4.18` |
| 9.12 | Permit2 witness binding | A protocol using `permitWitnessTransferFrom` doesn't bind the `witness` type/data to the intended action → the permit authorizes an unintended transfer | ✅ | `permit-scan`; review `4.18` / `4.20` |
| 9.13 | EIP-712 typehash / struct-hash mismatch | The `TYPEHASH` string doesn't match the struct it hashes (field order, name, or type differs), or a struct field is omitted from `encodeData` → a signature the user approved for one message is accepted for a different one | ✅ | `encoding-scan` `eip712-typehash-struct-mismatch`; review `4.18` / `4.19` |
| 9.14 | EIP-712 nested / dynamic / array member encoding | `string` / `bytes` members not `keccak256`-hashed before encoding, nested structs not recursively hashed, or array members not element-hashed → malleable or forgeable digests (two inputs share a `structHash`) | ✅ | `encoding-scan` `eip712-dynamic-member-unhashed`; review `4.18` / `4.19` |
| 9.15 | Cached domain separator not rebuilt on fork | `DOMAIN_SEPARATOR` computed once at construction and cached, never rebuilt when `block.chainid` changes → after a fork the contract verifies against the wrong domain (or a pre-fork signature replays) | ✅ | `encoding-scan` `eip712-cached-domain-not-rebuilt`; review `4.18`; complements 9.2 |
| 9.16 | VRF fulfiller not gated | `rawFulfillRandomWords` / `fulfillRandomWords` isn't restricted to the VRF coordinator, or the returned `requestId` isn't matched to a live request → an attacker forges the randomness callback | ✅ | Review `4.22 randomness and vrf review`; `access-scan` (caller gate) |
| 9.17 | VRF request→fulfill async-gap | State the outcome depends on (entrants, stake, price, balances) can change between the request and the callback, or the winning value is derivable at request time → the "random" result is influenced or predicted | ✅ | Review `4.22 randomness and vrf review` |
| 9.18 | VRF re-request / re-roll & funding grief | An unfavourable fulfilment can be discarded and re-requested (no one-request-per-round commitment), or subscription/LINK funding can be starved to stall fulfilment and freeze the dependent flow | ✅ | Review `4.22 randomness and vrf review` |
| 9.19 | P-256 / secp256r1 signature validation | Passkey / WebAuthn wallets verify on the secp256**r1** curve, not `ecrecover`'s secp256k1: a RIP-7212 precompile-vs-Solidity-fallback divergence, missing low-s / malleability handling on the r1 curve, an unvalidated public key (not-on-curve / point at infinity), or a fallback verifier that silently accepts an invalid signature | ✅ | `precompile-crypto-scan` (P-256 / RIP-7212 pubkey + low-s validation, WebAuthn challenge binding); soundness review `4.19` |
| 9.20 | WebAuthn / passkey assertion verification | The `authenticatorData` / `clientDataJSON` fields aren't fully bound — challenge, origin, type (`webauthn.get`), and RP-ID hash — so a signed assertion is replayed or cross-bound to another action/origin; or the passkey public key is rotatable without invalidating outstanding sessions | ✅ | `precompile-crypto-scan` (P-256 / RIP-7212 pubkey + low-s validation, WebAuthn challenge binding); soundness review `4.19` |
| 9.21 | ERC-7739 cross-account signature replay | A smart-account ERC-1271 `isValidSignature` recovers over the raw hash without binding it to *this account* (its own EIP-712 domain / the nested `TypedDataSign`), so one signature is valid on every account that shares the signer | ✅ | `account-sig-scan` (`smart-account-sig.md`) — `sig-7739-cross-account-replay` |
| 9.22 | ERC-6492 counterfactual-signer validation | A verifier validates a contract signature via ERC-1271 in a counterfactual-account context (EntryPoint / initCode) with no ERC-6492 support, so a signature from a not-yet-deployed smart account can't be validated (lockout) — or a naive unwrap deploys as a live side effect | ✅ | `account-sig-scan` — `sig-6492-counterfactual-unsupported` |
| 9.23 | ERC-3009 `transferWithAuthorization` front-run griefing | A signed ERC-3009 authorization is a bearer instrument anyone can relay; a protocol that submits a user's `transferWithAuthorization` is front-run by an attacker who relays it first, consuming the nonce, so the protocol's own call reverts (griefing DoS). `receiveWithAuthorization` (binds `msg.sender == to`) exists to close this | ✅ | `erc3009-scan` (`erc3009-safety.md`) — `erc3009-transferwithauth-frontrunnable` |
| 9.24 | ERC-3009 authorization replay | An ERC-3009 implementation that doesn't record and reject a used `(authorizer, nonce)` pair → the signed authorization is replayable (the nonce is a random 32-byte value, not a sequential counter) | ✅ | `erc3009-scan` — `erc3009-auth-not-consumed` |
| 9.25 | ERC-3009 validity window not enforced | An ERC-3009 implementation that never checks `validAfter` / `validBefore` against `block.timestamp` → the authorization is valid before it should be or forever after | ✅ | `erc3009-scan` — `erc3009-missing-validity-window` |
| 9.26 | BLS12-381 aggregate-signature verification | A BLS verifier (EigenLayer-style AVS operator sets, some AA signature aggregators, on-chain drand / light-client proofs) checks the wrong pairing equation, accepts an aggregate without a proof-of-possession for each key (rogue-key attack — an attacker registers a key that cancels honest signers and forges an aggregate), reuses one message where distinct-message aggregation is required, or omits the domain-separation tag / `chainId` → a forged or replayed aggregate authorizes an action | ✅ | `precompile-crypto-scan` (BLS12-381 EIP-2537 subgroup / on-curve); soundness review `4.19` |
| 9.27 | BLS12-381 point & subgroup validation (EIP-2537) | A `G1`/`G2` public key or signature point is consumed with no subgroup check (`is_in_correct_subgroup`) or on-curve check, hash-to-curve is mis-applied (wrong DST, non-RFC-9380 map), or the EIP-2537 precompile inputs (field-element padding / encoding) are malformed → an invalid or small-subgroup point passes verification. The add/mul precompiles do *not* subgroup-check their inputs for you | ✅ | `precompile-crypto-scan` (BLS12-381 EIP-2537 subgroup / on-curve); soundness review `4.19` |
| 9.28 | BN254 / alt_bn128 SNARK-verifier soundness (EIP-197) | A Groth16 / PLONK on-chain verifier over the alt_bn128 (BN254) curve — the pairing curve of the EIP-196/197 precompiles (`ecAdd` 0x06, `ecMul` 0x07, `ecPairing` 0x08) and the curve of the overwhelming majority of *deployed* SNARK verifiers — checks the wrong pairing product, treats the `ecPairing` empty-input `true` (or a mis-sized input) as a valid proof, ignores the precompile success flag, or doesn't bind every public input into the verification (an omitted / unconstrained public signal) → a forged proof verifies. A distinct curve and precompile stack from BLS12-381 (9.26–9.27) and from `ecrecover` (secp256k1) | ✅ | `precompile-crypto-scan` (BN254 EIP-196/197 success-flag / pairing-enforced / point-validation, verifyProof return); soundness review `4.19`; cross-ref 16.8 (verifier integration) |
| 9.29 | BN254 / alt_bn128 point & subgroup validation (EIP-196/197) | A `G1` / `G2` point (public input, proof element, or deserialized key) fed to the `ecAdd` / `ecMul` / `ecPairing` precompiles with no on-curve check, no prime-order-subgroup check where the point isn't already known prime-order (BN254 `G1` is prime-order, but `G2` and any externally supplied / deserialized point still need validating), a field element ≥ the base or scalar modulus, or malformed 32-byte-word input padding → an invalid or small-subgroup point is accepted. The precompiles do *not* subgroup-check their inputs for you | ✅ | `precompile-crypto-scan` (BN254 EIP-196/197 success-flag / pairing-enforced / point-validation, verifyProof return); soundness review `4.19`; cross-ref 9.27 (the EIP-2537 analog) |
| 9.30 | EIP-2612 `permit` front-run griefing (DoS) | A signed EIP-2612 `permit` is a bearer authorization anyone can relay; a flow that calls `permit(...)` then acts on the resulting allowance in the same tx (a `permit`+`deposit` router, `permitAndCall`, a bundled `multicall`) is front-run by an attacker who submits the same `permit` first, consuming the owner's nonce, so the protocol's own `permit` reverts and the whole tx fails → repeatable griefing DoS. The mitigation is a `try/catch` around `permit` (or an allowance pre-check). Distinct from missing-deadline (9.4) and the ERC-3009 (9.23) / router (31.4) forms | ✅ | `permit-scan` `permit-frontrun-dos`; review `4.18`; cross-ref 9.4, 9.23, 31.4 |

### Detection Approach for Gaps

**9.6 — `abi.encodePacked` collision:** Detect `keccak256(abi.encodePacked(...))` where two or more adjacent parameters are dynamic types (`string`, `bytes`, `T[]`). Semgrep rule: match `abi.encodePacked` calls with ≥2 dynamic-type arguments. Suggest replacing with `abi.encode`.

**9.8 — Merkle proof verification:** `custom_pattern_matching.py` flags leaf/internal-node hash-domain collisions ("Merkle leaf collision"). Sorted-pair vs positional mismatch, replay from a missing per-leaf nullifier, and `processMultiProof` forgery are auditor/LLM-driven in the `4.19` cryptographic-primitives lane.

**9.9 — EIP-1271 contract-signature validation:** Review-driven (`4.18` + the `4.19` crypto-primitives lane); `account-compat-scan` catches EOA-only assumptions that break smart-contract signers. Verify `isValidSignature` returns `0x1626ba7e` strictly, consumes a nonce / binds a domain, and does not trust a rotatable signer.

**9.10–9.12 — Permit2 (Uniswap):** Implemented in `permit-scan` — confirms SignatureTransfer consumes its unordered nonce and binds spender/amount/deadline, AllowanceTransfer honors `expiration`/`nonce` and avoids standing unlimited allowances, and any `witness` is bound to the intended action; reviewed in `4.18` / `4.20`. Distinct from EIP-2612 permit (9.4).

**9.13–9.15 — EIP-712 encoding:** Implemented in `encoding-scan` — typehash / struct-hash mismatch (`eip712-typehash-struct-mismatch`, 9.13), nested / dynamic / array member not hashed before encoding (`eip712-dynamic-member-unhashed`, 9.14), and a cached `DOMAIN_SEPARATOR` not rebuilt on a chainid change (`eip712-cached-domain-not-rebuilt`, 9.15, complements 9.2); reviewed in `4.18` / `4.19`.

**9.19–9.20 — P-256 / passkey / WebAuthn:** Implemented in `precompile-crypto-scan` — the secp256**r1** verifier path used by passkey / WebAuthn wallets: a RIP-7212 precompile-vs-Solidity-fallback divergence, missing low-s / malleability handling, an unvalidated (not-on-curve / identity) public key, and a fallback that silently accepts an invalid signature (9.19); plus WebAuthn assertion binding — challenge, origin, type (`webauthn.get`), and RP-ID hash — so a signed assertion can't be replayed or cross-bound, and passkey rotation invalidates outstanding sessions (9.20). Soundness follow-up in `4.19` / `4.18`.

**9.26–9.27 — BLS12-381 (EIP-2537 / EigenLayer AVS):** A distinct curve and pairing stack from both `ecrecover` (secp256k1) and P-256 (9.19–9.20) — implemented in `precompile-crypto-scan` (EIP-2537 subgroup / on-curve validation), soundness follow-up in `4.19`. Confirm the verifier checks the *correct* pairing equation and that every aggregated public key carries a proof-of-possession (or the scheme is otherwise rogue-key-safe), so an attacker can't register a key that cancels honest signers. Subgroup-check every `G1`/`G2` point (the EIP-2537 add/mul precompiles don't), reject not-on-curve and identity points, and confirm hash-to-curve uses the RFC-9380 map with the intended domain-separation tag. Bind the signed message to `chainId` / a domain tag so an aggregate can't be replayed across chains.

**9.28–9.29 — BN254 / alt_bn128 (EIP-196/197):** The pairing curve of the *deployed* SNARK-verifier stack — a different curve from BLS12-381 (9.26–9.27, EIP-2537) and from `ecrecover` (secp256k1), implemented in `precompile-crypto-scan` (success-flag / pairing-enforced / point-validation, verifyProof return), soundness follow-up in `4.19`. Confirm the verifier evaluates the *correct* pairing product and reverts on `ecPairing == 0`, never treats an empty or mis-sized precompile input (which returns `true`) as a valid proof, checks the precompile success flag, and binds every public input into the verification — an omitted or unconstrained public signal forges a proof (cross-ref the circuit-side soundness in class 16 and verifier integration 16.8). Validate that every `G1` / `G2` input is on-curve, subgroup-check `G2` and any deserialized point (the EIP-196/197 add / mul / pairing precompiles don't), and reject field elements ≥ the base / scalar modulus and malformed 32-byte-word padding.

**9.30 — EIP-2612 permit front-run griefing:** Implemented in `permit-scan` (`permit-frontrun-dos`) — a signed `permit` is relayable by anyone, so a `permit`-then-act flow is grief-revertible: an attacker relays the `permit` first, consumes the owner's nonce, and the protocol's own `permit` call reverts, failing the whole transaction. Confirm any bundled `permit` is wrapped in `try/catch` (or gated on an allowance pre-check) so a front-run consumes the signature harmlessly instead of bricking the tx; review follow-up in `4.18`. Distinct from missing-deadline (9.4); the ERC-3009 analog (9.23) is detector-backed and the router-scoped form is 31.4.

---

## 10. Governance & Voting

Canonical bug class IDs: `governance-attack`

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 10.1 | Flash-loan governance attack | Borrow governance tokens → vote/propose → return in same block | ✅ | `governance-attack` + `flash-loan` categories |
| 10.2 | Proposal front-running | Attacker sees proposal in mempool, buys tokens before snapshot block | ✅ | `build_governance_risks` — snapshot-at-creation vs future-block detection |
| 10.3 | Quorum manipulation | Delegating / undelegating to artificially reach or block quorum threshold | ✅ | `build_governance_risks` — quorum totalSupply vs snapshot detection |
| 10.4 | Execution delay bypass | Emergency function or propose-execute in same block without timelock | ✅ | `build_governance_risks` — execute-without-timelock detection |
| 10.5 | Vote double-counting | Delegation + direct vote counted twice, or cross-chain governance double-vote | ✅ | `build_governance_risks` — delegate+vote co-occurrence, cross-chain vote detection |
| 10.6 | Checkpoint binary-search off-by-one | `getPastVotes` / `balanceOfAt` returns the wrong checkpoint at a block boundary (`>=` vs `>`, `lower`/`upper` bound, empty-history default) → voting power is read from the wrong block | ✅ | `checkpoint-scan`; review `4.2` + `4.15` |
| 10.7 | ve-token decay / lock math | Voting power fails to decay as designed — slope/bias checkpoint drift, `unlockTime` rounded to the week the wrong way, or a re-lock/extend path that under- or over-counts escrow power | ✅ | Phase-5 `invariant-library` ve-token decay / bias / lock-conservation template (boundary-fuzz); review `4.2` |
| 10.8 | Delegation checkpoint not moved on transfer | Transferring the underlying token doesn't move the delegatee's checkpoint (missing `_moveVotingPower` on `_afterTokenTransfer`) → stale or double-counted delegated power | ✅ | `checkpoint-scan`; review `4.2` + `4.15` |

### Detection Approach for Gaps

**10.2–10.5:** These are largely logic-level bugs that depend on the governance implementation's design. Static detection is limited to:
- **10.2**: Check if snapshot is taken at proposal creation (`proposalSnapshot`) or at a future block
- **10.3**: Check if quorum is computed from `totalSupply` (manipulable via burns) or from a snapshot
- **10.4**: Check if privileged functions bypass the timelock queue; detect `executeTransaction` without delay check
- **10.5**: Check if vote counting deduplicates delegated votes; detect cross-chain vote aggregation without dedup

These are strong candidates for the deterministic threat-hypothesis generation pass (Phase-2.1.7 `adversary-hypotheses`).

**10.6, 10.8 — Checkpoint math:** Implemented in `checkpoint-scan` — the binary-search off-by-one at a block boundary (`getPastVotes` / `balanceOfAt`, 10.6) and a delegation checkpoint not moved on transfer (missing `_moveVotingPower` on `_afterTokenTransfer`, 10.8); review follow-up in `4.2` + `4.15`.

**10.7 — ve-token decay / lock math:** Implemented in the Phase-5 `invariant-library` ve-token decay / bias / lock-conservation template — boundary-fuzzes slope/bias checkpoint drift, `unlockTime` week-rounding, and re-lock/extend escrow-power conservation; accounting follow-up in `4.2`.

---

## 11. Cross-Chain / Bridge

Canonical bug class IDs: `replay`, `liveness`

Rule categories: `bridge`, `cross-chain`

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 11.1 | Message replay | Same bridge message executed multiple times or on multiple chains | ✅ | `bridge` + `replay`; boundary analysis detects bridge boundaries |
| 11.2 | Message ordering dependence | Messages arrive out of order, breaking state assumptions | ✅ | `bridge` rule category |
| 11.3 | Source chain spoofing | Receiver doesn't verify source chain ID or sender address | ✅ | `build_bridge_risks` — receiver without source chain/sender verification |
| 11.4 | Relayer censorship / liveness | Relayer doesn't relay message, no fallback escalation path | ✅ | `liveness`; trust boundaries detects relayer actor |
| 11.5 | Nonce gap / message dropping | Gap in nonce sequence causes stuck state on destination chain | ✅ | `build_bridge_risks` — sequential nonce without retry/non-blocking detection |
| 11.6 | Chain-specific EVM divergence | `PUSH0` unavailable, different gas costs, missing opcodes across L2s | ✅ | Trust boundaries `push0Risk`, `gasModelRisks`, `targetChains` |
| 11.7 | Deposit credited before source finality | Destination (or L1) credits a deposit / mints before the source chain finalizes; a reorg reverts the source deposit while the credit stands → double-spend / unbacked mint | ✅ | `build_bridge_risks` / trust boundaries; review `4.6 lifecycle state review`; assumption audit (2.1.3) |
| 11.8 | Reorg-sensitive state assumptions | Logic keyed on `blockhash` / `block.number` / recent-block ordering, or deposit↔withdraw ordering, that a chain or sequencer reorg can invert with no finality (confirmation-depth) gate | ✅ | Trust boundaries reorg/finality; review `4.6`; assumption audit (2.1.3) |
| 11.9 | Intent filler-data validation (ERC-7683) | Filler-supplied `fillDeadline` / `originData` used without validating against the resolved order → the filler dictates settlement terms | ✅ | `intent-scan` (`erc7683-intents.md`) |
| 11.10 | Intent settlement attestation binding | Settlement trusts a cross-chain oracle / attestation with no source or replay binding (nonce, orderId, chainId) → forged or replayed fill | ✅ | `intent-scan` — settlement source/replay binding |
| 11.11 | Missing intent deadline enforcement | `fillDeadline` / `openDeadline` expiry not enforced → a stale order is filled or a fill is accepted after expiry | ✅ | `intent-scan` — deadline enforcement |
| 11.12 | Intent repayment address unchecked | Repayment / settlement address taken from filler input with no check → funds routed to an attacker | ✅ | `intent-scan` — repayment address validation |
| 11.13 | LayerZero-v2 DVN / executor trust | The OApp endpoint config trusts the default or a single DVN/executor with no required-DVN threshold, or `_lzReceive` doesn't verify the configured security stack → a compromised DVN forges a message | ✅ | `bridge-scan` (LayerZero v2 peer / DVN threshold) |
| 11.14 | lzCompose reentrancy / ordering | A `lzCompose` composed-message path re-enters the receiver or assumes ordered composition delivery → state corruption | ✅ | `bridge-scan` (lzCompose reentrancy / ordering); review `4.16` |
| 11.15 | CCIP config / sender allowlist | A CCIP receiver ignores the rate-limiter / risk-management-network config, or trusts `any2EvmMessage.sender` / `sourceChainSelector` without an allowlist → an unauthorized or unthrottled cross-chain call | ✅ | `bridge-scan` (CCIP source + sender allowlist) |
| 11.16 | L1→L2 address aliasing | An L1 contract's `msg.sender` seen on L2 is offset by `0x1111…1111` (Arbitrum/Optimism aliasing). A receiver that checks the *un-aliased* L1 address (or that applies the alias to an EOA) mis-authorizes the cross-domain caller — an access-control bypass or a message credited to the wrong sender | ✅ | Trust boundaries `targetChains`; assumption audit (2.1.3); review `4.6` |
| 11.17 | L2 block-value semantics | `block.number` on Arbitrum is the *L1* block number, `block.timestamp` has L2-specific bounds/lag, and the sequencer controls ordering — using either as a clock, deadline, TWAP window, or randomness source breaks in ways an L1-tested contract never sees | ✅ | Trust boundaries `targetChains` / `gasModelRisks`; assumption audit (2.1.3); review `4.6` |
| 11.18 | Retryable-ticket / cross-domain failure & refund | An L1→L2 retryable whose auto-redeem fails with no manual-redeem path (funds stuck), an unset or attacker-set `refundAddress` / `excessFeeRefundAddress`, or a front-runnable redeem → the cross-domain message strands funds or is misrouted | ✅ | Trust boundaries; review `4.6 lifecycle state review`; assumption audit (2.1.3) |
| 11.19 | xERC20 bridge mint with no rate limit | An ERC-7281 (xERC20) `mint` / `burn` reachable by a bridge without consuming a per-bridge rate limit (`mintingCurrentLimitOf` / `_useMinterLimits`) → one compromised or misconfigured bridge mints unbounded, unbacked supply | ✅ | `xerc20-scan` (`xerc20.md`) — `xerc20-mint-no-rate-limit` |
| 11.20 | ERC-7802 crosschain mint/burn authorization | A `crosschainMint` / `crosschainBurn` (Superchain interop) not gated to the authorised token bridge / crosschain messenger → anyone mints or burns the token | ✅ | `xerc20-scan` — `erc7802-crosschain-unauthorized` |
| 11.21 | Native-AA chain divergence (zkSync Era) | A contract ported to a chain with *native* account abstraction (zkSync Era): every account can be a smart account, so `tx.origin` / is-EOA assumptions break (18.x-style); `CREATE` / `CREATE2` address derivation uses a different formula, so precomputing a deployment address from an initcode keccak is wrong (it hashes the known bytecode instead); and some precompiles / opcodes differ → a factory / CREATE2 address mismatch, a broken is-EOA gate, or a precompile that behaves differently | ✅ | Trust boundaries `targetChains`; assumption audit (2.1.3); review `4.6` (cross-ref 11.6 / 13.5 / 19.3) |
| 11.22 | Wormhole VAA / guardian-set verification | A receiver that parses a Wormhole VAA without verifying it against the *current* guardian set (`parseAndVerifyVM`), doesn't allowlist `emitterChainId` / `emitterAddress`, or doesn't consume the VAA hash (replay protection) → a forged, wrong-emitter, or replayed message is accepted | ✅ | `bridge-scan` (Wormhole emitter + VAA-hash) |
| 11.23 | Hyperlane ISM / mailbox trust | A `handle(origin, sender, body)` recipient that relies on the default ISM without pinning the intended one, or doesn't validate `origin` / `sender` against an allowlist (and isn't gated to the local mailbox) → an unauthenticated cross-chain call is trusted | ✅ | `bridge-scan` (Hyperlane origin + sender) |

### Detection Approach for Gaps

**11.3 — Source chain spoofing:** Detect bridge receiver contracts (`_lzReceive`, `_nonblockingLzReceive`, `onMessageReceived`, `handleReceiveMessage`). Check if they validate `srcChainId` and `srcAddress`/`sender` parameters.

**11.5 — Nonce gap:** Detect bridge implementations that use sequential nonces (`nonce++`) and check if the receiver enforces nonce ordering. If gap → stuck state, flag.

**11.7 — Deposit before finality:** Enumerated in the 2.1.3 assumption audit (finality / reorg-depth) and reviewed in 4.6. Flag paths that credit or mint on a source event without a safe confirmation depth.

**11.8 — Reorg-sensitive state:** Flag logic keyed on `blockhash` / `block.number`, recent-block ordering, or deposit↔withdraw ordering with no finality gate. Model reorg depth as a first-class assumption in 2.1.3.

**11.9–11.12 — ERC-7683 intents (`intent-scan`):** Flags filler-supplied order data used without validation, settlement trusting a cross-chain attestation with no source/replay binding, missing deadline enforcement, and unchecked repayment addresses.

**11.13–11.15 — LayerZero-v2 / CCIP messaging stacks:** Implemented in `bridge-scan` — LayerZero v2 peer / DVN-threshold trust and non-reentrant `lzCompose` (11.13–11.14), and a CCIP `sourceChainSelector` + sender allowlist honoring the rate limiter / RMN (11.15). Require a DVN threshold (not just the default DVN) and pin the intended security stack.

**11.22–11.23 — Wormhole / Hyperlane messaging stacks:** Implemented in `bridge-scan`, mirroring 11.13–11.15. Wormhole: verify the VAA through the core bridge (`parseAndVerifyVM`) against the current guardian set, allowlist `emitterChainId` / `emitterAddress`, and consume the VAA hash so it can't be replayed (emitter + VAA-hash checks). Hyperlane: gate `handle` to the local mailbox, pin the intended ISM instead of trusting the default, and allowlist `origin` / `sender`.

**11.21 — Native-AA chain divergence (zkSync Era):** Lives in the 2.1.3 assumption audit (which target chains) and the 4.6 review, with trust-boundaries recording `targetChains`. On a native-AA chain confirm no path assumes `tx.origin` / `msg.sender` is an EOA (18.x), that any precomputed `CREATE2` address uses the chain's derivation (not `keccak(initcode)`) — a factory or counterfactual address will otherwise mismatch — and that the contract doesn't rely on a precompile / opcode that differs (cross-ref 11.6 EVM divergence, 13.5 extcodesize gate, 19.3 evmVersion).

---

## 12. Flash Loan & Composability

Canonical bug class IDs: `flash-loan-manipulation`, `composability`

Rule categories: `flash-loan`

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 12.1 | Single-tx state manipulation | Flash loan → manipulate observable state → exploit → repay | ✅ | `flash-loan-manipulation`; boundary analysis |
| 12.2 | Flash mint inflation | Flash-minting unbounded tokens to manipulate supply-based invariants | ✅ | `build_flash_loan_risks` — flash mint + totalSupply invariant co-occurrence |
| 12.3 | Callback re-entrancy in flash loan | Flash loan callback allows re-entering the lending protocol during loan | ✅ | `flash-loan` + `reentrancy` categories |
| 12.4 | Incorrect flash loan fee accounting | Flash loan fees not properly deducted or accounted, leading to protocol value leak | ✅ | `build_flash_loan_risks` — flashFee zero-return detection |
| 12.5 | Uniswap-v4 hook safety | A pool hook (`beforeSwap`/`afterSwap`/`beforeAddLiquidity`/…) runs attacker-influenced code inside the pool lifecycle: unauthenticated callbacks (no `onlyPoolManager`), unsettled flash-accounting deltas left open when the lock closes, hook-permission bits that don't match the implemented callbacks, and hook reentrancy into the PoolManager | ✅ | `hook-scan` (`univ4-hook.md`) — callback auth, unsettled deltas, permission-bit mismatch, hook reentrancy |
| 12.6 | AMM fee-growth accounting | Concentrated-liquidity fee accounting relies on *intentional* wrapping subtraction (`feeGrowthInside = feeGrowthGlobal − feeGrowthBelow − feeGrowthAbove`); a fork that "fixes" the underflow with checked math, forgets to update `feeGrowthGlobal` / `tokensOwed` on a tick cross, or reads fees without settling first, corrupts fee accounting and lets a position over- or under-collect | ✅ | `defi-math` + `rounding-scan`; review `4.2 accounting`; boundary-fuzz (5B) |
| 12.7 | Tick / liquidity-net math | A tick-crossing update applies the wrong sign to `liquidityNet`, violates tick spacing, leaves `sqrtPriceLimit` unenforced, or rounds `sqrtPrice`/`getAmount0/1Delta` in the pool's disfavor → mispriced swaps, stuck liquidity, or a drainable rounding edge | ✅ | `defi-math` + `rounding-scan`; review `4.2 accounting`; boundary-fuzz (5B) |
| 12.8 | StableSwap invariant math | The Curve-style invariant `A·nⁿ·Σx + D = A·D·nⁿ + Dⁿ⁺¹/(nⁿ·Πx)` is solved for `D` / `y` by Newton iteration: a fork that lowers the iteration count or convergence epsilon, rounds `D`/`y` toward the caller, mishandles the imbalance fee, or lets the amplification `A` be ramped inside the swap tx → a mispriced swap or a drainable rounding edge. `get_virtual_price` read as an oracle is separately manipulable by imbalancing or donating to the pool (cross-ref 4.8, 1.4) | ✅ | `defi-math` + `rounding-scan`; review `4.26 AMM invariant / pool-math`; boundary-fuzz (5B) |
| 12.9 | Weighted / stable-pool math (Balancer) | Weighted-pool `_calcOutGivenIn` / `_calcInGivenOut` rely on `pow`/`log` fixed-point approximations valid only inside bounded ratios (`MAX_IN_RATIO` / `MAX_OUT_RATIO`, Σweights = 1); a wrong weight normalization, an unbounded swap ratio, mis-scaled token decimals, or reading `getRate()` / BPT price mid-join/exit (the 2023 Balancer read-only-reentrancy class) → mispricing or a stale-rate read a composing protocol consumes | ✅ | `defi-math` + `rounding-scan`; review `4.26` (cross-ref read-only reentrancy 1.4) |
| 12.10 | Solidly `x³y+y³x=k` stable curve | The Solidly / Velodrome / Aerodrome stable invariant `k = x³y + y³x` uses a Newton `_get_y` that can fail to converge or round adversely for very imbalanced or high-decimal pairs; a fork that crosses the stable and volatile (`xy=k`) branches, mis-scales `decimals`, or skims fees against the wrong `k` → mispriced swaps or leaked reserves. The reserve-ratio TWAP (`current` / `quote`) is separately manipulable as an oracle | ✅ | `defi-math` + `rounding-scan`; review `4.26`; boundary-fuzz (5B) |

### Detection Approach for Gaps

**12.2 — Flash mint inflation:** Detect `flashMint` or `ERC3156FlashLender` implementation. Check if `totalSupply` is used as a pricing or governance invariant elsewhere in the protocol — if so, flash minting can manipulate it within a single transaction.

**12.4 — Flash loan fee accounting:** Trace the flash loan callback flow: verify that `amount + fee` is collected on repayment and that the fee is properly accounted in protocol reserves. Detect `flashFee` override that returns 0.

**12.5 — Uniswap-v4 hook safety:** `hook-scan` checks that hook callbacks gate on `msg.sender == poolManager`, that every taken delta is settled before the lock closes, that the hook address's permission bits match the callbacks it implements, and that hooks don't re-enter the PoolManager mid-lock.

**12.8–12.10 — Non-constant-product AMM math:** `defi-math` / `rounding-scan` surface the fixed-point and rounding sites; the invariant semantics are auditor- and fuzz-driven in the `4.26` AMM-invariant lane and Phase 5B. Diff the pool math against the canonical upstream (Curve `StableSwap`, Balancer `WeightedMath`, Solidly `Pair`) with fork-delta (1.3.5), then boundary-fuzz the Newton solvers for convergence and rounding direction across imbalanced reserves, extreme amplification / weights, high-decimal and low-decimal token pairs, and single-sided joins/exits. Confirm any `get_virtual_price` / `getRate` / reserve-ratio value used as a price is not cheaply manipulable within a block (cross-ref 4.1, 4.8).

---

## 13. EVM-Level / Low-Level

Canonical bug class IDs: `composability`, `metamorphic-deploy`, `transient-storage-misuse`

Rule categories: `evm-edge`

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 13.1 | `delegatecall` to untrusted callee | Callee writes to caller's storage arbitrarily | ✅ | `composability` (SWC-112) |
| 13.2 | `CREATE2` address collision / front-running | Pre-compute deployment address → deploy before legitimate factory → steal contract address | ✅ | `metamorphic-deploy` |
| 13.3 | Transient storage persistence within tx | `TSTORE` values persist across internal calls within same tx — unexpected state leakage | ✅ | `transient-storage-misuse` |
| 13.4 | `SELFDESTRUCT` deprecation (EIP-6780) | Post-Dencun: `SELFDESTRUCT` only sends ETH but doesn't destroy code (unless same-tx deployment). Code relying on destruction semantics breaks | ✅ | `build_evm_risks` — selfdestruct usage detection |
| 13.5 | Empty contract check bypass | `extcodesize == 0` in constructor → deploying attacker contract bypasses EOA-only check | ✅ | `build_evm_risks` — extcodesize/code.length/isContract check detection |
| 13.6 | `msg.value` reuse in loops | `msg.value` checked per-iteration in a loop → same ETH counted multiple times | ✅ | `build_evm_risks` — msg.value inside for/while loop detection |
| 13.7 | Payable multicall / delegatecall `msg.value` reuse | A `payable multicall(bytes[])` that `delegatecall`s each entry: every sub-call observes the full `msg.value`, so a single ETH deposit is credited N times — no loop over `msg.value`, so 13.6's loop heuristic misses it. Self-multicall also lets one signed `permit` / action be replayed within the batch | ✅ | `lowlevel-scan` `payable-multicall-value-reuse`; review `4.16` |
| 13.8 | Uninitialized storage pointer | A struct-typed `storage` local declared with no initializer aliases slot 0, so writes through it corrupt whatever lives at the start of storage | ✅ | `storage-scan` (`storage-safety.md`) |
| 13.9 | `delete` on a mapping is a no-op | `delete someMapping` (or `delete struct` containing a mapping) silently leaves every entry in place — the "reset" never happens | ✅ | `storage-scan` (`storage-safety.md`) |
| 13.10 | `gasleft()`-gated control flow | A branch or require gated on a `gasleft()` reading is caller-controlled — the caller sets the supplied gas precisely, so the guarded path is attacker-selectable (interacts with the 63/64 forwarding rule) | ✅ | `gasparam-scan` (`gas-parameter-safety.md`) |
| 13.11 | Assembly memory-safety violation | An inline `assembly` block writes past the free memory pointer, overlaps already-allocated memory, or is wrongly annotated `assembly ("memory-safe")` — so the `viaIR` optimizer's memory assumptions break and produce silent corruption that only appears under optimization | ✅ | `storage-scan` (`storage-safety.md`); `encoding-scan` |
| 13.12 | Unbounded returndata / calldata copy in assembly | `returndatacopy` / `calldatacopy` with an attacker-controlled size copied into memory → out-of-gas or memory corruption (the low-level form of the return-bomb 8.3) | ✅ | `storage-scan`; `encoding-scan`; cross-ref 8.3 |
| 13.13 | Transient reentrancy-guard not cleared (revert / cross-call) | A `TSTORE`-based reentrancy / flash-accounting lock not reset on an inner-call revert path, or checked/set across a nested frame the design assumed flat, leaves the guard stuck (bricks later calls) or bypassable within the tx — the transient-storage form of 1.x, distinct from generic persistence (13.3) | ✅ | `transient-scan`; review `4.16` (extends 13.3) |
| 13.14 | Transient approval / auth surviving intra-tx | A transient (`TSTORE`) allowance / callback-auth / "unlocked" flag set for one call and read by a *later* call in the same tx (or a bundled `multicall`) that the design assumed isolated → same-tx cross-contract authorization leakage; must be cleared at the end of the operation that set it (cross-ref 13.7, 9.1) | ✅ | `transient-scan`; review `4.16` (extends 13.3) |

### Detection Approach for Gaps

**13.4 — `SELFDESTRUCT` post-EIP-6780:** Detect `selfdestruct` usage. If the contract is not deployed and self-destructed in the same transaction, `selfdestruct` only transfers ETH — code and storage persist. Flag if protocol logic depends on contract being destroyed.

**13.5 — Empty contract check bypass:** Detect `extcodesize(addr) == 0` or `addr.code.length == 0` used as an "is EOA" check. Flag as bypassable during construction.

**13.6 — `msg.value` reuse:** Detect loops (for/while) containing `msg.value` reads or comparisons. If `msg.value` is used per-iteration without pro-rata division, same ETH is counted multiple times. Strong Semgrep candidate.

**13.7 — Payable multicall `msg.value` reuse:** Implemented in `lowlevel-scan` (`payable-multicall-value-reuse`) — flags a `payable multicall(bytes[])` that `delegatecall`s each entry so every sub-call observes the full `msg.value` (13.6's loop heuristic misses it); review follow-up in `4.16`.

**13.13–13.14 — Transient-storage (EIP-1153) failure modes:** Implemented in `transient-scan` (extends the generic persistence hazard 13.3). 13.13: confirm every `TSTORE` lock is cleared on *all* exit paths (including an inner call's revert) and can't be re-entered across a nested frame (review 4.16 alongside the 1.x surface). 13.14: treat any transient allowance / auth / "unlocked" flag as live for the whole tx unless explicitly zeroed at the end of its operation — flag one set in one call and readable by a later call or a bundled `multicall` (cross-ref 13.7, 9.1).

---

## 14. Logic Errors (Protocol-Specific)

Canonical bug class IDs: `accounting`, `trust-violation`

These are harder to detect statically because they depend on protocol-specific intent.

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 14.1 | Incorrect liquidation threshold | Over-aggressive → drains healthy users; under-aggressive → protocol accrues bad debt (see class 24 for the full liquidation & bad-debt surface) | ✅ | `liquidation-manipulation`; severity prep maps to impact |
| 14.2 | Internal/external accounting divergence | Internal tracking of balances diverges from actual token balances over time | ✅ | `accounting`; value-flow detects `accounting_vars` + `self_balance` patterns |
| 14.3 | Incorrect state machine transition | Protocol allows impossible state transition (e.g., redeem before vesting cliff, vote after period ends) | ✅ | `build_logic_risks` — state enum + assignment without transition guard detection |
| 14.4 | Missing slashing conditions | Validator/staker not slashed for provable misbehavior | ✅ | `build_logic_risks` — staking/validator without slash/penalty function |
| 14.5 | Interest rate model error | Rate curve has discontinuity at utilization boundaries, 0% utilization edge case, or overflow at 100% | ✅ | `build_logic_risks` — rate function without boundary clamping detection |
| 14.6 | Withdrawal queue fairness violation | FIFO violated, large withdrawal blocks small ones, or queue can be griefed to DOS | ✅ | `build_logic_risks` — queue without FIFO/partial fill or bounded length |
| 14.7 | Dual-path state conflict | Emergency and normal paths write overlapping state without shared boolean guard → ghost entries / double-spend | ✅ | `emergency` rule category; Semgrep `emergency-no-completion-guard`; Slither `audit-core-dual-path-conflict` |
| 14.8 | *(reserved)* | | | |
| 14.9 | One-sided conditional storage update | If-without-else updates a storage counter (increment, decrement, or assign) — diverges over time | ✅ | `accounting` rule category; Semgrep `one-sided-conditional-storage-update` |
| 14.10 | Mint-without-burn lifecycle asymmetry | Contract mints tokens but has no corresponding burn path — supply grows unboundedly | ✅ | `accounting` rule category; Semgrep `mint-without-burn` |
| 14.11 | Zero-key sentinel collision in mapping | Mapping enable/register function doesn't guard against key==0 — activates uninitialised zero-slot | ✅ | `accounting` rule category; Semgrep `zero-sentinel-mapping-enable` |
| 14.12 | Sliding-window rate-limit boundary bypass | Rate-limit counter hard-reset to zero at window boundary — attacker extracts ~2x limit around reset | ✅ | `bridge` rule category; Slither `audit-core-sliding-window-rate-limit` |
| 14.13 | Vesting / streaming release math | A cliff not enforced, linear/stream release rounding, over-claim past `end`, or a revocation that leaves `claimable > allocated` (Sablier stream, Merkle vester, escrow) → a claimant draws more or sooner than the schedule allows | ✅ | `build_logic_risks` (state/transition); review `4.6 lifecycle state review` + `4.2 accounting` |
| 14.14 | PSM / redemption-module accounting | A peg-stability / redemption module with asymmetric mint↔redeem fees, redemption honored at par during a depeg, or a redemption path that bypasses the intended cap/queue → arbitrage drains the reserve or the last redeemer is left short | ✅ | Phase-5 `invariant-library` PSM 1:1-swap-fee / debt-ceiling template; review `4.2` (cross-ref 14.6, 22.4/22.5) |
| 14.15 | Strategy report / loss accounting | A vault `report()` books profit/loss wrong — unrealized gains counted as realized, a loss not socialized into the share price, or a strategy migration that mis-transfers `totalDebt` / double-counts assets → share price diverges from real backing (Yearn-v3-style multi-strategy vaults) | ✅ | Phase-5 `invariant-library` vault-strategy assets / debt / pricePerShare conservation template; review `4.2` (cross-ref class 3 ERC-4626, class 23) |
| 14.16 | Profit-unlock / drip manipulation | Profit is unlocked linearly via locked shares to stop deposit-sandwiching, but the unlock-rate / locked-shares accounting is manipulable — a deposit right before a `report` captures already-earned profit, or the lock never releases and strands value | ✅ | `accumulation` category; review `4.21 reward and emissions accounting review` |

### Detection Approach for Gaps

**14.3–14.6** are logic-level bugs that require understanding protocol intent:

- **14.3**: Deterministic invariant extraction (Phase 2.3 `spec-reconstruction`) can identify expected state transitions from NatSpec and documentation. Compare against actual code paths.
- **14.4**: Detect staking/validator contracts without `slash()` or penalty functions. Flag as informational for auditor review.
- **14.5**: Detect interest rate functions (`getRate`, `getBorrowRate`, `getSupplyRate`). Test boundary conditions: 0% utilization, 100% utilization, kink point ± 1 wei. Strong fuzzing candidate (Phase 5B).
- **14.6**: Detect FIFO queue implementations. Check if large requests can block small ones (missing partial fill) or if queue length is bounded.

**14.14–14.15 — PSM / vault-strategy accounting:** Implemented in the Phase-5 `invariant-library` templates — a PSM 1:1-swap-fee / debt-ceiling invariant (14.14: symmetric mint↔redeem fees, redemption honored within the cap/queue, reserve not drained by par redemption during a depeg) and a vault-strategy assets / debt / pricePerShare conservation invariant (14.15: `report()` books profit/loss correctly, losses socialized into the share price, a strategy migration transfers `totalDebt` without double-counting). Accounting follow-up in `4.2`.

---

## 15. Information Disclosure

Canonical bug class IDs: `information-leak`

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 15.1 | On-chain private data | `private` storage variables readable via `eth_getStorageAt` — passwords, keys, seeds stored in state | ✅ | `information-leak` impact classification |
| 15.2 | Commit-reveal scheme broken | Commitment hash predictable (no salt) or revealable before reveal phase ends | ✅ | `build_info_disclosure_risks` — commit-reveal without salt/nonce detection |
| 15.3 | Mempool-visible sensitive parameters | Secret values passed as calldata in pending transactions — front-runnable | ✅ | `build_info_disclosure_risks` — sensitive params without private submission |

### Detection Approach for Gaps

**15.2 — Broken commit-reveal:** Detect commit-reveal patterns (`commit(bytes32)` + `reveal(...)`) and check if the commitment includes a user-specific salt/nonce. If `keccak256(abi.encode(value))` without salt, it's predictable.

**15.3 — Mempool-visible parameters:** Detect functions where the calldata contains values that could benefit the caller if known in advance (bid amounts, trade parameters, reveal values). Flag when these are not encrypted or submitted via private mempool.

---

## 16. ZK / Circuit Verifier

Canonical bug class IDs: `zk-underconstrained`, `zk-proof-forgery`

Bugs rooted in zero-knowledge circuits and their on-chain verifiers. Circuit
tooling (Picus, Ecne, circomspect, halo2-analyzer, simbolik under 5.7.5–5.7.9)
is mapped to these classes by the Phase-5 ZK circuit-analysis lane (5.12); the
on-chain verifier half is reviewed in the Phase-4 crypto-primitives lane (4.19).

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 16.1 | Under-constrained signals | A missing or too-weak constraint lets a prover satisfy the circuit for a statement that should be invalid — the core soundness bug that forges a "valid" proof | ✅ | Picus / Ecne under-constraint detection (5.12) |
| 16.2 | Nondeterministic / aliased witness | A signal is not uniquely determined, so multiple distinct witnesses satisfy one public input → alternate / malleable proofs | ✅ | Picus determinism check (5.12) |
| 16.3 | Missing range / bit-decomposition check | A value used as N-bit is never range-constrained, so an out-of-range field element wraps modulo the prime and bypasses a bound | ✅ | circomspect lint / Ecne (5.12) |
| 16.4 | Unbound public input | A public input is not committed in the constraint system, or not bound to on-chain context (chainId, contract, nullifier) — the proof is reusable or forgeable | ✅ | `precompile-crypto-scan` (public input not context-bound); review `4.19` |
| 16.5 | Proof malleability / replay | No nullifier consumed and no domain binding, so a valid proof is replayed across txs or chains | ✅ | `precompile-crypto-scan` (proof has no nullifier / domain binding); review `4.19` |
| 16.6 | Verifier-key / trusted-setup mismatch | The deployed verifying key is wrong, tampered, or not the one the circuit was compiled against; ceremony parameters unverified | ✅ | Phase-1 `zk-provenance` harness (regenerated-VK vs deployed-VK diff + snarkjs ceremony verify; degrades to "unknown" without the circom/snarkjs toolchain) |
| 16.7 | Fiat–Shamir weakness | The transcript omits a public value, letting a prover grind or choose challenges (weak Fiat–Shamir) | ✅ | `fiat-shamir-scan` (PLONK/Halo2/Nova transcript-completeness: flags a public input / commitment not absorbed before its challenge; emits a review-checklist when the transcript is unreconstructable); review `4.19` / `5.12` |
| 16.8 | On-chain verifier integration | `verifyProof` return value ignored, wrong public-input array length/ordering, or precompile gas assumptions — a false proof is treated as valid | ✅ | `precompile-crypto-scan` (verifyProof return ignored / ecPairing integration); review `4.19` |

### Detection Approach for Gaps

**16.1–16.3 — Circuit soundness (tool-assisted):** Picus / Ecne prove each output signal is uniquely determined (under-constrained / nondeterministic signals); circomspect lints range checks and signal assignments. A free signal is a soundness hole. See 5.12.

**16.4–16.5, 16.8 — Public-input binding & integration:** Implemented in `precompile-crypto-scan` — flags a public input not committed / not context-bound (16.4), a proof with no consumed nullifier or domain binding (16.5), and on-chain integration where `verifyProof`'s return is ignored or the `ecPairing` public-input array length/ordering is wrong (16.8). Confirm every value the statement depends on is a committed public input, each proof consumes a nullifier and binds a domain, and the contract reverts on `verifyProof == false` with the exact public-input ordering; soundness follow-up in the 4.19 lane.

**16.6 — Verifier-key / trusted-setup mismatch:** Implemented in the Phase-1 `zk-provenance` harness — regenerates the verifying key from the circuit build and diffs it against the deployed VK, and runs the snarkjs ceremony (`zkey verify`) transcript check. Degrades to an "unknown" verdict when the circom/snarkjs toolchain isn't available (cross-ref 9.2).

**16.7 — Fiat–Shamir weakness:** Implemented in `fiat-shamir-scan` — a transcript-completeness analyzer for PLONK/Halo2/Nova-style verifiers that flags a public input or prior-round commitment not absorbed into the transcript before the challenge that depends on it (the grind-or-choose hole), and emits a structured review-checklist routed to the 4.19 crypto-primitives lane when the transcript can't be reconstructed statically. This is candidate-surfacing / checklist-grade coverage, not a machine proof that the challenge derivation is sound; confirm over the full transcript in `4.19` (with the 5.12 ZK circuit-analysis lane) that every public value and commitment is bound before its challenge so a prover can't grind or choose challenges. No open detection gaps remain in this bug class.

---

## 17. Account Abstraction (ERC-4337)

Canonical bug class IDs: `aa-paymaster-drain`, `aa-validation`

Bugs specific to the ERC-4337 stack (smart accounts, paymasters, EntryPoint,
bundlers, aggregators), already backed by the `aa-scan` detector
(`erc4337-aa.md`); ERC-6900/7579 modular accounts use `modular-account-scan`.
EIP-7702 delegated-EOA hazards are separate (`eip7702-scan`).

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 17.1 | Paymaster drain / unbounded sponsorship | A paymaster sponsors UserOps without limiting who or what it pays for, or misprices `postOp`, so an attacker drains its EntryPoint deposit | ✅ | `aa-scan` (`erc4337-aa.md`) — paymaster drain |
| 17.2 | Missing EntryPoint / sender checks | `validateUserOp` / `validatePaymasterUserOp` / `postOp` / `execute` are not gated to the canonical EntryPoint, so anyone can call them directly | ✅ | `aa-scan` — missing EntryPoint checks |
| 17.3 | Validation storage-access violation | `validateUserOp` touches storage/opcodes the bundler forbids (ERC-7562 rules), making the UserOp unbundleable or the account grief-DoS-able | ✅ | `aa-scan` — validation storage-access rules |
| 17.4 | initCode / factory front-running | The counterfactual account address is squatted, or initCode deploys an attacker-controlled account before the user's first UserOp | ✅ | `aa-scan` — initCode front-running |
| 17.5 | Aggregator trust | The account trusts a signature aggregator that is never validated, or aggregated-signature verification is missing/incorrect | ✅ | `aa-scan` aggregator-validation shapes (aggregator-not-pinned / aggregate-batch-unverified / aggregate-verify-missing); trust-model review `4.19` |
| 17.6 | Modular install authorization | `installModule` / `installValidation` reachable without an account-owner / `onlyEntryPointOrSelf` gate → an attacker installs a module | ✅ | `modular-account-scan` (`modular-account.md`) |
| 17.7 | Module type-confusion | `moduleTypeId` / interface not checked on install, so an execution module is installed as a validator (or vice-versa) | ✅ | `modular-account-scan` — module-type check |
| 17.8 | Validation bypass via selector routing | Execution-module selector routing lets a call reach execution without passing the validation module | ✅ | `modular-account-scan` — validation/execution routing |
| 17.9 | Unnamespaced module storage collision | ERC-7579 modules share the account's storage without namespacing → one module corrupts another's slots | ✅ | `modular-account-scan` — module storage isolation |
| 17.10 | ERC-6551 token-bound account execute authority | An ERC-6551 account's `execute` / `executeCall` makes an arbitrary call or moves value without checking the caller is the current NFT owner / a valid signer → anyone drains the account | ✅ | `tba-scan` (`erc6551-tba.md`) — `tba-execute-unauthorized` |
| 17.11 | ERC-6551 owner not derived from live NFT | The account's `owner()` reads a cached address instead of the live `IERC721(tokenContract).ownerOf(tokenId)`, so control doesn't follow the NFT on transfer — a former holder keeps control | ✅ | `tba-scan` — `tba-cached-owner` |
| 17.12 | ERC-6551 signer validation without owner check | `isValidSigner` / `isValidSignature` returns its magic value without verifying the signer is the current token owner → a former owner keeps signing for the account | ✅ | `tba-scan` — `tba-signer-no-owner-check` |
| 17.13 | ERC-7710/7715 delegation without caveat enforcement | A `redeemDelegation` executes without running the delegation's caveat enforcers (the scope the delegator granted) → the delegate acts beyond the intended permission | ✅ | `aa-ext-scan` (`aa-extensions.md`) — `erc7710-delegation-no-caveat` |
| 17.14 | ERC-7484 module install without attestation | An `installModule` on an ERC-7579 account that trusts an ERC-7484 registry installs without querying it (`registry.check(module)`) → unvetted module code is installed | ✅ | `aa-ext-scan` — `erc7484-module-no-attestation` |

### Detection Approach for Gaps

**17.1–17.4 — `aa-scan`:** Flags a paymaster that sponsors without a spend/allowlist bound, account/paymaster entrypoints not gated to the EntryPoint, `validateUserOp` that violates bundler storage-access rules, and front-runnable factory/initCode paths.

**17.5 — Aggregator trust:** Implemented in `aa-scan` — flags an aggregator that is never pinned/validated (`aggregator-not-pinned`), an aggregated batch consumed without verification (`aggregate-batch-unverified`), and a missing aggregate-signature verification path (`aggregate-verify-missing`). Confirm the account only accepts an aggregator it validates and that aggregated-signature verification checks every UserOp in the batch; trust-model follow-up in the 4.19 lane.

**17.6–17.9 — Modular accounts (`modular-account-scan`):** Flags module install paths not gated to the account owner / EntryPoint, missing `moduleTypeId` / interface checks, selector routing that reaches execution without passing validation, and unnamespaced ERC-7579 module storage.

---

## 18. EIP-7702 Delegated EOA

Canonical bug class IDs: `eip7702-delegation`

Bugs from EIP-7702, which lets an EOA set its code to a delegate contract — so an
"EOA" can have code and run contract logic, breaking long-standing EOA
assumptions. Backed by `eip7702-scan` (`eip7702-safety.md`); reviewed in the
Phase-4 account-abstraction & delegation lane (4.20). ERC-4337 accounts are class 17.

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 18.1 | Broken is-EOA check | `extcodesize(a) == 0` / `a.code.length == 0` / `msg.sender == tx.origin` used to assert "is an EOA", but a 7702-delegated EOA has code — the check resolves wrongly and an EOA-only gate is bypassed | ✅ | `eip7702-scan` (`eip7702-safety.md`) — broken is-EOA check |
| 18.2 | Re-delegation storage collision | A new delegate reuses storage slots written by a prior delegate on the same EOA → stale or attacker-controlled state persists across a re-delegation | ✅ | `eip7702-scan` — re-delegation storage collision |
| 18.3 | Unprotected delegation init | The delegated account's initializer / setup is callable by anyone (no `_disableInitializers`-equivalent) → an attacker seizes the delegated EOA | ✅ | `eip7702-scan` — unprotected delegation init |
| 18.4 | `tx.origin` / EOA assumptions under delegation | Logic assuming `tx.origin` is a plain EOA, or that an EOA cannot make a contract call, breaks once the EOA delegates to code | ✅ | `eip7702-scan`; `account-compat-scan` |
| 18.5 | Delegate-target trust | The EOA delegates to an upgradeable / attacker-influenced implementation, or a shared delegate that many EOAs point at (shared-storage assumptions) | ✅ | `eip7702-scan` — delegate-target trust |
| 18.6 | ERC-7914 standing native-ETH allowance | ERC-7914 lets a spender pull native ETH from a 7702-delegated EOA via a signed/standing allowance (`transferFromNative`). An unbounded or never-decremented native allowance lets the spender drain the account's entire ETH balance across calls — the native-ETH analogue of an infinite ERC-20 approval, but on the user's own EOA | ✅ | `eip7702-scan` — `erc7914-standing-native-allowance` |

### Detection Approach for Gaps

**18.1–18.5 — EIP-7702 (`eip7702-scan`):** Flags is-EOA checks that a delegated EOA defeats, storage slots reused across a re-delegation, delegation initializers callable by anyone, `tx.origin`/EOA-only assumptions, and trust in a mutable or shared delegate target. Treat a 7702 EOA as code that can also originate a transaction.

---

## 19. Compiler & Pragma Safety

Canonical bug class IDs: `compiler-pragma`

Toolchain-level bugs: the source may be correct but miscompiled, compiled with an
unexpected version, or emitting opcodes the target chain lacks. Backed by
`pragma-scan` (`compiler-safety.md`).

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 19.1 | Floating / unpinned pragma | `pragma solidity ^0.8.x` (or a range) lets the contract compile with an unexpected compiler → deployed behaviour differs from what was audited | ✅ | `pragma-scan` (`compiler-safety.md`) — floating pragma |
| 19.2 | Known-buggy compiler version | The pinned solc version carries a known codegen bug (ABIEncoderV2 head-overflow, storage-array cleanup, inline-assembly optimizer bugs, `keccak` caching, etc.) | ✅ | `pragma-scan` — known-bad-version advisories |
| 19.3 | `evmVersion` mismatch vs target chain | The compiled EVM version emits opcodes the target chain lacks (PUSH0, MCOPY, transient storage) or assumes gas semantics it doesn't have | ✅ | `pragma-scan`; trust boundaries `push0Risk` (see 11.6) |
| 19.4 | Optimizer / `viaIR` behavioural reliance | Behaviour that depends on optimizer runs or `viaIR` — or breaks under them — e.g. code relying on a specific stack layout, or a check the optimizer elides | ✅ | `pragma-scan` — optimizer-settings review |
| 19.5 | Vyper toolchain / known-bad-version advisory | A Vyper-compiled contract on a version with a known codegen bug — notably the `@nonreentrant` guard miscompilation in Vyper 0.2.15–0.3.0 that enabled the July 2023 Curve/Vyper exploit — so a source-correct guard is absent in bytecode. `pragma-scan` targets solc, so Vyper advisory checking is manual until a Vyper detector ships | ✅ | `vyper-scan` (`vyper-known-bad-version` / `vyper-floating-version`); review confirms guards hold in bytecode (cross-ref class 1) |

### Detection Approach for Gaps

**19.1–19.4 — Compiler & pragma (`pragma-scan`):** Flags floating / unpinned pragmas, pinned versions with known codegen advisories, `evmVersion` vs target-chain opcode mismatch, and reliance on optimizer / `viaIR` settings. Pin an exact, advisory-clean solc version and set `evmVersion` to one every target chain supports.

**19.5 — Vyper toolchain advisory:** `pragma-scan` is solc-specific, so a Vyper target is checked manually against the published Vyper advisories. The load-bearing case is the `@nonreentrant(...)` guard miscompilation across 0.2.15–0.3.0 (multiple Curve pools drained, July 2023): the guard compiled but did not lock. Confirm the pinned Vyper version is advisory-clean and that reentrancy-sensitive paths hold under the emitted bytecode. A Vyper version-advisory detector is a `pragma-scan` follow-up.

---

## 20. Source Integrity (Unicode & Identifier Safety)

Canonical bug class IDs: `source-integrity`

Bugs that live in the source *text*, not the runtime: they make the code a
reviewer reads differ from the code that compiles. Backed by `unicode-scan` and
`identifier-scan` (`unicode-safety.md`, `identifier-safety.md`).

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 20.1 | Bidi control characters (Trojan Source) | Unicode bidirectional control characters (RLO/LRO/PDI/…) reorder how the source renders versus how it compiles, hiding logic from a reviewer | ✅ | `unicode-scan` (`unicode-safety.md`) — bidi / Trojan-Source |
| 20.2 | Invisible / zero-width characters | Zero-width or otherwise invisible code points in identifiers, strings, or addresses hide or alter the tokens a reviewer sees | ✅ | `unicode-scan` — invisible characters |
| 20.3 | Homoglyph / confusable identifiers | Two identifiers that render identically but differ in code points (Cyrillic `а` vs Latin `a`) create a shadow / impostor symbol | ✅ | `identifier-scan` (`identifier-safety.md`) — confusable homoglyphs |
| 20.4 | State-variable shadowing | A child contract redeclares a parent state variable, so reads/writes hit the wrong slot or a stale copy | ✅ | `identifier-scan` — state-variable shadowing |
| 20.5 | Misleading naming | An identifier's name implies behaviour the code doesn't have (an `onlyOwner`-named modifier with no check, a `safe*` that isn't) so a reviewer misreads intent | ✅ | `identifier-scan` — misleading naming |

### Detection Approach for Gaps

**20.1–20.5 — Source integrity (`unicode-scan`, `identifier-scan`):** Flags bidi / zero-width control characters, homoglyph / confusable identifiers, state-variable shadowing, and misleading names. Normalize the source and compare rendered text against the compiled AST before trusting a manual read.

---

## 21. Restaking / LST-LRT

Canonical bug class IDs: `restaking-accounting`

Bugs specific to restaking and liquid-(re)staking-token protocols (EigenLayer-style
strategy / delegation managers, LSTs, LRTs): an exchange rate, a withdrawal queue, a
slashing mechanism, and a delegation graph, each with a recurring accounting bug.
Backed by `restaking-scan` (`restaking-pack.md`); manual side in 4.2 accounting review.

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 21.1 | Exchange-rate donation | The LST/LRT exchange rate is built from a raw balance ratio with no donation mitigation (virtual shares/offset) → a donation inflates the rate and steals from the next depositor | ✅ | `restaking-scan` `exchange-rate-donation` (`restaking-pack.md`) |
| 21.2 | Withdrawal-queue double-completion | `completeQueuedWithdrawal` / claim pays out a queued withdrawal without marking it processed → the same withdrawal is completed more than once, draining the strategy | ✅ | `restaking-scan` `withdrawal-queue-accounting` |
| 21.3 | Slashing rounding leak | A `slash` path computes the loss by raw division with no explicit rounding direction → rounding under slashing leaks value from the pool | ✅ | `restaking-scan` `slashing-accounting` |
| 21.4 | Delegation share-math rounding | An `undelegate` / share-removal path converts delegated shares to underlying with a raw division and no rounding guard → drift on every delegation exit | ✅ | `restaking-scan` `delegation-share-math` |
| 21.5 | Collateral depeg mispricing | A dependent protocol values an LST/LRT via `getRate` with no depeg / deviation guard → a collateral depeg is priced at par and under-collateralized debt looks solvent | ✅ | `restaking-scan` `collateral-depeg` |
| 21.6 | Deposit / withdrawal-credential front-run | A native-ETH staking pool that batches user ETH and calls the beacon `DepositContract` is front-runnable: an attacker who submits a deposit for the same validator pubkey with attacker-controlled withdrawal credentials before the pool's own `deposit` captures the 32 ETH (the historical Lido deposit-front-running class). Rooted in trusting an operator-supplied pubkey / credentials with no deposit-data-root / front-run guard | ✅ | Review `4.2 accounting`; assumption audit (2.1.3); `restaking-scan` (operator-key trust) |
| 21.7 | Consensus-layer balance / rebase oracle | The LST rebase is driven by an oracle report of the pool's consensus-layer (beacon) validator balance and rewards; a missing sanity bound on the reported delta, a weak quorum / single reporter, or an unbounded per-report change → a wrong or manipulated report over- or under-states `totalPooledEther`, mis-pricing every share (cross-ref 4.4 multi-oracle, 21.5 depeg) | ✅ | Review `4.2 accounting` + `4.17` oracle; `restaking-scan` (exchange-rate) |

### Detection Approach for Gaps

**21.1–21.5 — Restaking (`restaking-scan`):** Flags an exchange rate built from a raw ratio with no donation mitigation, a withdrawal-queue claim that never marks the request processed, `slash` / `undelegate` share math that divides without a rounding direction, and an LST priced via `getRate` with no depeg guard. Pairs with the Phase-5 restaking invariant templates and the 4.2 accounting review.

**21.6–21.7 — Native-ETH staking pool:** The deposit-front-run (21.6) is an assumption-audit item (2.1.3) — confirm the pool commits the deposit-data-root and can't be front-run into attacker withdrawal credentials, and that operator-supplied validator keys are vetted (no duplicate / reused / invalid key). For the rebase oracle (21.7), confirm the consensus-layer balance report is quorum-gated and sanity-bounded per report (a max positive / negative delta), so a single or malicious reporter can't mis-state `totalPooledEther` and mis-price shares (cross-ref 4.4).

---

## 22. Economic / Game-Theoretic

Canonical bug class IDs: `incentive-misalignment`, `game-theoretic`

Bugs where the code is correct but the incentives are wrong: a rational actor
profits by deviating from the behaviour the protocol assumes. These are not
statically decidable the way a code-correctness bug is — every row here is
ultimately confirmed in the Phase-4.5 economic / game-theoretic review (Gauntlet,
Chaos Labs, cadCAD, TokenSPICE, Machinations, Certora). What the pipeline now does
is produce *structured evidence* for each row and route it into that lane, rather
than leaving any row to unaided auditor recognition. Three coverage shapes cover
all eleven rows:
- **Closed-form profitability ledger (22.2, 22.7; cross-ref 4.16):** bribery /
  vote-buying (22.2, `BriberyVoteBuyingEstimator`) and cost-of-corruption (22.7,
  `CostOfCorruptionEstimator`) reduce to a checkable cost-vs-profit inequality
  priced by the Phase-6.3 `profitability-ledger` — flag when attack cost is below
  the value it unlocks.
- **Incentive-simulation engine + `equilibrium` solver + gated fork-validation
  (22.1, 22.4, 22.5, 22.9, 22.10, 22.11):** the Phase-5D engine runs a
  parameterized abstract best-response search over candidate deviation strategies
  (`first-mover-exit`, `reflexive-collateral`, `reward-gaming`,
  `tokenomics-solvency`, `rational-deviation`, `auction-gaming` templates), a
  per-strategy Foundry economic-race harness scaffold, and gated fork-validation
  (`forge`/`echidna` when present, else `forkValidation=unknown`). The dynamic
  rows 22.1 and 22.9 additionally invoke the `equilibrium` solver (iterated
  elimination of strictly dominated strategies + pure-strategy Nash) so a
  dominant-strategy / mechanism-gaming candidate can be surfaced where a plain
  best-response sweep can't.
- **Adversary-hypotheses elicitation (22.3, 22.6, 22.8):** the Phase-2.1.7
  `adversary-hypotheses` step emits structured collusion / sybil / principal-agent
  hypotheses (a deterministic taxonomy-driven skeleton).

Be honest about what each shape is: the profitability ledger emits a computed
inequality, the incentive-simulation / equilibrium output is a *candidate strategy*
surfaced for confirmation (a solver result on an abstract game, not a proof the
deployed contract is exploitable), and the adversary-hypotheses output is a
*structured hypothesis list*, not a finding. Under the legend's ✅ meaning
("a structured review / assumption lane" counts), every row is tracked — but final
severity on these economic / game-theoretic rows is set by the auditor in the 4.5
lane after reproducing on a fork, not by a machine proof.

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 22.1 | Incentive misalignment / rational deviation | The protocol assumes an actor does X (liquidate, report, participate, refill), but a rational actor profits by not doing it — honest behaviour is not the dominant strategy | ✅ | Phase-5D `incentive-simulation` `rational-deviation` template + `equilibrium` solver (IESDS + pure-strategy Nash); review `4.5` |
| 22.2 | Bribery / vote-buying | A briber pays less than the value extracted to buy votes, gauge weight, or an operator action — cross-ref governance (10) | ✅ | Phase-6.3 `profitability-ledger` (`BriberyVoteBuyingEstimator`: vote-acquisition cost vs extractable value, ve/timelock defensive premiums); review `4.5` |
| 22.3 | Collusion / cartel | Parties the mechanism assumes are independent (validators, operators, LPs, oracle reporters, sequencers) collude to extract value, censor, or force an outcome | ✅ | Phase-2.1.7 `adversary-hypotheses` elicitation (structured hypotheses, deterministic taxonomy-driven skeleton); review `4.5` |
| 22.4 | Bank run / first-mover exit | Under illiquidity or partial backing, the rational move is to exit first; the withdrawal queue / last-out is left insolvent | ✅ | Phase-5D `incentive-simulation` `first-mover-exit` template (parameterized abstract best-response search) + per-strategy Foundry sim-harness scaffold + gated fork-validation (`forge`/`echidna` when present, else `forkValidation=unknown`); review `4.5` |
| 22.5 | Reflexivity / death spiral | The protocol's own token backs or collateralizes it, so a price drop triggers liquidations / mints that drive the price further down — cross-ref oracle (4), restaking (21.5) | ✅ | Phase-5D `incentive-simulation` `reflexive-collateral` template + Foundry sim-harness scaffold + gated fork-validation (`forge`/`echidna` when present, else `forkValidation=unknown`); review `4.5` |
| 22.6 | Sybil incentive gaming | Per-address rewards, airdrops, quadratic funding, or vote weight split across many identities to capture more than one actor should | ✅ | Phase-2.1.7 `adversary-hypotheses` elicitation (structured hypotheses, deterministic taxonomy-driven skeleton); review `4.5` |
| 22.7 | Cost-of-corruption < profit-from-corruption | The cost to corrupt the trusted set (bribe validators / DVNs, acquire quorum, rent hash power) is less than the profit — the security budget is smaller than the value it guards | ✅ | Phase-6.3 `profitability-ledger` (`CostOfCorruptionEstimator`: cost-to-corrupt-threshold vs value-at-risk); review `4.5` |
| 22.8 | Principal-agent extraction | An operator / strategist / manager can act against the delegators or LPs whose funds they steward — cross-ref restaking (21) | ✅ | Phase-2.1.7 `adversary-hypotheses` elicitation (structured hypotheses, deterministic taxonomy-driven skeleton); review `4.5` |
| 22.9 | Auction / mechanism gaming | Bid sniping, last-look, cornered or collusive auctions, Dutch-auction manipulation, MEV-auction gaming — cross-ref MEV (5) | ✅ | Phase-5D `incentive-simulation` `auction-gaming` template + `equilibrium` solver; review `4.5`; cross-ref MEV class 5 |
| 22.10 | Reward / fee gaming | Wash-trading for emissions, self-dealing to farm rewards, JIT liquidity capturing fees without real depth, gauge-weight / points farming | ✅ | Phase-5D `incentive-simulation` `reward-gaming` template + Foundry sim-harness scaffold + gated fork-validation (`forge`/`echidna` when present, else `forkValidation=unknown`); review `4.5` |
| 22.11 | Unsustainable tokenomics (ponzi) | Rewards funded by new deposits rather than real yield; an APY that requires perpetual inflows; insufficient exit liquidity for the last cohort | ✅ | Phase-5D `incentive-simulation` `tokenomics-solvency` template (+ Phase-6D.7 radCAD sweep and the Phase-6D.8 cadCAD/TokenSPICE token sink/source sweep, both gated) + Foundry sim-harness scaffold + gated fork-validation; review `4.5` |

### Detection Approach

No open detection gaps remain in this bug class. All eleven rows are tracked; the coverage shapes below are honest about being *evidence routed to the 4.5 review lane*, not machine proofs of exploitability.

**22.2, 22.7 — Cost-vs-profit inequalities (closed-form, implemented):** Implemented in the Phase-6.3 `profitability-ledger` — bribery / vote-buying (22.2) via `BriberyVoteBuyingEstimator` (vote-acquisition cost vs extractable value, netting ve/timelock defensive premiums) and cost-of-corruption (22.7) via `CostOfCorruptionEstimator` (cost-to-corrupt-threshold vs value-at-risk). Both reduce the incentive question to a checkable inequality: flag when the attack cost is below the value it unlocks. Cross-ref the optimistic-oracle bond ledger 4.16. Review follow-up in `4.5`.

**22.1, 22.4, 22.5, 22.9, 22.10, 22.11 — Dynamic / strategic incentive simulation (implemented):** Covered by the Phase-5D incentive-simulation engine — a parameterized abstract best-response search over candidate deviation strategies (`first-mover-exit`, `reflexive-collateral`, `reward-gaming`, `tokenomics-solvency`, plus `rational-deviation` for 22.1 and `auction-gaming` for 22.9; the tokenomics-solvency template adds the Phase-6D.7 radCAD sweep and the Phase-6D.8 cadCAD/TokenSPICE token sink/source sweep, both gated), a per-strategy Foundry economic-race harness scaffold, and gated fork-validation (`forge`/`echidna` run when the toolchain is present, degrading to `forkValidation=unknown` otherwise). Rows 22.1 and 22.9 additionally invoke the `equilibrium` solver (iterated elimination of strictly dominated strategies + pure-strategy Nash) so a dominant-strategy failure (22.1) or a mechanism-gaming / auction-collusion equilibrium (22.9, cross-ref MEV class 5) is surfaced where a plain best-response sweep can't reach it. Be clear on what the output is: a *candidate strategy* on an abstract game handed to the 4.5 lane for confirmation, not a proof that the deployed contract is exploitable. These join the closed-form ledger rows (22.2/22.7): the ledger prices static cost-vs-profit inequalities, while the simulation + equilibrium engine searches the dynamic multi-step and strategic deviations (runs, cascades, farming, ponzi solvency, dominant deviation, auction gaming) that a single inequality can't capture.

**22.3, 22.6, 22.8 — Adversary-hypotheses elicitation (implemented):** Covered by the Phase-2.1.7 `adversary-hypotheses` elicitation step — it emits structured collusion / cartel (22.3), sybil incentive-gaming (22.6), and principal-agent extraction (22.8) hypotheses as a deterministic skeleton (enumerating the independence, one-identity, and steward-loyalty assumptions the mechanism relies on). This is a *structured hypothesis list routed to the 4.5 lane*, not a finding or a proof: the auditor confirms each hypothesis against the design with the 4.5 tooling (Gauntlet/Chaos Labs for solvency cascades, cadCAD/TokenSPICE for custom mechanisms, Machinations for sink/source sustainability, Certora for liveness/liquidity) and reproduces on a fork. Prefer designs where honest behaviour is the dominant strategy (skin-in-the-game, slashing, commit-reveal, bonding, time-locks that outlast a bribe).

---

## 23. Reward / Emissions Accounting

Canonical bug class IDs: `reward-accounting`

Rule categories: `accumulation`, `accounting`

The reward-debt / `accRewardPerShare` / `rewardPerTokenStored` pattern (MasterChef,
Synthetix `StakingRewards`, and their forks) is one of the highest-frequency contest bug
families. This is a *code-correctness* class, distinct from the incentive-design failures in
class 22: the intended distribution is clear and the code computes it wrong. Backed by the
`accumulation` / `accounting` rule categories, the Phase-4.21 reward review lane, and the
Phase-5 reward-conservation invariant; cross-file cases ride in 4.2 accounting review.

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 23.1 | Claim before index update | `harvest` / claim reads a stale `accRewardPerShare` / `rewardPerToken` because the pool index is not updated (`updatePool` / `updateReward`) first → payout computed against an out-of-date index | ✅ | `accumulation` category; review `4.21` |
| 23.2 | Stake change without settling pending | `deposit` / `withdraw` / `stake` mutates the user's `amount` (or `rewardDebt`) before paying or booking the pending reward → rewards lost, or a later claim over-credits against the new balance | ✅ | `accounting` category; review `4.21` |
| 23.3 | `rewardDebt` not moved on share transfer | A transferable staking receipt / LP position moves shares without moving the matching `rewardDebt` / `userRewardPerTokenPaid` → the receiver double-claims the sender's accrued rewards | ✅ | `accounting` category; review `4.21` |
| 23.4 | Distribution with zero total stake | `accRewardPerShare += reward * ACC / totalStaked` when the total is zero → division-by-zero revert, or reward stranded / mis-attributed to the first later staker | ✅ | Value-flow `DIVISION_ZERO_RISK_PATTERN`; review `4.21` |
| 23.5 | Accumulator scaling precision loss | The `ACC_PRECISION` / `1e12` scale truncates on small stakes, low emission rate, or high-decimal tokens → per-update reward rounds to zero, or drifts over many updates | ✅ | `defi-math` + `accumulation` categories; `rounding-scan`; boundary-fuzz (5B) |
| 23.6 | Rate / period change without checkpoint | A reward-rate / emission-schedule / `periodFinish` change applied without checkpointing accrual to the change block → the new rate is applied retroactively over the whole elapsed window | ✅ | Review `4.21`; business-logic `4.15` |
| 23.7 | Reward over-distribution / conservation | Σ of all claimable rewards can exceed what was funded (unbacked `notifyRewardAmount`, claimant-favoring rounding, double-accrual) → last claimants DoS'd or the pool drained | ✅ | Phase-5 `reward_conservation` invariant; review `4.21` |
| 23.8 | Off-chain-attested / points reward settlement | An onchain claim pays out a reward/points balance *computed off-chain* and committed via a Merkle root / attestation: a root swappable to retroactively dilute or redirect, a claim not bound to the earner (claim-on-behalf redirection), no per-claim nullifier (replay across root updates), or an unclaimed-sweep that rugs late claimers → value redirected, replayed, or stranded. The code-correctness of settling an off-chain balance, distinct from points-farming incentives (22.10) | ✅ | `attested-settlement-scan`; review `4.21`; cross-ref 9.8 (Merkle proof), 22.10 |

### Detection Approach for Gaps

The on-chain-index rows (23.1–23.7) each have a rule category, the 4.21 review lane, or an invariant template; off-chain-attested settlement (23.8) is implemented in `attested-settlement-scan`. The safe shape for 23.1–23.3 is *settle then mutate*: update the index, pay/book pending against the **old** balance, then change the balance and reset `rewardDebt`. 23.4 rides the existing division-by-zero pattern; 23.5 is boundary-fuzzed (5B); 23.6–23.7 are confirmed in 4.21 and by the Phase-5 `reward_conservation` invariant (Σ claimable ≤ funded). 23.8 (`attested-settlement-scan`): confirms the committed root can't retroactively change accrued balances, each claim is bound to and authorized by the earner, a per-claim nullifier blocks replay across root updates (9.8), and an unclaimed sweep can't seize a valid late claim; the incentive side is 22.10.

---

## 24. Liquidation & Bad Debt

Canonical bug class IDs: `liquidation-safety`, `bad-debt`

Liquidation is the most exploited surface in lending / CDP / perp protocols — where an
oracle move, a rounding edge, and an incentive meet. This class consolidates the
surface hinted at by 14.1 into a dedicated catalogue, backed by the Phase-4.23
liquidation & bad-debt review lane and the Phase-5 lending-solvency invariant;
oracle-driven rows cross-ref class 4 / 4.17 and MEV rows cross-ref class 5 / 4.12.

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 24.1 | Self-liquidation for profit | Liquidator and borrower are the same actor (or collude), so a position liquidates itself to capture the bonus or escape a loss it should bear | ✅ | Review `4.23 liquidation and bad-debt review` |
| 24.2 | No partial liquidation → cascading bad debt | All-or-nothing liquidation can't clear a large position or a sharp move incrementally, so it flips underwater and leaves bad debt | ✅ | Review `4.23`; Phase-5 lending-solvency invariant |
| 24.3 | Liquidation blocked when paused / oracle stale | The liquidate path reverts exactly when needed — a global pause, a stale/`minAnswer`-clamped feed, or a sequencer-down guard stops liquidations while positions rot | ✅ | Review `4.23`; `oracle-guard-scan` (stale/sequencer) |
| 24.4 | Bonus / close-factor / seizure rounding | The bonus, close factor, or seizure amount rounds in the liquidator's favor (or leaves dust); too large drains the buffer, too small means no one liquidates | ✅ | Review `4.23`; `rounding-scan` |
| 24.5 | Healthy-position liquidation via oracle lag / manipulation | A solvent borrower is liquidated by moving the feed (flash-manipulation, TWAP lag, decimal error) → theft of healthy collateral | ✅ | `price-manipulation` / `oracle-scan`; review `4.17` + `4.23` |
| 24.6 | Bad-debt socialization / insolvency accounting | A shortfall a liquidation can't cover is not socialized, double-counted, or written off wrong → last-out users insolvent or the loss lands on the wrong cohort | ✅ | Review `4.23` (cross-ref 22.4) |
| 24.7 | Liquidation front-running / grief | The bonus is public MEV: a borrower self-liquidates or JIT-repays to dodge, a liquidator is grief-reverted, or the seizure is sandwiched | ✅ | `mev-extraction` / `mev-scan`; review `4.12` + `4.23` |
| 24.8 | Dust / minimum-position bad debt | Positions below a gas-viable size are never worth liquidating, so they sit underwater and accumulate bad debt; no debt-floor enforcement | ✅ | Review `4.23`; Phase-5 lending-solvency invariant |
| 24.9 | Continuous / soft-liquidation (LLAMMA) accounting | A soft-liquidation band AMM (crvUSD LLAMMA and similar) continuously converts collateral↔debt across a price band instead of a discrete liquidation: a mis-scaled band, a wrong conversion at a band boundary, an oracle-vs-AMM divergence the band doesn't track, or a de-liquidation path that credits the wrong amount → the borrower is over/under-liquidated or the loan de-pegs | ✅ | Review `4.23`; `rounding-scan` (cross-ref class 4, 12.6–12.10) |
| 24.10 | Global settlement / emergency-shutdown accounting | The emergency-shutdown / global-settlement path (MakerDAO-style `end`) must value all debt and collateral at one frozen settlement price and honor claims in order; a wrong frozen price, a redemption that ignores outstanding debt or surplus/deficit, or an out-of-order path → over-redemption, stuck collateral, or a mis-allocated shortfall | ✅ | Review `4.23` (cross-ref 22.4, 14.7 dual-path) |

### Detection Approach for Gaps

No open detection gaps — every row rides the 4.23 review lane, an
oracle/MEV/rounding detector, or the Phase-5 solvency invariant. Liquidation
correctness is protocol-specific, so the lane is manual-but-structured: walk the
liquidation end-to-end (caller, health condition, close factor, bonus + rounding,
partial-vs-whole), seed the solvency invariant (collateral ≥ debt; a liquidation
never leaves the target less healthy), and fork-replay the concrete path. Soft
liquidation (24.9) is really pool math — fuzz the band boundaries (class 12) and
confirm health tracks the oracle; global settlement (24.10) is a lifecycle (14.7) —
value everything at one frozen price and honor redemptions in order so the last
cohort isn't left short (22.4).

---

## 25. Perpetuals & Derivatives Accounting

Canonical bug class IDs: `perp-accounting`

Perps / options / synthetics carry accounting bugs unique to them: a funding rate
that moves value between longs and shorts every block, a mark that can diverge from an
index, a PnL settled in pieces, and an insurance-fund backstop. Code-correctness,
distinct from the incentive failures in class 22 and the collateral-liquidation
surface in class 24. Backed by the Phase-4.24 perps review lane, the `accounting` /
`accumulation` categories (funding is a reward-debt-shaped accumulator), and the
Phase-5 perp-solvency invariant.

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 25.1 | Funding-rate accrual error | Funding not settled before a size change, applied retroactively over the window, or a long/short sign flip → wrong amount or direction (cross-ref 23.1/23.6) | ✅ | `accounting` / `accumulation` categories; review `4.24` |
| 25.2 | Mark vs index price confusion | Mark (PnL/liquidation) and index (funding/oracle) swapped or conflated, or a manipulable mark drives liquidations and funding | ✅ | `price-manipulation` / `oracle-scan`; review `4.17` + `4.24` |
| 25.3 | PnL settlement rounding / unrealized-as-collateral | Realized/unrealized PnL rounds for the trader, or unrealized PnL counts as usable collateral → borrowing against unlocked gains | ✅ | `rounding-scan` + `accounting` category; review `4.24` |
| 25.4 | Open-interest / skew caps not enforced | OI / per-market / skew limits missing or bypassable → unbounded directional risk on the LP/vault counterparty | ✅ | Review `4.24`; business-logic `4.15` |
| 25.5 | ADL / socialized-loss accounting | Auto-deleverage picks the wrong counterparty/size, or a loss above the insurance fund isn't fully socialized → backstop / LP vault insolvency (cross-ref 22.4) | ✅ | Review `4.24` (cross-ref 22.4) |
| 25.6 | Insurance-fund / backstop accounting | The fund is drained without limit, double-counted as reserve and payout, or never replenished → the last claim can't be paid | ✅ | Review `4.24`; Phase-5 perp-solvency invariant |
| 25.7 | Margin / leverage health math | Cross- vs isolated-margin confusion, a wrong maintenance-margin / liquidation-price formula, or leverage ignoring unrealized PnL → mis-margined positions | ✅ | Review `4.24` (cross-ref class 24) |
| 25.8 | Option exercise / assignment accounting | Early exercise not gated to a live, collateralized position; an exercise that doesn't debit the writer / credit the holder by the correct payoff; or assignment that selects the wrong writer, double-assigns, or lets a writer withdraw collateral ahead of an in-the-money holder → over-collection or mis-drawn collateral | ✅ | Review `4.24`; `accounting` + `rounding-scan` (cross-ref class 24) |
| 25.9 | Settlement price / expiry & auto-exercise | Expiry settlement on a manipulable / stale settlement price, an off-by-one at the expiry boundary, or cash-settlement / auto-exercise rounding in the holder's favour → mis-settlement at expiry | ✅ | Review `4.24`; `oracle-scan` + `rounding-scan` (cross-ref class 4, 25.2) |

### Detection Approach for Gaps

No open detection gaps — every row rides the 4.24 review lane, an
accounting/rounding/oracle detector, or the Phase-5 perp-solvency invariant. Treat
funding as a reward-debt accumulator (settle-before-mutate, index-before-read, sign
convention), confirm which feed marks vs indexes and that the mark can't be cheaply
manipulated, and seed the perp-solvency invariant (`oiLong + oiShort <= maxOI`; vault
balance ≥ trader collateral + insurance fund) to surface PnL and fund-drain paths. The
option rows (25.8–25.9) ride 4.24 too: gate exercise to a collateralized position and
credit/debit the exact payoff, and confirm the expiry settlement price can't be moved or
read stale (class 4) with rounding against the holder.

---

## 26. RWA / Permissioned Tokens

Canonical bug class IDs: `rwa-compliance`, `permissioned-token`

Tokenized real-world-asset / permissioned-token protocols (ERC-3643 / T-REX,
ERC-1400/1404, on-chain identity registries) invert DeFi's free-transfer assumption:
a transfer settles only if the compliance layer allows it, an agent can freeze or seize
a balance, and holding is gated by an identity registry. That creates bugs inside the
token (the compliance path is bypassable or brickable) and at every protocol that lists
one (it assumes free transferability and breaks). Backed by the Phase-4.25 RWA /
compliance review lane and the `token` category; the revert-on-transfer behaviour is the
by-design cousin of the blocklist / pausable rows (6.7–6.8).

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 26.1 | Compliance-gated transfer revert | A permissioned token reverts `transfer` when the recipient isn't verified or is frozen; a protocol that holds / escrows / routes the token and assumes success bricks (funds stuck, liquidation blocked) — the by-design, protocol-wide version of blocklist (6.8) | ✅ | Review `4.25 rwa and compliance review`; `token` category (cross-ref 6.7–6.8) |
| 26.2 | Forced transfer / clawback | An agent can move tokens from any holder (`forcedTransfer`), so a protocol-held balance can be seized out from under it, or internal accounting diverges from the real token balance | ✅ | Review `4.25`; `token` category |
| 26.3 | Freeze / address recovery | An agent freezes an address or recovers a lost wallet to a new one; escrowed/staked funds become unmovable, or `recoveryAddress` re-issues balance and double-counts against internal shares | ✅ | Review `4.25` |
| 26.4 | Identity registry / issuer trust | The identity/claim registry or its trusted issuers are unbounded or weakly controlled → a revoked identity still transacts, or a rogue issuer whitelists an attacker to receive restricted assets | ✅ | Review `4.25` |
| 26.5 | Compliance-module bypass / ordering | Modular rules (max-holders, country restriction, lock-up, max-balance) bypassable via a path that skips `canTransfer`, or `mint`/`burn`/`transferFrom`/batch not gated by the same checks as `transfer` | ✅ | Review `4.25` |

### Detection Approach for Gaps

No open detection gaps — every row rides the 4.25 review lane, with the `token`
category surfacing the revert-on-transfer surface. The highest-frequency finding is the
*integration* hazard (26.1): a protocol that lists a permissioned token and assumes a
transfer never reverts. Treat it like a protocol-wide blocklist (6.8). Confirm every
balance-moving entry point routes through `canTransfer`, enumerate the agent's
force/freeze/recover powers against protocol-held balances, and bound the identity
registry's trusted issuers.

---

## 27. NFT Marketplace / Order Settlement

Canonical bug class IDs: `nft-marketplace`, `order-settlement`

NFT marketplaces and order-settlement engines (Seaport, Blur, Wyvern, LooksRare,
Reservoir, and their forks) settle a *signed off-chain order* against on-chain
transfers — so their bugs live in order authentication, consideration matching,
approval scope, and the fee / royalty path, not in the ERC-721/1155 token itself
(callback reentrancy is 1.7; ERC-2981 / ERC-4907 metadata is 6.18 / 6.19). Backed by
the Phase-4.27 NFT-marketplace / order-settlement review lane and the `token` /
`signature` categories.

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 27.1 | Order signature replay / stale fill | A marketplace order is a signed off-chain message; the order hash isn't bound to a consumed nonce or a cancellation registry, a partially-fillable order doesn't track the filled fraction, or `cancel` / `incrementCounter` doesn't actually invalidate outstanding signatures → the same order fills more than intended, or a cancelled / expired order still settles | ✅ | Review `4.27`; `signature` category (cross-ref 9.1) |
| 27.2 | Royalty / fee stripping | A sale routes through a path that skips the royalty / marketplace-fee hook (ERC-2981 is advisory metadata, 6.18), a zone / conduit / validator meant to enforce fees is bypassable, or the fee is computed on a manipulable price → creators / protocol lose fees, or fee accounting under- or over-charges | ✅ | Review `4.27` (cross-ref 6.18) |
| 27.3 | Approval-scope / conduit abuse | A `setApprovalForAll` to the marketplace (or a Seaport conduit channel) is over-broad or left standing after a delisting; a malicious order, zone, or conduit moves an NFT the owner didn't intend, or a token approved for one listing is swept via another | ✅ | Review `4.27`; authorization review `4.3` |
| 27.4 | Consideration / criteria-order mismatch | The matched consideration (payment recipients, amounts, items) isn't fully validated against the offer — a criteria / trait-based (collection) order accepts an item outside its Merkle criteria, the consideration is under-paid or mis-routed, or native-ETH vs WETH is confused → the seller is under-paid or the wrong item transfers | ✅ | Review `4.27`; crypto-primitives `4.19` (criteria Merkle proof, 9.8) |
| 27.5 | On-chain metadata / tokenURI injection | A fully-on-chain NFT builds `tokenURI` SVG / JSON from unsanitized user input (name, attributes) → `data:` / HTML / script injection rendered by marketplaces and wallets; or a `tokenURI` that reverts or returns unbounded data griefs indexers and any on-chain consumer (return-bomb cousin, 8.3) | ✅ | Review `4.27` (cross-ref 8.3, 15) |
| 27.6 | ERC-721A / lazy batch-mint accounting | ERC-721A-style lazy batch minting (ownership derived by scanning from `_startTokenId`) mishandles the start id, burned-token ownership resolution, or the per-address / per-tx mint cap → a mint that exceeds the cap, a wrong `ownerOf` after burns, or an unbounded ownership scan that DoSes a transfer | ✅ | Review `4.27`; `dos-griefing` (cross-ref 8.1) |

### Detection Approach for Gaps

No open detection gaps — every row rides the 4.27 review lane plus the `token` /
`signature` categories. The highest-frequency finding is order authentication
(**27.1**): reconstruct the order hash, confirm it binds a consumed nonce / counter
and honours cancellation and expiry, and that partial fills track the filled amount.
For **27.4**, walk the consideration matching for every order type (basic, standard,
criteria, advanced) and confirm each item and recipient is validated against the
signed offer. Treat marketplace approvals (**27.3**) as standing powers — enumerate
what a stale `setApprovalForAll` or conduit channel can move. Sanitize or reject
untrusted input in an on-chain `tokenURI` (**27.5**), and boundary-test lazy-mint
ownership resolution across burns and cap edges (**27.6**).

---

## 28. Auction & Mechanism Settlement

Canonical bug class IDs: `auction-settlement`, `mechanism-settlement`

On-chain auctions and settlement mechanisms (Dutch, English, sealed-bid /
commit-reveal, and batch / uniform-price) carry accounting and finalization bugs
unique to them. This is the *code-correctness* class — the mechanism is specified and
the code implements it wrong — distinct from the auction / mechanism *gaming* row
(22.9, an incentive failure), mirroring how liquidation (24) and perps (25) split code
correctness from the economic class (22). Backed by the Phase-4.28 auction /
mechanism-settlement review lane and the `accounting` / `rounding-scan` categories.

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 28.1 | Dutch-auction price-decay math | A descending-price auction computes the current price from a start / end price over an elapsed-time (or elapsed-block) ratio; wrong rounding, integer truncation, a decay that continues past `endTime`, or a `block.timestamp` step that lets a buyer snipe a stale price → the item clears above or below the intended curve (cross-ref Seaport ascending / descending amount math) | ✅ | Review `4.28`; `rounding-scan` (cross-ref 5.4) |
| 28.2 | English-auction outbid & bond refund | An ascending auction refunds the previous top bid via a *push* transfer that can revert (a contract bidder or a blocklist token bricks the auction — use pull-over-push, cross-ref 8.2 / 6.8), doesn't return the outbid bond, or the minimum-increment check is bypassable → the auction stalls or a bid under-pays | ✅ | Review `4.28`; `dos-griefing` (cross-ref 8.2) |
| 28.3 | Sealed-bid / commit-reveal settlement | A commit-reveal auction mis-handles unrevealed bids (deposit not slashed or wrongly refunded), depends on reveal order, or lets a bidder selectively withhold a losing reveal → the winner or clearing price is gamed, or an honest bidder's deposit is stuck (cross-ref 15.2 commit-reveal) | ✅ | Review `4.28` (cross-ref 15.2) |
| 28.4 | Batch / uniform clearing-price | A batch auction computing a single uniform clearing price mis-sorts bids, mis-identifies the marginal clearing order or its partial fill, or mis-pro-rates an over-subscribed clearing tranche → wrong clearing price, over- or under-allocation, or leftover unsold reserve | ✅ | Review `4.28`; `accounting` (cross-ref class 3) |
| 28.5 | Refund & proceeds accounting | Losing-bidder refunds, a winner's over-payment refund, and seller proceeds are mis-accounted — a losing bid can't be withdrawn, a refund is double-paid, or the contract over-collects and retains dust → funds stuck or leaked | ✅ | Review `4.28`; `accounting` (cross-ref 14.2) |
| 28.6 | Anti-sniping extension & finalization | The soft-close / anti-sniping extension is mis-implemented (never triggers, or extends forever as a grief), a hard block-boundary end lets a last-block snipe, or `finalize` / `settle` is callable twice or before the end → double settlement or a manipulated close | ✅ | Review `4.28`; business-logic `4.15` (cross-ref 5.6) |

### Detection Approach for Gaps

No open detection gaps — every row rides the 4.28 review lane plus the `accounting`
/ `rounding-scan` categories. This class is the *code-correctness* cousin of the
auction / mechanism *gaming* row (22.9): here the intended mechanism is clear and the
code implements it wrong.

**28.1 — Decay math:** Re-derive the price-at-`t` formula and confirm rounding
direction, the `t == 0` / `t >= duration` bounds, and that the price can't be sniped
at a stale block timestamp.

**28.2 / 28.5 — Refunds:** Every outbid / losing bidder must be repaid via pull, not a
push that a reverting recipient can brick (8.2 / 6.8). Confirm refunds and seller
proceeds reconcile exactly with what was bid (no double-refund, no retained dust).

**28.3 — Commit-reveal:** Confirm unrevealed deposits are handled deterministically
(slashed or refunded per spec), the outcome is independent of reveal order, and no
bidder can selectively withhold a reveal to change the result (15.2).

**28.4 — Clearing price:** Walk the sort, the marginal-order partial fill, and the
pro-rata of an over-subscribed tranche; a uniform-price auction pays every winner the
same clearing price and fully allocates the supply.

**28.6 — Finalization:** Confirm the anti-sniping extension triggers exactly when
intended and terminates, that a hard end can't be sniped in the last block (5.6), and
that `finalize` / `settle` is idempotent and gated on the auction having ended.

---

## 29. Bonding Curve / Launchpad / Token Sale

Canonical bug class IDs: `bonding-curve`, `token-sale`

Bonding-curve tokens, launchpads, and primary token sales (friend.tech / pump.fun-style
curves, Balancer LBPs, fair launches, IDO / IEO sales) price a mint or sale from a curve
or schedule and hold a reserve that must back every exit. Their bugs live in the curve
integral, the reserve↔payout accounting, the graduation to an AMM, and cap / allocation
enforcement — the *code-correctness* side of a primary market, distinct from the
sustainability / ponzi incentive row (22.11) and the sybil-reward row (22.6). Backed by
the Phase-4.29 review lane and the `defi-math` / `accounting` / `rounding-scan`
categories; curve trades share the MEV surface (class 5).

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 29.1 | Bonding-curve integral / price math | A curve (linear / polynomial / exponential) prices a buy or sell as the integral over the supply range; a wrong integral, rounding that favours the trader, or buy↔sell asymmetry (a round-trip `buy` then `sell` nets a gain) → the curve mints cheap or leaks reserves on every trade | ✅ | Review `4.29`; `defi-math` + `rounding-scan` (cross-ref class 3) |
| 29.2 | Reserve backing & graduation / migration | The reserve (collateral in) must always cover the sell-side payout; a curve where total sell payouts can exceed reserves, or a graduation / migration-to-AMM step (pump.fun "bonding complete") that mis-transfers the reserve / LP, is front-runnable, or lets someone withdraw before migration → an under-collateralized curve or stolen graduation liquidity | ✅ | Review `4.29`; `accounting` (cross-ref 14.2, 12.9) |
| 29.3 | Launch sniping / sale front-running | The sale is sniped at open — a first-block buy captures the cheapest curve price then dumps on later buyers — or a curve trade with no slippage / min-out bound is sandwiched, or the sale parameters (price, cap, allowlist toggle) are front-runnable → early actors extract from later participants | ✅ | Review `4.29`; `mev-extraction` (cross-ref 5.1 / 5.2 / 5.5) |
| 29.4 | LBP weight-shift / price-discovery gaming | A Liquidity Bootstrapping Pool whose weights shift over time (high→low) has a weight-update schedule that is manipulable, front-runnable, or mis-scaled, or the pool can be entered / exited at a stale weight → price discovery is gamed and the raise is under- or mis-priced | ✅ | Review `4.29` (cross-ref 12.9 weighted-pool math) |
| 29.5 | Cap / allocation / vesting enforcement | Per-address or global sale caps, the allocation, or the post-sale vesting / claim aren't enforced consistently — a buyer exceeds the cap via multiple addresses or reentrancy, the allowlist is bypassable, or a claim draws more than allocated → over-allocation or over-claim | ✅ | Review `4.29`; business-logic `4.15` (cross-ref 14.13, 22.6) |

### Detection Approach for Gaps

No open detection gaps — every row rides the 4.29 review lane plus the `defi-math` /
`accounting` / `rounding-scan` categories. This is the code-correctness side of a
primary market, distinct from the incentive rows in class 22 (sustainability 22.11,
sybil 22.6).

**29.1 — Curve math:** Re-derive the buy and sell integrals and confirm a round-trip
(`buy` then immediate `sell`) can never net a gain after fees; rounding favours the
reserve, not the trader (cross-ref class 3).

**29.2 — Reserve invariant:** Seed a Phase-5 invariant that the reserve balance always
covers the sum of outstanding sell-side claims, and walk the graduation / migration
path for a front-run or an early-exit that drains it.

**29.3 — Launch fairness:** Confirm curve trades carry a slippage / min-out bound
(5.5), and treat the open block as adversarial — a first-block snipe on the cheapest
price is the recurring finding (5.2).

**29.4 — LBP:** The weight schedule and any mid-sale weight update must not be
front-runnable or mis-scaled; the pool math itself is reviewed under 12.9 / 4.26.

**29.5 — Caps:** Confirm per-address / global caps and vesting are enforced on every
path (including multi-address sybil and reentrancy), and that the allowlist can't be
bypassed (14.13, 22.6).

---

## 30. Yield Tokenization / Rate Derivatives

Canonical bug class IDs: `yield-tokenization`, `rate-derivative`

Yield-tokenization protocols (Pendle, Spectra, Napier, Element, Sense, Term, Notional) wrap a
yield-bearing asset into a standardized-yield (SY / ERC-5115) token and split it into a
principal token (PT, redeemable 1:1 at maturity) and a yield token (YT, which accrues yield
until maturity), then price PT against SY on a time-decaying rate AMM. Their bugs live in the
PT↔YT split accounting, the interest-accrual index, the maturity boundary, and the rate curve
— distinct from a plain vault (class 6), a perp (class 25), or reward accounting (class 23),
all cross-referenced. Backed by the Phase-4.30 review lane and the `defi-math` / `accounting`
/ `rounding-scan` categories; PT-price reads share the oracle (class 4) and read-only
reentrancy (1.4) surfaces.

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 30.1 | PT/YT split conservation | A `mint` splits SY into `PT + YT` and `redeem` recombines them; a rounding seam or asymmetric split/recombine lets `redeem(PT) + redeem(YT)` draw more underlying than deposited, or a PT redeemed without burning the matching YT → the wrapper leaks value on every round-trip | ✅ | Review `4.30`; `accounting` + `rounding-scan` (cross-ref 6.13–6.16, class 3) |
| 30.2 | Interest-index accrual manipulation / staleness | YT yield accrues against an interest index (`pyIndexCurrent` / underlying exchange rate); an index read before update, taken from a manipulable source (donation / spot rate), or a stored `lastIndex` that can move backward → YT over/under-collects and PT backing drifts | ✅ | Review `4.30`; `accumulation` category (cross-ref 23.1, class 4) |
| 30.3 | Maturity / expiry-boundary math | Before expiry YT accrues and PT trades at a discount; at/after expiry PT redeems 1:1 and YT is worthless. An off-by-one at expiry (`>=` vs `>`), YT yield claimable after expiry, PT redeemable before it, or accrual that keeps running post-maturity → value drawn on the wrong side | ✅ | Review `4.30`; lifecycle `4.6` (cross-ref 14.3, 14.13) |
| 30.4 | Rate-AMM curve & PT-price-as-oracle | The PT↔SY AMM prices on a time-decaying implied-yield curve (rate anchor / scalar); a wrong or unbounded curve, a scalar that decays wrong near maturity, or decimals mis-scaling rounds against LPs, and PT price / implied yield read as an oracle is cheaply movable within a block | ✅ | Review `4.30`; `defi-math` + `rounding-scan` (cross-ref 12.8–12.10, class 4, 1.4) |
| 30.5 | SY wrapper (ERC-5115) assumptions / negative yield | The SY `exchangeRate` / `deposit` / `redeem` assumes a monotonically rising, non-fee-on-transfer, non-rebasing underlying; a fee-on-transfer or rebasing underlying, a reward-harvest booked into the rate, or a *negative-yield* event (a slashed LST/LRT underlying) breaks PT backing or bricks redemption | ✅ | Review `4.30`; `accounting` (cross-ref 6.1–6.6, 21.5) |

### Detection Approach for Gaps

No open detection gaps — every row rides the 4.30 review lane plus the `defi-math` /
`accounting` / `accumulation` / `rounding-scan` categories. Seed a Phase-5 invariant that a
`mint`→`redeem` round-trip never nets more underlying than deposited and that PT/YT supplies
move together (30.1); treat the accrual index as a reward-debt accumulator, updated before
read and sourced from a non-manipulable rate (30.2, cross-ref 23.1 / class 4); walk the expiry
boundary on both sides and fuzz it (30.3, 5B); boundary-fuzz the implied-rate curve near
maturity and confirm any PT-price oracle read isn't cheaply movable or read mid-swap (30.4,
1.4 / 4.17); and confirm the ERC-5115 wrapper survives a fee-on-transfer / rebasing / *falling*
exchange rate without under-backing PT (30.5, class 6 / 21.5).

---

## 31. Aggregator / Swap-Router Safety

Canonical bug class IDs: `router-safety`, `approval-exposure`

DEX aggregators and swap routers (1inch, 0x, Paraswap, Odos, KyberSwap, the Uniswap Universal
Router, and forks) pull user funds through standing `approve` / Permit2 allowances and forward
them to caller-chosen venues. The recurring exploit is the *combination* of held approvals and
arbitrary external-call execution: crafted calldata drains a third party's approved balance or
sweeps funds left on the router. Distinct from the storage-corruption low-level rows (class 13)
— the router logic is "correct", but the approval-plus-arbitrary-call surface is the bug.
Backed by the Phase-4.31 review lane and the `lowlevel-scan` / `accounting` / `rounding-scan`
categories; permit rows cross-ref class 9, slippage cross-refs class 5.

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 31.1 | Arbitrary external call against standing approvals | A router that executes a user-/caller-supplied `(target, calldata)` while holding `approve` / Permit2 allowances from other users: crafted calldata calls `transferFrom` (or a malicious pool) to move a *different* user's approved balance, or drains the router's held funds → third-party approval drain (the recurring aggregator-drainer incident) | ✅ | `lowlevel-scan` `router-approval-arbitrary-call`; review `4.31` (cross-ref 13.1) |
| 31.2 | Swap target / selector not allowlisted | The router forwards to a caller-chosen DEX / pool / callback / spender with no allowlist of targets or selectors, so an attacker routes through a malicious "pool" that keeps the input, or names the token itself as the target to invoke `transferFrom` → funds stolen mid-swap | ✅ | `lowlevel-scan` `router-approval-arbitrary-call` (target/selector allow-list); review `4.31` |
| 31.3 | Leftover / dust balance sweepable | The router assumes zero balance between calls, but funds can be left on it (fee-on-transfer remainder, over-pull, failed refund); a permissionless `sweep` / `rescueTokens`, or a swap crediting the caller with the router's whole balance → anyone drains prior users' funds | ✅ | `lowlevel-scan` `router-permissionless-sweep`; `accounting`; review `4.31` (cross-ref 14.2) |
| 31.4 | Permit / Permit2 pull front-running | The router pulls funds via a user-signed `permit` / Permit2 `permitTransferFrom` in calldata; the signature is front-runnable/replayable, or the pulled amount / spender isn't bound to the swap → funds are moved outside the intended route | ✅ | Review `4.31`; cross-ref 9.1, 9.10–9.12 |
| 31.5 | Multi-hop min-out & fee-on-transfer accounting | Slippage / `amountOutMin` is checked only on the final leg (not against the true received amount), or a fee-on-transfer / rebasing token in a hop makes expected-vs-actual balance diverge → value leaks along the route or the min-out guard is bypassable | ✅ | Review `4.31`; `rounding-scan` + `accounting` (cross-ref 6.1–6.6, 5.5) |

### Detection Approach for Gaps

No open detection gaps — every row rides the 4.31 review lane plus the `lowlevel-scan` /
`accounting` / `rounding-scan` categories. Enumerate every path where the router calls a
caller-influenced address: the safe shapes are that the router never holds an approval it
doesn't fully consume in the same call and that targets/selectors are allowlisted (31.1–31.2);
that it ends every call zero-balance with any `sweep` owner-gated (31.3, cross-ref 14.2); that
a permit pull is bound to the exact swap and non-replayable (31.4, cross-ref 9.1 / 9.10–9.12);
and that slippage is enforced against the *actually received* amount, fee-on-transfer included
(31.5, class 6 / 5.5).

---

## 32. Lending / Money-Market Accounting

Canonical bug class IDs: `lending-accounting`, `money-market`

Rule categories: `accounting`, `accumulation`, `defi-math`

Money markets (Aave, Compound, Morpho, Euler, Spark, Radiant, and their thousands of forks)
take supplied collateral, mint a receipt claim against a per-market interest index, and let
users borrow against that collateral up to a health limit. Their recurring bugs live in the
*front-end accounting* — index accrual, the receipt-token exchange rate, borrow / supply caps,
collateral-tier math, the utilization-driven rate model, and reserve accounting. This is the
code-correctness side of a lending protocol, distinct from [class 24](24-liquidation-and-bad-debt.md),
which is the *back-end* of the same protocol (the liquidation and bad-debt path): class 24 asks
whether an unhealthy position is cleared correctly; this class asks whether the supply / borrow /
accrue / redeem accounting that decides "healthy" is correct in the first place. Only 14.5
(interest-rate-model boundary) touched this surface before. Backed by the Phase-4.32 lending /
money-market review lane and the `accounting` / `accumulation` / `defi-math` / `rounding-scan`
categories; exchange-rate donation cross-refs class 3, collateral valuation cross-refs class 4,
and utilization manipulation cross-refs class 12.

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 32.1 | Interest-index accrual staleness / accrue-before-action | A money market accrues interest through a per-market index (`borrowIndex` / `liquidityIndex` / `exchangeRateStored`) that must be brought current *before* any action reads or writes a balance; a supply / borrow / repay / redeem / liquidate path that skips `accrueInterest` / `updateState`, accrues twice, or accrues against the wrong block / timestamp delta → stale balances, mis-charged interest, or a value leak. The market-scale form of the reward-debt "settle-before-mutate" shape (23.1) | ✅ | Review `4.32`; `accounting` + `accumulation` categories (cross-ref 23.1) |
| 32.2 | Receipt-token exchange-rate rounding & first-depositor market donation | The supply receipt (cToken / aToken / share) exchange rate is `(cash + totalBorrows − reserves) / totalSupply`; built from a raw ratio with no virtual-shares / offset, a first depositor donates underlying to inflate the rate and steal from the next supplier — the ERC-4626 inflation attack (3.3) on a lending market — and mint / redeem rounding in the supplier's favor leaks reserves over time | ✅ | Review `4.32`; `erc4626` + `rounding-scan` (cross-ref 3.3, 3.2) |
| 32.3 | Borrow / supply cap & debt-ceiling enforcement | Per-asset borrow caps, supply caps, or an isolation debt ceiling are missing, compared against a stale (pre-accrual) total, enforced on one entry path but not another (`borrow` vs an on-behalf / flash path vs `mint`), or off-by-one at the boundary → exposure past the intended cap, or a cap-bypass that grows unbacked debt | ✅ | Review `4.32`; business-logic `4.15` |
| 32.4 | Collateral-tier / isolation-mode / e-mode LTV accounting | The LTV / liquidation-threshold *category* an asset sits in (Aave e-mode, isolation mode, siloed borrowing, per-collateral factors) is mis-classified, lets an isolated-mode borrower exceed its isolation ceiling or borrow a disallowed asset, applies the wrong tier's LTV, or isn't re-evaluated when the position's collateral mix changes → over-borrow against mis-weighted collateral | ✅ | Review `4.32` (cross-ref class 24, 4.17 oracle) |
| 32.5 | Utilization / interest-rate-model manipulation | The kinked rate model (14.5) is driven by `utilization = borrows / (cash + borrows)`; a flash-loan-sized deposit or borrow moves utilization within a block to game a utilization-dependent rate, reward, or fee, or the model has a discontinuity / division-by-zero at 0 % and 100 % utilization or at the kink → mis-priced interest or a manipulable utilization-gated branch | ✅ | Review `4.32`; `defi-math` (cross-ref 14.5, class 12 flash-loan) |
| 32.6 | Reserve-factor / protocol-fee & bad-debt-reserve accounting | The reserve factor skimmed from interest, the protocol fee, or the bad-debt / backstop reserve is double-counted as both reserve and lendable cash, computed on the wrong (pre- vs post-accrual) base, or a reserve withdrawal ignores outstanding debt → reserves overstated, cash lent that isn't there, or a shortfall the backstop can't cover | ✅ | Review `4.32`; `accounting` (cross-ref 24.6 bad-debt socialization) |
| 32.7 | Same-block supply→borrow / collateral-toggle atomicity | Enabling an asset as collateral, supplying, and borrowing against it in one tx without re-checking health at each step, an `enterMarket` / `exitMarket` that doesn't re-price outstanding debt, or read-only-reentrancy (1.4) on the market's exchange rate during a callback → a borrow taken against collateral that is already committed, being withdrawn, or transiently mis-valued | ✅ | Review `4.32` (cross-ref 1.4 read-only reentrancy, class 24) |
| 32.8 | Debt-share / interest-on-interest rounding & dust debt | Debt tracked as shares against a growing index rounds in the borrower's favor (a repay clears more debt than paid, or a 1-wei residual debt blocks closing the position), long-idle compounding accrues interest-on-interest wrong, or sub-dust debt / collateral is uneconomic to liquidate and sits as bad debt | ✅ | Review `4.32`; `rounding-scan` + `accounting` (cross-ref 24.8 dust bad debt) |

### Detection Approach for Gaps

No open detection gaps — every row rides the 4.32 review lane plus the `accounting` /
`accumulation` / `defi-math` / `rounding-scan` categories. This is the code-correctness
front-end of a money market, distinct from the liquidation / bad-debt back-end (class 24) and
from the isolated interest-rate-model row (14.5).

**32.1 — Index accrual:** Confirm every state-touching entry point (`supply`, `borrow`, `repay`,
`redeem`, `liquidate`, `transfer` of the receipt token) accrues the market index *first*, exactly
once, against the correct elapsed delta — the settle-before-mutate discipline of 23.1 at market
scale.

**32.2 — Exchange rate:** Seed a Phase-5 invariant that the exchange rate can't be moved by a raw
`transfer` donation and that mint / redeem round toward the market; the first-depositor case is
the ERC-4626 inflation attack (3.3) on a lending market — check for virtual shares / an initial
burn / a seeded first deposit.

**32.3–32.4 — Caps & tiers:** Enumerate every path that grows exposure (`borrow`, on-behalf
borrow, flash-borrow, `mint`) and confirm each is bound by the same cap / ceiling, checked after
accrual. Walk the collateral-tier classification (isolation / e-mode / siloed) and confirm the
applied LTV and liquidation threshold match the asset's live category and are re-evaluated when
the collateral mix changes (cross-ref oracle valuation 4.17).

**32.5 — Utilization / rate:** Boundary-fuzz the rate model at 0 %, 100 %, and the kink (± 1 wei),
and confirm a within-block deposit / borrow can't move a utilization-gated rate, reward, or fee
for profit (class 12). Extends 14.5 from "discontinuity" to "manipulable input".

**32.6 — Reserves:** Confirm the reserve factor / protocol fee is skimmed from interest on the
correct base and is *not* also counted as lendable cash, and that a reserve withdrawal can never
take underlying that backs outstanding debt (cross-ref bad-debt socialization 24.6).

**32.7–32.8 — Atomicity & dust:** Re-check health after each step of a same-block supply→borrow
and treat the exchange-rate read during any callback as read-only-reentrancy (1.4). Confirm
debt-share rounding never lets a repay over-clear debt or leave un-closeable dust, and that a debt
floor stops sub-dust positions from accreting bad debt (24.8).

---

## 33. Prediction Market / Conditional-Token Settlement

Canonical bug class IDs: `prediction-market`, `conditional-token`

Rule categories: `accounting`, `defi-math`

Prediction markets and conditional-token protocols (Polymarket, Azuro, Zeitgeist, Omen, and forks of
the Gnosis Conditional Tokens Framework) lock collateral, split it into one ERC-1155 outcome token per
outcome slot, let those tokens trade until the market resolves, then redeem them against an
oracle-supplied payout vector. Their bugs live in the split / merge / redeem conservation, the payout
arithmetic, the index-set partitions, and the nested-position derivation — the code-correctness of the
settlement *mechanism*. Distinct from three surfaces it composes with and cross-references rather than
duplicates: the oracle *resolution* that supplies the payout vector is class 4 (optimistic-oracle
liveness / dispute at 4.15–4.16, which already names Polymarket); the ERC-1155 position-token mechanics
(callback reentrancy 1.7, approval scope) are class 6 / class 1; and the market-maker math shares
class 12. Backed by the Phase-4.33 prediction market & conditional-token settlement review lane and the
`accounting` / `defi-math` / `rounding-scan` categories.

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 33.1 | Split / merge / redeem collateral conservation | `splitPosition` locks collateral (or a parent position) and mints one ERC-1155 outcome token per index set in the partition; `mergePositions` and `redeemPositions` are the inverses. The load-bearing invariant is that collateral in equals the outcome-token value out, and that a full-partition split→merge round-trips exactly. A rounding seam, an asymmetric split vs. merge, or a redeem that pays out more than the position backs → the framework leaks collateral on every round-trip | ✅ | Review `4.33`; `accounting` + `rounding-scan` (cross-ref 30.1 PT/YT split conservation, class 3) |
| 33.2 | Partition / index-set validation | `splitPosition` / `mergePositions` take a `partition` of index sets over `outcomeSlotCount` outcomes; each index set must be non-empty, in range (`< 2**outcomeSlotCount`), and the partition disjoint. A malformed partition — overlapping index sets, a bit set beyond the outcome count, or a non-covering set treated as covering — double-mints outcome tokens or strands collateral → value created or frozen | ✅ | Review `4.33`; `validation-scan` (cross-ref 2.10 input validation) |
| 33.3 | Payout-vector / `reportPayouts` accounting | Resolution sets a payout numerator per outcome with `payoutDenominator = Σ numerators`; `redeemPositions` pays `numerator / denominator` of the backing collateral. A zero denominator (never reported, or an all-zero payout) bricks redemption or divides by zero, a re-report that mutates an already-usable payout, or a `conditionId` not bound to the reporting oracle → mis-settlement or a redemption that can't complete. The *liveness / dispute* correctness of the oracle supplying the vector is 4.15–4.16; this row is the on-chain payout arithmetic that consumes it | ✅ | Review `4.33`; `accounting` + value-flow division-by-zero (cross-ref 4.15–4.16, 3.6) |
| 33.4 | Nested / deep-position collateralization & `collectionId` derivation | Positions nest — a condition can be collateralized by another condition's outcome token — and the `collectionId` combines a parent collection with `(conditionId, indexSet)` via alt_bn128 elliptic-curve point addition so nesting is order-independent. A malformed or spoofed parent collection, an EC point that isn't validated (9.29), or a nesting the redemption path doesn't fully unwind → a deep position that isn't backed 1:1 or can't be redeemed | ✅ | Review `4.33` (cross-ref 9.29 BN254 point validation, class 13 low-level) |
| 33.5 | Redemption lifecycle | `redeemPositions` must be gated on the condition being resolved (a payout vector reported), must burn the redeemed outcome tokens exactly once, and must credit the correct `indexSets` against the payout vector. Redeeming before resolution, redeeming the wrong index sets, double-redeeming (tokens not burned), or redeeming after transferring the position → collateral drawn twice or against an unresolved market | ✅ | Review `4.33`; `accounting` (cross-ref 14.3 state-machine transition, 1.7 ERC-1155 callback) |
| 33.6 | Market-maker layer (LMSR / FPMM) | The AMM that quotes outcome-token prices — an LMSR cost function (`C = b·ln Σ exp(qᵢ/b)`, the `b` liquidity parameter) or a Fixed-Product Market Maker (`Π reserves = k` over outcome-token reserves) — carries its own bugs: LMSR cost / price rounding and overflow in the exponential, FPMM funding add / remove not proportional across outcomes, fee accrual mis-split, or buy / sell rounding in the trader's favor → mispriced shares or leaked funding | ✅ | Review `4.33`; `defi-math` + `rounding-scan` (cross-ref class 12 AMM math, 5.1 slippage) |

### Detection Approach for Gaps

No open detection gaps — every row rides the 4.33 review lane plus the `accounting` / `defi-math` /
`rounding-scan` categories. The class is the code-correctness of the conditional-token settlement
*mechanism*; the oracle *resolution* that feeds it is class 4 (4.15–4.16), the ERC-1155 token mechanics
are 1.7 / class 6, and the market-maker math shares class 12.

**33.1 — Conservation:** Seed a Phase-5 invariant that a full-partition `splitPosition` →
`mergePositions` round-trips to exactly the deposited collateral and that Σ outcome-token backing never
exceeds locked collateral. Diff any fork against the canonical `ConditionalTokens` split / merge / redeem
for a changed rounding direction (cross-ref 30.1).

**33.2 — Partitions:** Confirm every `splitPosition` / `mergePositions` rejects an index set that is
zero, `>= 2**outcomeSlotCount`, or overlaps another in the same partition, and that a partition treated
as the full set actually covers every outcome — a malformed partition is the double-mint /
stranded-collateral entry point.

**33.3 — Payouts:** Confirm `reportPayouts` binds the `conditionId` to the reporting oracle, that
`payoutDenominator` can't be zero at redemption (all-zero payout or never-reported), and that a re-report
can't mutate a payout already used to redeem. The oracle's own liveness / dispute handling is 4.15–4.16.

**33.4 — Nested positions & `collectionId`:** Walk the `collectionId` combination (alt_bn128 point
addition) for a spoofed or malformed parent collection and confirm every EC point is validated (9.29);
confirm a deep (condition-on-condition) position redeems by fully unwinding each nesting level so it
stays backed 1:1.

**33.5 — Redemption:** Confirm `redeemPositions` is gated on resolution, burns exactly once, and credits
the correct `indexSets`; treat a redemption during an ERC-1155 receiver callback as reentrancy (1.7) and
a redeem-before-resolve as a state-machine violation (14.3).

**33.6 — Market maker:** Boundary-fuzz the LMSR cost / price functions (overflow in the exponential,
rounding direction) and the FPMM funding / fee math across imbalanced outcome reserves; confirm a
buy→sell round-trip can't net a gain and that funding add / remove is proportional (class 12).

---

## 34. Code Hygiene & Linting

Canonical bug class IDs: `code-hygiene`

Low-severity individually, but audit-relevant and heavily represented in real audit
reports. These are now **implemented as `code-hygiene` coverage** — the `Status`
column is `✅` for every row. Most (34.1/34.2/34.4/34.5/34.7/34.8) are normalized from
the wrapped Slither / Solhint / SMTChecker passes inside `standard_static_analyzers`;
the two with no wrapped-tool backing — evaluation-order dependence (34.3) and
magic-number / hardcoded-address inlining (34.6) — have dedicated `code-hygiene-scan`
patterns. Detailed writeup:
[`34-code-hygiene-and-linting.md`](34-code-hygiene-and-linting.md).

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 34.1 | Misused custom errors (SCWE-152) | A custom error carries misleading data, leaks information, or is used where a `require` string / different revert behaviour was intended → wrong or uninformative revert semantics | ✅ | `code-hygiene` — normalized Solhint style lints (`standard_static_analyzers`) |
| 34.2 | Insecure / missing event emission (SCWE-063) | A state-changing or privileged action (owner change, param update, upgrade, mint) emits no event, or emits wrong / spoofable values → off-chain monitoring and incident response are blinded | ✅ | `code-hygiene` — normalized Slither `events-access` / `events-maths` (`standard_static_analyzers`) |
| 34.3 | Evaluation-order-dependent statements | Behaviour relies on the unspecified evaluation order of side-effecting sub-expressions in one statement (function-argument evaluation, `a() + b()`, multiple assignment) → result differs across compiler versions / settings (EthTrust [M] Explicitly Disambiguate Evaluation Order) | ✅ | `code-hygiene-scan` — dedicated evaluation-order pattern |
| 34.4 | Dead / unreachable code / unused variables (SCWE-062, 007) | Unreachable branches, unused state/local variables, or unused return values → hidden intent, misleading review surface, wasted gas | ✅ | `code-hygiene` — normalized Slither `dead-code` / `unused-state` / `unused-return` (`standard_static_analyzers`) |
| 34.5 | Unnamed function parameters (SCWE-093) | Parameters left unnamed in signatures / interfaces reduce legibility and can mask intent | ✅ | `code-hygiene` — normalized Solhint (`standard_static_analyzers`) |
| 34.6 | Hardcoded constants / magic numbers (SCWE-008) | Addresses, thresholds, or magic numbers hardcoded inline with no named constant → brittle, un-auditable, chain-specific values baked into logic | ✅ | `code-hygiene-scan` — dedicated magic-number / hardcoded-address pattern |
| 34.7 | Deprecated constructs (SCWE-009, 072) | Use of deprecated / removed language features (`suicide`, `throw`, `sha3`, `block.blockhash`, `callcode`, `var`, `years`) → compile failure on modern solc or surprising semantics | ✅ | `code-hygiene` — normalized Slither `deprecated-standards` (`standard_static_analyzers`) |
| 34.8 | Assert on a reachable condition (SCWE-067) | `assert()` guards a condition an ordinary caller can trigger (input / state), so a Panic burns gas and signals a "should-never-happen" that can happen — `require` / custom error was intended | ✅ | `code-hygiene` — normalized Slither / SMTChecker `assert` targets (`standard_static_analyzers`) |

### Detection Approach for Gaps

No open detection gaps — all eight rows are implemented as `code-hygiene` coverage.
The relevant wrapped-tool detectors (Slither `dead-code`, `unused-state`,
`unused-return`, `events-access`, `events-maths`, `deprecated-standards`; Solhint
style / naming rules; SMTChecker `assert` targets) are normalized inside
`standard_static_analyzers` into the `code-hygiene` category (34.1/34.2/34.4/34.5/34.7/34.8),
and the two with no wrapped-tool backing — evaluation-order dependence (34.3) and
magic-number / hardcoded-address inlining (34.6) — have dedicated `code-hygiene-scan`
patterns.

---

## 35. Compiler Miscompilation Advisories (SOL-ID)

Canonical bug class IDs: `compiler-miscompilation`

Version-specific `solc` codegen bugs: source that is **correct** but is miscompiled
under a named compiler-version range. Expands class 19.2 ("Known-buggy compiler
version") from a family-level advisory into the specific EthTrust v3 SOL-ID matrix.
Every row is now **implemented** (✅) — `pragma-scan` runs a data-driven SOL-ID matrix
(label family `compiler-miscompilation`) that matches each advisory's triggering
source pattern against its forbidden version range. Detailed writeup and the full
version-range table: [`35-compiler-miscompilation-advisories.md`](35-compiler-miscompilation-advisories.md).

| # | Advisory | Pattern → forbidden `solc` range | Status | Pipeline Reference |
|---|---|---|---|---|
| 35.1 | SOL-2023-3 | Yul `verbatim` + block deduplicator miscompilation — 0.8.5–0.8.22 | ✅ | `pragma-scan` SOL-ID matrix (`compiler-miscompilation`) |
| 35.2 | SOL-2023-1 | `.selector` in a compound expression with side effects requires viaIR — 0.6.2–0.8.20 | ✅ | `pragma-scan` SOL-ID matrix (`compiler-miscompilation`) |
| 35.3 | SOL-2022-7 | Storage writes lost before inline-assembly `return()` / `stop()` — 0.8.13–0.8.16 | ✅ | `pragma-scan` SOL-ID matrix (`compiler-miscompilation`) |
| 35.4 | SOL-2022-6 | ABIEncoderV2 calldata tuple-tail corruption — 0.5.8–0.8.15 | ✅ | `pragma-scan` SOL-ID matrix (`compiler-miscompilation`) |
| 35.5 | SOL-2022-5 | Non-32-byte-multiple `bytes` copy corrupted via `.push()` / assembly read — < 0.8.15 | ✅ | `pragma-scan` SOL-ID matrix (`compiler-miscompilation`) |
| 35.6 | SOL-2022-4 | Yul optimizer discarding memory writes across assembly blocks — 0.8.13–0.8.14 | ✅ | `pragma-scan` SOL-ID matrix (`compiler-miscompilation`) |
| 35.7 | SOL-2022-3 / -2 / -1 | Memory/calldata pointer-inheritance, nested-array encoding, literal `abi.encodeCall()` bugs | ✅ | `pragma-scan` SOL-ID matrix (`compiler-miscompilation`) |
| 35.8 | SOL-2021-1 … -4 | keccak optimizer bug, ABI-decode memory bug, immutable signed-int assembly reads, short custom value types | ✅ | `pragma-scan` SOL-ID matrix (`compiler-miscompilation`) |
| 35.9 | SOL-2016 … SOL-2020 series | Long tail of historical codegen / encoder bugs, storage-declaration defaults, zero-ether send, constructor-payment checks, `ecrecover` input validation (via EthTrust v1/v2 overriding requirements) | ✅ | `pragma-scan` SOL-ID matrix (`compiler-miscompilation`) |
| 35.10 | Compiler floors | No `solc` < 0.8.0 without meeting legacy overriding requirements; no `solc` < 0.3 ever | ✅ | `pragma-scan` SOL-ID matrix (`compiler-miscompilation`) |

### Detection Approach for Gaps

No open detection gaps — all ten rows are implemented. `pragma-scan` extends its
family-level "known-bad-version" advisory into a data-driven matrix: for each SOL-ID,
it matches the triggering source pattern (e.g. `verbatim` usage, `.selector` in a
side-effecting expression, non-32-multiple `bytes` `.push()`, inline-assembly
`return`/`stop` after storage writes, ABIEncoderV2 calldata tuples) **and** intersect
the pinned / resolved compiler version against that advisory's forbidden range,
emitting a finding only when both hold. Treat this whole class as one label family
(`compiler-miscompilation`) with the SOL-ID as the sub-key — findings are rare in
contest data but appear in incident post-mortems.

---

## 36. Process / Specification Defects

Canonical bug class IDs: `process-defect`

Certification-relevant defect types with no SCWE / OWASP code-bug equivalent — the
machine-unauditable layer made explicit (EEA EthTrust v3 [Q]/[M] documentation
requirements). Now **implemented** (✅) via `process-defect-scan`: 36.1–36.3 from the
Phase 0 intake documentation-readiness gate, 36.4 from the 4.15 spec-conformance lane,
36.5 from undocumented dangerous-construct use, and 36.6 from NatSpec coverage — each
now tracked as a first-class audit-core bug class. Detailed writeup:
[`36-process-and-specification-defects.md`](36-process-and-specification-defects.md).

| # | Defect Type | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 36.1 | No business-logic specification | No documented statement of what the contracts are intended to do — invariants can't be checked against intent (EthTrust [Q] Document Contract Logic) | ✅ | `process-defect-scan` — Phase 0 intake gate |
| 36.2 | No system-architecture documentation | Roles, trust assumptions, component interactions, and intended usage undocumented (EthTrust [Q] Document System Architecture) | ✅ | `process-defect-scan` — Phase 0 intake gate |
| 36.3 | No threat-model documentation | No documented adversary model / threat assumptions (EthTrust [Q] Document Threat Models) | ✅ | `process-defect-scan` — Phase 0 intake gate |
| 36.4 | Implementation diverges from documentation | Code behaviour contradicts the spec / NatSpec / docs that do exist (EthTrust [Q] Implement as Documented) | ✅ | `process-defect-scan` — 4.15 lane |
| 36.5 | Undocumented dangerous-construct use | Assembly, `delegatecall`, oracles, randomness, overflow-capable math, or block-data use present without the documentation the construct warrants (EthTrust [M] Document Special Code Use) | ✅ | `process-defect-scan` — undocumented dangerous constructs |
| 36.6 | Missing NatSpec on public interfaces | Public / external functions and events carry no NatSpec, so intent can't be compared to behaviour (EthTrust [Q] Annotate Code with NatSpec) | ✅ | `process-defect-scan` — NatSpec coverage |

### Detection Approach for Gaps

No open detection gaps — all six rows are implemented as first-class `process-defect`
entries via `process-defect-scan`. The Phase 0 intake documentation-readiness gate's
missing-artifact flags surface as findings (36.1–36.3), the 4.15 lane checks
implementation-vs-documentation conformance (36.4), undocumented dangerous-construct
use is flagged against the relevant construct scans (36.5), and public / external
functions and events missing NatSpec are flagged (36.6) — so the pipeline emits an
explicit certification-style finding (e.g. "no threat-model documentation provided")
rather than leaving it implicit in a phase gate.

---

## Impact Category ↔ Bug Class Cross-Reference

One bug class can produce different impacts depending on context. This table shows the most common mappings used in Phase 7A severity prep.

| Impact Category | Typical Severity | Common Root-Cause Bug Classes |
|---|---|---|
| User fund theft (permissionless) | Critical | reentrancy, access-control-bypass, price-manipulation, flash-loan-manipulation, signature-replay |
| Insolvency / bad debt | High | price-manipulation, accounting, liquidation-manipulation, oracle-abuse |
| Permanent fund freeze | High | dos-griefing, upgrade-safety, token-behaviour, liveness |
| Governance capture | High | governance-attack, flash-loan-manipulation |
| Replay / double-spend | High | signature-replay, replay, composability |
| Dilution / unfair redemption | Medium | accounting, first-depositor, rounding, token-behaviour |
| Oracle abuse | Medium | price-manipulation, temporal-manipulation |
| Temporary fund freeze | Medium | dos-griefing, liveness, token-behaviour |
| Loss of liveness (DoS) | Medium | dos-griefing, liveness, token-behaviour |
| Trust model violation | Medium | access-control-bypass, composability, trust-violation |
| Misconfiguration risk | Low | role-misconfiguration, upgrade-safety |
| Information leakage | Low | information-leak |

---

## Appendix: SWC Registry Cross-Reference

The pipeline maps bug classes to SWC IDs in `boundary_analysis.py`. Complete mapping:

| Bug Class | SWC ID | SWC Title |
|---|---|---|
| `reentrancy` | SWC-107 | Reentrancy |
| `read-only-reentrancy` | SWC-107 | Reentrancy |
| `transient-storage-misuse` | SWC-107 | Reentrancy |
| `access-control-bypass` | SWC-100 | Function Default Visibility |
| `accounting` | SWC-101 | Integer Overflow and Underflow |
| `emergency-misuse` | SWC-106 | Unprotected SELFDESTRUCT Instruction |
| `composability` | SWC-112 | Delegatecall to Untrusted Callee |
| `liveness` | SWC-113 | DoS with Failed Call |
| `dos-griefing` | SWC-113 | DoS with Failed Call |
| `mev-extraction` | SWC-114 | Transaction Order Dependence |
| `governance-attack` | SWC-115 | Authorization through tx.origin |
| `temporal-manipulation` | SWC-116 | Block values as a proxy for time |
| `signature-replay` | SWC-117 | Signature Malleability |
| `price-manipulation` | SWC-120 | Weak Sources of Randomness from Chain Attributes |
| `flash-loan-manipulation` | SWC-120 | Weak Sources of Randomness from Chain Attributes |
| `upgrade-safety` | SWC-124 | Write to Arbitrary Storage Location |
| `metamorphic-deploy` | SWC-124 | Write to Arbitrary Storage Location |
| `token-behaviour` | SWC-130 | Token Standard Non-Compliance |
| `liquidation-manipulation` | SWC-105 | Unprotected Ether Withdrawal |
| `external-dependency` | SWC-110 | Assert Violation |

> **Note:** Several SWC mappings above are loose fits — the SWC registry predates many DeFi-specific bug classes. The bug class ID is the primary identifier; SWC is included for backward compatibility with tools that use it.
