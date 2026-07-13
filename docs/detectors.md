# Detectors

Phase 3 ships **56 source-level detectors** (`*_scan`). Each is a standalone CLI
subcommand (`*-scan`) and MCP tool that folds its findings into
`p3_automated_triage/static-analysis.json` with a DASP tag and a confidence score.
`scan_all` runs the curated **vulnerability** passes together as a
zero-false-positive sweep (see `tests/test_evm_precision.py`); the informational
**hygiene** passes (`code-hygiene-scan`, `process-defect-scan`) and `vyper-scan`
(`.vy` only) stay standalone and opt-in, so the aggregate stays high-signal.
Under MCP phase gating the aggregated passes are bucketed into
`p3-scan:{core,erc,aa,crypto}` sub-groups for targeted re-runs.

They're offline-first (no paid APIs, no new hard deps) and ship with golden good/bad
fixtures. Grouped by family:

| Family | Detectors |
|---|---|
| Oracle & pricing | `oracle_scan`, `oracle_guard_scan` (sequencer-uptime, min/max bounds, staleness) |
| Arithmetic & precision | `arithmetic_scan`, `rounding_scan` |
| Access control & privilege | `access_scan`, `emergency_scan` |
| Upgradeability & proxy | `proxy_scan`, `context_hazard_scan`, `selfdestruct_scan` (EIP-6780 SELFDESTRUCT semantics: kill-switch / state-reset / CREATE2-redeploy reliance) |
| Reentrancy & hooks | `hook_scan` (+ the p3 `reentrancy` pass and p1 read-only-reentrancy map) |
| Denial of service & gas | `dos_scan`, `gas_scan`, `gasparam_scan` |
| MEV & ordering | `mev_scan` (literal-zero / `block.timestamp` deadline), `slippage_scan` (spoofable slippage: a non-zero minimum-out computed in-tx from a manipulable spot/preview read — `getAmountsOut` / `slot0` / `previewRedeem` / `convertToAssets` — rather than a caller parameter or oracle/TWAP) |
| Tokens (ERC-20 family) | `erc20_scan`, `token_standard_scan`, `xerc20_scan`, `erc3009_scan` |
| Vaults | `vault_scan`, `async_vault_scan` (ERC-4626 / ERC-7540) |
| Reward & interest accounting | `accrual_scan` (stale "sync before mutate" accumulators: a MasterChef/Synthetix `stake`/`deposit`/`withdraw` that mutates the staked balance without `updatePool`/`updateReward`, or a Compound-fork `borrow`/`repay`/`redeem` that mutates lending balances without `accrueInterest` — so rewards/debt price against a stale `accRewardPerShare`/`rewardPerToken`/`borrowIndex`; fingerprint-gated, `emergencyWithdraw` and sync-first paths excluded) |
| Signatures & permits | `permit_scan`, `token_signature_scan`, `checkpoint_scan` |
| Account abstraction | `aa_scan`, `aa_ext_scan`, `modular_account_scan`, `account_compat_scan`, `account_sig_scan`, `safe_module_scan`, `eip7702_scan` |
| Meta-transactions & context | `erc2771_scan` |
| NFTs & token-bound accounts | `nft_scan`, `tba_scan` |
| Cross-chain & bridges | `bridge_scan` (+ p2 `cross_chain_code_scan`) |
| L2 & rollups | `l2_scan` (Arbitrum L1→L2 address aliasing, OP-Stack cross-domain messenger trust, unsafe retryable tickets, `block.number`-as-time on L2) |
| Restaking & intents | `restaking_scan`, `intent_scan`, `attested_settlement_scan` |
| Cryptography | `precompile_crypto_scan`, `fiat_shamir_scan` |
| Governance | `governance_scan` |
| Low-level & encoding | `lowlevel_scan`, `encoding_scan`, `transient_scan` |
| ETH value & balance | `ethvalue_scan`, `balance_scan` |
| Storage & memory | `storage_scan` |
| Compiler & pragma | `pragma_scan`, `vyper_scan` |
| Randomness | `randomness_scan` (block-derived entropy / `block.number` as clock), `vrf_scan` (Chainlink VRF integration misuse: unauthenticated `fulfillRandomWords` callback not gated to the coordinator / not inheriting `VRFConsumerBaseV2`; `requestId` not bound to a tracked request) |
| Source integrity | `unicode_scan` (bidi / Trojan-source, invisible chars), `identifier_scan` (shadowing, homoglyphs) |
| Input & code hygiene | `validation_scan`, `code_hygiene_scan`, `process_defect_scan` |

## Composability suite (Phase 1)

Beyond the p3 detectors, Phase 1 runs a composability suite that reasons about how the
protocol interacts with external contracts: return-value assumptions, token-compatibility
matrix, read-only-reentrancy map, Permit2 usage, integration-version hazards, ERC
behavioral-compliance diffs, and reentrancy-lock-scope analysis (cross-function /
cross-contract lock gaps, TSTORE-bypass). `composability_scan` runs the suite together.

## Historical-findings corpus & invariant library

A distilled corpus of known bug patterns (`json/findings-corpus/`) powers the
protocol-specific `checklist`, and an invariant library backs `gen_invariants` so the
Phase 5 harness emits real, compiling assertions rather than stubs.
