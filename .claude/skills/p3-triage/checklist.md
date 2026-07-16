# Phase 3 — Automated triage · tool checklist

> **Generated** from the live MCP + external-tool registries by `.claude/skills/_generate_phase_checklists.py`. Do not edit by hand — re-run the generator after changing the tool surface, then commit.

Call `set_phase("p3")` first. **Run every tool below whose precondition the target meets** — route by what p1 fingerprinting and the p2 threat model found (protocol category, ERCs, upgrade model, cross-chain/bridge surface, oracle/AMM usage). A tool is left unrun only when it is genuinely **N/A** for the target (record why) or its external binary is **absent** (it no-ops with a `skippedReason`). Close the phase by reconciling **run / N/A / skipped**. Lead: `triage-analyst` · command: `/triage`.

> **p3 is the one fat phase.** `scan_all` runs *every* `*_scan` detector below in one shot — **default to it**; drop to a single scanner only for a targeted re-run. The scanners are gated into `p3-scan:{core,erc,aa,crypto}` sub-groups (`set_phase("p3-scan:core")`).

## MCP tools (70)

- [ ] `aa_ext_scan` — Phase 3.1.45 — ERC-7710/7715 / ERC-7484 / ERC-7674 smart-account & approval extensions (delegation with no caveat enforcement, module install with no registry attestation, transient approval live across an external call).
- [ ] `aa_scan` — Phase 3.1.37 — ERC-4337 account-abstraction depth (paymaster drain, EntryPoint checks, validation rules).
- [ ] `access_scan` — Phase 3.1.9 — Access control (unprotected init, tx.origin auth, unguarded setters).
- [ ] `account_compat_scan` — Phase 3.1.32 — Smart-account assumptions (unsafe ERC721 transferFrom, ecrecover-only auth).
- [ ] `account_sig_scan` — Phase 3.1.43 — ERC-6492 / ERC-7739 smart-account signature validation (cross-account replay from missing account-domain binding, no ERC-6492 support for counterfactual signers).
- [ ] `accrual_scan` — Phase 3.1.53 — Stale reward/interest accumulator ("sync before mutate"). Fingerprint-gated to files that define both an accumulator and a sync routine: flags a stake/deposit/withdraw/unstake (MasterChef accRewardPerShare / Synthetix rewardPerTokenStored) or borrow/repay/redeem/liquidate (Compound-fork borrowIndex / exchangeRateStored) path that mutates balances without an updatePool/updateReward/accrueInterest modifier or a sync call before the mutation, so rewards/debt price against a stale accumulator. emergencyWithdraw and sync-first paths are silent.
- [ ] `arithmetic_scan` — Phase 3.1.8 — Arithmetic safety (unsafe downcast / truncation).
- [ ] `array_length_scan` — Phase 3.1.55 — Parallel-array length mismatch. Flags a function that iterates two or more co-indexed dynamic-array arguments (a[i], b[i]) in a loop with no length-equality check, so a caller passing arrays of different lengths reverts the batch partway (griefing) or, under unchecked indexing, pairs mismatched elements. Generalises nft_scan's ERC-1155-specific check to airdrop / batch-transfer / governance-execute entry points; the ERC-1155 *batch* ids/amounts case is left to nft_scan.
- [ ] `async_vault_scan` — Phase 3.1.38 — ERC-7540 async-vault safety (double-claim, controller auth, request-vs-claim pricing).
- [ ] `attested_settlement_scan` — Phase 3.1.49 — off-chain-attested reward settlement / Merkle-distributor safety (live root swappable with no timelock/delay → retroactive dilution/redirect, claim payout to msg.sender/arbitrary `to` instead of the proof-committed earner, index-only nullifier replayable across root updates, deadline-less unclaimed-funds sweep seizing valid claims).
- [ ] `balance_scan` — Phase 3.1.28 — Balance assumption / forced ether (self-balance accounting, strict balance equality).
- [ ] `bridge_scan` — Phase 3.1.17 — Cross-chain / bridge safety (untrusted remote, blocking receive).
- [ ] `callback_auth_scan` — Phase 3.1.54 — Receiver-side flash-loan / DEX pool callback authentication. Fingerprint-gated to files that define one of the distinctive callback functions by name (ERC-3156 onFlashLoan, Aave executeOperation, Balancer/Morpho receiveFlashLoan/onMorphoFlashLoan, Uniswap V2/V3 swap/mint/flash callbacks): flags a callback that never verifies msg.sender is the lender/pool (no msg.sender comparison, caller-authority modifier or CallbackValidation.verifyCallback), so anyone can call it directly with forged arguments (unauthenticated-callback); and an onFlashLoan/executeOperation that authenticates the caller but never binds initiator == address(this), so the loan is attacker-initiatable (unverified-flashloan-initiator). Receiver-side twin of hook_scan's V4 unlockCallback check.
- [ ] `checkpoint_scan` — Phase 3.1.46a — governance checkpoint accounting (hand-rolled checkpoint binary-search off-by-one vs OZ Checkpoints; ERC20Votes transfer hook that never moves delegated voting power).
- [ ] `code_hygiene_scan` — Phase 3.1 — code-hygiene class 34 dedicated pattern-matches: evaluation-order-dependent statements (34.3) and hardcoded constants / magic numbers (34.6). Low severity. The wrapped-tool rows (34.1/34.2/34.4/34.5/34.7/34.8) are normalized inside standard_static_analyzers.
- [ ] `codeless_call_scan` — Phase 3.1.57 — Call to a codeless address ("phantom function"). Flags a low-level call/staticcall that encodes a function invocation and checks its success bool but never verifies the target has code; a call to an EOA / not-yet-deployed / post-selfdestruct address returns success=true with empty returndata, so the require passes against a silent no-op. Distinct from lowlevel_scan (which flags unchecked returns); targets that are address(this) / immutable / newly-constructed, or guarded by a code.length / isContract / Address helper check, are excluded.
- [ ] `context_hazard_scan` — Phase 3.1.34 — Latent context hazards (immutable in upgradeable, tx.gasprice-dependent logic).
- [ ] `coverage_analysis` — Phase 3.3 — Coverage analysis: line/branch/function coverage gaps.
- [ ] `detector_benchmark` — Phase 3.4 — Precision / recall of every source-level detector over the built-in labeled corpus.
- [ ] `dos_scan` — Phase 3.1.11 — Denial of service (unbounded state-array loops, calls in loops).
- [ ] `eip7702_scan` — Phase 3.1.36 — EIP-7702 delegated-EOA safety (broken is-EOA checks, storage collisions, unprotected init).
- [ ] `emergency_scan` — Phase 3.1.21 — Emergency stop / pausability (pause without unpause, unprotected pause).
- [ ] `encoding_scan` — Phase 3.1.25 — Encoding / assembly safety (encodePacked collision, code-size EOA gate).
- [ ] `erc20_scan` — Phase 3.1.27 — ERC20 return-value safety (unchecked transfer / transferFrom / approve).
- [ ] `erc2771_scan` — Phase 3.1.46b — ERC-2771 trusted-forwarder context spoofing (inconsistent _msgSender()/raw msg.sender identity, settable/over-trusted forwarder, _msgSender()/_msgData() override with no minimum-calldata-length guard).
- [ ] `erc3009_scan` — Phase 3.1.46 — ERC-3009 transferWithAuthorization safety (front-runnable integrator submit, authorization nonce not consumed, validity window not enforced).
- [ ] `ethvalue_scan` — Phase 3.1.23 — ETH value accounting (msg.value in loop, locked ether).
- [ ] `fiat_shamir_scan` — Phase 3.1.50 — Fiat-Shamir transcript-completeness (taxonomy 16.7, the "Frozen Heart" class). For a PLONK / Halo2 / Nova / Bulletproofs verifier, enumerate the values the challenge transcript should absorb (all public inputs + every prover commitment / round message) and flag any not absorbed before its challenge is drawn (fiat-shamir-incomplete-transcript). When the transcript can't be statically reconstructed, emit a fiat-shamir-review-checklist (absorbed-vs-expected) for 4.19 / 5.12 expert review rather than a false pass. Groth16 has no Fiat-Shamir transform → no finding. Maps to zk-proof-forgery.
- [ ] `gas_scan` — Phase 3.1.18 — Gas / griefing depth (fixed-gas stipend sends, unbounded returndata).
- [ ] `gasparam_scan` — Phase 3.1.29 — Gas parameter / gas dependence (hardcoded call gas, gasleft branch).
- [ ] `governance_scan` — Phase 3.1.16 — Governance / flash-loan (live-balance voting, double execution).
- [ ] `hook_scan` — Phase 3.1.35 — Uniswap V4 / singleton-AMM hook safety (callback auth, unsettled deltas, permission mismatch).
- [ ] `identifier_scan` — Phase 3.1.33 — Identifier / name safety (state-variable shadowing, confusable homoglyphs).
- [ ] `intent_scan` — Phase 3.1.40 — ERC-7683 cross-chain intent settlement safety (unvalidated filler data, unbound settlement oracle, missing deadline enforcement, filler-controlled repayment).
- [ ] `known_exploit_matching` — Phase 3.2 extension — Match pipeline artifacts against known historical DeFi exploits.
- [ ] `l2_scan` — Phase 3.1.52 — L2 / rollup execution semantics that generic bridge/oracle passes miss. Each detector is gated on an L2-specific token so ordinary L1 code is untouched: l2-alias-check-missing (Arbitrum L1→L2 message arrives with msg.sender = L1 address + alias offset; authenticating an l1*/counterpart address against raw msg.sender without applyL1ToL2Alias/AddressAliasHelper is broken or spoofable), l2-xdomain-sender-unvalidated (OP-Stack contract reads xDomainMessageSender() but never requires msg.sender == the L2 CrossDomainMessenger, so the cross-domain sender is spoofable by a direct caller), l2-retryable-unsafe (unsafeCreateRetryableTicket does not check the value covers submission+redemption cost, so a ticket can be silently lost), and l2-block-number-timing (block.number as a duration/deadline is rollup-specific — on Arbitrum it is the L1 block number — flagged only inside an L2-aware file).
- [ ] `lowlevel_scan` — Phase 3.1.13 — Low-level call safety (unchecked returns, caller-controlled targets).
- [ ] `mev_scan` — Phase 3.1.12 — MEV / ordering (zero minimum-out swaps, block.timestamp deadlines).
- [ ] `modular_account_scan` — Phase 3.1.41 — ERC-6900 / ERC-7579 modular smart-account safety (unguarded module install, missing module-type check, validator selector bypass, unnamespaced module storage).
- [ ] `nft_scan` — Phase 3.1.20 — NFT safety (safe-mint reentrancy, ERC1155 batch length mismatch).
- [ ] `oracle_guard_scan` — Phase 3.1.31 — Oracle answer validation (chainlink min/max bounds, L2 sequencer uptime).
- [ ] `oracle_scan` — Phase 3.1.7 — Oracle safety (stale Chainlink answer, spot-price manipulation).
- [ ] `pause_coverage_scan` — Phase 3.1.56 — Pause coverage. In a contract that pause-gates at least one function, flags a permissionless, value-moving external/public function that omits the pause guard (no whenNotPaused / require(!paused())), so the emergency stop does not halt this drain path during an incident. Access-controlled admin paths and unpause/rescue/recover/emergency names are excluded. Per-function complement to emergency_scan.
- [ ] `permit_scan` — Phase 3.1.48 — Permit2 + EIP-2612 permit safety (SignatureTransfer nonce not consumed, witness unbound, AllowanceTransfer expiration ignored, EIP-2612 permit-then-act front-run DoS).
- [ ] `pragma_scan` — Phase 3.1.22 — Compiler / pragma safety (floating pragma, pre-0.8 pragma).
- [ ] `precompile_crypto_scan` — Phase 3.1.49 — crypto-precompile / on-chain-verifier missing guards (BN254 0x06/0x07/0x08 unchecked success flag / pairing not required == 1 / point not on-curve, BLS12-381 EIP-2537 subgroup check missing, P-256 RIP-7212 low-s / pubkey not validated, WebAuthn challenge not bound, ZK proof with no nullifier / public input not context-bound). The soundness half (correct pairing equation / Fiat-Shamir / trusted setup) stays 4.19 review.
- [ ] `process_defect_scan` — Phase 3.1 — Process-defect class 36 folded into static-analysis.json.
- [ ] `proxy_scan` — Phase 3.1.10 — Proxy safety (disable-initializers, arbitrary delegatecall, storage gap).
- [ ] `randomness_scan` — Phase 3.1.14 — Randomness / time dependence (block-derived entropy, block.number clock).
- [ ] `reentrancy` — Phase 3.1.4 — Read-only and cross-function reentrancy.
- [ ] `restaking_scan` — Phase 3.1.39 — restaking / LST-LRT safety (withdrawal-queue accounting, exchange-rate donation, slashing rounding, delegation share math, collateral depeg).
- [ ] `rounding_scan` — Phase 3.1.3 — Rounding / precision-direction findings.
- [ ] `safe_module_scan` — Phase 3.1.46c — Safe module / transaction-guard reachability (unguarded value-moving execTransactionFromModule, enableModule reachable from a non-owner/non-self path, checkTransaction guard that ignores the delegatecall operation, or a guard that can revert unconditionally and brick the Safe).
- [ ] `scan_all` — Phase 3.1.26 — Run every source-level detector pass and merge into static-analysis.json.
- [ ] `selfdestruct_scan` — Phase 3.1.51 — EIP-6780 SELFDESTRUCT semantics. After Dencun, SELFDESTRUCT only deletes code/storage when it runs in the same transaction as contract creation; otherwise it just forwards the ETH balance. Flags a source-level selfdestruct/suicide reachable outside a constructor and tiers it: selfdestruct-removal-reliance (kill-switch / state-reset that no longer disables the contract or wipes storage), selfdestruct-redeploy-reliance (CREATE2 destroy-then-redeploy-different-code, now broken), and deprecated-selfdestruct (still forwards balance but no longer removes the contract). Constructor-time self-destruction is EIP-6780-safe and not flagged. Source-level companion to the bytecode metamorphic detector.
- [ ] `signature_scan` — Phase 3.1.6 — EIP-712 signature replay (missing chainId, nonce, deadline).
- [ ] `slippage_scan` — Phase 3.1.12a — spoofable slippage bound (non-zero minimum-out computed in-tx from a manipulable spot/preview read — getAmountsOut / slot0 / previewRedeem / convertToAssets — instead of a caller parameter or oracle/TWAP).
- [ ] `standard_static_analyzers` — Phase 3.1 — Static analysis: standard analyzers + custom patterns + bytecode + visualization.
- [ ] `storage_scan` — Phase 3.1.24 — Storage / memory safety (delete-mapping no-op, uninitialized pointer).
- [ ] `tba_scan` — Phase 3.1.42 — ERC-6551 token-bound-account safety (unauthorized execute, cached owner not following the NFT, signer validation without an owner check).
- [ ] `token_scan` — Phase 3.1.5 — Unsafe token assumptions (unchecked transfer, fee-on-transfer).
- [ ] `token_standard_scan` — Phase 3.1.48 — emerging token-standard safety (ERC-6909 operator/allowance model, ERC-2981 royalty not enforced/unbounded, ERC-4907 rental expiry & setUser gate).
- [ ] `transient_scan` — Phase 3.1.48 — Transient-storage (EIP-1153) failure modes (TSTORE lock/flag not cleared on every exit path so it persists within the tx, transient approval/auth surviving intra-tx).
- [ ] `triage_workflow` — Phase 3.2 — Full triage pipeline: workflow → cross-ref → FP classification → output.
- [ ] `unicode_scan` — Phase 3.1.30 — Unicode source safety (Trojan Source bidi controls, invisible characters).
- [ ] `validation_scan` — Phase 3.1.19 — Input validation (missing zero-address checks, unbounded approvals).
- [ ] `vault_scan` — Phase 3.1.15 — ERC4626 vault safety (inflation attack, preview rounding).
- [ ] `vrf_scan` — Phase 3.1.14a — Chainlink VRF integration misuse (unauthenticated fulfillRandomWords callback not gated to the coordinator / not inheriting VRFConsumerBaseV2; requestId not bound to a tracked request).
- [ ] `vyper_scan` — Phase 3.1.47 — Vyper compiler version-advisory (known-bad @nonreentrant range 0.2.15-0.3.0, floating version pragma).
- [ ] `xerc20_scan` — Phase 3.1.44 — ERC-7281 (xERC20) / ERC-7802 crosschain-token safety (mint/burn with no per-bridge rate limit, crosschainMint/Burn with no caller authorisation).

## External binaries this phase invokes (24)

From `tools_report` / the Phase-0 pre-flight. A missing binary degrades gracefully (its tool records a `skippedReason`); install it to un-degrade.

- [ ] `4naly3er` (4naly3er) — install: `git clone https://github.com/Picodes/4naly3er && yarn`
- [ ] `aderyn` (Aderyn) — install: `cargo install aderyn   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `c4udit` (c4udit) — install: `cargo install c4udit`
- [ ] `cargo` (cargo) — install: `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`
- [ ] `cargo-audit` (cargo-audit) — install: `cargo install cargo-audit`
- [ ] `cargo-call-stack` (cargo-call-stack) — install: `cargo install cargo-call-stack`
- [ ] `codeql` (CodeQL) — install: `download from github.com/github/codeql-cli-binaries`
- [ ] `ethersolve` (Ethersolve)
- [ ] `ethpector` (Ethpector) — install: `pipx install ethpector`
- [ ] `evm-cfg-builder` (evm-cfg-builder) — install: `pipx install evm-cfg-builder`
- [ ] `evmole` (EVMole) — install: `npm install -g evmole`
- [ ] `forge` (Foundry (forge)) — install: `curl -L https://foundry.paradigm.xyz | bash && foundryup   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `gambit` (Gambit) — install: `cargo install --git https://github.com/Certora/gambit`
- [ ] `heimdall` (Heimdall) — install: `curl -L http://get.heimdall.rs | bash && bifrost`
- [ ] `myth` (Mythril) — install: `pipx install mythril   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `olympix` (Olympix)
- [ ] `panoramix` (Panoramix) — install: `pipx install panoramix-decompiler`
- [ ] `pyrometer` (Pyrometer) — install: `cargo install --git https://github.com/nascentxyz/pyrometer`
- [ ] `semgrep` (Semgrep) — install: `pipx install semgrep   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `slither` (Slither) — install: `pipx install slither-analyzer   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `solc` (solc SMTChecker) — install: `pipx install solc-select && solc-select install 0.8.26 && solc-select use 0.8.26`
- [ ] `solhint` (Solhint) — install: `npm install -g solhint   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `surya` (Surya) — install: `npm install -g surya`
- [ ] `wake` (Wake) — install: `pipx install eth-wake`
