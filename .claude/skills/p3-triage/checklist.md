# Phase 3 — Automated triage · tool checklist

> **Generated** from the live MCP + external-tool registries by `.claude/skills/_generate_phase_checklists.py`. Do not edit by hand — re-run the generator after changing the tool surface, then commit.

Call `set_phase("p3")` first. **Run every tool below whose precondition the target meets** — route by what p1 fingerprinting and the p2 threat model found (protocol category, ERCs, upgrade model, cross-chain/bridge surface, oracle/AMM usage). A tool is left unrun only when it is genuinely **N/A** for the target (record why) or its external binary is **absent** (it no-ops with a `skippedReason`). Close the phase by reconciling **run / N/A / skipped**. Lead: `triage-analyst` · command: `/triage`.

> **p3 is the one fat phase.** `scan_all` runs *every* `*_scan` detector in one shot — across the **core** scanners below **and** the three specialized subphase skills (`p3-triage-erc`, `p3-triage-aa`, `p3-triage-crypto`). **Default to `scan_all`.** This checklist lists the orchestration tools + the `p3-scan:core` detectors; the specialized domains are gated into `p3-scan:{erc,aa,crypto}` and detailed in their subphase skills. Drop into a single group only for a targeted re-run.

## MCP tools (50)

- [ ] `access_scan` — Phase 3.1.9 — Access control (unprotected init, tx.origin auth, unguarded setters).
- [ ] `accrual_scan` — Phase 3.1.53 — Stale reward/interest accumulator ("sync before mutate"). Fingerprint-gated to files that define both an accumulator and a sync routine: flags a stake/deposit/withdraw/unstake (MasterChef accRewardPerShare / Synthetix rewardPerTokenStored) or borrow/repay/redeem/liquidate (Compound-fork borrowIndex / exchangeRateStored) path that mutates balances without an updatePool/updateReward/accrueInterest modifier or a sync call before the mutation, so rewards/debt price against a stale accumulator. emergencyWithdraw and sync-first paths are silent.
- [ ] `arithmetic_scan` — Phase 3.1.8 — Arithmetic safety (unsafe downcast / truncation).
- [ ] `array_length_scan` — Phase 3.1.55 — Parallel-array length mismatch. Flags a function that iterates two or more co-indexed dynamic-array arguments (a[i], b[i]) in a loop with no length-equality check, so a caller passing arrays of different lengths reverts the batch partway (griefing) or, under unchecked indexing, pairs mismatched elements. Generalises nft_scan's ERC-1155-specific check to airdrop / batch-transfer / governance-execute entry points; the ERC-1155 *batch* ids/amounts case is left to nft_scan.
- [ ] `balance_scan` — Phase 3.1.28 — Balance assumption / forced ether (self-balance accounting, strict balance equality).
- [ ] `bridge_scan` — Phase 3.1.17 — Cross-chain / bridge safety (untrusted remote, blocking receive).
- [ ] `bytecode_evm_analysis` — Phase 3.1.3 — Bytecode / EVM analysis (Heimdall, Mythril bytecode,
- [ ] `callback_auth_scan` — Phase 3.1.54 — Receiver-side flash-loan / DEX pool callback authentication. Fingerprint-gated to files that define one of the distinctive callback functions by name (ERC-3156 onFlashLoan, Aave executeOperation, Balancer/Morpho receiveFlashLoan/onMorphoFlashLoan, Uniswap V2/V3 swap/mint/flash callbacks): flags a callback that never verifies msg.sender is the lender/pool (no msg.sender comparison, caller-authority modifier or CallbackValidation.verifyCallback), so anyone can call it directly with forged arguments (unauthenticated-callback); and an onFlashLoan/executeOperation that authenticates the caller but never binds initiator == address(this), so the loan is attacker-initiatable (unverified-flashloan-initiator). Receiver-side twin of hook_scan's V4 unlockCallback check.
- [ ] `codeless_call_scan` — Phase 3.1.57 — Call to a codeless address ("phantom function"). Flags a low-level call/staticcall that encodes a function invocation and checks its success bool but never verifies the target has code; a call to an EOA / not-yet-deployed / post-selfdestruct address returns success=true with empty returndata, so the require passes against a silent no-op. Distinct from lowlevel_scan (which flags unchecked returns); targets that are address(this) / immutable / newly-constructed, or guarded by a code.length / isContract / Address helper check, are excluded.
- [ ] `context_hazard_scan` — Phase 3.1.34 — Latent context hazards (immutable in upgradeable, tx.gasprice-dependent logic).
- [ ] `correlate` — Phase 3 — Correlate static-analysis findings against the threat model, declaratively.
- [ ] `coverage_analysis` — Phase 3.3 — Coverage analysis: line/branch/function coverage gaps.
- [ ] `cross_referencing` — Phase 3.2.2 — Cross-reference triaged findings against the threat model →
- [ ] `custom_pattern_matching` — Phase 3.1.2 — Custom pattern matching (Semgrep categories, CodeQL, custom
- [ ] `detector_benchmark` — Phase 3.4 — Precision / recall of every source-level detector over the built-in labeled corpus.
- [ ] `dos_scan` — Phase 3.1.11 — Denial of service (unbounded state-array loops, calls in loops).
- [ ] `emergency_scan` — Phase 3.1.21 — Emergency stop / pausability (pause without unpause, unprotected pause).
- [ ] `encoding_scan` — Phase 3.1.25 — Encoding / assembly safety (encodePacked collision, code-size EOA gate).
- [ ] `ethvalue_scan` — Phase 3.1.23 — ETH value accounting (msg.value in loop, locked ether).
- [ ] `fp_classification` — Phase 3.2.3 — False-positive classification → enriched triage.json.
- [ ] `gas_scan` — Phase 3.1.18 — Gas / griefing depth (fixed-gas stipend sends, unbounded returndata).
- [ ] `gasparam_scan` — Phase 3.1.29 — Gas parameter / gas dependence (hardcoded call gas, gasleft branch).
- [ ] `governance_scan` — Phase 3.1.16 — Governance / flash-loan (live-balance voting, double execution).
- [ ] `identifier_scan` — Phase 3.1.33 — Identifier / name safety (state-variable shadowing, confusable homoglyphs).
- [ ] `known_exploit_matching` — Phase 3.2 extension — Match pipeline artifacts against known historical DeFi exploits.
- [ ] `l2_scan` — Phase 3.1.52 — L2 / rollup execution semantics that generic bridge/oracle passes miss. Each detector is gated on an L2-specific token so ordinary L1 code is untouched: l2-alias-check-missing (Arbitrum L1→L2 message arrives with msg.sender = L1 address + alias offset; authenticating an l1*/counterpart address against raw msg.sender without applyL1ToL2Alias/AddressAliasHelper is broken or spoofable), l2-xdomain-sender-unvalidated (OP-Stack contract reads xDomainMessageSender() but never requires msg.sender == the L2 CrossDomainMessenger, so the cross-domain sender is spoofable by a direct caller), l2-retryable-unsafe (unsafeCreateRetryableTicket does not check the value covers submission+redemption cost, so a ticket can be silently lost), and l2-block-number-timing (block.number as a duration/deadline is rollup-specific — on Arbitrum it is the L1 block number — flagged only inside an L2-aware file).
- [ ] `lowlevel_scan` — Phase 3.1.13 — Low-level call safety (unchecked returns, caller-controlled targets).
- [ ] `mev_scan` — Phase 3.1.12 — MEV / ordering (zero minimum-out swaps, block.timestamp deadlines).
- [ ] `oracle_guard_scan` — Phase 3.1.31 — Oracle answer validation (chainlink min/max bounds, L2 sequencer uptime).
- [ ] `oracle_scan` — Phase 3.1.7 — Oracle safety (stale Chainlink answer, spot-price manipulation).
- [ ] `pause_coverage_scan` — Phase 3.1.56 — Pause coverage. In a contract that pause-gates at least one function, flags a permissionless, value-moving external/public function that omits the pause guard (no whenNotPaused / require(!paused())), so the emergency stop does not halt this drain path during an incident. Access-controlled admin paths and unpause/rescue/recover/emergency names are excluded. Per-function complement to emergency_scan.
- [ ] `pragma_scan` — Phase 3.1.22 — Compiler / pragma safety (floating pragma, pre-0.8 pragma).
- [ ] `proxy_scan` — Phase 3.1.10 — Proxy safety (disable-initializers, arbitrary delegatecall, storage gap).
- [ ] `randomness_scan` — Phase 3.1.14 — Randomness / time dependence (block-derived entropy, block.number clock).
- [ ] `reentrancy` — Phase 3.1.4 — Read-only and cross-function reentrancy.
- [ ] `rounding_scan` — Phase 3.1.3 — Rounding / precision-direction findings.
- [ ] `scan_all` — Phase 3.1.26 — Run every source-level detector pass and merge into static-analysis.json.
- [ ] `selfdestruct_scan` — Phase 3.1.51 — EIP-6780 SELFDESTRUCT semantics. After Dencun, SELFDESTRUCT only deletes code/storage when it runs in the same transaction as contract creation; otherwise it just forwards the ETH balance. Flags a source-level selfdestruct/suicide reachable outside a constructor and tiers it: selfdestruct-removal-reliance (kill-switch / state-reset that no longer disables the contract or wipes storage), selfdestruct-redeploy-reliance (CREATE2 destroy-then-redeploy-different-code, now broken), and deprecated-selfdestruct (still forwards balance but no longer removes the contract). Constructor-time self-destruction is EIP-6780-safe and not flagged. Source-level companion to the bytecode metamorphic detector.
- [ ] `slippage_scan` — Phase 3.1.12a — spoofable slippage bound (non-zero minimum-out computed in-tx from a manipulable spot/preview read — getAmountsOut / slot0 / previewRedeem / convertToAssets — instead of a caller parameter or oracle/TWAP).
- [ ] `spec_conformance_scan` — Phase 3.1.59 — Spec-conformance seeds: NatSpec-vs-code access contradictions (doc says "owner" but the code enforces a different role — the intent-divergence bug class) and TODO/FIXME markers stating an unmet requirement. Advisory review seeds (not in scan_all); each is a locus to verify against the intended policy.
- [ ] `standard_static_analyzers` — Phase 3.1 — Static analysis: standard analyzers + custom patterns + bytecode + visualization.
- [ ] `storage_scan` — Phase 3.1.24 — Storage / memory safety (delete-mapping no-op, uninitialized pointer).
- [ ] `stuck_value_scan` — Phase 3.1.58 — Value sink with no drain: value-holding storage credited but with no reachable outflow (no decrement/reset/delete/transfer), so recoverable value is permanently locked. Negative-space bug — the defect is the ABSENT withdrawal. Emitted low-confidence (confirm recoverability vs intentional burn).
- [ ] `taint_scan` — Phase 3 — Inter-procedural taint (source→sink) over Slither data-dependency IR.
- [ ] `triage_output` — Phase 3.2.4 — Final triage output: the risk-ordered manual-review queue.
- [ ] `triage_workflow` — Phase 3.2 — Full triage pipeline: workflow → cross-ref → FP classification → output.
- [ ] `unicode_scan` — Phase 3.1.30 — Unicode source safety (Trojan Source bidi controls, invisible characters).
- [ ] `validation_scan` — Phase 3.1.19 — Input validation (missing zero-address checks, unbounded approvals).
- [ ] `viz_arch_extraction` — Phase 3.1.4 — Visualization & architecture extraction → visualizations.json.
- [ ] `vrf_scan` — Phase 3.1.14a — Chainlink VRF integration misuse (unauthenticated fulfillRandomWords callback not gated to the coordinator / not inheriting VRFConsumerBaseV2; requestId not bound to a tracked request).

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
- [ ] `ethpector` (Ethpector) — install: `pipx install ethpector   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `evm-cfg-builder` (evm-cfg-builder) — install: `pipx install evm-cfg-builder   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `evmole` (EVMole) — install: `npm install -g evmole   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `forge` (Foundry (forge)) — install: `curl -L https://foundry.paradigm.xyz | bash && foundryup   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `gambit` (Gambit) — install: `cargo install --git https://github.com/Certora/gambit`
- [ ] `heimdall` (Heimdall) — install: `curl -L https://get.heimdall.rs | bash && bifrost   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `myth` (Mythril) — install: `pipx install mythril   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `olympix` (Olympix)
- [ ] `panoramix` (Panoramix) — install: `pipx install panoramix-decompiler   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `pyrometer` (Pyrometer) — install: `cargo install --git https://github.com/nascentxyz/pyrometer`
- [ ] `semgrep` (Semgrep) — install: `pipx install semgrep   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `slither` (Slither) — install: `pipx install slither-analyzer   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `solc` (solc SMTChecker) — install: `pipx install solc-select && solc-select install 0.8.26 && solc-select use 0.8.26`
- [ ] `solhint` (Solhint) — install: `npm install -g solhint   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `surya` (Surya) — install: `npm install -g surya   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `wake` (Wake) — install: `pipx install eth-wake   (or bash scripts/install-audit-toolchains.sh)`
