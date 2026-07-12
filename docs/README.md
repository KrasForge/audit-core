# audit-core documentation

End-to-end smart contract security automation. This directory holds both the
**reference methodology** (a numbered, phase-by-phase operator vault) and the
**feature docs** for every shipped detector, scanner, and integration.

```
scope → fingerprint → threat-model → triage → review → fuzz → exploit → severity → report → remediate → monitor
```

New here? Start with the [pipeline overview](pipeline.md) for the data-flow
picture, then the [complete workflow reference](smart-contract-audit-workflow.md)
for the end-to-end methodology.

---

## Start here

| Doc | What it covers |
|---|---|
| [Pipeline overview](pipeline.md) | The 11-phase JSON pipeline and how artefacts flow between phases |
| [Complete workflow & tooling reference](smart-contract-audit-workflow.md) | Full manual audit methodology with per-phase tooling |
| [Domain-pack architecture](domain-pack-architecture.md) | How the core engine separates from pluggable per-ecosystem packs |
| [Framework-specific bug classes](framework-specific-bug-classes.md) | The shared common core vs. each framework's own bug classes (EVM, Solana, Cairo, Move, CosmWasm, ink!, Soroban) |

## Methodology vault (per phase)

The numbered directories are a standalone operator reference — each phase has an
index plus deep-dives on individual techniques and tools.

| Phase | Index |
|---|---|
| 0 — Intake, scoping & target selection | [0. scoping](0.%20scoping/0.%20scoping.md) |
| 1 — Environment setup & repo fingerprinting | [1. fingerprinting](1.%20fingerprinting/1.%20fingerprinting.md) |
| 2 — Threat modeling & review planning | [2. threat-modeling](2.%20threat-modeling/2.%20threat-modeling.md) |
| 3 — Automated triage | [3. automated-triage](3.%20automated-triage/3.%20automated-triage.md) |
| 4 — Manual review | [4. manual-review](4.%20manual-review/4.%20manual-review.md) |
| 5 — Dynamic analysis | [5. dynamic-analysis](5.%20dynamic-analysis/5.%20dynamic-analysis.md) |
| 6 — Exploit development | [6. exploit-development](6.%20exploit-development/6.%20exploit-development.md) |
| 7 — Severity triage | [7. severity-triage](7.%20severity-triage/7.%20severity-triage.md) |
| 8 — Reporting | [8. reporting](8.%20reporting/8.%20reporting.md) |
| 9 — Remediation | [9. remediation](9.%20remediation/9.%20remediation.md) |
| 10 — Post-deployment monitoring & continuous audit | [10. monitoring](10.%20monitoring/10.%20monitoring.md) |

## Agent prompts

Prompts that drive the pipeline as LLM-agent workflows, one per phase plus
orchestrators. See [agent-prompts/](agent-prompts/) — `start-audit`,
`audit-orchestrator`, `phase-0-scoping` … `phase-10-monitoring`, plus
[Soroban variants](agent-prompts/soroban/).

---

## Detector passes

Source-level Phase 3 passes that fold findings into `static-analysis.json` and
flow through triage and severity. Each has a standalone `*-scan` command; run
them all at once with [`scan-all`](scan-all.md).

### Access, privilege & governance
| Doc | Command | Flags |
|---|---|---|
| [Access control](access-control.md) | `access-scan` | Unprotected initializers/setters, `tx.origin` auth |
| [Emergency stop](emergency-stop.md) | `emergency-scan` | Pausability and emergency-stop gaps |
| [Governance & flash-loan](governance-safety.md) | `governance-scan` | Governance manipulation, flash-loan-assisted voting |

### Reentrancy
| Doc | Command | Flags |
|---|---|---|
| [Read-only & cross-function reentrancy](reentrancy-pass.md) | `reentrancy` | View-read-mid-callback and cross-function lock gaps |

### Arithmetic & accounting
| Doc | Command | Flags |
|---|---|---|
| [Arithmetic & precision](arithmetic-safety.md) | `arithmetic-scan` | Overflow, precision loss, unchecked math |
| [Rounding & precision-direction](rounding-analyzer.md) | `rounding-scan` | Rounding direction favoring the wrong party |
| [ETH value-accounting](eth-accounting.md) | `ethvalue-scan` | `msg.value` accounting and ETH custody errors |
| [Balance-assumption & forced ether](balance-safety.md) | `balance-scan` | `address(this).balance` assumptions, forced-ether |

### Oracles & pricing
| Doc | Command | Flags |
|---|---|---|
| [Oracle safety](oracle-safety.md) | `oracle-scan` | Stale feeds, spot-price / AMM-reserve reads |
| [Oracle answer-validation](oracle-validation.md) | `oracle-guard-scan` | Missing bound checks, L2 sequencer-uptime checks |

### Tokens & standards
| Doc | Command | Flags |
|---|---|---|
| [ERC20 return-value safety](erc20-safety.md) | `erc20-scan` | Unchecked transfer return values |
| [ERC4626 vault](erc4626-vault.md) | `vault-scan` | Vault inflation / share-price manipulation |
| [ERC7540 async vault](erc7540-async-vault.md) | `async-vault-scan` | Async request/claim double-claim, controller auth, request-vs-claim pricing |
| [Restaking / LST-LRT](restaking-pack.md) | `restaking-scan` | Withdrawal-queue accounting, exchange-rate donation, slashing rounding, delegation share math, collateral depeg |
| [NFT safety](nft-safety.md) | `nft-scan` | ERC721/1155 callback and mint hazards |
| [Token-assumption & signature-replay](token-signature-passes.md) | `token-scan` | Fee-on-transfer / rebasing assumptions, signature replay |
| [ERC-3009 transferWithAuthorization](erc3009-safety.md) | `erc3009-scan` | Front-runnable integrator submit, authorization nonce not consumed, validity window not enforced |
| [Permit2 + EIP-2612 permit](permit-safety.md) | `permit-scan` | SignatureTransfer nonce not consumed, witness unbound, AllowanceTransfer expiration ignored, EIP-2612 permit-then-act front-run DoS |
| [Precompile / on-chain-verifier crypto guards](precompile-crypto-safety.md) | `precompile-crypto-scan` | BN254 (0x06/07/08) unchecked success flag / pairing not `== 1` / point not on-curve, BLS12-381 subgroup, P-256 low-s, WebAuthn challenge binding, ZK nullifier / context binding |
| [Smart-contract-account compatibility](account-compatibility.md) | `account-compat-scan` | EOA-only assumptions that break smart accounts |

### Upgradeability & storage
| Doc | Command | Flags |
|---|---|---|
| [Upgradeability & proxy](proxy-safety.md) | `proxy-scan` | Storage-collision, unprotected `_authorizeUpgrade` |
| [Storage & memory safety](storage-safety.md) | `storage-scan` | Storage layout and memory-safety hazards |

### MEV, DoS & gas
| Doc | Command | Flags |
|---|---|---|
| [MEV & ordering](mev-safety.md) | `mev-scan` | Sandwich/ordering exposure |
| [Denial-of-service & griefing](dos-safety.md) | `dos-scan` | Unbounded loops, external-call DoS |
| [Gas & griefing-depth](gas-griefing.md) | `gas-scan` | Gas-griefing and call-depth issues |
| [Gas-parameter dependence](gas-parameter-safety.md) | `gasparam-scan` | `gasleft()` / `tx.gasprice` dependence |

### Low-level, encoding & compiler
| Doc | Command | Flags |
|---|---|---|
| [Low-level call safety](lowlevel-call-safety.md) | `lowlevel-scan` | Unchecked low-level calls, delegatecall hazards, payable-multicall `msg.value` reuse |
| [Transient-storage (EIP-1153) failure modes](transient-storage-safety.md) | `transient-scan` | `TSTORE` lock not cleared on exit, transient approval surviving intra-tx |
| [Encoding & assembly safety](encoding-safety.md) | `encoding-scan` | `abi.encodePacked` collisions, unsafe assembly |
| [Compiler & pragma](compiler-safety.md) | `pragma-scan` | Floating/vulnerable pragmas, compiler bugs |
| [Input validation](input-validation.md) | `validation-scan` | Missing zero-address / bounds validation |

### Cross-chain, timing & source integrity
| Doc | Command | Flags |
|---|---|---|
| [Cross-chain, bridge & LayerZero OFT](cross-chain-safety.md) | `bridge-scan` | Bridge and OFT message-handling hazards |
| [Randomness & time-dependence](randomness-time.md) | `randomness-scan` | `block.timestamp` / weak-randomness dependence |
| [Latent context hazards](deployment-context.md) | `context-hazard-scan` | Immutable-in-upgradeable, deployment-context assumptions |
| [Unicode source safety](unicode-safety.md) | `unicode-scan` | Trojan-Source / bidi control characters |
| [Identifier & name safety](identifier-safety.md) | `identifier-scan` | State-variable shadowing, confusable homoglyphs |

### Modern EVM (hooks, account abstraction & transient storage)
| Doc | Command | Flags |
|---|---|---|
| [Uniswap V4 hook safety](univ4-hook.md) | `hook-scan` | Callback auth, unsettled flash-accounting deltas, permission-bit mismatch, hook reentrancy |
| [EIP-7702 delegated-EOA safety](eip7702-safety.md) | `eip7702-scan` | Broken is-EOA checks, re-delegation storage collisions, unprotected delegation init, ERC-7914 standing native allowance |
| [ERC-4337 account abstraction](erc4337-aa.md) | `aa-scan` | Paymaster drain, missing EntryPoint checks, validation storage-access rules, initCode front-running |
| [ERC-7683 cross-chain intents](erc7683-intents.md) | `intent-scan` | Unvalidated filler data, unbound settlement oracle, missing deadline enforcement, filler-controlled repayment |
| [ERC-6900 / ERC-7579 modular accounts](modular-account.md) | `modular-account-scan` | Unguarded module install, missing module-type check, validator selector bypass, unnamespaced module storage |
| [ERC-6551 token-bound accounts](erc6551-tba.md) | `tba-scan` | Unauthorized execute, cached owner not following the NFT, signer validation without an owner check |
| [ERC-6492 / ERC-7739 smart-account signatures](smart-account-sig.md) | `account-sig-scan` | Cross-account 1271 replay (no account-domain binding), no ERC-6492 support for counterfactual signers |
| [ERC-7281 / ERC-7802 crosschain tokens](xerc20.md) | `xerc20-scan` | Mint/burn with no per-bridge rate limit, `crosschainMint`/`Burn` with no caller authorisation |
| [ERC-7710/7715 / 7484 / 7674 AA extensions](aa-extensions.md) | `aa-ext-scan` | Delegation with no caveat enforcement, module install with no registry attestation, transient approval live across a call |

Transient-storage accounting hazards (EIP-1153 dangling/stale/gated transient
state) are covered by the `standard_static_analyzers` reentrancy-lock scan; see
[reentrancy & external-call review](4.%20manual-review/4C/4.16%20reentrancy%20and%20external-call%20review.md).

## Aggregate, harnesses & measurement
| Doc | Command | What it does |
|---|---|---|
| [Aggregate scan](scan-all.md) | `scan-all` | Runs every source-level pass in one invocation |
| [Fork-delta analysis](fork-delta.md) | `fork-delta` | Identifies the upstream fork and diffs against it |
| [Invariant fuzz harness](invariant-harness.md) | `gen-invariants` | Generates a runnable per-protocol Foundry invariant harness |
| [Mutation testing](mutation-testing.md) | `mutation-test` | Seeds mutants to measure test-suite adequacy (survivors + mutation score) |
| [Dynamic gas & DoS testing](gas-dos-testing.md) | `gas-dos-test` | Finds gas-scaling / DoS hotspots and projects the block-limit threshold |
| [Historical-findings corpus & checklist](findings-corpus.md) | `checklist` | Turns a labeled findings corpus into a targeted checklist |
| [Detector benchmark](detector-benchmark.md) | `detector-benchmark` | Precision/recall of the detectors over a labeled corpus |

## Bug-class taxonomy

The canonical enumeration of bug classes and their pipeline coverage lives in
[bug classes/](bug%20classes/) — see the [taxonomy overview](bug%20classes/bug-class-taxonomy.md)
and the 26 numbered class files (reentrancy, access control, arithmetic, oracle,
MEV, token standards, upgrade/proxy, DoS, signature/crypto, governance,
cross-chain, flash-loan/composability, EVM-level, logic errors, information
disclosure, ZK/circuit, account abstraction, EIP-7702 delegation,
compiler/pragma, source integrity, restaking/LST-LRT, economic/game-theoretic,
reward/emissions accounting, liquidation & bad debt, perpetuals & derivatives,
RWA / permissioned tokens).

---

## MCP & AI integration

| Doc | What it covers |
|---|---|
| [MCP servers](mcp-servers.md) | External MCP servers for data fetching and knowledge retrieval, per phase |
| [audit-core as an MCP server](mcp-pipeline.md) | Exposing the pipeline itself over MCP to LLM agents |
| [AI tools](ai-tools.md) | Optional LLM/AI integration points across the pipeline |

## Multi-ecosystem (beyond EVM)

Framework-aware analysis for non-EVM ecosystems. See the
[domain-pack architecture](domain-pack-architecture.md) for how packs plug in.

| Pack | Doc |
|---|---|
| Solana / Anchor | [solana-pack.md](solana-pack.md) |
| Move (Aptos / Sui) | [move-pack.md](move-pack.md) |
| Cairo / Starknet | [cairo-pack.md](cairo-pack.md) |
| CosmWasm | [cosmwasm-pack.md](cosmwasm-pack.md) |
| ink! | [ink-pack.md](ink-pack.md) |
| Soroban / Stellar | [soroban-pack.md](soroban-pack.md) |
| Arbitrum Stylus | [stylus-pack.md](stylus-pack.md) |
| Fuel / Sway | [sway-pack.md](sway-pack.md) |
| TON (FunC / Tact) | [ton-pack.md](ton-pack.md) |
| Cardano / Aiken | [cardano-pack.md](cardano-pack.md) |
| Rust/WASM (shared base) | [rust-wasm-pack.md](rust-wasm-pack.md) |

Pack detector quality is held to a cross-detector false-positive floor by the
[per-pack precision benchmark](pack-precision.md).

## Roadmaps

Planning docs — future work, not yet-shipped features.

| Roadmap | Scope |
|---|---|
| [Bug-class detector expansion](bug-class-detector-roadmap.md) | Themed detector families to widen bug coverage |
| [Composability bug detection](composability-detection-roadmap.md) | DeFi composability detectors |
| [LLM integration](llm-integration-roadmap.md) | Direct LLM-API integration phases |
| [Multi-ecosystem](multi-ecosystem-roadmap.md) | Extending audit-core beyond EVM |
| [Competitive edge](competitive-edge-roadmap.md) | Features aimed at audit-contest performance |

## Templates

- [Fingerprint output template](templates/fingerprint%20output%20template.md)
</content>
</invoke>
