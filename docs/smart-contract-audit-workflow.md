# Smart Contract Security Audit — Complete Workflow & Tooling Reference

**Author:** Ilja  
**Version:** 1.6  
**Last Updated:** April 2026

---

## Mental Model

Auditing is four stacked jobs:

1. **Mapping** — What exists?
2. **Modeling** — What must be true?
3. **Breaking** — How can it fail?
4. **Proving** — Can I demonstrate real impact?

The workflow below is not strictly linear. In practice it runs as overlapping passes:

- **Pass 1 (Orientation):** setup → compile → inventory → fingerprint → threat model
- **Pass 2 (High-risk manual review):** deposit/redeem/liquidate/bridge/auth/upgrade → extract main suspicions
- **Pass 3 (Dynamic confirmation):** write tests → fork → fuzz → invariants → PoCs
- **Pass 4 (Gap closure):** review lower-priority surfaces → confirm no major blind spots → finalize findings
- **Pass 5 (Reporting & remediation):** write report → verify fixes → verify deployment

---

## Strategic Framework

### Core Thesis

Unique findings come from two sources: (1) Foundry invariant testing with self-defined properties and (2) custom Semgrep rules derived from postmortems. The pipeline is a compounding system: **postmortems → scanner rules → competitions → Cantina profile → Spearbit**.

### Competitive Edge

Generic tools (Slither defaults, Aderyn defaults) produce duplicated findings. The moat is accumulated knowledge encoded as tooling — niche scanner rules for bug classes no standard tool covers. 50 high-quality niche rules is the milestone where the scanner becomes a weapon. Diminishing returns start around 100–150. The key metric is not rule count but **hit rate**: how many targets each rule flags a valid finding on.

### Rule Pacing

1–2 rules per postmortem deep-dive, 2–3 good postmortems per week = ~50 rules in 3–4 months.

---

# PHASE 0 — INTAKE, SCOPING & TARGET SELECTION

## 0.1 Engagement Scoping

Before reading code, define the engagement boundary.

**Inputs required:**

- Exact commit / branch / tag
- In-scope contracts (explicit list)
- Out-of-scope contracts
- Chain(s) and deployed addresses if any
- Upgrade model (transparent proxy, UUPS, beacon, diamond, immutable)
- Privileged actors and their trust level
- External dependencies (oracles, bridges, DEXs, lending markets)
- Intended threat model (what is the project willing to accept?)
- Report format and severity rubric
- Previous audit reports

**Outputs:**

- `scope.md` with target commit hash, contract list, dependency list
- Severity rubric
- Assumptions list (what the project considers trusted/out-of-scope)

**Failure modes:**

- Auditing the wrong commit
- Missing a proxy/implementation pair
- Ignoring deployment/config scripts
- Assuming integrations are out of scope when they define the risk boundary

## 0.2 Code Provenance Check

Before deep review, confirm:

- Audited commit is the one actually intended
- Submodules/remappings are pinned to exact versions
- Generated code is identified (ABIs, bindings, typechain)
- Vendored dependencies were not locally modified (diff against upstream)

This catches "you audited the wrong thing" failures.

## 0.3 Competition/Bounty Target Selection

**Competition criteria:**

1. Scope includes ZK, crypto, or math-heavy logic → your edge
2. Prize pool ≥ $50K → worth the time investment
3. Duration ≥ 10 days → enough time for deep analysis + formal verification
4. Previous audit reports available → study what was already found
5. Forked from known codebase → differential testing applies
6. Ecosystem alignment with your scanner rules

**Bounty criteria:**

- Protocols with ≥ $1M TVL but limited prior audits
- Newly deployed forks of audited codebases (diff = attack surface)
- Protocols integrating external dependencies you have scanner rules for

**Objective priority by protocol type:**

| Protocol Type | Highest-Priority Objectives |
|---|---|
| Vault / ERC-4626 | 1 (steal), 5 (invariants), 6 (economic), 7 (timing) |
| Lending / CDP | 1 (steal), 5 (invariants), 6 (economic), 11 (cross-system) |
| Bridge | 1 (steal), 2 (freeze), 3 (state), 11 (cross-chain) |
| AMM / Hook | 1 (steal), 3 (state), 7 (timing), 9 (info leakage/MEV) |
| Governance | 4 (access), 6 (economic), 7 (timing), 8 (upgrade) |
| Upgradeable system | 4 (access), 8 (upgrade), 12 (deployment) |
| ZK protocol | 1 (steal), 5 (invariants), 9 (privacy), 11 (cross-system) |
| New deployment | 8 (upgrade), 10 (error handling), 12 (deployment/init) |

---

# PHASE 1 — ENVIRONMENT SETUP & REPO FINGERPRINTING

## 1.1 Environment Setup

You need a runnable environment before deep review.

**Tasks:**

- Install dependencies, compile, run tests
- Inspect coverage of existing tests (`forge coverage`)
- Identify framework (Foundry / Hardhat / custom)
- Set up fork RPCs if deployed
- Get deployment and upgrade scripts working
- Note broken tests, missing env vars, fake mocks

**Commands:**

```bash
forge build
forge test -vvv
forge coverage
npm test
slither .
cast call <address> "function()" --rpc-url $RPC
```

**Outputs:**

- Working local build
- Passing baseline test run
- Notes on test gaps and environment issues
- Local "audit harness" ready

**Failure mode:** Reviewing static code without knowing whether the system compiles or what tests already encode as intended behavior.

## 1.2 Repo Fingerprinting (First 2 Hours)

Fingerprinting is the first structured read. Its job is NOT to find bugs. It answers: what kind of system is this, where does value sit, who controls what, what assumptions does it make, and which bug families are even plausible.

**If you do this well, the rest of the audit gets faster and quieter. Do NOT touch scanners until this is done.**

### The Fingerprinting Pipeline (Full Stack)

When source is available, fingerprinting uses Passes 1–5 below. When dealing with unverified/deployed contracts, the full bytecode fingerprinting pipeline progresses through increasing confidence:

**metadata → selectors → ABI → reverse engineering → similarity → classification**

1. **Metadata & compiler fingerprinting** — decode CBOR footer, extract solc version, optimizer settings, metadata hash. Tools: Sourcify, Sourcify Metadata Playground, Blockscout verifier.
2. **Interface & selector fingerprinting** — map 4-byte selectors and event topics to candidate signatures. Tools: 4byte.directory, `cast 4byte`, EVMole.
3. **ABI fingerprinting** — recover full interface (functions + args + mutability + events + errors) from bytecode. Tools: EVMole, Ethpector, Heimdall-rs.
4. **Reverse-engineering & structural fingerprinting** — recover CFG, function boundaries, storage accesses, decompiled pseudocode. Tools: Dedaub, Heimdall-rs, Rattle, Ghidra-EVM.
5. **Similarity & clone fingerprinting** — "have I seen this code/pattern before?" Tools: Slither-simil, CCD, Blockscout Bytecode DB, Etherscan Similar Match.

The full tool details for each layer are in **Appendix B (sections B.1–B.5)**.

### Pass 1: Surface Scan (10 minutes)

Read: README, docs, deployment/config files, test folder names, contract names, inheritance tree.

**Goal:** Classify the system. Common buckets: vault/ERC-4626, lending/CDP, AMM/DEX, staking/rewards, bridge/messaging, governance/timelock, oracle adapter, account abstraction, hooks/plugins, upgradeable/modular architecture.

Do not settle for marketing language. "Omnichain liquidity protocol" often means "bridge + vault + router + governance."

**Tools:** `cloc`/`tokei` (size by file — prioritize largest contracts), `sol2uml` (class diagrams), `slither --print human-summary` (instant system fingerprint: contract count, SLOC, external functions, ERCs, assembly, upgradeable patterns), `forge doc` (NatSpec — discrepancy between doc and code = finding).

### Pass 2: Control-Plane Scan (15 minutes)

Search for: `owner`, `admin`, `onlyRole`, `grantRole`, `pause`, `upgrade`, `set`, `initialize`, `execute`, `cancel`, `timelock`.

**Goal:** Map power. List every actor: owner, admin, role holders, timelock, guardian, multisig, relayer, bridge endpoint, strategy manager, oracle updater, hook owner, external protocol admin.

For each actor ask: what can they change? What is instant vs delayed? What is revocable? What is upgradeable? What can be delegated?

A lot of high-severity bugs are really "hidden trust boundary" bugs.

**Tools:** `rg 'onlyOwner|onlyRole|owner|admin|pause|upgrade' --glob '*.sol'`, Slither `--print vars-and-auth`, Slither `--print modifiers`, Surya `describe` (lists functions with visibility and modifiers).

### Pass 3: Value-Flow Scan (15 minutes)

Search for: `deposit`, `withdraw`, `mint`, `redeem`, `swap`, `borrow`, `repay`, `liquidate`, `claim`, `harvest`, `report`, `settle`.

**Goal:** Map money movement. Find: tokens held directly vs held in strategies/adapters, claims on external systems, accounting variables that represent value, assets that are only tracked not held.

Ask: where can value be moved? Where can value be miscounted? Where can value be frozen?

**Tools:** `rg 'deposit|withdraw|mint|redeem|swap|liquidate' --glob '*.sol'`, Slither `--print call-graph`.

### Pass 4: Dependency Scan (10 minutes)

Search imports and interfaces for: Chainlink/Pyth/Redstone, LayerZero/CCIP/Hyperlane, Uniswap/Balancer/Curve, OpenZeppelin governance/proxy, ERC-4626/permit/EIP-712/MerkleProof.

**Goal:** Activate the right mental model and scanner rule sets.

**Tools:** `rg 'import.*Chainlink|import.*LayerZero|import.*Uniswap' --glob '*.sol'`.

### Pass 5: Test Scan (10 minutes)

Tests reveal intended invariants faster than code comments. Look for: what behavior they care about, what edge cases they ignore, what actors exist, whether they test reentrancy/replay/async/rounding/upgrades.

If tests never touch a sensitive path, that path is high-priority for review.

**Tools:** `forge coverage` (identifies untested attack surface), `rg 'test.*Revert|test.*Fail|invariant_' test/`.

### The 10 Fingerprinting Questions

1. **What is the protocol category?** Classify fast, don't trust marketing.
2. **Where does value actually live?** Tokens, claims, accounting variables.
3. **Where are the trust boundaries?** User↔protocol, protocol↔oracle, protocol↔bridge, admin↔system.
4. **What external dependencies exist?** Oracles, DEXs, bridges, lending markets.
5. **Are there async boundaries?** Queues, epochs, settlement, cross-chain messages.
6. **What is the composition model?** Hooks, callbacks, strategies, adapters, plugins.
7. **What is the upgrade model?** Transparent, UUPS, beacon, diamond, immutable.
8. **What is the accounting model?** Shares, indices, snapshots, rebasing, gross vs net.
9. **What is the auth model?** Roles, timelocks, multisig, single owner.
10. **What is unusual?** The thing that doesn't fit standard patterns is where bugs hide.

### Fingerprint Decision Gate

Before proceeding: "If I only had 2 hours, which 3 contracts?" / "If I only had 1 hypothesis, what would it be?" / "Which specialist module should I activate?" — if you can't answer, fingerprinting isn't done.

### Fingerprint Output Template

```
Protocol: [name]
Category: [vault / lending / bridge / AMM / governance / ...]
Chain(s): [ethereum / arbitrum / ...]
Scope: [N contracts, ~N nSLOC]
Framework: [Foundry / Hardhat]
Upgrade model: [UUPS / transparent / immutable]
Key actors: [owner, timelock, keeper, ...]
Value custody: [direct token holding / external strategy / ...]
External deps: [Chainlink, LayerZero, Aave, ...]
Async boundaries: [queue, bridge messages, epochs, ...]
Top 3 risk contracts: [...]
Top hypothesis: [...]
Least likely bug families: [...]
Specialist module: [vault/lending / bridge / ZK / ...]
```

## 1.3 Documentation & Ecosystem Recon

- Previous audit reports (study what was already found)
- Ecosystem-specific checks
- Whitepaper / docs / README comparison against code
- Historical issues in similar protocols
- Bug bounty disclosures
- TODO/FIXME/HACK comments in code
- Git history: `git log --oneline --since="3 months ago"` (recent changes = higher risk), `git shortlog -sn` (contributor fingerprint)

---

# PHASE 2 — THREAT MODELING & REVIEW PLANNING

## 2.1 Threat Modeling

Turn structure into attack surfaces. Model by **boundary**, not by file.

**Typical boundaries:**

- User ↔ protocol accounting
- Protocol ↔ external token
- Protocol ↔ oracle
- Protocol ↔ bridge / message endpoint
- Privileged role ↔ configuration
- Proxy ↔ implementation
- Strategy / vault ↔ external position
- Queue / epoch / settlement lifecycle
- Liquidation / solvency transition
- Signature / nonce / permit path

**For each boundary, ask:** What is trusted? What is assumed? What is mutable? What can be delayed? What can be replayed? What can be griefed? What can be sandwiched? What can be double-counted? What can be omitted from liabilities?

**Environment and assumption audit — check what the code silently assumes about:**

- Token behavior (fee-on-transfer, rebasing, decimals, callbacks)
- Oracle freshness and accuracy
- Sequencing/liveness (keepers, sequencer uptime)
- Governance honesty
- Bridge guarantees (finality, ordering, replay protection)
- Signer hygiene
- Chain-specific quirks (gas refunds, precompiles, timestamp)

**Outputs:** `threat_model.md`, risk clusters, top bug classes to hunt first, explicit assumptions register.

### Threat Modeling Tooling

There is no dominant smart-contract-native threat-modeling tool the way Slither dominates static analysis. The normal pattern is: **generic threat modeler** for threats and mitigations → **Solidity visualization tools** for system structure → **property/invariant tools** for making the threat model executable.

**Recommended stacks:**

- **Open-source GUI:** OWASP Threat Dragon + Slither/sol2uml + Scribble/Echidna. Record threats in DFD-style diagrams with trust boundaries and data flows, feed architecture from Solidity tools, turn important threats into executable property checks.
- **Threat-model-as-code:** Threagile (YAML-based, generates data-flow diagrams + risk reports, has CI GitHub Action) or pytm (Python framework, outputs Graphviz DOT / PlantUML, version-controlled alongside repo).
- **Enterprise workflow:** IriusRisk (templates, questionnaires, trust zones, issue-tracker integrations).
- **Attack-tree approach:** ADTool (attack-defense trees with automated bottom-up evaluation of security measures).

### Trust-Boundary Modeling

For smart contracts, the critical trust boundaries to model:

**Protocol-internal:** user wallet, protocol core, staking vault, strategy adapter, reward distributor, queue/epoch manager, factory.

**Protocol-external:** frontend, relayer/backend signer, keeper, oracle provider, bridge/messenger endpoint, governance, timelock, multisig, proxy admin, external protocol (lending market, DEX, yield aggregator).

**Workflow:** Use Slither/sol2uml/Surya/Wake to extract architecture views → import into Threat Dragon, Threagile, or pytm as boundary diagrams → enumerate data flows crossing each boundary → apply STRIDE or attacker-objective analysis to each crossing → output `threat_model.md` with risk clusters.

The key discipline: every boundary crossing is a potential finding. If data or authority crosses a boundary without validation, that is an attack surface.

## 2.2 Review Planning and Prioritization

Do not audit linearly from file 1 to file N. Rank functions and flows by audit value.

**Critical first:** deposit/mint, withdraw/redeem/claim, borrow/repay/liquidate, bridge receive/finalize/retry, oracle-dependent state mutation, fee minting/share issuance, upgrade auth/initializer, rescue/sweep/emergency, arbitrary external calls/delegatecall, rebalancer/strategy movement, settlement queue processing.

**Then high priority:** preview math, valuation functions, reward accrual, pause/unpause coverage, governance scheduling/execution, keeper settlement.

**Then medium:** views that drive operator decisions, convenience routers, metadata/peripheral contracts.

**Outputs:** manual review queue, trace plans, initial invariant list.

## 2.3 Spec Reconstruction

You often do not have a perfect spec, so you reconstruct one.

For each major flow, define: intended preconditions, state transitions, postconditions, events, asset movements, actor permissions.

**Core flows to reconstruct:** deposit, withdraw/redeem, borrow/repay, liquidation, reward claim, fee accrual, bridge send/receive, queue request/finalize/cancel, governance proposal/queue/execute, upgrade flow, emergency response.

**Business-logic consistency check:** Compare code against the protocol's stated economics and operator intent. "Works as coded, wrong as designed" issues live here. Does the doc say withdrawals are always possible but code gates them behind keeper settlement? Does the doc imply neutral fees but implementation favors late entrants?

**Spec-drift review — compare:** README, docs, whitepaper, frontend assumptions, tests, deployed config, actual code. Mismatches between these layers are a major finding source.

**Outputs:** flow specs, state machine notes, accounting equations, privilege matrix.

---

# PHASE 3 — AUTOMATED TRIAGE

## 3.1 Static Analysis

This is supportive, not primary. Never let detector output define the audit.

**Layer 1: Standard detectors**

| Tool | Use |
|---|---|
| Slither | 90+ detectors, printers for summaries/graphs/auth. The backbone. |
| Aderyn (Cyfrin) | Rust-based, fast, growing detector set. Good for pipeline automation. |
| Solhint | Linter for style + security. Lighter than Slither, good for CI. |
| Wake (Ackee) | Python-based with cross-reference engine and vulnerability detectors. |

**Layer 2: Custom pattern matching**

| Tool | Use |
|---|---|
| Semgrep (custom rules) | Your 230+ rule taxonomy. AST-based pattern matching for niche bug classes. |
| Custom Slither detectors | When semantic analysis needed beyond AST patterns. |

**Layer 3: Bytecode/EVM analysis (for unverified or deployed contracts)**

| Tool | Use |
|---|---|
| heimdall-rs | Disassembly, decompilation, ABI extraction, CFG. Very fast. |
| Panoramix | EVM bytecode decompiler to pseudocode. |
| Dedaub | Decompilation + library fingerprinting. Identifies known patterns. |
| whatsabi | Extract ABIs from unverified bytecode via JUMPI dispatch tables. |
| 4byte.directory | Map selectors/topics to human-readable signatures. |

**Layer 4: Visualization and architecture**

| Tool | Use |
|---|---|
| sol2uml | Class diagrams from Solidity source. |
| Surya | Call graphs, inheritance, function listing with modifiers, Markdown reports. |
| Slither printers | `inheritance-graph`, `call-graph`, `cfg`, `human-summary`, `vars-and-auth`, `modifiers`, `data-dependency`. |

**Triage protocol for output:** Run full suite → sort by severity → deduplicate → cross-reference against manual suspicions → discard obvious false positives → add remaining items to review queue.

**Outputs:** detector findings, false-positive triage notes, extra review targets.

## 3.2 Custom Scanner Suite Execution

Run your Semgrep rules and custom Slither detectors against the codebase. This is the automated triage that leverages your accumulated postmortem knowledge.

**Per-rule workflow (for building new rules):**

1. Read postmortem / audit finding
2. Extract structural pattern (AST-level, not protocol-specific)
3. Write Semgrep rule (or Slither detector if semantic)
4. Test against ≥3 known-vulnerable contracts → must fire
5. Test against ≥5 safe contracts → <10% false positive rate
6. Document: source link, severity, expected hit rate
7. Add to pipeline

## 3.3 Coverage Analysis

Run `forge coverage` to identify untested attack surface. Zero-coverage on critical contracts is a pre-mainnet blocker independent of any specific vulnerability.

**What to flag:** The entire yield pipeline untested? The entire backing system untested? Core mint/redeem with <20% branch coverage?

---

# PHASE 4 — MANUAL CODE REVIEW

This is the core of the audit. Manual review should be **flow-centric** and **boundary-centric**, not function-by-function.

## 4.1 Value-Flow Tracing

Trace end-to-end: token leaves user wallet → arrives protocol custody → accounting updates → shares/receipts minted → downstream strategy movement → liabilities recorded → exit/redemption path back to user.

Map every transfer site: `transfer`, `transferFrom`, `safeTransfer`, `safeTransferFrom`, `send`, `.call{value: ...}`, low-level token calls.

**Questions:** Exact inflow assumed? Fee-on-transfer safe? Rebasing safe? Transfer failure safe? Actual-received vs requested amount? Accounting before or after transfer? Reentrancy exposure?

**Tooling for value-flow tracing:**

- **Transaction-level "who gained/lost what":** Tenderly (exposes `assetChanges` + `balanceChanges` + decoded traces), Phalcon Explorer (invocation flow, balance changes, fund flows, state changes — the most explicitly fund-flow-oriented GUI).
- **Raw trace APIs (ground truth / automation):** Geth `callTracer` + `prestateTracer` via `debug_traceTransaction`, Erigon `trace` module (explicit internal messages + value transfers), Nethermind, Reth.
- **Self-hosted explorer tracing:** Otterscan (internal operations: ETH transfers, contract creations, self-destructs).
- **Transaction interpretation:** Blockscout Interpreter (auto-classifies transfers, swaps, NFT sales, DeFi operations).
- **Multi-hop / cross-chain fund tracking (forensics):** MetaSleuth (fund-flow graph, cross-chain), Chainalysis Reactor (enterprise, follows flows across swaps/bridges/mixers), TRM Forensics (multi-chain pathfinding).
- **Simulated value tracing ("what would happen"):** Tenderly simulation with decoded asset changes, `debug_traceCall` for hypothetical call tracing.

**Important limitation:** Value-flow tools trace token movements, but protocol accounting effects (vault share mints, debt-index updates, reward accruals, AMM pricing) may matter economically even when token movement is small or delayed. For those, you need state-change views alongside balance tracing.

## 4.2 Accounting Review

Reconstruct: total assets, total liabilities, NAV, total supply, exchange/share price, pending claims, bad debt, accrued fees, reward indices.

Test whether the implementation uses **net** rather than gross value where needed.

**Questions:** Liabilities omitted? Stale valuation used? Rounding bias exploitable? Preview diverges from execution? Pending withdrawals socialized incorrectly? Debt counted elsewhere but not netted? Fee minting inflates claims unfairly?

**Tooling for accounting review:**

- **Invariant/stateful fuzzing (primary):** Foundry invariant tests (ghost variables for sums the protocol doesn't track), Echidna, Medusa, ItyFuzz, Wake. Write invariants like `sum_balances == totalSupply`, `token.balanceOf(vault) >= vault.totalAssets()`, `convertToAssets(1e18)` monotonically non-decreasing.
- **Symbolic/formal property checking:** Halmos (prove `deposit(withdraw(x)) == x`), Certora Prover (rich protocol properties with ghosts), SMTChecker, Kontrol, hevm, Scribble (annotate accounting invariants → fuzz/verify).
- **Static analysis for accounting logic:** Slither, slither-prop, Aderyn, Dedaub Static Analysis.
- **Live-state inspection:** `cast` (read storage, call view functions), `slither-read-storage`, Tenderly Debugger (state changes per call), Phalcon Explorer.
- **Differential testing for accounting refactors:** hevm equivalence checker, Diffusc.
- **Scaffolding:** crytic/properties (prebuilt ERC20/ERC4626 accounting properties), fuzz-utils, Chimera.

## 4.3 Authorization Review

For every privileged function: who can call it, whether the guard is correct, whether timelock exists, whether the function can indirectly move value, whether governance can bypass constraints, whether admin can brick the system or grief users.

**Tooling for authorization review:**

- **Static privilege-surface mapping:** Slither (`--print vars-and-auth`, `--print modifiers`, `unprotected-upgrade` detector), Aderyn, Surya (`describe` — functions with visibility/modifiers), Semgrep (custom rules for auth patterns), Dedaub Static Analysis.
- **Stateful unauthorized-action testing:** Foundry (test privileged calls from unprivileged actors), Echidna/Medusa (fuzz with multiple senders — unauthorized actors should never reach privileged state changes), Wake.
- **Symbolic/formal auth checking:** Halmos, Certora Prover (prove "only admin can call X"), SMTChecker, Kontrol, Manticore, Mythril.
- **Live role/admin inspection:** `cast` (read owner/admin/roles from storage), `slither-read-storage`, Tenderly Debugger, Phalcon Explorer, Dedaub Decompiler (for unverified contracts — infer access patterns), Etherscan/Blockscout (verified source + read functions).
- **Upgrade/admin regression:** OZ Upgrades Plugins, `slither-check-upgradeability`, Diffusc, hevm equivalence checking.
- **Runtime monitoring of privileged actions:** Forta, OZ Defender Monitor, Dedaub Monitoring.

## 4.4 External Dependency Review

Review assumptions around: tokens, oracles, DEXs, lending markets, bridges, callbacks/hooks, signature validators, relayers/keepers.

Do not just trust external systems because they are "standard." Test with adversarial integrations (see Phase 5).

**Tooling for dependency review:**

- **On-chain dependency discovery:** Etherscan/Blockscout/Sourcify (verified source, imports), `cast` (call external contracts, read their state), Slither/Surya/Aderyn (import graphs, external call sites), Dedaub Decompiler (unverified dependencies).
- **Forked-state integration testing:** Foundry fork testing (real token configs, real oracle values, live external positions), Hardhat Network forking, Tenderly Simulator/Debugger, Phalcon Simulator/Explorer.
- **Cross-contract invariant testing:** Echidna/Medusa (`allContracts` mode — fuzz the full system including dependencies), Halmos, Certora Prover, Manticore, Mythril.
- **Off-chain package/library review:** GitHub Dependabot, Snyk Open Source, `npm audit`, OSV-Scanner.
- **Dependency runtime monitoring:** Forta, OZ Defender Monitor, Dedaub Monitoring.

## 4.5 Economic / Game-Theoretic Review

Separate from pure code correctness. Asks: will rational actors (users, liquidators, arbitrageurs, validators, governors, attackers) have incentives to do something harmful? Do protocol parameters stay safe under stress?

**Questions:** Can a user profitably manipulate an oracle, rate model, auction, or governance vote? Can liquidations cascade into insolvency? Do caps/collateral factors/fees create hidden tail risk? Can one actor class grief another without direct profit? Is the mechanism stable under depeg, low liquidity, or correlated collateral moves? Are there reflexive loops where the protocol worsens its own state under stress? Can dust/rounding be farmed? Can first/last mover extract value? Can fee logic be gamed?

**Outputs** are typically: bad-debt probability, liquidation loss, peg deviation, utilization/throughput tradeoffs, parameter sensitivity, agent profitability, stress-case failure modes.

**Tooling for economic review:**

- **Agent-based risk & parameter platforms:** Gauntlet (optimization-based: minimize insolvency + liquidation loss, maximize usage — best for lending/collateral/cap tuning), Chaos Labs (model-based parameter tuning with agent-based + Monte Carlo + on-chain forked simulations — solvency, cascades, depeg).
- **Open simulation frameworks:** cadCAD (Python, Monte Carlo, A/B testing, parameter sweeping — custom mechanism design, emissions, feedback loops), TokenSPICE (EVM-in-the-loop agent-based token simulator — tokenized ecosystems with on-chain interactions).
- **Visual economy / tokenomics modeling:** Machinations (digital twins, economy design, token sinks/sources, retention loops, treasury drains, Monte Carlo).
- **Formal economic invariants:** Certora (prove: no bad debt under stated assumptions, withdrawals remain possible, share accounting is monotone, fee minting bounded, liquidation discounts within limits). Important caveat: full economic correctness is usually broader than what formal tools can prove directly today.
- **Fork-based scenario replay:** Foundry fork testing (reproduce liquidation races, oracle moves, governance actions), Tenderly (simulate adversarial scenarios before execution).

**The workflow:** model the incentives → simulate stressed agent behavior → replay concrete attacks on a fork → formalize the most important economic invariants.

## 4.6 Lifecycle/State Review

For queues, epochs, settlement, vesting, expiry: can an item be finalized twice? Canceled after execution? Can expired actions still execute? Can stale snapshots persist? Can ordering be abused? Can first-caller advantage extract value?

## 4.7 Upgradeability Review

Check: initializer safety, implementation lock, upgrade auth, proxy admin separation, storage layout continuity, reinitializer misuse, delegatecall hazards, upgrade-to-malicious-implementation risk.

**Tooling:** OZ Upgrades Core/CLI (`validate`), OZ Hardhat/Foundry Upgrades (`validateImplementation`, `validateUpgrade`), Slither (`unprotected-upgrade` detector, `slither-check-upgradeability`), Hardhat Storage Layout Inspector, EVM-Storage.codes, `evm-proxy-detection` (identify proxy type + implementation address), USCHunt (classify upgradeable contracts).

**What OZ validation catches beyond slot order:** constructors in implementation, `delegatecall`/`selfdestruct` usage, missing `upgradeTo` in UUPS, internal function pointers in storage, missing/duplicate/misordered initializer calls.

## 4.8 Async & Composition Analysis

**Async boundaries:** Check for stale state across async operations, ordering assumptions, replay vulnerabilities, missing expiry on pending operations.

**Composability:** Check for multicall+permit combinations, hook reentrancy, flash loan manipulation, router nesting depth, strategy chaining, vault shares used as collateral elsewhere, cross-protocol oracle reflexivity, recursive deposit/redeem loops.

## 4.9 Differential Review Against Reference

If the system forks OZ, ERC-4626, Uniswap, Aave, LayerZero, etc., diff the local implementation against the reference.

Look for: removed checks, reordered effects, modified rounding, altered auth, changed assumptions, copied code with incomplete adaptation.

**A small diff often explains the entire bug surface.** This is the highest-ROI activity in many audits — 30 minutes to identify exactly which lines to focus on.

**Dedicated differential/equivalence tools:** hevm (symbolic equivalence checker for two bytecodes), Certora Equivalence Checker (compares two functions, currently `pure` only), Diffusc (auto-generates differential fuzzing contracts for upgrade comparison).

**General tools for custom differential harnesses:** Foundry (differential testing + FFI for non-EVM reference comparisons), Echidna (proxy-based comparison including Solidity vs Vyper), Halmos/Kontrol (symbolic equivalence assertions), Medusa, Manticore.

## 4.10 Attack-Driven Analysis (12 Objectives, 143 Questions)

Work through each objective for each major component. Not all objectives apply to every component — skip irrelevant ones.

For each potential attack path, write a one-line `@audit-issue MAYBE-H/M/L` annotation. Don't write PoCs yet — just collect hypotheses.

**Time budget:** 5–10 minutes per relevant objective per major component. A typical protocol has 4–6 major components with 6–8 relevant objectives each = ~6–8 hours total.

*The full 12 objectives with all 143 questions are in the appendix below.*

## 4.11 Off-Chain / Operator / Control-Plane Review

Many exploits live not in Solidity logic but in the seam between on-chain contracts and off-chain components. This review lane examines every actor and system that is not a smart contract but that the smart contract trusts.

### Off-Chain Actors to Enumerate

- **Backend signers** — who signs, what key material, what happens if compromised, what message types are signed, is replay protected, is there a nonce or expiry?
- **Relayers / meta-transaction forwarders** — can they censor, reorder, delay, or replay? Is the relayer trusted for correctness or only liveness? Is the fee model gameable?
- **Keepers / bots** — what happens if no keeper acts? Is there a deadline? Can a keeper selectively skip profitable operations? Can a keeper be griefed into unprofitability (DoS by cost)?
- **Oracle updaters** — push vs pull model? Freshness guarantee? Can the updater feed stale or manipulated data? What is the fallback if updates stop?
- **Off-chain orderbooks / quote services** — can they provide manipulated prices? Is there slippage protection on-chain? Can a quote be replayed?
- **Frontend / API** — does the frontend set slippage defaults, min-out values, or deadline parameters? Can a malicious frontend cause user loss without touching contracts?
- **Governance multisig signers** — quorum, distribution, operational security, recovery plan.

### Control-Plane Questions

For every on-chain setter/config function:

- **What can be changed?** Parameters, addresses, caps, fees, oracles, strategies, implementations.
- **Who can change it?** EOA, multisig, timelock, governance vote, role holder.
- **How fast?** Instant (dangerous) vs timelocked (safer) vs requiring governance vote (slowest).
- **Is it bounded?** Can the admin set fees to 100%? Set caps to zero? Point to a malicious oracle?
- **Is it reversible?** Can a bad config change be undone? Can ownership be re-acquired after renouncement?
- **Is it observable?** Are events emitted? Can users/monitors react before the change takes effect?
- **What breaks if the operator disappears?** Can the protocol operate without any admin action? Are there implicit liveness assumptions on privileged actors?

### Operational Procedure Review

- Are emergency procedures documented?
- Is there a kill switch / pause mechanism? Who controls it? Can it be griefed?
- Is there a safe recovery path after partial failure?
- What monitoring is in place for privileged actions?
- Are admin key rotations handled safely?

**Tooling:** Slither `--print vars-and-auth` (map what each role can do), `cast` (read current admin/owner/roles on-chain), Forta / OZ Defender Monitor (alert on privileged actions), Tenderly (simulate admin operations before execution), Safe transaction history (audit past governance actions).

## 4.12 MEV / Sequencing / Ordering Review

MEV (maximal extractable value) is not a niche concern — it is the dominant adversarial environment for any on-chain transaction. A protocol that is correct in isolation can leak value, grief users, or become unusable once placed in a real mempool with rational searchers, builders, and sequencers. This review lane examines every path where transaction ordering, visibility, or timing creates an attack surface.

### Frontrunning / Sandwich / Backrun Surfaces

For every state-changing function that involves a price, rate, or exchange:

- **Can a searcher observe a pending transaction and profit by acting before it?** Classic sandwich: buy before a large swap, let the swap move the price, sell after. Applies to any AMM swap, oracle-dependent mint/redeem, auction bid, or liquidation.
- **Can a searcher profit by acting immediately after?** Backrunning: arbitrage the new state before anyone else. Applies to oracle updates, large deposits that change share price, governance execution that changes parameters.
- **Is slippage protection enforced on-chain?** If `minAmountOut` is set by the frontend and the user can be tricked into accepting zero, the contract cannot protect them. Check whether the contract itself enforces reasonable bounds or relies entirely on the caller.
- **Are deadlines enforced?** A transaction without a deadline can be held by a builder and executed at an arbitrarily later block when conditions favor the searcher. Check for `block.timestamp` deadline parameters and whether they are actually checked.

### Oracle Manipulation via Sequencing

- **Spot-price oracles (AMM reserves, `getReserves`):** Can a searcher manipulate the price in the same block and profit from the protocol reading the manipulated value? This is the classic flash-loan oracle attack.
- **TWAP oracles:** What is the TWAP window? Can a searcher hold a manipulation across enough blocks to move the TWAP? On L2s with fast blocks, TWAP windows that are safe on L1 may be too short.
- **Push oracles (Chainlink, Pyth, Redstone):** Can a searcher observe an oracle update transaction in the mempool and act before it lands? Can a searcher backrun the update to capture the state change?
- **Multi-block MEV:** On PoS Ethereum, a proposer who controls consecutive blocks can manipulate state across multiple blocks. This affects TWAP, time-weighted calculations, and any logic that assumes independent block production.

### Liquidation and Auction Ordering

- **Can a searcher frontrun a liquidation to steal the liquidation bonus?** If liquidations are permissionless and profitable, they will be competed for. Is there priority gas auction (PGA) risk? Does the protocol's liquidation design degrade under searcher competition?
- **Can a searcher manipulate the price to trigger a liquidation that shouldn't happen?** Oracle manipulation → forced liquidation → profit from bonus.
- **Auction sniping:** For Dutch auctions, English auctions, or sealed-bid mechanisms — can a searcher observe bids and act last? Can they grief the auction by submitting at the last possible moment?
- **Keeper MEV:** If the protocol depends on keepers for settlement, harvest, or rebalancing — can keepers extract value by choosing when to act? Can they delay action until it becomes more profitable (or refuse to act when it's unprofitable)?

### Commit-Reveal and Privacy Schemes

- **Is the commit phase actually hiding information?** Can the committed value be brute-forced from the hash if the value space is small?
- **Is the reveal enforced?** Can a participant commit and then refuse to reveal if the outcome is unfavorable?
- **Is there a frontrunning window between reveal and execution?** Once a reveal is in the mempool, can a searcher act on the revealed information before the reveal transaction is mined?

### L2-Specific Sequencing Risks

- **Centralized sequencer:** On Arbitrum, Optimism, and most rollups, the sequencer controls transaction ordering. Can the sequencer (or someone who compromises it) extract MEV? Can they censor specific transactions?
- **Sequencer downtime:** What happens to time-sensitive operations (liquidations, oracle updates, deadlines) during sequencer downtime? Does the protocol have a grace period? Does the Chainlink sequencer-uptime feed get checked?
- **L2 → L1 message ordering:** For bridged operations, can the ordering of L2 messages on L1 be manipulated? Can a delayed message create a stale-state exploit?
- **Forced inclusion:** On L2s that support forced inclusion (user submits directly to L1 after sequencer delay), does the protocol handle transactions arriving out of expected order?

### EIP-4337 / Account Abstraction MEV

- **UserOperation mempool:** In the ERC-4337 mempool, can bundlers observe UserOperations and extract MEV? Can they frontrun the operations they are bundling?
- **Bundler selection:** Can the bundler selectively include/exclude/reorder UserOperations?
- **Paymaster MEV:** Can a paymaster be manipulated into subsidizing an attacker's gas?

### Protocol-Level MEV Mitigation Patterns to Check

When the protocol claims to mitigate MEV, verify the mitigation actually works:

- **Commit-reveal:** Is the commitment binding? Is the reveal window tight enough? Is there a frontrunning gap?
- **Batch auctions / frequent batch settlement:** Does the batching actually prevent ordering manipulation, or can a searcher still position within the batch?
- **Private mempools / Flashbots Protect / MEV Blocker:** These are off-chain mitigations. The contract itself is still vulnerable if a user doesn't use them. Check whether the protocol assumes users will use private submission.
- **On-chain slippage / deadline enforcement:** Is `minAmountOut` enforced in the contract? Is the deadline parameter checked? Are there default values that are too permissive?
- **Oracle design:** TWAP vs spot vs push. Window length. Staleness checks. Multi-oracle fallback.

### What to Check for Every Value-Changing External Function

Walk every external function that changes balances, prices, rates, or positions and ask:

1. **Can this be sandwiched?** (Price impact + reversal = profit for attacker, loss for user.)
2. **Can this be frontrun?** (Seeing the pending tx reveals profitable information.)
3. **Can this be backrun?** (The state change creates an arbitrage opportunity.)
4. **Does this depend on a manipulable price?** (Spot reserve, stale oracle, same-block update.)
5. **Does this have a deadline?** (No deadline = can be held and executed at worst time.)
6. **Does this enforce slippage?** (No min-out = unlimited value extraction.)
7. **Is there an ordering dependency with another function?** (Must A happen before B? Can an attacker reverse the order?)

### Tooling

- **Mempool and MEV analysis:** Flashbots MEV-Explore, EigenPhi (MEV detection, arbitrage/liquidation classification, sandwich detection), Zeromev (MEV transaction database), Dune Analytics (historical MEV queries).
- **Simulation for MEV scenario replay:** Foundry fork testing (simulate sandwich around a target tx, pin block, impersonate searcher), Tenderly (simulate the attacker's bundle), Anvil (control block.timestamp and tx ordering).
- **Static analysis for MEV patterns:** Semgrep custom rules (detect missing slippage checks, missing deadline parameters, spot-price oracle usage), Slither (detect external calls before state updates — potential frontrun surface).
- **L2 sequencer checks:** Chainlink L2 Sequencer Uptime Feed integration review, protocol-specific grace period logic review.
- **MEV protection services (verify integration):** Flashbots Protect, MEV Blocker, private transaction RPCs — verify the protocol doesn't assume these are in use when they may not be.

## 4.13 Gas / DoS / Scalability Review

Gas-related issues are not just informational — they can cause permanent fund freezing, liveness failure, and economic griefing. This review lane gets its own pass because gas concerns cross-cut every other review lane.

### Unbounded Loops and Array Growth

- Can any array grow without bound via user action? (Staker lists, reward recipients, queue entries, whitelist entries, collateral token lists.)
- Is there a loop that iterates over a user-controlled or time-growing collection?
- What happens when the array reaches the block gas limit? Which functions become uncallable?
- Can a user force array growth to grief other users' transactions?

**Pattern:** Any function containing `for (uint i = 0; i < array.length; i++)` where `array` can grow unboundedly is a potential DoS vector. Check: who appends, is there a cap, is there a cleanup/compaction mechanism.

### Withdrawal / Claim / Settlement DoS

- Can one user's failure block all users? (A single revert in a batch payout loop blocks the entire batch.)
- Is the pull-over-push pattern used for withdrawals? Or does the protocol push to users in a loop?
- Can a malicious recipient (contract that reverts on receive) permanently block a queue or distribution?
- Can dust positions accumulate and eventually make settlement gas-prohibitive?

### Gas Griefing

- Can a caller force another user or the protocol to spend excessive gas? (Returning large data from a callback, forcing expensive SLOAD patterns, triggering cold-access costs.)
- Can `gasleft()` checks be manipulated by providing barely-enough gas?
- Are external calls to untrusted addresses gas-bounded with `{gas: ...}`?
- Can a keeper be griefed into unprofitability by artificially increasing gas cost of keeper transactions?

### Storage Cost Accumulation

- Does the protocol create new storage slots per user/position/epoch without cleanup?
- Are expired entries cleaned up or do they accumulate forever?
- For upgradeable contracts, does storage growth create layout risks?

### Block-Limit Sensitivity

- Which functions are most gas-expensive? At what scale do they exceed block limits?
- Are governance execution, reward distribution, or liquidation functions block-limit-sensitive?
- On L2s with different gas models (Arbitrum, Optimism, zkSync), do gas assumptions hold?

### Chain-Specific Gas Concerns

- Does the contract rely on `SELFDESTRUCT` gas refunds (removed post-Cancun)?
- Does it use transient storage (`TSTORE`/`TLOAD`) correctly?
- Are L2 calldata costs accounted for (data availability fees)?
- Does the contract assume a specific `block.gaslimit` range?

**Tooling:** Foundry gas reports (`forge test --gas-report`), Foundry gas snapshots (`forge snapshot`), Tenderly gas profiler, Slither (detects some unbounded loop patterns), manual review of all `for`/`while` loops and array operations, `forge test -vvvv` to inspect gas per call.

## 4.14 Coverage-Gap Review

After the main pass, ask: which high-risk flows still lack a manual trace? Which invariants were never tested? Which privileged functions were never threat-modeled? Which integration assumptions were never validated? Which "absence of checks" still feels suspicious?

This is a formal blind-spot pass.

**Outputs:** review notes by cluster, suspicious sites, exploit candidates, potential findings backlog.

---

# PHASE 5 — DYNAMIC ANALYSIS & FORMAL VERIFICATION

## 5.1 Unit and Integration Testing

Run the existing suite to understand intended behavior. Then add targeted tests for: suspicious accounting paths, role misuse, edge-case state transitions, malicious token behavior, stale oracle values, queue replay/double-claim, upgrade flows.

## 5.2 Fork Testing

Use live state: real token configs, real decimals, real oracle values, live external positions, actual deployment roles, actual proxy layout.

Fork tests are especially good for: protocol integrations, pricing/oracle assumptions, upgrade behavior, initialization/deployment mismatch, real-world token quirks.

```bash
forge test --match-test test_Exploit --fork-url $RPC_URL --fork-block-number $BLOCK -vvv
```

## 5.3 Foundry Invariant Testing

Define global invariants: solvency, single-use claim, nonce uniqueness, access control, bounded fee minting, conservation of queue balances, no over-withdraw beyond entitlement.

**Architecture:**

```
Invariant test contract
├─ setUp(): deploys all contracts
├─ invariant_X(): properties that must ALWAYS hold
└─ Handler contract(s): wraps target functions with bounded inputs
    ├─ deposit(uint256 amount): bounded, pranked, state-tracked
    ├─ withdraw(uint256 shares): bounded to actual balance
    ├─ harvest(): calls with keeper permissions
    └─ ... one function per target entry point
```

**Key handler patterns:**

- One handler function per target entry point
- `bound()` every numeric input to realistic ranges
- Track ghost variables for invariant checking (totals the protocol doesn't track itself)
- Use multiple actors (not just one address) to catch access control and accounting bugs
- Include privileged operations: harvest, pause, setFee, upgrade
- Include time advancement: `vm.warp(block.timestamp + bound(timeDelta, 1, 7 days))`
- Return early (don't revert) when preconditions aren't met

**Example invariant test:**

```solidity
contract VaultInvariantTest is Test {
    VaultHandler handler;
    Vault vault;

    function setUp() public {
        vault = new Vault(...);
        handler = new VaultHandler(vault, token);
        targetContract(address(handler));
    }

    // INVARIANT 1: Solvency
    function invariant_solvency() public {
        assertGe(
            token.balanceOf(address(vault)),
            vault.totalAssets(),
            "Vault insolvent"
        );
    }

    // INVARIANT 2: Share accounting
    function invariant_totalSupplyConsistency() public {
        uint256 sum = 0;
        address[] memory actors = handler.getActors();
        for (uint i = 0; i < actors.length; i++) {
            sum += vault.balanceOf(actors[i]);
        }
        assertEq(sum, vault.totalSupply(), "Sum of balances != totalSupply");
    }

    // INVARIANT 3: Monotonic share price (no value extraction)
    function invariant_sharePriceMonotonic() public {
        uint256 currentPrice = vault.convertToAssets(1e18);
        assertGe(currentPrice, handler.lastSharePrice());
    }
}
```

**Configuration (foundry.toml):**

```toml
[invariant]
runs = 256          # Number of call sequences
depth = 100         # Calls per sequence
fail_on_revert = false
shrink_run_limit = 5000
```

**Running:**

```bash
# Standard run
forge test --match-test invariant_ -vvv

# Deep run (competition overnight)
forge test --match-test invariant_ --fuzz-runs 1000 -vvv

# With fork (test against real state)
forge test --match-test invariant_ --fork-url $RPC_URL -vvv
```

**Time budget:** 2–3 hours to write handler + invariants. Then let it run overnight.

## 5.4 Invariant Discovery

Before writing invariant tests, you need to identify what invariants the protocol should satisfy. There are three approaches:

### Manual Discovery (Primary for Auditors)

Extract invariants from spec reconstruction (Phase 2.3) and the 12 attacker objectives (Phase 4.9). Common patterns:

- **Solvency:** `token.balanceOf(vault) >= vault.totalAssets()` — protocol always has enough to cover claims.
- **Share accounting:** sum of all `balanceOf(user)` == `totalSupply()`.
- **Monotonic share price:** `convertToAssets(1e18)` never decreases (no value extraction).
- **Conservation:** total deposited - total withdrawn == total held (no leakage).
- **Single-use claims:** nonces/receipts cannot be replayed.
- **Bounded minting:** fee/reward minting stays within expected caps.
- **Preview-execution parity:** `previewDeposit(x)` == shares received from `deposit(x)`.
- **Access control:** privileged state changes only via authorized paths.

### Automated Discovery (Supplementary)

Research tools that infer likely invariants — useful as a starting point or second opinion, not a replacement for manual reasoning.

**Post-deployment (historical transactions available):**

| Tool | Notes |
|---|---|
| InvCon+ | Dynamic inference + static verification via VeriSol. Outputs verified invariants, not just likely ones. |
| Trace2Inv | Infers contract-specific invariants from historical transactions using studied templates. Security-oriented. |
| SmartOracle | Mines fine-grained invariants at contract/function/branch levels from execution traces. Runtime verification of new transactions. |
| InvCon | Extends Daikon for Ethereum transaction histories. Foundation tool. |

**Pre-deployment (source code only):**

| Tool | Notes |
|---|---|
| InvSol | Pre-deployment invariant generation. Loop invariants, reentrancy/gas templates. |
| Cider | Reinforcement learning for invariant generation. Proves arithmetic safety, hardens with runtime checks. |
| SMARTINV | Multimodal inference (source + NL context). Targets "machine un-auditable" functional bugs. Research-oriented. |

**Adjacent (verification-oriented assistants):**

| Tool | Notes |
|---|---|
| PropertyGPT | Automated property generation for formal verification. Broader than invariants. |
| FLAMES | Synthesizes Solidity `require` statements to harden contracts. Invariant hardening rather than mining. |

### Practical Recommendation

Use **manual discovery** as the primary method — the 12 attacker objectives already encode the most important invariant families. Use **Trace2Inv** or **InvCon+** as a supplementary check when the target has historical transaction data. Use **InvSol** for pre-deployment source-only scenarios.

## 5.5 Invariant Definition

Once discovered, invariants must be encoded in a tool that can check them. There are three paradigms:

### Annotation/Specification Languages (Separate DSL)

| Tool | Notes |
|---|---|
| Scribble | Runtime verification for Solidity. Turns annotations into concrete assertions. First-class contract invariants + `if_updated` state-variable annotations. Has a generator to derive annotations from existing property tests. Best "real invariant language" for Solidity. |
| Certora CVL | Richest formal spec language. Distinguishes weak vs strong invariants. Supports ghosts and invariant-oriented reasoning. Best for complex protocol-level properties. |
| solc-verify | Source-level verifier built on solc. Contract invariants, loop invariants, function pre/postconditions as code annotations. Research-oriented. |

### Solidity/Test-Encoded Invariants (No Separate DSL)

| Tool | Notes |
|---|---|
| Foundry invariant tests | Invariants as Solidity functions. Random call sequences + check after each. Primary choice for most auditors. |
| Echidna | Property-based fuzzer. ABI-aware grammar-based fuzzing to falsify user-defined predicates. Best when invariants should live as Solidity properties. |
| Medusa | Distinguishes function-level vs system-level invariants. Parallel fuzzing. |

### Symbolic/Formal Tools (Reuse Tests as Specs)

| Tool | Notes |
|---|---|
| Halmos | Symbolic testing for EVM. Write invariants in Foundry style, check symbolically rather than fuzzed. Dedicated invariant testing patterns. |
| Kontrol | Integrates with Foundry. Uses existing Foundry tests as formal specifications. Supports loop invariants for advanced proofs. |
| SMTChecker | Lightest built-in option. `assert` as invariant, `require` as assumption. Compiler-native, no new toolchain. Limited expressiveness for whole-protocol properties. |

### The Workflow

1. **Discover** invariants (manual from spec reconstruction + automated from tools)
2. **Define** them — choose the right encoding: Foundry tests for speed, Echidna/Medusa for depth, Certora CVL for completeness, Scribble for annotation-driven workflows
3. **Check** them — fuzz (Foundry/Echidna/Medusa), symbolically verify (Halmos/Kontrol), or formally prove (Certora/SMTChecker)
4. **When they break** — the violation is a finding candidate. Validate with a concrete PoC.

## 5.6 Deep Stateful Fuzzing (Echidna/Medusa)

Use when Foundry invariant tests pass but you suspect deeper stateful bugs. Echidna runs longer and explores deeper with coverage-guided exploration. Medusa adds parallelism.

## 5.7 Differential / Preview-vs-Execution Testing

Check: `previewDeposit` vs `deposit`, `previewRedeem` vs `redeem`, internal valuation vs external balances, queue accounting before/after settlement.

**Divergence interpretation:**

| Pattern | Likely Cause | Severity |
|---|---|---|
| Different return / same state | Rounding | Medium |
| Same return / different state | Accounting | High |
| One reverts / other doesn't | Missing validation | High |

**Tolerance decisions:** Use `assertEq` → `assertApproxEqAbs(1)` → `assertApproxEqRel(1e14)` → directional `assertLe`. When tolerance-1 fails but tolerance-2 passes, investigate for cumulative exploitation.

## 5.8 Formal Verification

**Tools by ecosystem:**

| Tool | Use |
|---|---|
| Halmos (a16z) | Symbolic testing via Foundry tests. Prove `deposit(withdraw(x)) == x`, share math never rounds in user's favor. Best for ERC-4626, arithmetic. |
| Certora (CVL) | Industrial formal verification. Prove invariants for all reachable states. |
| HEVM | Symbolic execution for Foundry. Proves arithmetic for all inputs. Stronger than fuzzing. |
| Manticore | Symbolic executor, generates concrete exploit inputs. |
| Mythril | Symbolic + concolic + taint. Reentrancy, overflows. |

**ZK-specific:**

| Tool | Use |
|---|---|
| Picus | Automated under-constrained signal detection for Circom circuits. |
| Ecne | Formal verification for R1CS constraints. |
| circomspect (Trail of Bits) | Static analyzer for Circom: unconstrained signals, non-deterministic behavior. |
| halo2-analyzer | Analysis tools for Halo2 circuits, unused gate detection. |
| Z3/CVC5 | Underlying SMT solvers for constraint satisfiability checking. |

## 5.9 Adversarial Harnesses

Mock malicious dependencies:

- Fee-on-transfer token
- Rebasing token
- Callback token / ERC777-style behavior
- Weird decimals (0, 2, 24, 36)
- Stale oracle
- Manipulated price adapter
- Spoofed bridge sender
- Compromised keeper/operator
- Malicious implementation for upgrade flows

**Outputs:** reproductions, invariant failures, exploit traces, proof-of-concept tests.

---

# PHASE 6 — EXPLOIT DEVELOPMENT & FINDING VALIDATION

A suspicion is not yet a finding. For each candidate, prove:

- Exact preconditions
- Exact path (call sequence)
- Exact state mismatch
- Exact impact (quantified or bounded worst case)
- Whether it is realistic under actual deployment conditions
- Whether privileges required are already assumed trusted
- Whether it is griefing, theft, insolvency, freeze, dilution, or governance capture

**A strong finding has:** minimal reproducible PoC, clean call trace, concrete invariant violation, quantified impact, precise root cause, precise remediation.

**Incentive-to-exploit check:** Who benefits? When is it profitable? What capital is required? Can it be repeated? Does it scale with TVL? Does it only matter in extreme conditions?

**Pre-submission self-red-team:** What assumptions could be false? What counterargument would the project make? Does the exploit still work under realistic permissions? Is there a hidden guard you missed? Is the impact overstated?

**Outputs:** validated findings, discarded false alarms, impact notes, exploit tests/scripts.

---

# PHASE 7 — SEVERITY TRIAGE

Classify by impact category: user fund theft, permanent/long freeze, insolvency, dilution/unfair redemption, governance capture, replay/double-spend, oracle abuse, loss of liveness, misconfiguration risk, trust model violation.

**Questions:** Permissionless or privileged? Realistic or contrived? Single-user or protocol-wide? Temporary or permanent? Direct theft or indirect unfairness? Does it violate documented assumptions? Can it be chained with another issue?

**Outputs:** severity assigned, confidence assigned, assumptions documented.

---

# PHASE 8 — REPORT WRITING, SUBMISSION & DISPUTE HANDLING

## 8.1 Report Structure

A real audit report should be terse, exact, and reproducible.

**Structure:**

1. **Executive summary** — scope, overall posture, main risk themes
2. **System overview** — architecture, trust model, value flow, upgrade model, dependencies
3. **Findings** — for each: title, severity, affected contracts/functions, root cause, impact, proof/reasoning, recommendation
4. **Informational notes** — risky trust assumptions, centralization notes, deployment hazards, operational concerns, observability gaps, auditability issues
5. **Appendix** — commit hash, tools used, methodology, test notes, limitations

**Report hardening before delivery:**

- Is root cause precise?
- Is impact overstated?
- Is privilege assumption handled correctly?
- Is the path reproducible?
- Is remediation actually sufficient?
- Can the client dispute the claim on wording alone?

## 8.2 Finding Packaging

A finding is only as strong as its packaging. The difference between "disputed and rejected" and "accepted as High" is often presentation, not substance.

### Anatomy of a Strong Finding

1. **Title** — action-oriented, states the consequence. "Attacker can drain vault via share inflation" not "Rounding issue in deposit."
2. **Severity** — with explicit justification mapping to the rubric.
3. **Affected code** — exact file, function, line range. Link to the specific code.
4. **Root cause** — the precise code defect. One sentence. "The function updates accounting before transferring tokens, allowing a reentrant call to observe stale state."
5. **Attack scenario** — step-by-step. Who is the attacker? What do they call? In what order? What preconditions are needed? What is the end state?
6. **Impact** — quantified or bounded. "An attacker can steal up to `totalAssets()` from the vault" or "Each round-trip extracts ~1 wei, accumulating to material loss over N transactions at cost C."
7. **Proof of concept** — minimal Foundry test that demonstrates the issue. Ideally: deploy, set up state, execute attack, assert invariant violation. The PoC is the single strongest element.
8. **Recommendation** — specific fix, not just "add a check." Show what the fix looks like in code when possible.

### Common Packaging Mistakes

- **Vague root cause.** "The math is wrong" is not a root cause. Identify the exact operation and why it produces a wrong result.
- **Missing preconditions.** If the attack requires admin compromise, say so — it changes severity. If it requires a specific token type, say so.
- **Impact inflation.** Claiming Critical for an issue that requires $10M in capital and returns $0.01 in profit. Always show the economics.
- **No PoC.** "I believe this is exploitable" loses to "here is a passing test that steals 1 ETH."
- **Bundling unrelated issues.** One finding = one root cause. If two bugs share a root cause, combine them. If they don't, separate them.
- **Recommendation without considering side effects.** Recommending `nonReentrant` when the function needs to be reentrant for legitimate callbacks. Recommending a check that breaks an existing integration.

### Severity Calibration

| Category | Typical Severity | Key Question |
|---|---|---|
| Direct fund theft (permissionless) | Critical | Can an attacker steal user funds without special privileges? |
| Direct fund theft (privileged) | Medium–High | Does the threat model already trust this actor? |
| Permanent fund freeze | High–Critical | Can any user's funds become permanently irretrievable? |
| Temporary fund freeze | Medium | Is there a recovery path? How long? |
| Insolvency / bad debt | High | Can the protocol become unable to honor all claims? |
| Griefing (no attacker profit) | Low–Medium | How expensive is the grief? How impactful? |
| Governance capture | High | Can an attacker take control of protocol governance? |
| Informational / best practice | Info | No direct exploit, but increases risk surface. |

### Platform-Specific Packaging

**For Cantina/Code4rena competitions:** Follow the exact template. Title, severity, relevant code, vulnerability detail, impact, PoC, recommended mitigation. Missing any section risks auto-rejection. Tag correctly (e.g., H-01, M-01). Duplicates are judged on root cause, not just symptoms.

**For Immunefi bounties:** Lead with impact and the dollar amount at risk. Include a working PoC against a fork. Reference the specific asset in scope. Immunefi triagers are looking for "is this real and how bad is it" first, "how elegant is the writeup" second.

**For private engagements:** Adapt to the client's severity rubric (many use a modified OWASP or custom scale). Include remediation priority ordering. Flag quick wins separately from architectural issues.

## 8.3 Submission Strategy (Competitions)

### Timing

- **Don't submit on day 1.** Early submissions are more likely to be duplicates and less likely to be polished.
- **Don't submit at the last minute.** Platform issues, formatting errors, and missed fields are common under time pressure.
- **Batch related findings** if the platform allows updates/edits.

### Duplicate Avoidance

- Before writing up, check: is this a known pattern that every auditor will find? (Missing zero-address check, standard Slither detector output, generic reentrancy without concrete impact.)
- Focus effort on findings that require protocol-specific understanding, custom invariant testing, or domain expertise.
- Your scanner-derived findings are only valuable if they are **niche enough** that others won't have the same rule.

### Maximizing Payout

- Quantity of valid unique findings matters more than having one Critical.
- Mediums with clear PoCs often pay better risk-adjusted than speculative Highs.
- Informational findings rarely pay but demonstrate thoroughness for profile building.
- Quality of PoC directly correlates with acceptance rate and severity upgrades.

## 8.4 Dispute Handling

Disputes happen. Findings get downgraded, rejected, or marked as duplicate incorrectly. A professional approach to disputes is part of the craft.

### When to Dispute

- **The judge/triage misunderstood the root cause.** Your finding was grouped with a different root cause family. Clarify the distinction.
- **The severity was downgraded based on incorrect assumptions.** The judge assumed admin trust when the threat model doesn't grant it. Cite the project's stated threat model.
- **The finding was rejected as "by design" but the design is unsafe.** If the project documented the behavior but the behavior violates user expectations or creates undisclosed risk, argue why "by design" doesn't mean "safe."
- **The PoC was dismissed as unrealistic.** Provide economic analysis showing the attack is profitable at current TVL/gas costs.

### When NOT to Dispute

- The finding genuinely is a duplicate of another submission with earlier timestamp.
- The finding is informational and was correctly categorized.
- The impact is speculative and you don't have a concrete path.
- You're disputing severity by one level and the effort isn't worth the potential payout.

### How to Write an Effective Dispute

1. **Be concise.** Judges review many disputes. Lead with the key disagreement.
2. **Reference specific evidence.** Quote the project's threat model. Link the PoC. Show the math.
3. **Address the judge's reasoning directly.** Don't just restate your original finding. Explain why the rejection rationale is wrong.
4. **Offer a concrete test.** "If you run this Foundry test against the deployed contracts at block N, it will demonstrate X."
5. **Stay professional.** Adversarial tone never helps. The judge is a peer, not an opponent.

### Post-Dispute Learning

- Track your dispute win/loss rate. If you're losing most disputes, your severity calibration needs recalibration.
- Losing a dispute on "this is by design" often means your threat model didn't match the project's. Improve your Phase 0 scoping.
- Winning a dispute on "the PoC proves it" reinforces: always write the PoC.

---

# PHASE 9 — REMEDIATION, DEPLOYMENT & POST-AUDIT

## 9.1 Remediation Review

For each fix: verify it addresses root cause, verify it doesn't introduce new issues, verify edge cases remain closed, rerun PoCs, rerun relevant invariants, recheck storage layout if upgradeable, recheck preview/execution parity if accounting touched.

**Fix-diff audit:** Did the fix patch only the symptom? Did it open a new path? Did it break upgrade/storage assumptions? Did it change accounting elsewhere? Did it alter interfaces or downstream integrations?

## 9.2 Deployment Verification

- Deployed bytecode matches audited build
- Correct implementation address used
- Proxy admin correct
- Timelock/admin roles correct
- Expected parameters configured
- Expected peers/endpoints/oracles configured
- No uninitialized deployments
- Emergency controls where expected
- No last-minute commit drift

**Deployment-path audit (not just contract logic):** deploy scripts, initializer args, proxy wiring, role assignment order, post-deploy config scripts, migration scripts, pause/unpause rollout scripts.

## 9.3 Operational Readiness

- Who controls upgrade keys?
- How are multisig signers distributed?
- Whether pause keys are too centralized
- Whether emergency procedures are documented
- Whether there is a safe recovery path after partial failure
- How does the protocol shut down safely (decommissioning/sunset)?

## 9.4 Knowledge Capture (The Compounding Step)

After each audit:

- Classify bug patterns found → add to finding pattern library
- Extract reusable detectors → add to Semgrep/Slither rule backlog
- Extract reusable invariant templates
- Extract flow templates
- Update fingerprinting heuristics
- Update malicious mock library
- Store exploit harnesses
- Update scanner taxonomy

**Per-rule extraction workflow:**

1. Read finding
2. Extract structural pattern (AST-level, not protocol-specific)
3. Write Semgrep rule
4. Test against ≥3 known-vulnerable contracts → must fire
5. Test against ≥5 safe contracts → <10% false positive
6. Document: source link, severity, expected hit rate
7. Add to pipeline

---

# APPENDIX A — THE 12 ATTACKER OBJECTIVES (143 Questions)

## Objective 1: Can I steal funds?

- Can I withdraw more than I deposited?
- Can I withdraw someone else's funds?
- Can I mint tokens without depositing?
- Can I manipulate the exchange rate in my favor?
- Can I extract value through fees?
- Can I front-run a profitable operation?
- Can I capture yield I didn't earn?
- Can I grief other users into losing value?
- Can I extract MEV from the protocol?
- Can I profit from a round-trip?
- Can I drain protocol fees or treasury?

## Objective 2: Can I freeze funds?

- Can I make a function revert for all users?
- Can I make gas costs prohibitive?
- Can I block withdrawals while allowing deposits?
- Can I block liquidations?
- Can I censor specific users?
- Can I brick the contract?
- Can I permanently lock funds in a strategy/adapter?
- Can I create an irrecoverable state?
- Can I make an upgrade impossible?
- Can I destroy the ability to process a queue?

## Objective 3: Can I manipulate state?

- Can I change protocol parameters I shouldn't?
- Can I change another user's position?
- Can I manipulate a price the protocol trusts?
- Can I change the upgrade target?
- Can I modify hook/plugin behavior post-installation?
- Can I observe a pending tx and profit from acting before it?
- Can I reorder operations to my advantage?
- Can I force a specific transaction ordering?
- Can I manipulate a commit-reveal scheme?
- Can I create a state the protocol doesn't expect?
- Can I make two reads of the same state return different values within one tx?
- Can I desynchronize state across contracts?
- Can I desynchronize state across chains?

## Objective 4: Can I bypass access control?

- Is there a function that should be restricted but isn't?
- Can I call an internal function via an unprotected entry point?
- Can I use delegatecall to execute in a privileged context?
- Can I use tx.origin to impersonate a privileged user?
- Can I use a signature/permit to act as someone else?
- Can I become the admin/owner?
- Can I grant myself a role I shouldn't have?
- Can I make the access control check meaningless?

## Objective 5: Can I break protocol invariants?

- Can I make total assets ≠ sum of user claims?
- Can I make share price decrease unexpectedly?
- Can I create more shares than value backing them?
- Can I cause total supply to diverge from actual holdings?
- Can I break the accounting equation?
- Can I make the protocol report incorrect NAV?
- Can I cause preview functions to diverge from execution?
- Can I cause solvency checks to pass when insolvent?

## Objective 6: Can I exploit economic/game-theoretic flaws?

- Can actors grief profitably?
- Can first/last mover extract value?
- Can fee logic be gamed?
- Can dust/rounding be farmed?
- Can incentives produce pathological equilibria?
- Can liquidations or auctions be manipulated?
- Can I inflate the first depositor's shares?
- Can I manipulate reward distribution?

## Objective 7: Can I exploit timing/ordering?

- Can I front-run/back-run/sandwich a value-changing operation?
- Can I exploit a time window between two state changes?
- Can I exploit the gap between oracle update and protocol consumption?
- Can I exploit sequencer downtime or L2 reorg?
- Can I exploit a deadline that's too long or too short?
- Can I exploit a missing or incorrect nonce?

## Objective 8: Can I exploit upgradeability?

- Can I initialize the implementation directly?
- Can I front-run an upgrade with state manipulation?
- Can I race between upgrade tx and reinitializer?
- Can I cause storage slot collision after upgrade?
- Can I upgrade to a malicious implementation?

## Objective 9: Can I leak information or break privacy?

- Can I observe private state from public functions?
- Can I correlate on-chain events to deanonymize users?
- Can I extract secrets from calldata or logs?
- Can I determine the contents of a sealed bid/vote?
- Can I extract MEV from information asymmetry?

## Objective 10: Can I exploit error handling?

- Can I trigger an unhandled revert that blocks a critical flow?
- Can I exploit an error that's caught but handled incorrectly?
- Can I exploit a missing error check (unchecked return value)?
- Can I force a try/catch to silently swallow a critical failure?
- Can I exploit the difference between revert and return-false?

## Objective 11: Can I exploit cross-system interactions?

- Does this protocol integrate with another that has known issues?
- Can I manipulate the external protocol to affect this one?
- What happens if the external protocol is paused/upgraded/deprecated?
- Can I use a flash loan from one protocol to attack this one?
- Can I desynchronize state between two contracts that should agree?
- Can I exploit the gap between a read and write across contracts?
- Can I call contracts in an order the protocol didn't anticipate?

## Objective 12: Can I exploit deployment and initialization?

- Can I front-run the deployment?
- Can I front-run the initialization?
- Can I front-run the first deposit?
- Can I observe deployment tx and extract constructor parameters?
- Can initialize() be called more than once?
- Can the implementation be initialized directly?
- Are all state variables set during initialization?
- Is initialization order correct?
- Are initialization parameters validated?
- Does the factory set safe defaults?
- Can anyone deploy via the factory?
- Are factory-deployed contracts properly initialized?
- Can a factory-deployed contract be confused with a legitimate one?

---

# APPENDIX B — COMPLETE TOOL TAXONOMY

The tool taxonomy is organized by the fingerprinting pipeline progression: **metadata → selectors → ABI → reverse engineering → similarity → static analysis → simulation/trace → architecture visualization → fuzzing → formal verification → on-chain investigation**.

---

## B.1 Metadata & Compiler Fingerprinting

The most exact form of contract identification from bytecode. Solidity appends a CBOR-encoded metadata footer containing source hashes, compiler version, settings, and an IPFS/Swarm reference. The last two bytes encode the footer length — use a CBOR parser, not naive pattern matching.

**What you can infer:** compiler version, optimizer settings, EVM version, source file hashes, library linkage, metadata-hash mode (`ipfs`/`bzzr1`/`none`), whether `appendCBOR` was disabled.

**What can fail:** metadata stripped (`appendCBOR: false`, `bytecodeHash: "none"`), non-functional changes (whitespace, path) breaking exact match, Vyper lacking Solidity-style metadata, library linking done after compilation.

**Workflow:** Fetch runtime bytecode → read last 2 bytes for CBOR length → decode footer → extract `solc`/`ipfs`/`bzzr1` → retrieve `metadata.json` if available → compare against local build artifacts → fall back to tolerant matching when metadata differs but logic matches.

| Tool | Best For |
|---|---|
| `solc` + Standard JSON | Ground truth. Generate metadata, verify settings, reproduce builds. |
| Sourcify | Exact-match verification. Metadata-centric. Distinguishes exact vs partial match. |
| Sourcify Metadata Playground | Fast manual CBOR footer decoding. Address or raw bytecode input. |
| Blockscout verifier | Tolerant near-match. Splits bytecode into functional + metadata parts. |
| Etherscan verification | Diagnostic for compiler/optimizer/metadata-hash mismatches. |
| Hardhat build-info | `artifacts/build-info/<hash>.json` — contains original solc input/output/version. |
| Foundry artifact metadata | `rawMetadata` and `metadata` fields in contract JSON. |
| Remix artifacts | Build-info + metadata JSON when "Generate contract metadata" enabled. |
| Vyper archives | Bundle sources + settings + `compiler_version` + `integrity`. Richer than standard JSON for Vyper. |
| ConsenSys Bytecode Verifier | CLI: does my local build match on-chain bytecode? |
| Blockscout Bytecode DB | Find likely source despite metadata drift. Functional-part similarity search. |
| solgo/bytecode | Go library for CBOR decoding, IPFS extraction, solc version recovery. For custom pipelines. |

---

## B.2 Interface & Selector Fingerprinting

Maps 4-byte function selectors and event topics back to candidate signatures. Important limitation: selectors are not unique names — collisions exist (e.g., `0xcae9ca51` maps to both `approveAndCall` and `onHintFinanceFlashloan`).

### Selector Databases

| Tool | Best For |
|---|---|
| 4byte.directory | Classic public REST API. Function + event signatures. Fastest for known selectors. |
| Sourcify 4byte API (`api.4byte.sourcify.dev`) | Modern backend. Covers functions, events, AND custom errors. |
| ethereum-lists/4bytes | Offline dataset. For local tooling that shouldn't depend on live APIs. |
| ethsigdb | Dedicated event-topic reverse-lookup database. `topic0` → event definitions. |

### CLI Decoders

| Tool | Best For |
|---|---|
| `cast 4byte` / `cast 4byte-event` / `cast 4byte-decode` | CLI selector lookup and calldata decoding. Fastest audit workflow. |
| Swiss Knife calldata decoder | Browser-based. Decodes calldata without ABI. Good for quick triage. |
| Tenderly `tenderly_decodeInput` | Heuristic decoding for unverified contracts via RPC. |

### Interface Recovery from Bytecode

| Tool | Best For |
|---|---|
| Ethpector | Recovers interfaces (functions + events + logs) from binaries. Contract classification from interfaces and bytecode. |
| Heimdall-rs | General toolkit: decode, decompile, CFG, ABI extraction from unverified contracts. |
| EVMole | Extracts selectors, arguments, state mutability, storage layout from bytecode. JS/Rust/Python/Go. Closest to an interface inference engine. |
| Decurity abi-decompiler | ABI recovery with signature brute-forcing from wordlists. |
| ethereum-dasm | Disassembler with ABI guessing and online signature lookup. |

### Source-Side

| Tool | Best For |
|---|---|
| `solc` with `evm.methodIdentifiers` | Authoritative selector list from source. Maps `"delegate(address)"` → `"5c19a95c"`. |

---

## B.3 ABI Fingerprinting

The layer between raw selector lookup and full decompilation. Recovers the most plausible contract interface from whatever evidence exists. Confidence builds in stages: **selector/topic match → calldata/log/revert fit → bytecode dispatch inference → full ABI guess → source/compiler confirmation**.

**What tools infer well:** selectors, common parameter shapes, view/pure/payable mutability, standard token/proxy/admin interfaces, event names from `topic0`, custom error names.

**What tools infer poorly:** return types (not part of selector), exact tuple/component names, which candidate signature is correct when collisions exist, indexed/dynamic event field decoding.

| Sub-layer | Best Tools |
|---|---|
| Selector only | 4byte.directory, Sourcify 4byte, ethsigdb (events) |
| Calldata/revert data | Tenderly `decodeInput`, Heimdall-rs `decode` module |
| Bytecode → ABI inference | EVMole (selectors + args + mutability + storage), Ethpector (interfaces + logs + classification), Heimdall-rs `decompile` (Solidity + ABI output) |
| Source/compiler (ground truth) | `solc` ABI output + `evm.methodIdentifiers` |

---

## B.4 Reverse-Engineering & Structural Fingerprinting

The bytecode-forensics layer. Recovers the shape of an unknown contract: dispatcher, CFG, function boundaries, storage accesses, calls, logs, delegatecalls, and a readable approximation of code.

### Decompilers (fast human-readable output)

| Tool | Notes |
|---|---|
| Dedaub Decompiler | Hosted. Multiple reconstructed views. Closest approximation to source from bytecode. |
| Heimdall-rs | Rust toolkit. `decompile` outputs Solidity-like code + ABI. Best practical CLI decompiler. |
| Panoramix | Core of Eveem.org. Classic decompiler. |
| JEB Ethereum module | Commercial. Recovers methods/events/prototypes without ABI. Infers storage, mutability, payability, ERC-20/721 interfaces. |
| Porosity | Classic older decompiler. Unmaintained but historically important. |

### CFG & IR Lifters (structural recovery)

| Tool | Notes |
|---|---|
| Rattle | Flow-sensitive analysis → CFG recovery → SSA/infinite-register form → function/arg/storage recovery. Trail of Bits. |
| EtherSolve | Focused on accurate CFG reconstruction. Exports JSON/HTML/SVG/DOT. Supports creation + runtime bytecode. |
| ByteSpector | Formal verification of CFGs. Proves dynamic jump targets resolved correctly. |
| Gigahorse | Research-grade. Decompiles to high-level three-address representation. Makes implicit control/data flow explicit. |
| Elipmoc | Next-gen Gigahorse. Better precision and completeness. OOPSLA paper. |
| Octopus | Disassembly, CFG, call-flow, SSA, symbolic execution for EVM. |
| evm-cfg-builder | Trail of Bits plumbing. CFG extraction used by Ethersplay/Manticore. Recovers function names + `payable`/`view`/`pure`. |
| plotchy/evm-cfg | Fast symbolic-stack CFG generator. |

### Interactive Reverse-Engineering Workbenches

| Tool | Notes |
|---|---|
| Ghidra-EVM | Download bytecode, disassemble, decompile, CFG, analyze creation code, find hidden methods behind `CODECOPY`, label dangerous instructions (`CALL`, `DELEGATECALL`, `SELFDESTRUCT`). Best for creation bytecode and proxy dispatch. |
| Ethersplay | Binary Ninja plugin. EVM disassembler + analysis. |
| IDA-EVM | IDA Pro processor module for EVM. Trail of Bits. |

### Contract Classification

| Tool | Notes |
|---|---|
| Ethpector | Annotated disassembly + control-flow + symbolic execution. Classifies contracts by interfaces and bytecode (proxy-like, factory-like, token-like, router-like). |
| evmdecoder | Identifies common contract types by unique function signatures in deployed bytecode. Follows proxy chains recursively. |

### Analysis Frameworks

| Tool | Notes |
|---|---|
| Vandal | Static analysis framework. Decompiles to IR, recovers CFG, removes stack ops for data-dependency analysis. |
| MadMax | Structural analysis pipeline. Decompiler + logic-based rules for gas-related vulnerabilities. |

### Supporting Disassemblers

| Tool | Notes |
|---|---|
| evmdis | Clean disassembly: basic blocks, jump targets, compound expressions, stack state at boundaries. |
| ethereum-dasm | Disassembler with static/dynamic analysis + signature lookup + pseudocode. |

---

## B.5 Similarity & Clone Fingerprinting

Answers "have I seen this contract, function, or code pattern before?" Four buckets: exact duplicates, source-level clones, learned/embedding similarity, deployed-bytecode similarity.

**Important limitation:** Similarity is a lead, not proof. Source-clone detectors miss semantic changes behind small edits. Explorer bytecode matching can overstate equivalence when constructor args/initialization/metadata differ.

### Source-Level Clone Detection

| Tool | Type | Notes |
|---|---|---|
| Contract Clone Detector (CCD) | Type I/II/III | Exact, renamed, and near-miss Solidity clones. Works on complete contracts and snippets. |
| Solidity-NiCad | Type I/II/III | NiCad adapted for Solidity. File/function/contract/block extraction levels. Best for large-scale clone studies. |
| Deckard | AST-structure | Tree-based scalable clone detection. Not Ethereum-specific but adaptable. Reports clone-related bugs. |
| SourcererCC | Token-based | Scalable token-based clone search across many repositories. |

### Function-Level Similarity (Learned Representations)

| Tool | Notes |
|---|---|
| Slither-simil | ML-based. Uses SlithIR representation. Finds functions resembling previously vulnerable functions. Best audit-oriented similarity tool. |
| SmartEmbed | Structural code embeddings. Clone detection + bug detection. Estimates similarity between contracts. |

### Deployed-Bytecode Similarity

| Tool | Notes |
|---|---|
| Blockscout Bytecode DB | Separates bytecode into MainPart + MetadataPart. Compares functional sections. Best "find likely source despite metadata drift" backend. |
| Sourcify similarity search | API endpoint for finding similar contracts by bytecode. Helps even when contracts aren't verified. |
| Etherscan Similar Match | Heuristic matching of unverified contracts against verified ones. Quick explorer check but not proof — constructor args can change behavior. |

### Adjacent Tools

| Tool | Notes |
|---|---|
| CCC (CPG Contract Checker) | Code-property-graph rules on potentially incomplete Solidity source. Companion for tracing vulnerable copy-paste. |
| evmdecoder | Family classification by unique function signatures in deployed bytecode. Follows proxy chains. |

---

## B.6 Static Analysis & Linting

### Mainline Static Analyzers

| Tool | Notes |
|---|---|
| Slither | Default general-purpose. 90+ detectors, SlithIR (SSA), extensible via custom detectors and printers. Solidity + Vyper. |
| Aderyn (Cyfrin) | Rust-based, fast, CI/editor integrations. Good second opinion and pipeline automation. |
| Wake (Ackee) | Python-based with built-in detectors, impact/confidence labels, LSP server, and architecture printers. |

### Linting & Rules

| Tool | Notes |
|---|---|
| Solhint | Linter for security + style. Best for CI and pre-commit. Weaker than Slither/Aderyn for deep semantic analysis. |
| Semgrep + smart-contract rules | General AST engine + Decurity's `semgrep-smart-contracts` rulepack. Your 230+ custom rule taxonomy lives here. |
| SMTChecker | Built into `solc`. Proves properties from `require`/`assert`, reports counterexamples at compile time. |

### Research & Legacy Analyzers

| Tool | Notes |
|---|---|
| Securify 2.0 | ETH Zurich / ChainSecurity. Research-backed security scanner. Still worth knowing. |
| SmartCheck | Rule-based. Solidity + Vyper. Extensible. |
| SmartBugs | Multi-tool harness with uniform interface. Runs multiple analyzers. |
| Oyente / Oyente+ | Classic symbolic-execution analyzer. Reentrancy, overflows, timestamp dependence. |
| VeriSmart | Safety analyzer. Proves absence of bugs + detects bugs. Transaction invariants. |
| solc-verify | Extension to solc. Verifies annotated contracts via Boogie + SMT solvers. |
| MAIAN | Bytecode trace-vulnerability classes: prodigal, suicidal, greedy. |

### Managed/IDE

| Tool | Notes |
|---|---|
| OpenZeppelin Code Inspector | Managed CI layer. Analyzes pushes, identifies vulns, posts to Defender workflow. |
| Remix Solidity Analyzers | IDE-integrated. Combines three analysis tools. Integrates Slither + Solhint plugins. |
| Pyrometer | Range analysis. Tracks numeric ranges, catches truncation and precision loss. |
| Solidity Visual Developer | VS Code. Audit annotations, control flow highlighting, state variable tracking. |

---

## B.7 Simulation & Trace Analysis

**Simulation** = "predict outcome safely." **Trace analysis** = "inspect execution deeply." **Forked local runtime** = "reproduce and modify." **Node tracer** = "raw truth."

### Hosted Simulators & Debuggers (GUI-first)

| Tool | Notes |
|---|---|
| Tenderly | Full-stack: simulation, debugger (call traces, events, state changes, gas profiling), expression evaluation, browser extension. |
| Phalcon Explorer (BlockSec) | Transaction explorer with invocation flow, balance changes, fund flows, gas profiling, state changes. Simulate at arbitrary block position. Best for incident response and DeFi forensics. |
| Remix Debugger | Step through execution with source mapping. Inspect locals, state, stack, memory, storage, calldata, return values. |

### Local Fork & Dev-Simulation (Controlled Lab)

| Tool | Notes |
|---|---|
| Foundry (forge + Anvil) | Fork testing against real state. Pin blocks, impersonate accounts, manipulate time/block. Multi-fork testing. Verbosity up to storage changes. Anvil exposes `debug_traceTransaction`, `trace_transaction`, and Otterscan-style `ots_*` namespace. |
| Hardhat Network | Mainnet forking, `debug_traceTransaction`, combined JS + Solidity stack traces on failures. |
| Chisel (Foundry) | Solidity REPL. Rapid exploit fragment prototyping. |

### Node-Level Trace APIs (Raw Precision)

| Tool | Methods | Notes |
|---|---|---|
| Geth | `debug_traceTransaction`, `debug_traceCall`, `callTracer`, `4byteTracer`, `prestateTracer` | Default tracers. Low-level internal-call trees, selector frequency, pre/post state. |
| Nethermind | `debug_trace*` + `trace_rawTransaction` | Replays transactions + traces without broadcasting. |
| Erigon | Dedicated `trace` module + `debug` | Transaction-trace filtering API. Good for large-scale historical analysis. |
| Reth | `debug` + `trace` + `traceCallMany` | Rust-based, Parity-style trace API, execution witness. |

### Interpretation Layers

| Tool | Notes |
|---|---|
| Blockscout Interpreter API | Human-readable transaction classification. Summary layer on top of traces. |
| Otterscan | Self-hosted trace viewer on Erigon. `ots_traceTransaction`, internal operations, revert traces. |

### Python Trace Workflows

| Tool | Notes |
|---|---|
| Ape | `show_trace()` on receipts. Gas reporting + coverage from tracing RPCs. |
| Brownie | `info()`, `trace`, `call_trace`. Depends on `debug_traceTransaction`. |

### Low-Level Programmable Executors

| Tool | Notes |
|---|---|
| hevm | Concrete execution or mainnet replay via RPC. Tracing flags. Also used for symbolic analysis. |
| w3vm (Go) | High-level EVM environment for simulation, testing, tracing. Mainnet forking + state caching. For custom Go tooling. |

---

## B.8 Architecture Visualization

### High-Level Project Maps (Graphs/UML)

| Tool | Notes |
|---|---|
| Surya | DOT call graphs, inheritance graphs, `ftrace` trace trees, C3 linearization, `mdreport` Markdown summaries. Best for exploring Solidity systems. |
| sol2uml | UML class diagrams + storage layout diagrams. Works from local source or Etherscan-verified. Supports flattening and diffing explorer contracts (useful for fork/upgrade comparison). |
| Traverse | Call graphs (DOT/Mermaid), sequence diagrams, storage read/write mapping. VS Code + Neovim + LSP integration. |
| sol2seq | Mermaid sequence diagrams from Solidity AST. Visualizes function calls, events, state-variable modifications. |

### Security-Oriented Structure Views

| Tool | Notes |
|---|---|
| Slither printers | `call-graph`, `cfg`, `inheritance-graph`, `constructor-calls`, `storage-variable-order`, `vars-and-auth`. Security-oriented structural maps. |
| Wake printers | CFG, imports graph, inheritance graph/tree, state changes, storage layout. LSP server generates DOT from workspace. |

### Per-Function CFG Visuals

| Tool | Notes |
|---|---|
| solgraph | DOT generator for function control flow. Colors security-relevant nodes (sends, calls, transfers, payable/view/pure). |
| Slither CFG printer | Per-function control flow graphs. |
| Wake CFG printer | Control flow graphs with LSP integration. |

### Storage Layout Visualization

| Tool | Notes |
|---|---|
| sol2uml (storage mode) | Storage layout diagrams from source or Etherscan. |
| EVM-Storage.codes | Online visualization, comparison, and analysis of storage layouts. Uses OZ upgrades-core. |
| @solidstate/hardhat-storage-layout-inspector | Inspect and compare storage layouts between versions. Hardhat plugin. |
| OpenZeppelin Upgrades Core/CLI | `validate` command checks upgrade safety and storage layout compatibility. |

### Editor-Native

| Tool | Notes |
|---|---|
| Solidity Visual Auditor (VS Code) | Interactive call graphs with call-flow highlighting. Auto-generates UML from code. Exposes Surya features in VS Code. |
| Wake LSP | Inheritance graph from code lens, CFG generation from workspace. |

### Bytecode-Side Architecture (No Source)

| Tool | Notes |
|---|---|
| Ghidra-EVM | Disassemble, decompile, CFG, creation code analysis, hidden method discovery, dangerous instruction labeling. |
| EtherSolve | Accurate CFG reconstruction from EVM bytecode. JSON/HTML/SVG/DOT export. |
| evm-cfg-builder | CFG extraction foundation. Used by Ethersplay, Manticore. Recovers function names + attributes. |
| Ethersplay | Binary Ninja plugin for EVM disassembly and analysis. |

---

## B.9 Unit Testing Tools

| Tool | Language | Notes |
|---|---|---|
| Foundry / Forge | Solidity | Default Solidity-native. Fast, cheatcodes, fork testing. Primary choice. |
| Hardhat 3 | Solidity + TS | Supports both Solidity (`.t.sol`) and TypeScript tests. Best for mixed workflows. |
| Hardhat + viem + `node:test` | TypeScript | Recommended TS setup. viem Test Client for local dev-node actions. |
| Ape | Python | Built on pytest. Multi-network testing, fixtures, markers, plugins. |
| Wake | Python | Python-based + audit-adjacent tooling. Generated contract bindings. |
| Titanoboa | Python (Vyper) | Vyper interpreter with pytest. Forking, debugging, tracebacks. |
| Moccasin | Python (Vyper) | Framework on Titanoboa. `mox test` for Pythonic Vyper testing. |
| Remix Unit Testing | Browser | Browser-based. Assertion library. Good for demos, small contracts. |
| DappTools / ds-test | Solidity | Historical/niche. Foundry predecessor. |
| hevm | Solidity | Symbolic + concrete execution. Can run Forge test suites symbolically. |

**Legacy:** Brownie (unmaintained, use Ape), Truffle (sunset/archived), Waffle (older ethers.js helper), Ganache (sunset).

---

## B.10 Fuzzing

### Main Fuzzing Tools

| Tool | Notes |
|---|---|
| Foundry (forge) | Framework-native. Dedicated fuzzer cheatcodes. Invariant testing + fuzz tests in same suite. Primary choice. |
| Echidna (Trail of Bits) | Classic dedicated fuzzer. ABI-aware grammar-based. Property/assertion/foundry modes. `allContracts` for multi-contract. Mature, deep. |
| Medusa | Parallelized, coverage-guided, mutational. Inspired by Echidna. CLI + Go API. Corpus directories. Slither-assisted mutation. Function-level vs system-level invariants. |
| ItyFuzz | Offchain + onchain/fork fuzzing. Custom invariants. Echidna/Scribble compatibility. Broader campaign styles. |
| Wake | Python-first. `@flow` + `@invariant` methods. Reuses Echidna/Medusa/Foundry-style contract invariants. |

### Differential & Upgrade Fuzzing

| Tool | Notes |
|---|---|
| Diffusc | Differential fuzzing for comparing two implementations. Auto-generates diff contracts. Especially for upgrades. (Archived but conceptually important.) |
| Diligence Fuzzing / Harvey | ConsenSys. Property-guided graybox/stateful fuzzer. Industrial smart-contract fuzzer. |

### Supporting Tools

| Tool | Notes |
|---|---|
| Chimera | "Write once, run everywhere" property framework. Properties exercised by Echidna, Medusa, or Halmos. |
| crytic/properties | Prebuilt security properties for ERC20/ERC721/ERC4626/ABDKMath64x64. Usable via unit tests or Echidna/Medusa. |
| fuzz-utils | Generates Foundry unit tests from failed Echidna/Medusa properties. Generates harnesses. Failure-to-reproducer helper. |
| echidna-parade | Scales Echidna across many processes. Shared corpus. Swarm-style variation for deeper exploration. |

### Research Fuzzers

| Tool | Notes |
|---|---|
| SMARTIAN | Graybox with static/dynamic data-flow guidance. |
| ConFuzzius | Hybrid: fuzzing + constraint solving. |
| xFuzz | ML-guided cross-contract fuzzing. |
| CrossFuzz | Cross-contract fuzzing framework. |

---

## B.11 Symbolic Testing

Three tiers: test-reuse symbolic testing, lower-level symbolic execution, and specification-first tools.

### Test-Reuse Symbolic Testing

| Tool | Notes |
|---|---|
| Halmos (a16z) | Best Foundry-native upgrade from fuzzing. Symbolic tests look like fuzz tests. Solidity/Foundry frontend. Invariant testing patterns. |
| hevm | Strong symbolic engine. Runs Forge tests symbolically. Equivalence checking (`code-a` vs `code-b`). Concrete execution + mainnet replay. |
| Kontrol | Foundry tests as formal specifications. Loop invariants. Mathematical proofs. Runtime Verification. Strongest path toward full formal verification from tests. |

### Lower-Level Symbolic Execution

| Tool | Notes |
|---|---|
| Manticore | Programmable symbolic execution. Property-based symbolic executor. Concrete exploit input generation. |
| Mythril | Symbolic + concolic + taint. Bytecode-level. Vulnerability detection (reentrancy, overflows). Adjacent to static analysis. |

### Specification-First

| Tool | Notes |
|---|---|
| ACT | High-level spec language for EVM. Formal-verification backends. Executes via hevm symbolic engine. |
| KEVM | EVM semantics in K. LLVM backend (concrete) + Haskell backend (symbolic). Foundation for Kontrol. |
| VerX | Automated verifier for custom function requirements. |
| Simbolik | Symbolic debugging tool (Runtime Verification). Free Solidity debugger. |

---

## B.12 Formal Verification

### Spec-Based Provers

| Tool | Notes |
|---|---|
| Certora Prover (CVL) | Most established production prover. CVL spec language. Weak vs strong invariants. Ghosts. 2026 Foundry integration runs fuzz tests as formal verification. |
| Kontrol | Open-source, Foundry-centric. Foundry tests as specs. Mathematical proofs. Symbolic execution via KEVM. |
| VerX | Automated verifier for custom function requirements of Ethereum contracts. |

### Compiler-Integrated Verifiers

| Tool | Notes |
|---|---|
| Solidity SMTChecker | Built into `solc`. SMT + Horn solving. `require` = assumption, `assert` = target. BMC + CHC engines. Lowest friction. |
| VeriSol | Microsoft Research. Translates Solidity → Boogie IVL → verification toolchain. Open academic deductive verifier. |

### Semantics/Theorem-Prover Tools

| Tool | Notes |
|---|---|
| KEVM | EVM semantics in K. Symbolic execution on Haskell backend. Foundation for equivalence proofs. |
| Rocq-of-Solidity | Translates Solidity → Rocq proof system. Niche/promising. |

### Equivalence Checking

| Tool | Notes |
|---|---|
| hevm | Most explicit open-source equivalence checker. Symbolically compares two bytecodes. |
| Certora Equivalence Checker | Compares two functions. Currently `pure` functions only. |
| Diffusc | Differential fuzzing for upgrade comparison. Auto-generates diff contracts. |

### Adjacent (Not Full Provers)

| Tool | Notes |
|---|---|
| Scribble | Runtime verification + spec instrumentation. Annotations → assertions. Use with fuzzers/symbolic tools. |
| Halmos | Symbolic testing, not full spec-language prover. Adjacent. |
| Securify 2.0 | Automated safety scanner. ETH Zurich / ChainSecurity. |
| VeriSmart | Safety analyzer with transaction-invariant inference. |

### ZK Circuit Auditing

| Tool | Notes |
|---|---|
| circom + snarkjs | Constraint generation, witness computation, proof gen/verify. |
| Picus | Automated under-constrained signal detection (Circom). |
| Ecne | Formal verification for R1CS constraints. |
| circomspect (Trail of Bits) | Static analyzer for Circom bugs: unconstrained signals, non-determinism. |
| halo2-analyzer | Halo2 circuit analysis, unused gate detection. |
| Polyexen / Chiquito | Halo2 abstraction layers with built-in constraint checking. |
| Z3/CVC5 | Underlying SMT solvers for constraint satisfiability. |

### Non-EVM

| Tool | Notes |
|---|---|
| Move Prover | Formal specification and verification of Move code (Aptos). |

---

## B.13 Fork-Based Reproduction

| Tool | Notes |
|---|---|
| Foundry / Anvil | Default. `--fork-url`, `--fork-block-number`, `createSelectFork` for multi-fork. Impersonation, time/block manipulation, storage changes. |
| Hardhat Network | JS/TS fork runner. `helpers.reset()` for fork switching. Snapshots via `takeSnapshot()`. Combined JS + Solidity stack traces. |
| Tenderly Virtual TestNets | Hosted/shared forks. Admin RPC for balance/storage/block manipulation. Forkable disposable copies. Best for team collaboration. |
| Ape | Python wrapper. Forking via `ape-foundry` or `ape-hardhat` provider plugins. |
| Titanoboa | Vyper-native. `boa.fork(url)`. Fork-state caching for speed. |
| Remix VM | Browser-based. Fork Ethereum mainnet/Sepolia directly. Fork current VM state for snapshot/restore. Quick lightweight repros. |
| hevm | Fork cheatcodes: `createFork`, `selectFork`, `activeFork`. Multiple forked states in tests. |
| viem Test Client | TS orchestration layer over Anvil/Hardhat. Mining, impersonation. |

**Legacy:** Ganache (`--fork`, snapshot/revert), Brownie (`mainnet-fork`).

---

## B.14 Deployment-Path Audit

**Logic-audit tools look for bugs in code; deployment-path tools look for bugs in rollout mechanics.**

### Deployment Orchestration

| Tool | Notes |
|---|---|
| Hardhat Ignition | Stores results under `ignition/deployments/`. Recommends committing for reproducibility. |
| Foundry / Forge scripts | Deploy + verify workflows. Deterministic deployment guides. |
| OpenZeppelin Defender Deploy | API + Hardhat/Foundry plugins. Metadata (commitHash, tags). Safe-based approval flows. |
| Sphinx | Foundry-based. Gasless, one-click multi-chain, CI-oriented. |

### Source-to-Bytecode Verification

| Tool | Notes |
|---|---|
| Hardhat Verify | Exposes source + compiler config for on-chain comparison. |
| Sourcify | Exact-match via metadata. Prefers Standard JSON / build-info. Shows bytecode diffs on failure. |
| Etherscan / Blockscout verification | Explorer-side verification UI/API. Constructor args, creation info. |
| Foundry `forge verify-contract` | CLI verification flow. |

### Upgrade Safety & Storage Layout

| Tool | Notes |
|---|---|
| OpenZeppelin Upgrades Core/CLI | `validate` for upgrade safety + storage-layout compatibility. Checks: constructors, delegatecall, selfdestruct, missing `upgradeTo` (UUPS), initializer issues, storage order. |
| OZ Hardhat Upgrades | `validateImplementation`, `validateUpgrade`. All deploy/upgrade flows validate automatically. |
| OZ Foundry Upgrades | Wrapper around OZ CLI. Requires `ffi`, `ast`, `build_info`, `storageLayout` in config. |
| Slither upgradeability checks | `unprotected-upgrade` detector. Storage mismatches, initialized state vars, missing variables across versions, initializer issues. |
| Hardhat Storage Layout Inspector | Inspect/compare storage layouts between versions. |
| Hardhat Smart Compare | `storage:save` + `storage:compare`. CI guardrail for layout changes. |
| EVM-Storage.codes | Visual storage comparison. OZ upgrades-core underneath. ERC-7201 namespaced storage support. |
| `hardhat-storage-layout` (Aurora) | Raw layout generation/export. |
| evm-proxy-detection | Detects proxy families (EIP-1967, EIP-1822, EIP-2535 Diamond, Safe). Returns implementation address. |
| USCHunt | Research. Detects/classifies upgradeable contracts. Built on Slither. |

### Approval-Path & Governance Execution

| Tool | Notes |
|---|---|
| Safe Protocol Kit + API Kit | Create, propose, sign, batch, execute multisig transactions. Transaction service indexes history. |
| Safe CLI / Transaction Service | Off-chain signature collection + execution. |
| OZ Defender Relayers | Deploy/upgrade via relayers with Safe-based approval. Transaction proposals. |
| ape-safe | Python: create, propose, sign, batch, execute Safe transactions. |

### Pre-Broadcast Simulation

| Tool | Notes |
|---|---|
| Tenderly Simulator | Predict transaction outcomes before execution. Bundle simulation. |
| Foundry Anvil / fork testing | Pin blocks, impersonate, test integrations. |
| Hardhat Network forking | Scripted fork reproduction. |
| Defender (forked networks) | Deploy onto forked networks for rehearsal. |

### Deterministic Deployment

| Tool | Notes |
|---|---|
| `cast create2` / `cast compute-address` | Foundry CREATE2 utilities. |
| Defender deterministic deploys | `salt` parameter. Required for multisig deployments. |
| CreateX | Factory for CREATE/CREATE2/CREATE3. Safer/easier deterministic patterns. |
| Safe Singleton Factory | Deterministic infra rollouts. Same-address deployment across chains. |
| xdeployer | Hardhat plugin for same address across multiple EVM chains. |

### Post-Deploy Inspection

| Tool | Notes |
|---|---|
| `cast` commands | `admin`, `implementation`, `codehash`, `storage-root`, `constructor-args`, `creation-code`, `trace`. |
| `slither-read-storage` | Read storage slots for deployed contracts. |
| Etherscan / Blockscout APIs | Contract/source/creator endpoints. |

---

## B.15 Adversarial Harness Tools

### Environment-Shaping (Impersonation, State Patching, Time Control)

| Tool | Notes |
|---|---|
| Foundry cheatcodes + forge-std | `vm.prank`, `vm.deal`, `vm.store`, `vm.warp`, `vm.roll`, `vm.etch`. Full environment control. |
| Anvil | Local fork node. Debug/trace RPCs. Impersonation. State overrides. |
| Hardhat + hardhat-network-helpers | `impersonateAccount`, `setBalance`, `mine`, `time.increase`. |
| Tenderly state overrides / Virtual TestNets | Modify balances, storage, block numbers on hosted forks. Admin RPC. |
| hevm cheat codes | Fork cheatcodes + symbolic environment control. |

### Adversarial Sequence Generation (Fuzzers)

| Tool | Notes |
|---|---|
| Echidna | Random call sequences. Multi-contract (`allContracts`). Network-state testing. |
| Medusa | Parallelized sequences. Configurable senders/deployer/targets. |
| ItyFuzz | Offchain + onchain/fork. Hybrid fuzzing. |
| Wake | Python-based flow/invariant sequences. |
| Diligence Fuzzing / Harvey | Property-guided transaction sequences. Industrial. |

### Symbolic Adversary Harnesses

| Tool | Notes |
|---|---|
| Halmos | Symbolic inputs for Foundry-style tests. |
| hevm | Symbolic execution of Forge tests. All-possibility exploration. |
| Manticore / manticore-verifier | Emulated blockchain with configurable accounts + symbolic transactions. |
| Scribble | Instruments properties into runtime assertions for fuzzers/symbolic tools to break. |

---

## B.16 On-Chain Investigation & Monitoring

| Tool | Notes |
|---|---|
| EigenPhi | DeFi transaction analysis, MEV detection, arbitrage/liquidation classification. |
| Forta | Real-time monitoring network, detection bots for known attack patterns. |
| Dune Analytics | SQL queries over decoded contract event data. Historical usage patterns. |
| cast (Foundry) | CLI for `eth_call`, storage reads, calldata decoding, ENS resolution. |
| Chisel (Foundry) | Solidity REPL. Rapid exploit fragment prototyping. |
| sam.bot | Transaction decoder for complex multi-call/flash loan transactions. |
| Hypernative | Predictive threat detection, ML pre-exploit signals. |
| GoPlus Security API | Risk scores for tokens, addresses, dApp approvals. |
| Chainalysis KYT | Transaction risk scoring, fund flow analysis post-exploit. |

---

## B.17 Cross-Chain & Protocol-Specific

| Tool | Notes |
|---|---|
| LayerZero custom Semgrep rules | trustedRemote checks, adapter params, gas limit verification. |
| Foundry multi-chain fork testing | Fork both source and destination chains in same test. |
| Crossbell / Li.Fi scanner | Map cross-chain dependencies for target selection. |
| Uniswap V3/V4 differential test suite | Diff test against canonical implementation. |
| cadCAD | Model multi-agent simulations, liquidation cascades, oracle latency. |

---

## B.18 Pipeline Orchestrators

| Tool | Notes |
|---|---|
| Audit Wizard | AI-assisted audit workflow, integrates Slither + GPT. |
| eth-security-toolbox | Docker image bundling Slither, Echidna, Manticore. |
| SmartBugs | Multi-tool harness with uniform interface. |
| SECUREUM RACES/CARE | Checklists defining what fingerprinting should cover. |

---

## B.19 Threat Modeling & Trust-Boundary Modeling

There is no dominant smart-contract-native threat-modeling tool. The pattern is: generic threat modeler + Solidity visualization tools + property/invariant tools.

### Threat Modeling Tools

| Tool | Style | Notes |
|---|---|---|
| OWASP Threat Dragon | GUI (DFD) | Open-source. DFD-based. Supports STRIDE, LINDDUN, CIA, PLOT4ai. Data flows + trust boundaries in diagram editor. |
| Microsoft Threat Modeling Tool | GUI (DFD/STRIDE) | SDL/STRIDE-oriented. Trust boundaries as red dotted lines. Best for disciplined diagram-first reviews. |
| IriusRisk | Enterprise GUI | Templates, questionnaires, trust zones, issue-tracker integrations, import/export. Best collaborative workflow. |
| Threagile | Code (YAML) | Architecture + assets as YAML → risk rules → reports + auto data-flow diagrams. GitHub Action for CI. Best threat-model-as-code. |
| pytm | Code (Python) | First-class Boundary/Actor/Server/Datastore/Dataflow objects. Outputs Graphviz DOT / PlantUML. Version-controlled. |
| ThreatSpec | Code (annotations) | Threat specs alongside code → reports + data-flow diagrams from annotations. |
| ADTool | Attack trees | Attack-defense trees with automated bottom-up evaluation. Best for structured attack-tree analysis. |
| draw.io / diagrams.net | Manual canvas | Not security-native, but practical for clean DFD/threat-model diagrams with published templates. |

### Trust-Boundary Inputs from Solidity Tools

| Tool | What It Provides |
|---|---|
| sol2uml | UML class diagrams + storage layout → shows contract relationships |
| Surya | Call graphs, inheritance, function visibility/modifiers → shows call flow |
| Slither printers | `vars-and-auth`, `call-graph`, `inheritance-graph` → shows power/authority structure |
| Wake | CFG, inheritance, storage layout, LSP integration → shows structure in editor |

### Protocol Boundaries to Model

User wallet, frontend, relayer/backend signer, keeper, oracle provider, bridge/messenger endpoint, governance, timelock, multisig, proxy admin, external protocol (lending market, DEX, yield aggregator), factory, strategy adapter, queue/epoch manager.

---

## B.20 Invariant Discovery & Definition

### Automated Invariant Discovery

**Post-deployment (transaction history available):**

| Tool | Notes |
|---|---|
| InvCon+ | Dynamic inference + static verification via VeriSol. Outputs verified invariants. |
| Trace2Inv | Transaction-history mining with studied invariant templates. Security-oriented. |
| SmartOracle | Fine-grained invariants at contract/function/branch levels. Runtime verification. |
| InvCon | Extends Daikon for Ethereum. Foundation tool. |

**Pre-deployment (source only):**

| Tool | Notes |
|---|---|
| InvSol | Pre-deployment invariant generation. Loop invariants, reentrancy/gas templates. |
| Cider | Reinforcement learning for invariant generation. Arithmetic safety + runtime hardening. |
| SMARTINV | Multimodal (source + NL context). Targets functional bugs. Research-oriented. |

**Adjacent (verification assistants):**

| Tool | Notes |
|---|---|
| PropertyGPT | Automated property generation for formal verification. |
| FLAMES | Synthesizes `require` statements. Invariant hardening, not mining. |
| VeriSmart | Safety verifier with transaction-invariant inference inside it. |

### Invariant Definition Tools

**Annotation/Specification DSLs:**

| Tool | Notes |
|---|---|
| Scribble | Annotations → concrete assertions. Contract invariants + `if_updated`. Generator from property tests. Best Solidity invariant language. |
| Certora CVL | Richest formal spec language. Weak vs strong invariants. Ghosts. Protocol-level properties. |
| solc-verify | Source-level. Contract/loop invariants + pre/postconditions as annotations. Research. |

**Solidity/Test-Encoded:**

| Tool | Notes |
|---|---|
| Foundry invariant tests | Invariants as Solidity functions. Random call sequences + check after each. Primary choice. |
| Echidna | Property-based fuzzer. ABI-aware grammar-based. Best for Solidity-native invariants. |
| Medusa | Function-level vs system-level invariants. Parallel fuzzing. |

**Symbolic/Formal (tests as specs):**

| Tool | Notes |
|---|---|
| Halmos | Symbolic testing. Foundry-style invariants checked symbolically. |
| Kontrol | Foundry tests as formal specifications. Loop invariants. Runtime Verification. |
| SMTChecker | Built-in. `assert` = invariant, `require` = assumption. Lightest option. |

---

## B.21 Economic / Game-Theoretic Review

Economic review is more of a workflow than a single tool class. The strongest practice is: **model incentives → simulate stressed agent behavior → replay concrete attacks on fork → formalize key economic invariants**.

### Agent-Based Risk & Parameter Platforms

| Tool | Notes |
|---|---|
| Gauntlet | Optimization-based. Minimize insolvency + liquidation loss, maximize borrow usage. Agent-based simulations tuned to market data. Best for lending/collateral/cap tuning. |
| Chaos Labs | Model-based parameter tuning. Agent-based + Monte Carlo + on-chain forked simulations. Solvency, cascades, depeg, cap setting. |

### Open Simulation Frameworks

| Tool | Notes |
|---|---|
| cadCAD | Python. Monte Carlo, A/B testing, parameter sweeping. Custom mechanism design, emissions, feedback loops, governance dynamics. |
| TokenSPICE | EVM-in-the-loop agent-based token simulator. Tokenized ecosystems with on-chain contract interactions. |

### Visual Economy / Tokenomics Modeling

| Tool | Notes |
|---|---|
| Machinations | Digital twins. Token sinks/sources, rewards, retention loops, treasury drains, Monte Carlo. Tokenomics design product. |

---

## B.22 Fund-Flow Tracing & Forensics

### Transaction-Level Value Tracing

| Tool | Notes |
|---|---|
| Tenderly | `assetChanges` + `balanceChanges` + decoded traces. "Who gained/lost what, through which call path?" |
| Phalcon Explorer | Invocation flow, balance changes, fund flows, gas profiler, state changes. Most fund-flow-oriented GUI. |
| Blockscout Interpreter | Auto-classifies: transfers, swaps, NFT sales, DeFi operations. Summary layer. |

### Multi-Hop / Cross-Chain Fund Tracking (Forensics)

| Tool | Notes |
|---|---|
| MetaSleuth | Fund-flow graph. Cross-chain analysis. Interchain tracker for probable cross-chain transfers. |
| Chainalysis Reactor | Enterprise. Traces across swaps, bridges, DEXs, mixers. Multi-blockchain. |
| TRM Forensics | Enterprise. Multi-chain tracing, pathfinding, visualization. |

### Self-Hosted Explorer Tracing

| Tool | Notes |
|---|---|
| Otterscan | Local Ethereum explorer on Erigon. Internal operations: ETH transfers, contract creations, self-destructs. |

---

---

## B.23 MEV / Sequencing Analysis

### MEV Detection & Analysis

| Tool | Notes |
|---|---|
| EigenPhi | MEV detection, sandwich/arbitrage/liquidation classification, transaction decomposition. Best for understanding MEV on specific transactions. |
| Zeromev | MEV transaction database. Historical MEV data across Ethereum blocks. Quantifies MEV extraction per block/tx. |
| Flashbots MEV-Explore | Dashboard for MEV activity. Extracted MEV by type, protocol, and block. |
| Dune Analytics | Custom SQL queries for historical MEV patterns, sandwich frequency on specific pools/protocols. |
| libmev | Open-source MEV data and analysis infrastructure. |

### MEV Simulation & Replay

| Tool | Notes |
|---|---|
| Foundry fork testing | Pin block, impersonate searcher, simulate sandwich/frontrun/backrun around a target tx. Measure profit. |
| Tenderly simulation | Simulate attacker bundles. State overrides to test MEV scenarios. |
| Anvil | Control `block.timestamp`, tx ordering, and block production for MEV scenario construction. |

### MEV Protection Verification

| Tool | Notes |
|---|---|
| Flashbots Protect | Private transaction submission. Verify protocol doesn't assume users use it. |
| MEV Blocker | Transaction protection service. Same verification need. |
| Chainlink L2 Sequencer Uptime Feed | Check protocol integrates this for L2 sequencer-downtime grace periods. |

### Static Detection of MEV Surfaces

| Tool | Notes |
|---|---|
| Semgrep (custom rules) | Detect missing `minAmountOut` parameters, missing deadline checks, spot-price oracle usage (`getReserves`), external calls before state updates. |
| Slither | Detect reentrancy patterns, external calls before effects (potential frontrun surface). |

---

# APPENDIX C — SCANNER RULE CATEGORIES (230+ Rules)

Current categories across the taxonomy:

1. **Signature & Cryptographic Misuse** (~15 rules) — ecrecover returns address(0), signature mallability, missing domain separation, weak randomness, missing nonce/expiry, reusable proof without sender binding.

2. **ZK-Specific** (~15 rules) — under-constrained circuits, Fiat-Shamir issues, verifier anti-patterns, missing nullifier checks, unsafe pairing checks, public input range checks, proof length validation.

3. **DeFi Math & Accounting** (~10 rules) — first depositor inflation, rounding direction errors, precision loss in share calculations, flash loan-enabled invariant violations, oracle staleness unchecked, oracle round completeness.

4. **EVM/Solidity Edge Cases** (~10 rules) — transient storage reentrancy, proxy storage collisions, ABI encoding quirks (encodePacked collision), unsafe delegatecall, double delegatecall confusion, empty returndata as success, multicall+permit combo.

5. **Token Handling** (~10 rules) — fee-on-transfer assumptions, msg.value reuse in loops, Merkle leaf vs internal node collision, missing approval cleanup, rebasing token assumptions.

6. **Access Control** (~10 rules) — uninitialized proxy implementation, missing initializer guard, tx.origin auth, unprotected selfdestruct, missing role revocation.

7. **Cross-Chain Messaging** (rules 97–106) — replay attacks, nonce reuse, unchecked message sender, failed message drops, trustedRemote misconfiguration, finality mismatches, gas limit manipulation.

8. **Bridge Settlement** (rules 107–116) — mint without burn, proof verification bypass, stale state roots, validator threshold, decimal mismatch, rate limit bypass, fee token drain.

9. **Token-Pool Logic** (rules 117–126) — imbalanced liquidity, reentrancy on remove, fee bypass via direct transfer, K invariant on tax tokens, pool init frontrunning, flash swap callback reentrancy, TWAP manipulation.

10. **Solana Account Validation & Sealevel** (rules 127–140) — missing owner check, missing signer check, account confusion, PDA seed collision, CPI privilege escalation, lamport drain, reinitialization, closing account cleanup, type cosplay, instruction sysvar spoofing.

11. **Economic / Game-Theoretic** — manual review only, no automated rules. Griefing, dust farming, liquidation manipulation, governance spam.

12. **Deployment & Initialization** — front-runnable initialization, factory defaults, constructor vs initializer confusion.

13. **Oracle** — staleness, round completeness, wrong decimal normalization, sequencer uptime.

**Rule building schedule target:**

- Weeks 2–3: Priority batch (rules 1–10) — ecrecover address(0), first depositor inflation, msg.value reuse, encodePacked collision, Merkle leaf/node, oracle staleness, oracle round completeness, uninitialized proxy impl, missing nullifier, public input range.
- Weeks 4–5: Second batch (rules 11–20) — reusable proof, signature mallability, signature without nonce/expiry, rounding direction errors, fee-on-transfer assumptions, transient storage dirty state, double delegatecall confusion, multicall+permit combo, empty returndata as success, proof length not validated.
- Weeks 6–8: Remaining 30 rules at 5/week pace.

---

# APPENDIX D — COMPETITION TEMPLATES

## Template: Vault / Lending / Liquidation

**Day 1: Automated Triage (2–3 hours)** — Run scanner suite, triage output, coverage analysis.

**Day 2: Source Diff (if forked)** — Diff against reference implementation. 30 minutes to identify exact lines to audit. Highest-ROI activity.

**Days 2–5: Manual Review** — Systematic reading by flow. Attack-driven analysis using objectives 1, 5, 6, 7, 11.

**Days 6–7: Invariant Testing** — Write handler + invariants alongside differential fuzz tests. Run overnight.

**Days 8–9: PoC Construction** — Validate candidates, quantify impact, write exploits.

**Day 10: Report** — Write findings, self-red-team, submit.

**Top 5 attacker goals:** (1) steal via share manipulation, (2) break solvency invariant, (3) exploit liquidation threshold, (4) abuse oracle stale/manipulated price, (5) bypass access control on privileged functions.

## Template: Bridge / Cross-Chain / AMM Pool

**Day 1: Automated Triage** — LayerZero-specific Semgrep rules, standard suite.

**Day 2: Source Diff + Architecture Map** — Message flow end-to-end, trust boundaries across chains.

**Days 2–5: Manual Review** — Focus on bridge sender validation, message replay, cross-chain state sync, pool accounting.

**Days 6–7: Multi-Chain Fork Testing** — Fork both source and destination chains in same Foundry test. Differential testing against canonical Uniswap.

**Days 8–9: PoC Construction** — Impact quantification with concrete dollar amounts.

**Day 10: Report and submit.**

**Top 5 attacker goals:** (1) infinite mint / double-spend, (2) proof bypass / message forgery, (3) fund theft via pool manipulation, (4) message loss / stuck funds, (5) fee bypass / rate limit circumvention.

---

# APPENDIX E — ATTACK TREES BY PROTOCOL TYPE

**Vault/ERC-4626:**
```
Exploit vault
├─ First depositor inflation attack
├─ Rounding direction: deposit rounds up shares, withdraw rounds down
├─ Stale totalAssets from unharvested yield
├─ Donate-to-vault to manipulate share price
└─ Preview vs execution divergence
```

**Bridge:**
```
Exploit bridge
├─ Replay message on destination (missing nonce)
├─ Spoof source chain sender (unchecked origin)
├─ Mint on destination without burn on source
├─ Stuck funds via failed message with no retry
└─ Decimal mismatch between chains
```

**Upgradeable System:**
```
Exploit upgrade
├─ Initialize implementation directly (uninitialized proxy)
├─ Front-run upgrade with state manipulation
├─ Race between upgrade tx and reinitializer tx
├─ Storage slot collision after upgrade (shifted layout)
└─ Upgrade to malicious implementation (missing access control)
```

**ZK Protocol:**
```
Break privacy / soundness
├─ Under-constrained circuit (invalid proof accepted)
├─ Nullifier reuse (double-spend)
├─ Public inputs leak private data (privacy break)
├─ Proof replay across contexts (missing domain binding)
└─ Fiat-Shamir transcript manipulation (proof malleability)
```

**Governance:**
```
Governance takeover
├─ Flash loan voting power (no snapshot)
├─ Timelock bypass (zero delay, direct execution)
├─ Proposal ID collision (overwrite legitimate proposal)
├─ Cancel without authorization (grief governance)
└─ Self-upgrade bypass (governor upgrades itself without timelock)
```

---

# APPENDIX F — ADDITIONAL REVIEW DIMENSIONS

These are not always required but top auditors add them when stakes are high.

**Business-logic consistency** — code matches protocol's stated economics? "Works as coded, wrong as designed" issues.

**Frontend/API trust boundaries** — what does the system assume about backend signers, relayers, keepers, off-chain orderbooks, quote services, API-fed parameters, frontend slippage defaults?

**Failure-mode and recovery** — how does it fail? Who notices? How is it paused? How are user funds recovered? Can partial state be reconciled?

**Observability/monitoring** — are key actions emitted as events? Can operators detect replay, stale oracles, failed settlements?

**Abuse cases** — griefing, DoS, toxic dust, forced bad debt socialization, unfair queue positioning, governance spam, keeper censorship, strategic pause/unpause abuse.

**User-journey review** — walk the system as a user: approve → deposit → wait → claim → withdraw → migrate → handle failure → exit during pause/emergency.

**Upgrade/migration-path** — old state to new state migration, one-time conversion scripts, version skew, storage assumptions across releases, users stranded mid-migration.

**Decommissioning/sunset** — how does the protocol shut down safely? How are stranded assets withdrawn? How are strategies unwound?

**Chain-specific** — sequencer downtime, timestamp assumptions, native token semantics, precompile quirks, gas refund assumptions, finality/reorg behavior, bridge/message semantics.

**Auditability** — excessive indirection, hidden delegatecalls, duplicated logic, inconsistent naming, storage spread across modules, undocumented invariants. Poor auditability correlates with missed bugs.

---

# APPENDIX G — WHERE HIGH-SEVERITY BUGS ACTUALLY COME FROM

Across many audits, the highest-value hunting zones:

- Accounting at protocol boundaries
- Liabilities omitted from redemption value
- Async settlement / queue finalization
- Bridge sender/origin validation
- Privilege/configuration abuse
- Upgrade/initializer mistakes
- External dependency assumptions
- Callback/reentrancy at value exits
- Stale oracle / wrong unit normalization
- Preview-vs-execution divergence
- Missing slippage / deadline enforcement (MEV extraction)
- Spot-price oracle manipulation (same-block sandwich)
- Broken liquidation invariants
- Rescue/emergency paths violating user ownership

A strong process is optimized around these, not around "read every line equally."

---

# APPENDIX H — COMMON MISTAKES

1. **Reading by file order** — fingerprint first, then prioritize by risk.
2. **Trusting names too much** — `safeTransfer` isn't always safe, `onlyOwner` isn't always applied.
3. **Forgetting tests** — the existing test suite reveals intended invariants faster than anything else.
4. **Confusing implementation detail with threat surface** — not every internal function is interesting.
5. **Activating every specialist module** — narrow your focus, don't widen.
6. **Not writing down your fingerprint** — if you can't fill the template, you haven't fingerprinted.
7. **Letting detector output define the audit** — detectors are input, not judgment.
8. **Skipping the source diff** — for forked codebases, the diff is the highest-ROI activity.
9. **Writing PoCs too early** — collect hypotheses first, prove later.
10. **Overstating impact** — pre-submission self-red-team catches embarrassing retractions.

---

# APPENDIX I — PROGRESSION LEVELS

**Level 1: Beginner (months 1–2)** — Manual review with scanner triage. No formal verification. Focus on learning patterns.

**Level 2: Intermediate (months 3–6)** — Full pipeline. Add Halmos + Echidna. Scanner library at 50+ rules. Competing for top 10.

**Level 3: Advanced (months 6–12, JSR at Spearbit)** — Full pipeline + multi-ecosystem. Certora specs. Custom Slither detectors. Scanner at 100+ rules. Leading portions of audits.

**Level 4: Expert (year 2+, SR trajectory)** — Full pipeline automated. Scanner at 200+ rules running continuously. Formal verification as standard. New bug class discovery. Training juniors.

---

# APPENDIX J — CHECKLIST SUMMARY

## Phase A — Preparation
- [ ] Scope locked
- [ ] Commit locked
- [ ] Build works
- [ ] Tests run
- [ ] Deployments known
- [ ] Provenance verified

## Phase B — Structural Understanding
- [ ] Contracts mapped
- [ ] Roles mapped
- [ ] Custody points mapped
- [ ] Integrations mapped
- [ ] Upgrade model mapped
- [ ] Fingerprint template filled
- [ ] Decision gate passed

## Phase C — Deep Review
- [ ] All value flows traced
- [ ] Accounting equation reconstructed
- [ ] Trust boundaries reviewed
- [ ] State machine reconstructed
- [ ] Privileged actions reviewed
- [ ] Off-chain / operator / control-plane reviewed
- [ ] MEV / sequencing / ordering reviewed
- [ ] Gas / DoS / scalability reviewed
- [ ] Economic / game-theoretic review done
- [ ] Async/composition analyzed
- [ ] Differential review done (if forked)
- [ ] All 12 objectives applied to relevant components
- [ ] Coverage-gap pass completed

## Phase D — Adversarial Validation
- [ ] Edge cases tested
- [ ] Invariants tested
- [ ] Forks used where relevant
- [ ] Adversarial harnesses run
- [ ] Exploitability confirmed

## Phase E — Reporting & Submission
- [ ] Findings clear with precise root cause
- [ ] Impact justified and quantified
- [ ] PoCs written and passing
- [ ] Fixes actionable
- [ ] Assumptions explicit
- [ ] Self-red-team done
- [ ] Platform-specific formatting correct
- [ ] Severity calibrated to rubric

## Phase F — Fix Verification
- [ ] Fixes validated
- [ ] Regressions checked
- [ ] Deployment checked
- [ ] Knowledge captured

---

*This document synthesizes the complete audit pipeline, tooling taxonomy, scanner rules, attacker objectives, competition templates, and operational knowledge. Update it after every engagement.*
