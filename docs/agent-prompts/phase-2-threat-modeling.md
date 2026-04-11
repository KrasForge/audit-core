# Phase 2 — Threat Modeling

Paste the prompt below into VS Code Agent mode to run threat modeling on a target repository. Fill in the repo path on the first line.

---

## Prompt

```
Target repo: /path/to/target

Run audit-core Phase 2 (Threat Modeling) on the repo above.

### Step 1: Trust Boundary Mapping
Run trust_boundaries.
Read audit://trust-boundaries.json. Identify:
- All external call sites (contract-to-contract, oracle reads, callback hooks)
- Privilege escalation paths (who can reach admin functions?)
- Oracle dependencies (which oracles, freshness checks, fallback logic)
- Inline assembly blocks (unchecked low-level operations)

Run boundary_analysis.
Read audit://boundary-analysis.json. Map cross-boundary trust paths:
- Where does trusted data cross into untrusted context?
- Where does user input flow into privileged operations?
- Which boundaries lack validation?

### Step 2: Environment & Infrastructure
Run environment_audit.
Read audit://environment-audit.json. Check:
- Deployment configuration risks (constructor args, initializer params)
- Compiler version and optimizer settings
- Infrastructure assumptions (chain-specific behavior, block time, gas limits)

### Step 3: Risk Clusters & Attack Trees
Run threat_tooling.
Read audit://threat-model.json. Extract:
- Risk clusters: groups of related vulnerabilities around a theme (e.g., "share price manipulation," "oracle staleness cascade")
- Attack hypotheses: specific attack scenarios with prerequisites and impact
- Attack trees: hierarchical decomposition of objectives → sub-goals → leaf actions

Use llm=True if LLM_BACKEND is configured — this produces richer hypotheses and attack trees.

### Step 4: Invariant Extraction
Run spec_reconstruction.
Read audit://invariants.json. Catalog:
- Protocol invariants stated in documentation or comments
- Implicit invariants inferred from code patterns
- Broken invariants: where code contradicts stated rules
- Untested invariants: rules with no corresponding test

Use llm=True if LLM_BACKEND is configured — this improves invariant discovery from natural language docs.

### Step 5: Review Planning
Run review_planning.
Read audit://review-plan.json. Review the proposed:
- Review lanes (grouped by risk cluster or contract area)
- Lane ordering (highest risk first)
- Tool suggestions per lane

### Step 6: Consolidation
Run threat_outputs.
Read audit://threat-model.json (updated). Verify the consolidated threat model includes:
- All risk clusters with severity estimates
- All invariants (tested, untested, broken)
- Prioritized attack hypotheses
- Review lane assignments

### Summary
Present the threat model:
1. **Top 3 Risk Clusters** — the areas most likely to contain critical vulnerabilities
2. **Key Invariants** — the protocol's core safety properties and whether they're tested
3. **Attack Hypotheses** — the most plausible attack scenarios, ranked by impact × likelihood
4. **Review Lanes** — the recommended ordering for manual review
5. **Trust Assumptions** — what the protocol assumes is true (admin is honest, oracle is fresh, etc.)

Recommend proceeding to Phase 3 (Automated Triage). Highlight which risk clusters should drive triage prioritization.
```

---

## Tools

| Tool | Sub-Phase | Purpose | Output |
|------|-----------|---------|--------|
| `trust_boundaries` | 2.1.1 | External calls, privilege paths, oracles, assembly | `trust-boundaries.json` |
| `boundary_analysis` | 2.1.2 | Cross-boundary trust paths and risk surfaces | `boundary-analysis.json` |
| `environment_audit` | 2.1.3 | Deployment config, compiler, infrastructure risks | `environment-audit.json` |
| `threat_tooling` | 2.1.4 | Risk clusters, hypotheses, attack trees | `threat-model.json` |
| `spec_reconstruction` | 2.3 | Invariants, flow specs from code + docs | `invariants.json` |
| `review_planning` | 2.2 | Lane assignments, sub-phase ordering | `review-plan.json` |
| `threat_outputs` | 2.4 | Final threat-model consolidation | `threat-model.json` |

---

## Input Artifacts

| Artifact | Source | Used By |
|----------|--------|---------|
| `audit://scope.json` | Phase 0 | All tools — defines what's in scope |
| `audit://fingerprint.json` | Phase 1 | Protocol category drives risk cluster templates |
| `audit://actors.json` | Phase 1 | Privilege map feeds trust boundary analysis |
| `audit://value-flow.json` | Phase 1 | Token flows define what's at stake |
| `audit://attack-surface.json` | Phase 1 | Lifecycle events feed attack hypothesis generation |
| `audit://recon.json` | Phase 1 | Historical exploits seed attack trees |

---

## Output Artifacts

| Artifact | Description |
|----------|-------------|
| `audit://trust-boundaries.json` | External calls, privilege paths, oracle deps, assembly |
| `audit://boundary-analysis.json` | Cross-boundary trust paths and validation gaps |
| `audit://environment-audit.json` | Deployment and infrastructure risk assessment |
| `audit://threat-model.json` | Risk clusters, attack hypotheses, attack trees |
| `audit://invariants.json` | Protocol invariants: stated, inferred, broken, untested |
| `audit://review-plan.json` | Review lanes with ordering and tool suggestions |

---

## Risk Cluster Routing

The protocol category from Phase 1 seeds the initial risk cluster set:

| Category | Default Risk Clusters |
|----------|----------------------|
| **Vault / ERC-4626** | Share price manipulation, first depositor inflation, rounding direction, fee-on-transfer desync, preview accuracy |
| **Lending / CDP** | Oracle manipulation → bad debt, interest accrual drift, health factor bypass, liquidation incentive failure, flash-loan-enabled attacks |
| **Bridge / Messaging** | Message replay, ordering violation, finality assumption failure, sequencer dependency, nonce gap exploitation |
| **AMM / DEX** | Spot price oracle usage, sandwich/MEV extraction, LP share dilution, reserve donation attack, TWAP window manipulation |
| **Governance / Timelock** | Flash-loan voting, timelock bypass, proposal validation gaps, vote weight after transfer, emergency procedure abuse |

These are starting points — `threat_tooling` will discover protocol-specific clusters beyond these templates.

---

## Invariant Categories

`spec_reconstruction` extracts invariants in these categories:

| Category | Example |
|----------|---------|
| **Accounting** | `totalAssets() == sum of all deposit balances` |
| **Access Control** | `Only owner can call pause()` |
| **State Transition** | `Cannot withdraw while paused` |
| **Conservation** | `Total shares minted == total shares redeemable` |
| **Ordering** | `Propose → delay → execute (never skip delay)` |
| **Bound** | `Interest rate never exceeds MAX_RATE` |
| **Monotonicity** | `Share price never decreases (excluding fees)` |

Untested invariants from this phase become Phase 5 fuzzing targets.
