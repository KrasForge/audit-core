# audit-core

End-to-end smart contract security automation — from scoping to post-deployment monitoring.

```
  scope → fingerprint → threat-model → triage → review → fuzz → exploit → severity → report → remediate → monitor
```

## What It Does

`audit-core` is an 11-phase pipeline that automates the mechanical work of a smart contract audit. Point it at a repo and it produces structured JSON artefacts at every stage: scope definition, codebase fingerprinting, threat modeling, static analysis triage, manual review prep, dynamic analysis orchestration, exploit development, severity calibration, report generation, remediation tracking, and post-deployment monitoring.

It wraps 30+ industry tools (Slither, Aderyn, Mythril, Semgrep, Foundry, Echidna, Medusa, Heimdall, sol2uml, Surya, cargo-call-stack, Kani, …) behind a single CLI, normalizing their output into a unified data model. Every tool is optional — subcommands degrade gracefully when a binary is missing.

**Key capabilities:**

- **186 CLI subcommands** covering the full audit lifecycle, most with a short alias
- **184 MCP tools** exposing the same pipeline to LLM agents (Copilot, Claude, custom), with opt-in phase-based tool gating (`set_phase`) to narrow the surface, opt-in terse returns (`set_verbosity`), and a signature-level source **`skeleton`** (function bodies elided) so agents read the whole codebase's control surface at a fraction of the tokens
- **Multi-framework** — EVM/Solidity plus pluggable ecosystem packs (Solana, Cairo, Move, CosmWasm, ink!, Soroban/Stellar, Arbitrum Stylus, Fuel/Sway, TON, Cardano/Aiken), with framework-aware fingerprinting, visualization, and analysis
- **Graph analysis** — DOT and Mermaid parsers (call graphs, inheritance, sequence diagrams, flowcharts, classDiagrams), structural fact extraction, cross-referencing, trait hierarchy analysis
- **Composability detection** — read-only reentrancy maps, hook/callback inventory, token compatibility matrix, approval exposure graphs, ERC compliance diffs (behavioral non-compliance beyond selector presence), reentrancy lock scope analysis (cross-function/cross-contract lock gaps, TSTORE bypass patterns)

## External Tools

All optional — the framework orchestrates these when available:

| Category | Tools |
|---|---|
| Static analysis | Slither, Aderyn, Wake, Solhint, Mythril, Semgrep |
| AI-assisted static | Olympix |
| Bytecode | Heimdall, Panoramix, Ethpector, EVMole, evm-cfg-builder, Ethersolve |
| Visualization | sol2uml, Surya, Solgraph, Ethersplay |
| Dynamic | Foundry (forge), Echidna, Medusa, fuzz-utils |
| Formal verification | Certora, Scribble, Kani |
| Metrics | tokei, cloc, solidity-code-metrics |
| Soroban/Stellar | cargo-call-stack, proptest, cargo-fuzz |
| Threat modeling | Threagile, Pytm, Threatspec |
| Other | Bulloak, git-cliff, erc20-verifier, Trace2Inv, Auditbase |

### MCP Data Sources

When running as an MCP server alongside other MCP servers, `audit-core` can leverage:

mcp-etherscan, mcp-github, mcp-fetch, mcp-evm, mcp-duckduckgo, mcp-alchemy, mcp-dune, mcp-tenderly, mcp-sqlite-kb, context7

## Output Directory

```
audit-output/
├── p0_scoping/          scope.json, provenance.json, target-profile.json,
│                        effort-estimate.json, deployment-set.json, sbom.json,
│                        engagement-terms.json, intake.json
├── p1_fingerprinting/   environment.json, fingerprint.json, actors.json,
│                        value-flow.json, attack-surface.json, recon.json,
│                        visualizations.json, graph-analysis.json, raw/
├── p2_threat_modeling/  threat-model.json, invariants.json
├── p3_automated_triage/ static-analysis.json, triage.json,
│                        coverage-analysis.json, visualizations.json
├── p4_manual_review/    review-prep.json, review-workspace.json, findings.json,
│                        suspicious-sites.json, exploit-candidates.json,
│                        untested-invariants.json, async-composition.json,
│                        lifecycle-review.json, business-logic-review.json
├── p5_dynamic_analysis/ test-prep.json, test-workspace.json, test-results.json,
│                        mutation-results.json, gas-dos.json, fork-testing.json
├── p6_exploit_development/ exploit-prep.json, exploit-validation.json,
│                           validated-findings.json, exploit-chains.json
├── p7_severity_triage/  severity-prep.json, severity-calibration.json,
│                        triaged-findings.json
├── p8_reporting/        report-prep.json, report-validation.json, report.json,
│                        disclosure.json
├── p9_remediation/      remediation.json
└── p10_monitoring/      monitoring.json
```

## Data Model

All artefacts are backed by typed Python dataclasses in [`src/audit_core/models.py`](src/audit_core/models.py).

<details>
<summary><strong>Full model reference</strong> (36 models)</summary>

| Model | Artefact | Description |
|---|---|---|
| `ScopeArtefact` | `scope.json` | Engagement metadata, target repo, in-scope files, actors, dependencies |
| `Provenance` | `provenance.json` | Commit verification, submodules, vendored deps, build reproducibility |
| `TargetProfile` | `target-profile.json` | Protocol type, priority objectives, selection criteria |
| `EffortEstimate` | `effort-estimate.json` | nSLOC × complexity staffing model, per-segment days, coverage gate |
| `DeploymentSet` | `deployment-set.json` | Proxy→impl pairs, factories, per-chain instances, unresolved addresses |
| `Sbom` | `sbom.json` | Lockfiles, remappings, pinned/unpinned deps, compiler, advisories |
| `EngagementTerms` | `engagement-terms.json` | NDA, disclosure, safe harbor, testing permissions, RoE gate |
| `Intake` | `intake.json` | Kickoff questionnaire, documentation-readiness gate |
| `Environment` | `environment.json` | Compiler, build, test results, coverage |
| `Fingerprint` | `fingerprint.json` | Protocol category, scope, ERCs, dependencies, test scan, bytecode fingerprints |
| `Actors` | `actors.json` | Privileged roles, trust boundaries, auth model |
| `ValueFlow` | `value-flow.json` | Token surface, custody, fees, MEV exposure, rounding |
| `AttackSurface` | `attack-surface.json` | Async boundaries, lifecycle, timing, invariants, coverage |
| `Recon` | `recon.json` | Previous audits, related exploits, spec drift, git history |
| `Visualizations` | `visualizations.json` | Call graphs, inheritance, storage maps, CFGs, decompilations |
| `GraphAnalysis` | `graph-analysis.json` | Call graph facts, inheritance patterns, CFG metrics, cross-references, trait analysis, upgrade topology |
| `ThreatModel` | `threat-model.json` | Trust boundaries, risk clusters, review queue, hypotheses |
| `Invariants` | `invariants.json` | Accounting, authorization, lifecycle, economic invariants |
| `StaticAnalysis` | `static-analysis.json` | Tool runs and normalized findings |
| `CoverageAnalysis` | `coverage-analysis.json` | Function-level coverage, uncovered lines, gap analysis |
| `Triage` | `triage.json` | Confirmed leads, suspicious, dismissed — DASP-10, confidence, correlation groups |
| `ReviewPrep` | `review-prep.json` | Transfer sites, auth surface, CVE scan, upgrade checks, gas patterns |
| `ReviewWorkspace` | `review-workspace.json` | Accounting equations, diff targets, MEV surfaces, fuzz scaffolds |
| `TestPrep` | `test-prep.json` | Existing suite results, discovered invariants, differential scaffolds |
| `TestWorkspace` | `test-workspace.json` | Handler scaffolds, fuzz campaigns, adversarial mocks |
| `DynamicAnalysisResults` | `test-results.json` | Aggregated test/fuzz results, violations, gas reports |
| `ExploitPrep` | `exploit-prep.json` | Exploit candidates with economics templates |
| `ExploitValidation` | `exploit-validation.json` | Red team checklists, compilation, incentive screens |
| `ValidatedFindings` | `validated-findings.json` | Proven findings with PoCs and economics |
| `SeverityPrep` | `severity-prep.json` | Impact pre-fill, confidence scoring, platform rubrics |
| `SeverityCalibration` | `severity-calibration.json` | Chain detection, condition annotation, design vs impl |
| `TriagedFindings` | `triaged-findings.json` | Final severity, chained findings, platform overrides |
| `ReportPrep` | `report-prep.json` | Finding IDs, pre-filled write-ups, platform template |
| `ReportValidation` | `report-validation.json` | Hardening flags, completeness, packaging, compliance |
| `Report` | `report.json` | Executive summary, polished findings, platform format |
| `Remediation` | `remediation.json` | Fixes, deployment, operational readiness, knowledge capture |
| `Monitoring` | `monitoring.json` | Alert monitors, incident response, continuous re-audit, bug bounty |

</details>

## Testing

```bash
pytest                  # 8900+ tests
pytest -x -q            # stop on first failure
```

## Documentation

Start at the **[documentation index](docs/README.md)** — it catalogs every
detector pass, the numbered methodology vault, agent prompts, domain packs, and
roadmaps. Highlights:

- [Pipeline overview](docs/pipeline.md) — full data-flow diagram
- [Audit workflow](docs/smart-contract-audit-workflow.md) — end-to-end methodology
- [AI tools](docs/ai-tools.md) — LLM integration points per phase
- [MCP pipeline](docs/mcp-pipeline.md) — MCP server architecture
- [MCP servers](docs/mcp-servers.md) — recommended data-source MCP servers
- [Composability detection](docs/composability-detection-roadmap.md) — DeFi composability bug detectors
- [LLM integration](docs/llm-integration-roadmap.md) — LLM-enhanced pipeline phases

## License

[MIT](LICENSE) — Copyright (c) 2026 KrasForge
