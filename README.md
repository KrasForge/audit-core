# audit-core

End-to-end smart contract security automation — from scoping to remediation.

```
  scope → fingerprint → threat-model → triage → review → fuzz → exploit → severity → report → remediate
```

## What It Does

`audit-core` is a 10-phase pipeline that automates the mechanical work of a smart contract audit. Point it at a repo and it produces structured JSON artefacts at every stage: scope definition, codebase fingerprinting, threat modeling, static analysis triage, manual review prep, dynamic analysis orchestration, exploit development, severity calibration, report generation, and remediation tracking.

It wraps 30+ industry tools (Slither, Aderyn, Mythril, Semgrep, Foundry, Echidna, Medusa, Heimdall, sol2uml, Surya, cargo-call-stack, Kani, …) behind a single CLI, normalizing their output into a unified data model. Every tool is optional — subcommands degrade gracefully when a binary is missing.

**Key capabilities:**

- **58 CLI subcommands** covering the full audit lifecycle, each with a short alias
- **53 MCP tools** exposing the same pipeline to LLM agents (Copilot, Claude, custom)
- **Multi-framework** — EVM/Solidity and Soroban/Stellar Rust, with framework-aware fingerprinting, visualization, and analysis
- **Graph analysis** — DOT and Mermaid parsers (call graphs, inheritance, sequence diagrams, flowcharts, classDiagrams), structural fact extraction, cross-referencing, trait hierarchy analysis
- **Composability detection** — read-only reentrancy maps, hook/callback inventory, token compatibility matrix, approval exposure graphs, ERC compliance diffs, reentrancy lock scope analysis
- **LLM integration** — optional threat hypothesis generation, invariant extraction, triage reasoning, PoC scaffolding, Semgrep rule generation, report drafting (Ollama, OpenAI, Anthropic, OpenRouter)
- **Triage enrichment** — DASP-10 classification, root-cause correlation, 0.0–1.0 confidence scoring, per-detector hit rates

## Requirements

- Python ≥ 3.11
- External tools are optional — pass `--skip-tools` when a binary is missing

## Installation

```bash
pip install -e .
```

## Quick Start

```bash
# Scaffold blank JSON templates
audit-core init ./audit-output

# Phase 0 — Scoping
audit-core scope-recon ./target-repo
audit-core provenance-check ./target-repo

# Phase 1 — Fingerprinting
audit-core environment-setup ./target-repo
audit-core surface-scan ./target-repo
audit-core control-plane-scan ./target-repo
audit-core value-flow-scan ./target-repo

# Phase 2 — Threat Modeling
audit-core trust-boundaries ./target-repo
audit-core threat-tooling ./target-repo
audit-core spec-reconstruction ./target-repo

# Phase 3 — Automated Triage
audit-core standard-static-analyzers ./target-repo
audit-core triage-workflow ./target-repo

# Phases 4–9 — Review, Fuzz, Exploit, Severity, Report, Remediate
audit-core review-prep ./target-repo
audit-core test-prep ./target-repo
audit-core exploit-prep ./target-repo
audit-core severity-prep ./target-repo
audit-core report-prep ./target-repo
audit-core remediation-check ./target-repo
```

Each command reads prior artefacts from `<repo>/audit-output/` and writes its output there. Override with `--output-dir`.

## Pipeline

```
Phase 0  Scoping               → scope.json, provenance.json, target-profile.json
Phase 1  Fingerprinting        → environment.json, fingerprint.json, actors.json,
                                  value-flow.json, attack-surface.json, recon.json,
                                  visualizations.json, graph-analysis.json
Phase 2  Threat Modeling        → threat-model.json, invariants.json
Phase 3  Automated Triage       → static-analysis.json, triage.json,
                                  coverage-analysis.json, visualizations.json
Phase 4  Manual Review          → review-prep.json, review-workspace.json,
                                  findings.json, suspicious-sites.json,
                                  exploit-candidates.json, untested-invariants.json
Phase 5  Dynamic Analysis       → test-prep.json, test-workspace.json,
                                  test-results.json
Phase 6  Exploit Development    → exploit-prep.json, exploit-validation.json,
                                  validated-findings.json
Phase 7  Severity Triage        → severity-prep.json, severity-calibration.json,
                                  triaged-findings.json
Phase 8  Reporting              → report-prep.json, report-validation.json,
                                  report.json
Phase 9  Remediation            → remediation.json
```

Each phase's artefacts feed into the next. See [docs/pipeline.md](docs/pipeline.md) for the full data-flow diagram.

## MCP Server

`audit-core` exposes 53 tools and all JSON artefacts as resources via [MCP](https://modelcontextprotocol.io), letting LLM agents orchestrate audits programmatically:

```bash
audit-core-mcp --output-dir ./audit-output
```

Add to your VS Code MCP config:

```json
{
  "servers": {
    "audit-core": {
      "command": "audit-core-mcp",
      "args": ["--output-dir", "./audit-output"]
    }
  }
}
```

Every CLI subcommand has a corresponding MCP tool (`scope_recon`, `surface_scan`, `triage_workflow`, …). Artefact resources update automatically as the pipeline runs.

## LLM Integration

Optional LLM calls can be embedded directly in pipeline functions. Pass `--llm` to supported subcommands.

| Backend | Default Model | Config |
|---|---|---|
| Ollama | `deepseek-r1:14b` | `LLM_BACKEND=ollama` |
| OpenAI | `gpt-4o-mini` | `LLM_BACKEND=openai LLM_API_KEY=…` |
| Anthropic | `claude-sonnet-4-20250514` | `LLM_BACKEND=anthropic LLM_API_KEY=…` |
| OpenRouter | `deepseek/deepseek-r1` | `LLM_BACKEND=openrouter LLM_API_KEY=…` |

LLM-enhanced phases: threat hypothesis generation, invariant extraction, triage reasoning, PoC scaffolding, Semgrep rule generation, severity calibration, report drafting, spec-drift detection. All degrade gracefully without an LLM backend.

## CLI Reference

Every subcommand accepts `--output-dir` and most accept `--skip-tools`.

<details>
<summary><strong>Phase 0 — Scoping</strong> (2 commands)</summary>

| Command | Alias | Phase | Output |
|---|---|---|---|
| `init` | | — | Scaffold `audit-output/` with blank JSON templates |
| `scope-recon` | `s0` | 0.1 | `scope.json` |
| `provenance-check` | `pc` | 0.2 | `provenance.json` |

</details>

<details>
<summary><strong>Phase 1 — Fingerprinting</strong> (19 commands)</summary>

| Command | Alias | Phase | Output |
|---|---|---|---|
| `environment-setup` | `env` | 1.1 | `environment.json` |
| `surface-scan` | `ss` | 1.2.1 | `fingerprint.json` |
| `control-plane-scan` | `cp` | 1.2.2 | `actors.json` |
| `value-flow-scan` | `vf` | 1.2.3 | `value-flow.json` |
| `dependency-scan` | `ds` | 1.2.4 | `fingerprint.json` (dependencies) |
| `test-scan` | `ts` | 1.2.5 | `fingerprint.json` (testScan) |
| `metadata-fingerprint` | `mf` | 1.3.1 | `fingerprint.json` (metadataFingerprints) |
| `selector-fingerprint` | `sf` | 1.3.2 | `fingerprint.json` (selectorFingerprints) |
| `abi-fingerprint` | `af` | 1.3.3 | `fingerprint.json` (abiFingerprints) |
| `structural-fingerprint` | `rf` | 1.3.4 | `fingerprint.json` (structuralFingerprints) |
| `similarity-fingerprint` | `cf` | 1.3.5 | `fingerprint.json` (similarityFingerprints) |
| `fingerprinting-questions` | `fq` | 1.4 | `attack-surface.json` |
| `forge-coverage` | `fc` | 1.5.1 | `attack-surface.json` (testCoverage) |
| `hardhat-coverage` | `hc` | 1.5.2 | `attack-surface.json` (testCoverage) |
| `doc-recon` | `recon` | 1.6 | `recon.json` |
| `source-level-viz` | `slv` | 1.7.1 | `visualizations.json` |
| `storage-layout-viz` | `stv` | 1.7.2 | `visualizations.json` |
| `bytecode-arch-viz` | `bav` | 1.7.3 | `visualizations.json` |
| `graph-analysis` | `ga` | 1.7.5 | `graph-analysis.json` |

</details>

<details>
<summary><strong>Phase 2 — Threat Modeling</strong> (7 commands)</summary>

| Command | Alias | Phase | Output |
|---|---|---|---|
| `trust-boundaries` | `tb` | 2.1.1 | `threat-model.json` |
| `boundary-analysis` | `ba` | 2.1.2 | `threat-model.json` |
| `environment-audit` | `ea` | 2.1.3 | `threat-model.json` |
| `threat-tooling` | `tt` | 2.1.4 | `threat-model.json` |
| `review-planning` | `rp` | 2.2 | `threat-model.json` |
| `spec-reconstruction` | `sr` | 2.3 | `threat-model.json` + `invariants.json` |
| `threat-outputs` | `to` | 2.4 | `threat-model.json` |

</details>

<details>
<summary><strong>Phase 3 — Automated Triage</strong> (8 commands)</summary>

| Command | Alias | Phase | Output |
|---|---|---|---|
| `standard-static-analyzers` | `ssa` | 3.1.1 | `static-analysis.json` |
| `custom-pattern-matching` | `cpm` | 3.1.2 | `static-analysis.json` |
| `bytecode-evm-analysis` | `bea` | 3.1.3 | `static-analysis.json` |
| `viz-arch-extraction` | `vae` | 3.1.4 | `visualizations.json` |
| `triage-workflow` | `tw` | 3.2.1 | `triage.json` |
| `cross-referencing` | `xref` | 3.2.2 | `triage.json` |
| `fp-classification` | `fpc` | 3.2.3 | `triage.json` |
| `triage-output` | `tout` | 3.2.4 | `triage.json` |
| `coverage-analysis` | `cov` | 3.3 | `coverage-analysis.json` |

</details>

<details>
<summary><strong>Phases 4–9 — Review through Remediation</strong> (21 commands)</summary>

| Command | Alias | Phase | Output |
|---|---|---|---|
| `review-prep` | `rwp` | 4A | `review-prep.json` |
| `review-workspace` | `rws` | 4B | `review-workspace.json` |
| `add-finding` | `adf` | 4C | `findings.json` |
| `add-suspicious-site` | `ass` | 4C | `suspicious-sites.json` |
| `promote-candidate` | `prc` | 4C | `exploit-candidates.json` |
| `add-untested-invariant` | `aui` | 4C | `untested-invariants.json` |
| `test-prep` | `tp` | 5A | `test-prep.json` |
| `test-workspace` | `twk` | 5B | `test-workspace.json` |
| `test-results` | `tr` | 5C | `test-results.json` |
| `exploit-prep` | `ep` | 6A | `exploit-prep.json` |
| `exploit-validation` | `ev` | 6B | `exploit-validation.json` |
| `validated-findings` | `vfi` | 6C | `validated-findings.json` |
| `severity-prep` | `sp` | 7A | `severity-prep.json` |
| `severity-calibration` | `sc` | 7B | `severity-calibration.json` |
| `severity-triage` | `st` | 7C | `triaged-findings.json` |
| `report-prep` | `rep` | 8A | `report-prep.json` |
| `report-validation` | `rv` | 8B | `report-validation.json` |
| `report-write` | `rw` | 8C | `report.json` |
| `remediation-check` | `rc` | 9A | `remediation.json` |

</details>

## Composability Detection

Built-in detectors for DeFi composability bugs — the vulnerability class behind the largest exploits (Curve, Balancer, Euler):

| Detector | What It Catches |
|---|---|
| Read-only reentrancy surface map | View functions returning stale state during callbacks |
| Hook & callback inventory | Every code path where external contracts gain execution control |
| Token compatibility matrix | Per-function checks for fee-on-transfer, rebasing, ERC-777, zero-decimal, pausable, blocklist tokens |
| Return value assumption analysis | Discarded return values, manipulation-sensitive external reads |
| Approval exposure graph | Infinite approvals to upgradeable contracts, leftover approvals, approval chains |
| External state dependency tracking | Unvalidated oracle reads, flash-loan-manipulable price feeds |
| ERC compliance diff | Behavioral non-compliance beyond selector presence (rounding, events, return types) |
| Reentrancy lock scope analysis | Cross-function/cross-contract lock gaps, TSTORE bypass patterns |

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
├── p0_scoping/          scope.json, provenance.json, target-profile.json
├── p1_fingerprinting/   environment.json, fingerprint.json, actors.json,
│                        value-flow.json, attack-surface.json, recon.json,
│                        visualizations.json, graph-analysis.json, raw/
├── p2_threat_modeling/  threat-model.json, invariants.json
├── p3_automated_triage/ static-analysis.json, triage.json,
│                        coverage-analysis.json, visualizations.json
├── p4_manual_review/    review-prep.json, review-workspace.json, findings.json,
│                        suspicious-sites.json, exploit-candidates.json,
│                        untested-invariants.json
├── p5_dynamic_analysis/ test-prep.json, test-workspace.json, test-results.json
├── p6_exploit_development/ exploit-prep.json, exploit-validation.json,
│                           validated-findings.json
├── p7_severity_triage/  severity-prep.json, severity-calibration.json,
│                        triaged-findings.json
├── p8_reporting/        report-prep.json, report-validation.json, report.json
└── p9_remediation/      remediation.json
```

## Data Model

All artefacts are backed by typed Python dataclasses in [`src/audit_core/models.py`](src/audit_core/models.py).

<details>
<summary><strong>Full model reference</strong> (30 models)</summary>

| Model | Artefact | Description |
|---|---|---|
| `ScopeArtefact` | `scope.json` | Engagement metadata, target repo, in-scope files, actors, dependencies |
| `Provenance` | `provenance.json` | Commit verification, submodules, vendored deps, build reproducibility |
| `TargetProfile` | `target-profile.json` | Protocol type, priority objectives, selection criteria |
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

</details>

## Testing

```bash
pytest                  # 4200+ tests
pytest -x -q            # stop on first failure
```

## Documentation

- [Pipeline overview](docs/pipeline.md) — full data-flow diagram
- [Audit workflow](docs/smart-contract-audit-workflow.md) — end-to-end methodology
- [AI tools](docs/ai-tools.md) — LLM integration points per phase
- [MCP pipeline](docs/mcp-pipeline.md) — MCP server architecture
- [MCP servers](docs/mcp-servers.md) — recommended data-source MCP servers
- [Composability detection](docs/composability-detection-roadmap.md) — DeFi composability bug detectors
- [LLM integration](docs/llm-integration-roadmap.md) — LLM-enhanced pipeline phases

## License

[MIT](LICENSE) — Copyright (c) 2026 KrasForge
