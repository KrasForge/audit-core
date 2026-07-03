# audit-core

An end-to-end Web3 security framework: from automated EVM triage and threat modeling to deep stateful fuzzing.

## Overview

`audit-core` is a CLI-driven pipeline that automates the repetitive phases of a smart contract security audit. It progresses through 10 phases — scoping, fingerprinting, threat modeling, static analysis triage, manual review support, dynamic analysis, exploit development, severity triage, reporting, and remediation — each producing structured JSON artefacts that feed into the next.

The framework wraps and orchestrates industry tools (Slither, Aderyn, Mythril, Semgrep, Foundry, Echidna, Medusa, Heimdall, sol2uml, Surya, and others) behind a single CLI, normalizing their output into a unified data model.

## Requirements

- Python ≥ 3.11
- External tools are optional — subcommands degrade gracefully or accept `--skip-tools` when a binary is missing

## Installation

```bash
pip install -e .
```

## Quick Start

```bash
# 1. Scaffold the audit output directory with blank JSON templates
audit-core init ./audit-output

# 2. Auto-populate scope.json from repo metadata
audit-core scope-recon ./target-repo

# 3. Verify commit, submodules, build reproducibility
audit-core provenance-check ./target-repo

# 4. Build, run tests, collect coverage
audit-core environment-setup ./target-repo

# 5. Surface scan — line counts, ERC detection, protocol category
audit-core surface-scan ./target-repo

# 6. Continue through the pipeline…
audit-core control-plane-scan ./target-repo
audit-core value-flow-scan ./target-repo
audit-core trust-boundaries ./target-repo
audit-core standard-static-analyzers ./target-repo
audit-core triage-workflow ./target-repo
```

Each command reads prior artefacts from `<repo>/audit-output/` by default and writes its output JSON there. Override with `--output-dir`.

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
Phase 7  Severity Triage        → severity-prep.json, severity-calibration.json, triaged-findings.json
Phase 8  Reporting              → report-prep.json, report-validation.json,
                                  report.json
Phase 9  Remediation            → remediation.json
```

See [docs/pipeline.md](docs/pipeline.md) for the full data-flow diagram and per-phase internal pipelines.

## CLI Reference

Every subcommand accepts `--output-dir` and most accept `--skip-tools`.

| Command | Alias | Phase | Output |
|---|---|---|---|
| `init` | | — | Scaffold `audit-output/` with blank JSON templates |
| `validate` | `check` | — | Validate `audit-output/` for schema & cross-phase drift |
| `scope-recon` | `s0` | 0.1 | `scope.json` |
| `provenance-check` | `pc` | 0.2 | `provenance.json` |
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
| `trust-boundaries` | `tb` | 2.1.1 | `threat-model.json` |
| `boundary-analysis` | `ba` | 2.1.2 | `threat-model.json` |
| `environment-audit` | `ea` | 2.1.3 | `threat-model.json` |
| `threat-tooling` | `tt` | 2.1.4 | `threat-model.json` |
| `review-planning` | `rp` | 2.2 | `threat-model.json` |
| `spec-reconstruction` | `sr` | 2.3 | `threat-model.json` + `invariants.json` |
| `threat-outputs` | `to` | 2.4 | `threat-model.json` |
| `standard-static-analyzers` | `ssa` | 3.1.1 | `static-analysis.json` |
| `custom-pattern-matching` | `cpm` | 3.1.2 | `static-analysis.json` |
| `bytecode-evm-analysis` | `bea` | 3.1.3 | `static-analysis.json` |
| `viz-arch-extraction` | `vae` | 3.1.4 | `visualizations.json` |
| `coverage-analysis` | `cov` | 3.3 | `coverage-analysis.json` |
| `triage-workflow` | `tw` | 3.2.1 | `triage.json` |
| `cross-referencing` | `xref` | 3.2.2 | `triage.json` |
| `fp-classification` | `fpc` | 3.2.3 | `triage.json` |
| `triage-output` | `tout` | 3.2.4 | `triage.json` |
| `review-prep` | `rwp` | 4A | `review-prep.json` |
| `review-workspace` | `rws` | 4B | `review-workspace.json` |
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

## Output Directory Structure

```
audit-output/
├── p0_scoping/
│   ├── scope.json
│   ├── provenance.json
│   └── target-profile.json
├── p1_fingerprinting/
│   ├── environment.json
│   ├── fingerprint.json
│   ├── actors.json
│   ├── value-flow.json
│   ├── attack-surface.json
│   ├── recon.json
│   ├── visualizations.json
│   ├── graph-analysis.json
│   └── raw/               ← raw tool output
├── p2_threat_modeling/
│   ├── threat-model.json
│   └── invariants.json
├── p3_automated_triage/
│   ├── static-analysis.json
│   ├── triage.json
│   ├── coverage-analysis.json
│   └── visualizations.json
├── p4_manual_review/
│   ├── review-prep.json
│   ├── review-workspace.json
│   ├── findings.json
│   ├── suspicious-sites.json
│   ├── exploit-candidates.json
│   └── untested-invariants.json
├── p5_dynamic_analysis/
│   ├── test-prep.json
│   ├── test-workspace.json
│   └── test-results.json
├── p6_exploit_development/
│   ├── exploit-prep.json
│   ├── exploit-validation.json
│   └── validated-findings.json
├── p7_severity_triage/
│   ├── severity-prep.json
│   ├── severity-calibration.json
│   └── triaged-findings.json
├── p8_reporting/
│   ├── report-prep.json
│   ├── report-validation.json
│   └── report.json
└── p9_remediation/
    └── remediation.json
```

## Data Model

Most JSON artefacts are backed by typed Python dataclasses in [`src/audit_core/models.py`](src/audit_core/models.py). Key top-level models:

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
| `GraphAnalysis` | `graph-analysis.json` | Call graph facts, inheritance patterns, CFG metrics, cross-references |
| `ThreatModel` | `threat-model.json` | Trust boundaries, risk clusters, review queue, hypotheses |
| `Invariants` | `invariants.json` | Accounting, authorization, lifecycle, economic invariants |
| `StaticAnalysis` | `static-analysis.json` | Tool runs and normalized findings |
| `CoverageAnalysis` | `coverage-analysis.json` | Function-level coverage, uncovered lines, gap analysis |
| `Triage` | `triage.json` | Confirmed leads, suspicious items, dismissed items — with DASP-10 categories, confidence scores, per-detector hit rates, and root-cause correlation groups |
| `ReviewPrep` | `review-prep.json` | Transfer sites, auth surface, CVE scan, upgrade checks, gas patterns |
| `ReviewWorkspace` | `review-workspace.json` | Accounting equations, diff targets, MEV surfaces, coverage gaps, fuzz scaffolds, attack checklist, off-chain actors |
| `TestPrep` | `test-prep.json` | Existing suite results, discovered invariants, differential scaffolds |
| `TestWorkspace` | `test-workspace.json` | Handler scaffolds, fuzz campaigns, adversarial mocks |
| `DynamicAnalysisResults` | `test-results.json` | Aggregated test/fuzz results, violations, gas reports |
| `ExploitPrep` | `exploit-prep.json` | Exploit candidates with economics templates |
| `ExploitValidation` | `exploit-validation.json` | Red team checklists, compilation, incentive screens |
| `ValidatedFindings` | `validated-findings.json` | Proven findings and discarded candidates with PoCs and economics |
| `SeverityPrep` | `severity-prep.json` | Impact pre-fill, confidence scoring, platform rubrics |
| `SeverityCalibration` | `severity-calibration.json` | Chain detection, condition annotation, design vs impl |
| `TriagedFindings` | `triaged-findings.json` | Final severity judgment, chained findings, platform overrides |
| `ReportPrep` | `report-prep.json` | Finding IDs, pre-filled write-ups, platform template |
| `ReportValidation` | `report-validation.json` | Hardening flags, completeness, packaging, compliance, disputes |
| `Report` | `report.json` | Executive summary, polished findings, platform format, disputes |
| `Remediation` | `remediation.json` | Fixes, deployment, operational readiness, knowledge capture, scanner health |

## External Tools

The framework orchestrates these tools when available (all optional):

- **Static analysis**: Slither, Aderyn, Wake, Solhint, Mythril, Semgrep
- **AI-assisted static analysis**: Olympix
- **Bytecode**: Heimdall, Panoramix, Ethpector, EVMole, evm-cfg-builder, Ethersolve
- **Visualization**: sol2uml, Surya, Solgraph, Ethersplay
- **Dynamic**: Foundry (forge), Echidna, Medusa, fuzz-utils
- **Formal verification**: Certora, Scribble
- **Metrics**: tokei, cloc, solidity-code-metrics
- **AI/LLM**: Ollama, OpenAI, Anthropic, OpenRouter (via `llm.py` adapter — local-first, optional)
- **Threat modeling**: Threagile, Pytm, Threatspec
- **MCP servers**: mcp-etherscan, mcp-github, mcp-fetch, mcp-evm, mcp-duckduckgo, mcp-alchemy, mcp-dune, mcp-tenderly, mcp-sqlite-kb, context7
- **Other**: Bulloak, git-cliff, erc20-verifier, Trace2Inv, Auditbase

## Phase 3 Triage Pipeline

The automated triage sub-pipeline (3.2.1 → 3.2.4) enriches raw scanner findings with:

- **DASP-10 classification** — every finding is tagged with a vulnerability category (e.g. `DASP-1: Reentrancy`)
- **Root-cause correlation** — findings sharing the same file and DASP category are grouped under a `correlationGroup` to collapse related reports
- **Confidence scoring** — cross-referencing computes a 0.0–1.0 weighted score per finding; strong evidence (attack tree match 0.25, hypothesis 0.20, invariant 0.20) contributes more than weak signals (zero-coverage 0.03), and dismiss reasons reduce the score (−0.15)
- **Per-detector hit rates** — `triage-stats.json` includes precision metrics per detector (confirmed / total), surfacing which scanners produce the most signal

All four dimensions are preserved through the full pipeline: classification → cross-referencing → FP dismissal → final output.

## MCP Server

`audit-core` exposes itself as an MCP (Model Context Protocol) server, allowing LLM agents to drive the full pipeline programmatically:

```bash
# Run the MCP server
audit-core-mcp --output-dir ./audit-output

# Or via Python
python -m audit_core.mcp_server --output-dir ./audit-output
```

All CLI subcommands are available as MCP tools (e.g. `scope_recon`, `surface_scan`, `triage_workflow`).

## Validation

Because each phase reads the JSON artefacts written by earlier phases, a
data-shape mismatch in one artefact can crash a phase several steps later. The
`validate` command surfaces these early — it checks every present artefact
against its canonical template shape plus a set of element-level and
cross-phase invariants (e.g. `topBugClasses` entries must be objects with a
`bugClass` key, a finding's `poc` must be an object, `chains[].addresses` must
be a `{name: address}` map):

```bash
audit-core validate ./audit-output   # alias: audit-core check
```

It exits non-zero if any errors are found, so it can gate a pipeline run. The
same check is exposed as the `validate` MCP tool.

## Testing

```bash
pytest
```

## Documentation

Detailed methodology and per-phase workflow documentation is in [`docs/`](docs/):

- [Pipeline overview](docs/pipeline.md) — full data-flow diagram
- [Complete audit workflow](docs/smart-contract-audit-workflow.md) — end-to-end methodology
- [AI tools](docs/ai-tools.md) — LLM integration points per phase
- [MCP servers](docs/mcp-servers.md) — recommended MCP servers for data fetching
- [MCP pipeline](docs/mcp-pipeline.md) — plan to expose audit-core as an MCP server

## License

[MIT](LICENSE) — Copyright (c) 2026 KrasForge
