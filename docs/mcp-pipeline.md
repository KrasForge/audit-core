# audit-core as an MCP Server

Plan to expose the audit-core pipeline as an MCP server, allowing LLM agents to orchestrate smart contract audits.

---

## Why

The pipeline's current architecture is already 90% MCP-compatible:

1. **Each phase function returns a dataclass with `.to_dict()`** — that's the tool response
2. **Each CLI subcommand has typed inputs** (`--dir`, `--scope`, `--fingerprint` JSON paths) — that's the tool input schema
3. **JSON artifacts on disk** — those are MCP resources

The missing 10% is a thin server wrapper that registers subcommands as tools and artifacts as resources.

---

## Architecture

```
┌─────────────────────────────────────────────────┐
│  LLM Agent (Copilot, Claude, custom)            │
│  Reads artifacts, decides next phase, adapts     │
└────────────────┬────────────────────────────────┘
                 │ MCP protocol (stdio/SSE)
┌────────────────▼────────────────────────────────┐
│  audit-core MCP server  (~1400 lines)           │
│  ┌─────────────────────────────────────────┐    │
│  │ Tools (one per subcommand)              │    │
│  │  fingerprint, threat-tooling, coverage, │    │
│  │  severity-prep, report-prep, ...        │    │
│  └─────────────────────────────────────────┘    │
│  ┌─────────────────────────────────────────┐    │
│  │ Resources (one per artifact)            │    │
│  │  fingerprint.json, threat-model.json,   │    │
│  │  static-analysis.json, ...              │    │
│  └─────────────────────────────────────────┘    │
│                    │                             │
│  Calls existing orchestrator functions directly  │
│  No code changes to phase modules               │
└─────────────────────────────────────────────────┘
```

---

## Tool Mapping

Each CLI subcommand becomes an MCP tool. The tool handler calls the same orchestrator function the CLI uses. Some granular CLI subcommands are bundled into composite MCP tools for a better agent experience (noted below).

### Phase 0 — Scoping

| MCP Tool | CLI Command | Phase | Returns |
|---|---|---|---|
| `scope_recon` | `scope-recon` | 0.1 | `ScopeRecon.to_dict()` → scope.json |
| `provenance_check` | `provenance-check` | 0.2 | `Provenance.to_dict()` → provenance.json |

### Phase 1 — Fingerprinting

| MCP Tool | CLI Command | Phase | Returns |
|---|---|---|---|
| `environment_setup` | `environment-setup` | 1.1 | `Environment.to_dict()` → environment.json |
| `surface_scan` | `surface-scan` | 1.2.1 | `Fingerprint.to_dict()` → fingerprint.json |
| `control_plane_scan` | `control-plane-scan` | 1.2.2 | `Actors.to_dict()` → actors.json |
| `value_flow_scan` | `value-flow-scan` | 1.2.3 | `ValueFlow.to_dict()` → value-flow.json |
| `dependency_scan` | `dependency-scan` | 1.2.4 | Dependencies merged → fingerprint.json |
| `test_scan` | `test-scan` | 1.2.5 | Test scan merged → fingerprint.json |
| `metadata_fingerprint` | `metadata-fingerprint` | 1.3.1 | Metadata merged → fingerprint.json |
| `selector_fingerprint` | `selector-fingerprint` | 1.3.2 | Selectors merged → fingerprint.json |
| `abi_fingerprint` | `abi-fingerprint` | 1.3.3 | ABI patterns merged → fingerprint.json |
| `structural_fingerprint` | `structural-fingerprint` | 1.3.4 | Structural hashes merged → fingerprint.json |
| `similarity_fingerprint` | `similarity-fingerprint` | 1.3.5 | Similarity scores merged → fingerprint.json |
| `fingerprinting_questions` | `fingerprinting-questions` | 1.4 | `AttackSurface.to_dict()` → attack-surface.json |
| `forge_coverage` | `forge-coverage` | 1.5.1 | Coverage merged → attack-surface.json |
| `hardhat_coverage` | `hardhat-coverage` | 1.5.2 | Coverage merged → attack-surface.json |
| `doc_recon` | `doc-recon` | 1.6 | `Recon.to_dict()` → recon.json |
| `source_level_arch_viz` | `source-level-arch-viz` | 1.7.1 | `Visualizations.to_dict()` → visualizations.json |
| `storage_layout_viz` | `storage-layout-viz` | 1.7.2 | `Visualizations.to_dict()` → visualizations.json |
| `bytecode_arch_viz` | `bytecode-arch-viz` | 1.7.3 | `Visualizations.to_dict()` → visualizations.json |

### Phase 2 — Threat Modeling

| MCP Tool | CLI Command | Phase | Returns |
|---|---|---|---|
| `trust_boundaries` | `trust-boundaries` | 2.1.1 | `TrustBoundaries.to_dict()` merged → threat-model.json |
| `boundary_analysis` | `boundary-analysis` | 2.1.2 | `BoundaryAnalysis.to_dict()` merged → threat-model.json |
| `environment_audit` | `environment-audit` | 2.1.3 | `EnvironmentAudit.to_dict()` merged → threat-model.json |
| `threat_tooling` | `threat-tooling` | 2.1.4 | `ThreatTooling.to_dict()` merged → threat-model.json |
| `review_planning` | `review-planning` | 2.2 | `ReviewPlanning.to_dict()` merged → threat-model.json |
| `spec_reconstruction` | `spec-reconstruction` | 2.3 | threat-model.json + `Invariants.to_dict()` → invariants.json |
| `threat_outputs` | `threat-outputs` | 2.4 | `ThreatOutputs.to_dict()` merged → threat-model.json |

### Phase 3 — Automated Triage

| MCP Tool | CLI Command | Phase | Returns |
|---|---|---|---|
| `standard_static_analyzers` | `standard-static-analyzers` | 3.1 | `StaticAnalysis.to_dict()` → static-analysis.json + visualizations.json |
| `triage_workflow` | `triage-workflow` | 3.2 | `Triage.to_dict()` → triage.json |
| `coverage_analysis` | `coverage-analysis` | 3.3 | Coverage data → coverage-analysis.json |

> `standard_static_analyzers` bundles CLI subcommands `standard-static-analyzers`, `custom-pattern-matching`, `bytecode-evm-analysis`, and `viz-arch-extraction` into a single tool.
>
> `triage_workflow` bundles CLI subcommands `triage-workflow`, `cross-referencing`, `fp-classification`, and `triage-output` into a single tool.

### Phase 4 — Manual Review

| MCP Tool | CLI Command | Phase | Returns |
|---|---|---|---|
| `review_prep` | `review-prep` | 4A | `ReviewPrep.to_dict()` → review-prep.json |
| `review_workspace` | `review-workspace` | 4B | `ReviewWorkspace.to_dict()` → review-workspace.json |
| `add_finding` | `add-finding` | 4C | `ManualFindings.to_dict()` → findings.json |
| `add_suspicious_site` | `add-suspicious-site` | 4C | `SuspiciousSites.to_dict()` → suspicious-sites.json |
| `promote_to_exploit_candidate` | `promote-candidate` | 4C | `ReviewExploitCandidates.to_dict()` → exploit-candidates.json |
| `add_untested_invariant` | `add-untested-invariant` | 4C | `UntestedInvariants.to_dict()` → untested-invariants.json |

### Phase 5 — Dynamic Analysis

| MCP Tool | CLI Command | Phase | Returns |
|---|---|---|---|
| `test_prep` | `test-prep` | 5A | `TestPrep.to_dict()` → test-prep.json |
| `test_workspace` | `test-workspace` | 5B | `TestWorkspace.to_dict()` → test-workspace.json |
| `test_results` | `test-results` | 5C | `TestResults.to_dict()` → test-results.json |

### Phase 6 — Exploit Development

| MCP Tool | CLI Command | Phase | Returns |
|---|---|---|---|
| `exploit_prep` | `exploit-prep` | 6A | `ExploitPrep.to_dict()` → exploit-prep.json |
| `exploit_validation` | `exploit-validation` | 6B | `ExploitValidation.to_dict()` → exploit-validation.json |
| `validated_findings` | `validated-findings` | 6C | `ValidatedFindings.to_dict()` → validated-findings.json |

### Phase 7 — Severity Triage

| MCP Tool | CLI Command | Phase | Returns |
|---|---|---|---|
| `severity_prep` | `severity-prep` | 7A | `SeverityPrep.to_dict()` → severity-prep.json |
| `severity_calibration` | `severity-calibration` | 7B | `SeverityCalibration.to_dict()` → severity-calibration.json |
| `severity_triage` | `severity-triage` | 7C | `SeverityJudgment.to_dict()` → triaged-findings.json |

### Phase 8 — Reporting

| MCP Tool | CLI Command | Phase | Returns |
|---|---|---|---|
| `report_prep` | `report-prep` | 8A | `ReportPrep.to_dict()` → report-prep.json |
| `report_validation` | `report-validation` | 8B | `ReportValidation.to_dict()` → report-validation.json |
| `report_write` | `report-write` | 8C | `Report.to_dict()` → report.json |

### Phase 9 — Remediation

| MCP Tool | CLI Command | Phase | Returns |
|---|---|---|---|
| `remediation_check` | `remediation-check` | 9A | `Remediation.to_dict()` → remediation.json |

### Utility

| MCP Tool | Purpose |
|---|---|
| `list_external_servers` | List complementary MCP servers (GitHub, Etherscan, fetch, etc.) with tier filtering |
| `check_external_server_env` | Check which external servers have their required env vars set |

### Tool Input Schema

Each tool accepts:

```json
{
  "repo": "/path/to/target-repo",
  "output_dir": "/path/to/audit-output",
  "skip_tools": false
}
```

Only `repo` is required. `output_dir` defaults to `<repo>/audit-output`. `skip_tools` skips external tool execution (Slither, Aderyn, etc.) — useful for testing or when tools are unavailable.

Upstream artifacts (`scope.json`, `fingerprint.json`, etc.) are loaded automatically from the output directory via `_upstream()`. The agent does not need to pass artifact paths explicitly.

---

## Resource Mapping

Each JSON artifact is exposed as a readable MCP resource via the `audit://{artifact}` URI template.

### Phase 0 — Scoping

| Resource URI | File | Description |
|---|---|---|
| `audit://scope.json` | `p0_scoping/scope.json` | Target, in-scope files, dependencies, upgrade model |
| `audit://provenance.json` | `p0_scoping/provenance.json` | Commit verification, submodules, build reproducibility |
| `audit://target-profile.json` | `p0_scoping/target-profile.json` | Protocol type, objectives, competitive edge |

### Phase 1 — Fingerprinting

| Resource URI | File | Description |
|---|---|---|
| `audit://environment.json` | `p1_fingerprinting/environment.json` | Compiler, framework, build, tests |
| `audit://fingerprint.json` | `p1_fingerprinting/fingerprint.json` | Protocol category, ERCs, nSLOC, scope, dependencies, metadata, selectors, ABI, structural, similarity |
| `audit://actors.json` | `p1_fingerprinting/actors.json` | Privileged roles, auth model |
| `audit://value-flow.json` | `p1_fingerprinting/value-flow.json` | Token surface, custody, fees, MEV |
| `audit://attack-surface.json` | `p1_fingerprinting/attack-surface.json` | Lifecycle risks, coverage, dependencies |
| `audit://recon.json` | `p1_fingerprinting/recon.json` | Previous audits, exploits, spec-drift, git history |
| `audit://visualizations.json` | `p1_fingerprinting/visualizations.json` | Call graphs, inheritance, control flow, decompilations |

### Phase 2 — Threat Modeling

| Resource URI | File | Description |
|---|---|---|
| `audit://threat-model.json` | `p2_threat_modeling/threat-model.json` | Trust boundaries, risk clusters, hypotheses, review plan |
| `audit://invariants.json` | `p2_threat_modeling/invariants.json` | Accounting, auth, lifecycle, economic invariants |

### Phase 3 — Automated Triage

| Resource URI | File | Description |
|---|---|---|
| `audit://static-analysis.json` | `p3_automated_triage/static-analysis.json` | Tool runs and findings |
| `audit://triage.json` | `p3_automated_triage/triage.json` | Confirmed, suspicious, dismissed |
| `audit://coverage-analysis.json` | `p3_automated_triage/coverage-analysis.json` | Line/branch/function coverage gaps |
| `audit://p3-visualizations.json` | `p3_automated_triage/visualizations.json` | CFGs, storage maps, decompilations (Phase 3) |

### Phase 4 — Manual Review

| Resource URI | File | Description |
|---|---|---|
| `audit://review-prep.json` | `p4_manual_review/review-prep.json` | Transfer sites, auth, CVEs, gas patterns |
| `audit://review-workspace.json` | `p4_manual_review/review-workspace.json` | Accounting, diff targets, MEV, fuzz scaffolds |
| `audit://findings.json` | `p4_manual_review/findings.json` | All findings from 14 manual review lanes |
| `audit://suspicious-sites.json` | `p4_manual_review/suspicious-sites.json` | Not yet confirmed, manual triage needed |
| `audit://exploit-candidates.json` | `p4_manual_review/exploit-candidates.json` | Ready for Phase 6 PoC construction |
| `audit://untested-invariants.json` | `p4_manual_review/untested-invariants.json` | Need dynamic testing in Phase 5 |

### Phase 5 — Dynamic Analysis

| Resource URI | File | Description |
|---|---|---|
| `audit://test-prep.json` | `p5_dynamic_analysis/test-prep.json` | Suite results, invariants, scaffolds |
| `audit://test-workspace.json` | `p5_dynamic_analysis/test-workspace.json` | Fuzz campaigns, mocks |
| `audit://test-results.json` | `p5_dynamic_analysis/test-results.json` | Run outcomes, violations, coverage |

### Phase 6 — Exploit Development

| Resource URI | File | Description |
|---|---|---|
| `audit://exploit-prep.json` | `p6_exploit_development/exploit-prep.json` | Candidates with economics |
| `audit://exploit-validation.json` | `p6_exploit_development/exploit-validation.json` | Checklists, incentives |
| `audit://validated-findings.json` | `p6_exploit_development/validated-findings.json` | Proven/discarded with PoCs and economics |

### Phase 7 — Severity Triage

| Resource URI | File | Description |
|---|---|---|
| `audit://severity-prep.json` | `p7_severity_triage/severity-prep.json` | Impact, confidence, rubrics |
| `audit://severity-calibration.json` | `p7_severity_triage/severity-calibration.json` | Chains, conditions, design vs impl |
| `audit://triaged-findings.json` | `p7_severity_triage/triaged-findings.json` | Final severity, impact, economics |

### Phase 8 — Reporting

| Resource URI | File | Description |
|---|---|---|
| `audit://report-prep.json` | `p8_reporting/report-prep.json` | Finding IDs, write-ups, template |
| `audit://report-validation.json` | `p8_reporting/report-validation.json` | Hardening, completeness, compliance, disputes |
| `audit://report.json` | `p8_reporting/report.json` | Final audit report with executive summary and findings |

### Phase 9 — Remediation

| Resource URI | File | Description |
|---|---|---|
| `audit://remediation.json` | `p9_remediation/remediation.json` | Fixes, deployment, readiness, knowledge |

---

## Killer Use Case: Agent-Driven B-Tier Phases

The pipeline has three tiers per phase:

- **A-tier (automated)** — deterministic, runs tools, produces structured output
- **B-tier (semi-automated)** — requires judgment between steps
- **C-tier (manual)** — pure auditor work

Currently the B-tier phases require the auditor to manually bridge between A-tier output and C-tier input. With MCP, an LLM agent can drive the B-tier:

### Example: Agent-Driven Audit Flow

```
1. Agent calls `surface_scan` → reads fingerprint.json
2. Sees upgradeModel: "UUPS", ercsDetected: ["ERC-4626"]
   → Decides to prioritize upgrade safety + ERC-4626 differential scaffolds

3. Agent calls `threat_tooling` → reads threat-model.json
4. Sees high-risk cluster around oracle dependencies
   → Prioritizes coverage-analysis on oracle-related contracts

5. Agent calls `standard_static_analyzers` → reads static-analysis.json
6. Cross-references findings against risk clusters
   → Promotes oracle-related findings, dismisses low-risk informational

7. Agent calls `severity_prep` → reads severity-prep.json
8. Flags findings where permissionless && directTheft as Critical candidates
   → Pre-fills triage questions for auditor review
```

The agent does what the auditor currently does manually: read intermediate artifacts, make routing decisions, and adapt the pipeline based on what each phase reveals.

---

## Implementation Plan

### Phase 1: Minimal Server ✅

```
src/audit_core/mcp_server.py  (~3550 lines)
├── 104 tools (one per pipeline step, composite where it improves agent UX)
├── 35 resources via audit://{artifact} URI template
├── 2 utility tools (list_external_servers, check_external_server_env)
├── 8 external MCP server definitions (GitHub, Etherscan, fetch, EVM, DDG, Alchemy, Dune, SQLite)
├── Input validation via typed function signatures
├── Automatic upstream artifact loading via _upstream()
└── Response formatting via .to_dict() + JSON + Markdown rendering
```

**No changes to existing phase modules.** Pure additive layer. Significantly exceeds the original ~200 line estimate due to full pipeline coverage across all 10 phases.

### Phase 2: Agent Prompts ✅

```
docs/agent-prompts/
├── audit-orchestrator.md      # System prompt for full pipeline agent
├── triage-agent.md            # Focused on P3 triage decisions
├── severity-agent.md          # Focused on P7 severity calibration
└── report-agent.md            # Focused on P8 report writing
```

Structured system prompts that teach the agent how to use the tools and read the artifacts. Each prompt includes tool inventory, artifact reading instructions, execution flow, decision logic, and output format.

### Phase 3: Adaptive Routing ✅

Conditional logic added to all four agent prompts:

- **Protocol category** → per-category routing in orchestrator, triage promotion rules, severity floors, executive summary focus
- **Upgrade model** → upgrade safety checks in orchestrator, triage auto-promote rules, severity minimums, report assumptions section
- **ERC detection** → ERC-specific tool activation, triage adjustments, severity tables, dedicated report subsections
- **Risk cluster distribution** → cross-referencing priority matrix in triage, severity signal aggregation
- **Coverage gaps** → coverage-adjusted triage classification, confidence modifiers in severity, methodology section in report
- **Cross-phase feedback loops** → backward/forward artifact references in orchestrator
- **Recon signals** → historical exploit calibration in triage and severity, context sections in report
- **External server routing** → phase-specific external MCP server activation in orchestrator
- **TVL-scaled impact** → value-flow-based severity sizing
- **Platform-adaptive formatting** → platform × category report customization

---

## What Stays as Subprocess

The MCP server does NOT wrap Slither, Aderyn, Mythril, Foundry, etc. Those remain subprocess calls inside the phase modules. The MCP server exposes the *orchestrator functions* — which internally call subprocess tools and return structured results.

```
LLM Agent
  → MCP tool: standard_static_analyzers
    → orchestrator function: run_standard_static_analyzers()
      → subprocess: slither --json -
      → subprocess: aderyn --output json
      → subprocess: mythril -o json
      → subprocess: semgrep --json
    → returns: StaticAnalysis.to_dict()
```

The agent sees one tool that returns normalized findings. The subprocess complexity is hidden.

---

## When NOT to Use MCP

The MCP server adds value when an LLM agent needs to make decisions between phases. For deterministic sequential execution, the CLI is simpler:

```bash
# This is still the right approach for batch runs:
audit-core environment-setup ./target
audit-core surface-scan ./target
audit-core threat-tooling ./target
audit-core standard-static-analyzers ./target
```

MCP is for the adaptive case — where the agent reads results and chooses what to do next.
