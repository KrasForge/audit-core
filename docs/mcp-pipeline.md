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
│  audit-core MCP server  (~200 lines)            │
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

Each CLI subcommand becomes an MCP tool. The tool handler calls the same orchestrator function the CLI uses.

| MCP Tool | CLI Command | Phase | Returns |
|---|---|---|---|
| `environment_setup` | `environment-setup` | 1.1 | `Environment.to_dict()` |
| `surface_scan` | `surface-scan` | 1.2.1 | `Fingerprint.to_dict()` |
| `control_plane_scan` | `control-plane-scan` | 1.2.2 | `Actors.to_dict()` |
| `value_flow_scan` | `value-flow-scan` | 1.2.3 | `ValueFlow.to_dict()` |
| `dependency_scan` | `dependency-scan` | 1.2.4 | `Fingerprint.to_dict()` |
| `test_scan` | `test-scan` | 1.2.5 | `Fingerprint.to_dict()` |
| `trust_boundaries` | `trust-boundaries` | 2.1.1 | `ThreatModel.to_dict()` |
| `threat_tooling` | `threat-tooling` | 2.1.4 | `ThreatModel.to_dict()` |
| `spec_reconstruction` | `spec-reconstruction` | 2.3 | `ThreatModel.to_dict()` + `Invariants.to_dict()` |
| `standard_static_analyzers` | `standard-static-analyzers` | 3.1.1 | `StaticAnalysis.to_dict()` |
| `coverage_analysis` | `coverage-analysis` | 3.3 | Coverage data |
| `triage_workflow` | `triage-workflow` | 3.2.1 | `Triage.to_dict()` |
| `test_prep` | `test-prep` | 5A | `TestPrep.to_dict()` |
| `test_workspace` | `test-workspace` | 5B | `TestWorkspace.to_dict()` |
| `exploit_prep` | `exploit-prep` | 6A | `ExploitPrep.to_dict()` |
| `exploit_validation` | `exploit-validation` | 6B | `ExploitValidation.to_dict()` |
| `severity_prep` | `severity-prep` | 7A | `SeverityPrep.to_dict()` |
| `severity_calibration` | `severity-calibration` | 7B | `SeverityCalibration.to_dict()` |
| `report_prep` | `report-prep` | 8A | `ReportPrep.to_dict()` |

### Tool Input Schema

Each tool accepts:

```json
{
  "dir": "/path/to/target-repo",
  "outputDir": "/path/to/audit-output",
  "skipTools": false,
  "scope": "/path/to/scope.json",
  "fingerprint": "/path/to/fingerprint.json"
}
```

Parameters mirror the existing CLI arguments. Optional fields default to the same values the CLI uses.

---

## Resource Mapping

Each JSON artifact is exposed as a readable MCP resource.

| Resource URI | File | Description |
|---|---|---|
| `audit://fingerprint.json` | `p1_fingerprinting/fingerprint.json` | Protocol category, scope, ERCs, dependencies |
| `audit://environment.json` | `p1_fingerprinting/environment.json` | Compiler, build, test results |
| `audit://actors.json` | `p1_fingerprinting/actors.json` | Privileged roles, auth model |
| `audit://value-flow.json` | `p1_fingerprinting/value-flow.json` | Token surface, custody, fees, MEV |
| `audit://attack-surface.json` | `p1_fingerprinting/attack-surface.json` | Dependencies, lifecycle, coverage |
| `audit://recon.json` | `p1_fingerprinting/recon.json` | Previous audits, exploits, git history |
| `audit://threat-model.json` | `p2_threat_modeling/threat-model.json` | Trust boundaries, risk clusters, hypotheses |
| `audit://invariants.json` | `p2_threat_modeling/invariants.json` | Accounting, auth, lifecycle invariants |
| `audit://static-analysis.json` | `p3_automated_triage/static-analysis.json` | Tool runs and findings |
| `audit://triage.json` | `p3_automated_triage/triage.json` | Confirmed leads, suspicious, dismissed |
| `audit://test-prep.json` | `p5_dynamic_analysis/test-prep.json` | Suite results, invariants, scaffolds |
| `audit://exploit-prep.json` | `p6_exploit_development/exploit-prep.json` | Candidates with economics |
| `audit://severity-prep.json` | `p7_severity_triage/severity-prep.json` | Impact pre-fill, confidence, rubrics |
| `audit://report-prep.json` | `p8_reporting/report-prep.json` | Finding IDs, pre-filled write-ups |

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

### Phase 1: Minimal Server

```
src/audit_core/mcp_server.py  (~200 lines)
├── Tool registration from CLI subcommand registry
├── Resource serving from audit-output/ directory
├── Input validation using existing argparse schemas
└── Response formatting via .to_dict()
```

**No changes to existing code.** Pure additive layer.

### Phase 2: Agent Prompts

```
docs/agent-prompts/
├── audit-orchestrator.md      # System prompt for full pipeline agent
├── triage-agent.md            # Focused on P3 triage decisions
├── severity-agent.md          # Focused on P7 severity calibration
└── report-agent.md            # Focused on P8 report writing
```

Structured system prompts that teach the agent how to use the tools and read the artifacts.

### Phase 3: Adaptive Routing

Add conditional logic to the agent prompts:

- **Protocol category** → which review lanes to prioritize
- **Upgrade model** → whether to run upgrade safety checks
- **ERC detection** → whether to generate differential scaffolds
- **Risk cluster distribution** → which contracts get deeper analysis
- **Coverage gaps** → where to focus fuzz campaigns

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
