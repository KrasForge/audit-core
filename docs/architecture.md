# Architecture

audit-core is an 11-phase smart-contract security pipeline (p0 scoping to
p10 monitoring). It wraps 30+ external tools and exposes them two ways, as a CLI
and as an MCP server, over one shared set of phase modules. This document covers
the reasoning-layer boundary, the engine and packs split, the two front-ends, the
module map, the artifact flow, and the data model.

## The reasoning-layer boundary

**The framework makes no generative-model calls.** It is the tooling and data layer: it
runs analyzers, writes typed artifacts to disk, and exposes tools that sequence
those steps. An LLM agent (Claude Code, driving the MCP server) is the
*reasoning* layer. It decides which tool to run next, reads the artifact each one
produces, interprets findings, forms hypotheses, and writes the prose. This
separation is deliberate and load-bearing:

- The pipeline is deterministic and inspectable. The same inputs and
  installed tools give the same artifacts, independent of any generative model.
- The agent's context is the scarce resource, so the framework is built to spend
  it well. Phase gating, terse returns and the source skeleton (see
  [tool-surface.md](tool-surface.md)) all exist to keep the agent lean.
- Anything a model *should* decide (severity calibration, root-cause verdicts,
  report prose) is staged as a **prepare-then-apply** pair. A `*_prep` or
  `prepare_*` tool emits a task list, the agent fills it in, and an `apply_*`
  tool folds the decisions back with an audit trail. The framework never guesses
  those. It scaffolds the decision and records the answer.

The boundary is about *generation*, not about models as such. A non-generative
model, one that returns a typed label, score or probability over state the
framework supplies (a classifier, or a typed-decision model such as TypeSafe's
Jev), is an external tool like Slither or Halmos and is wired the same way:
opt-in behind an API-key env var, reported by `tools_report`, skipped with a
`skippedReason` when the key is absent, and every answer recorded with the
question, the probability and the model version. Its output ranks and
pre-scores. It is never a finding on its own, and an `apply_*` tool never lets
it clobber an auditor's or the agent's decision. Two consequences follow. A run
that used such a model is no longer reproducible bit-for-bit from the installed
tools alone, so it records the model in `coverageLimitations`. And it sends
target source to a third party, which matters on a private engagement, so the
tool stays off until the key is set.

## The engine + packs model

audit-core separates a phase engine (the 11-phase methodology, artifact
schemas, triage/severity/report machinery, validation and rendering) from
domain packs, which hold per-ecosystem fingerprinting, tool integrations, the
vulnerability taxonomy and the detectors. The methodology is
ecosystem-agnostic, and only the domain layer changes:

- **Reused by every ecosystem:** scope & provenance, the threat-model flow,
  triage mechanics (confidence, correlation, dedup), manual-review support,
  severity, report, remediation, monitoring, `validate`, `render`, `run`, and
  the CLI/MCP surface.
- **Provided per ecosystem (the pack):** source/artifact fingerprinting, tool
  integrations, the vulnerability taxonomy, dynamic analysis, and the detectors.

EVM/Solidity is the primary target. The 12 non-EVM packs (Solana, Cairo,
Move, Circom, CosmWasm, Soroban, Stylus, TON, Sway, ink!, Cardano and a generic
`rust_wasm`) live in their own repository, `audit-packs`. An installed pack
announces itself through the `audit_core.packs` entry-point group, which
`pack_api` reads. It adds `<pack>-*` subcommands to the CLI and bridges its
findings into the reused p7 to p10 pipeline through `pack_bridge`. See
[ecosystem-packs.md](ecosystem-packs.md).

## Two parallel front-ends over one pipeline

The CLI (`cli.py`) and the MCP server (`mcp_server.py`) are parallel skins,
not two implementations. Each subcommand and each MCP tool is a thin wrapper that
calls the *same* phase-module orchestrator function (`run_*` in
`phases/pN_*/…`), resolves the *same* upstream artifacts, and writes the *same*
JSON. The result is identical whichever front-end drives it.

Two mechanisms keep them from drifting:

- **`phase_inputs.py`** is the single source of truth for what each phase
  consumes. `PHASE_INPUTS` declares, per phase, the `cli_handler`, the `mcp_tool`
  and the exact upstream `Artifact(param, phase_dir, filename)` set. Both
  entrypoints resolve inputs through `load_phase_artifacts`, so neither can
  silently omit one, and a parity test holds the handler and tool to the same set.
- **`_SCAN_SPECS` (cli) and `_SCAN_TOOL_SPECS` (mcp)** are twin tables registering
  the `*-scan` and `*_scan` detectors, guarded by
  `tests/test_cli_mcp_scan_parity.py`. `tests/test_readme_counts.py` holds the
  `275 CLI subcommands` / `276 MCP tools` headline counts to the live surface.

```
        CLI  (cli.py, 275 core subcmds)        MCP  (mcp_server.py, 276 tools)
              │                                       │
              │  build_parser / handlers              │  @mcp.tool wrappers
              └──────────────┬────────────────────────┘
                             ▼
          phase_inputs.PHASE_INPUTS  ── resolves upstream artifacts
                             ▼
        phases/pN_*  ── run_* orchestrators ── the one implementation
                             ▼
        models.py dataclasses → audit-output/pN_*/ *.json (+ render.py → *.md)
```

## Module map

Engine core (`src/audit_core/`):

| Module | Responsibility |
|---|---|
| `cli.py` | The argparse front-end (`build_parser`, `_SCAN_SPECS`, `_register_language_packs`); 275 core subcommands |
| `mcp_server.py` | The FastMCP front-end; 276 tools, `audit://` resources, phase gating, terse returns, `_SCAN_TOOL_SPECS` |
| `mcp_phases.py` | Tags each tool into a group (`p0`..`p10`, `core`, `p3-scan:*`) and computes the visible set for `set_phase` |
| `phase_inputs.py` | Declarative producer-to-consumer contract per phase; the single input resolver both front-ends use |
| `phases/p0_scoping … p10_monitoring` | The 11 phase packages: the actual `run_*` analysis orchestrators |
| `models.py` | The typed artifact data model: ~436 dataclasses, one per artifact plus its elements |
| `artifact_io.py` | Typed, schema-checked load/dump of artifacts through their dataclasses |
| `render.py` | Renders each JSON artifact to human-readable Markdown (via the redaction guard) |
| `validate.py` | Schema + cross-phase integrity of a run's artifacts against the golden templates |
| `doctor.py` | Cross-artifact *consistency* linter (producer-to-consumer joins, empty≠clean) |
| `run_pipeline.py` | The automated 0-to-3 sweep (`audit-core run`), validating between phase groups |
| `runner.py` | Subprocess helpers + the shared graceful-degradation guard (`skippedReason`) |
| `manifest.py` | Reproducible `run-manifest.json` (version, commit, tool presence, artifacts, seeds) |
| `tools_report.py` / `doctor` | External-tool availability, grouped by phase |
| `provenance.py` | Degradation provenance: makes "empty ≠ clean" a first-class artifact stamp |
| `redact.py` | Fail-closed secrets/PII redaction for all outward-facing output |
| `sarif.py` | SARIF 2.1.0 export of findings for GitHub code scanning / CI |
| `pack_api.py` | The versioned seam to `audit-packs`: finds installed packs and gives a reason for an absent one |
| `pack_bridge.py` | Normalises a pack's `findings.json` into the engine's `validated-findings.json` shape |

Cross-cutting finding services:

| Module | Responsibility |
|---|---|
| `dedup.py` | Cross-tier finding merge by code-locus fingerprint (file :: function :: classification) |
| `confidence.py` | Calibrated per-finding confidence that propagates/compounds across detection, exploit, and test evidence |
| `lineage.py` | Per-finding traceability trail of every p3-to-p10 transition (`{phase, event, from, to, reason}`) |
| `known_issues.py` | Historical-corpus "have we seen this before?" duplicate scoring |
| `exploit_chaining.py` | Shared enabler/pivot/extractor vocabulary for composing findings into multi-step chains |
| `reaudit_delta.py` | Incremental re-audit: import reverse-dependency closure + a new/changed/open/fixed findings delta |
| `review_diff.py` | PR-native diff review: detectors scoped to a diff's changed Solidity, findings hunk-anchored to changed lines |
| `lineage.py` / `chains.py` / `keccak.py` / `gitdiff.py` | Supporting utilities (traceability, chain metadata, hashing, diff parsing) |

## The artifact flow

Each phase reads earlier phases' artifacts and writes its own. All output lands
under `audit-output/p{N}_{phase}/` as typed JSON (backed by the `models.py`
dataclasses) plus a rendered `.md` from `render.py`. The phase directories are
the canonical set in `phase_inputs.PHASE_DIRS`:

```
p0 scoping ──▶ p1 fingerprinting ──▶ p2 threat-modeling ──▶ p3 triage ──▶ p4 review
   │                                                                          │
   └──────────────────── artifacts feed forward ─────────────────────────────┤
                                                                              ▼
p10 monitoring ◀─ p9 remediation ◀─ p8 reporting ◀─ p7 severity ◀─ p6 exploit ◀─ p5 dynamic
```

Concretely: `p1_fingerprinting/surface_scan` reads `p0_scoping/scope.json` and
`p1_fingerprinting/environment.json` and writes `fingerprint.json`. Every
detector folds into `p3_automated_triage/static-analysis.json`. The pack bridge
feeds `p6_exploit_development/validated-findings.json`, so pack findings flow
through the same severity, report, remediation, monitoring tail as EVM ones.

Because all state is on disk, the pipeline is resumable and inspectable: run
one phase, read its artifact, decide what to run next. `audit-core run` automates
the deterministic 0-to-3 sweep in dependency order and runs `validate` between phase
groups, so a malformed artifact cannot silently poison downstream. Phases 4 to 9 are
manual or agent-driven and stay out of the default sweep. Two linters guard a
run. `validate` checks that each artifact keeps its template *shape* and that
cross-phase id-joins resolve. `doctor` checks that a run is internally
*consistent* across phases before you trust the report.

## The data model

`models.py` defines the artifact schema as ~436 dataclasses. Every top-level
artifact has a class (`ScopeArtefact` writes `scope.json`, `Fingerprint` writes
`fingerprint.json`, `StaticAnalysis` writes `static-analysis.json`, plus `Invariants`,
`Triage`, `ValidatedFindings`, `Remediation` and `Monitoring`) and its nested
elements are their own dataclasses (`Actor`, `InvariantEntry`,
`StaticAnalysisFinding`, `StaticAnalysisRun`, …). Artifact classes inherit the
`_Artefact` mixin, which gives every one a uniform `to_dict()` (`dataclasses.asdict`).

`artifact_io.py` is how the shape is *enforced* rather than merely documented.
A consumer deserialises through the dataclass instead of calling
`dict.get("plausibleButWrongKey")`, which degrades silently when a producer never
wrote the key:

```python
from audit_core.artifact_io import load_artifact
from audit_core.models import ScopeArtefact

scope = load_artifact(path, ScopeArtefact)               # lenient: unknown keys ignored
scope = load_artifact(path, ScopeArtefact, strict=True)  # raise on drift
```

In strict mode an unknown key, from a producer typo or shape drift, raises
`ArtifactSchemaError`. `schema_report` returns the same diff (unknown *and*
missing keys) as data, so callers can warn instead of raise. The golden template
instances under `audit_core/json/<phase>/` are the canonical shape that `validate`
checks a run against, and the scaffolding that `init` writes.

Findings are the spine of the model. A `StaticAnalysisFinding` carries a
normalized `severity` (Critical/High/Medium/Low/Informational) alongside the
tool's `rawSeverity`, plus `detector`, `file`, `line` and `confidence`. As a
finding moves p3 to p10 it is deduped by locus (`dedup.py`), re-scored
(`confidence.py`), traced (`lineage.py`), possibly chained
(`exploit_chaining.py`), and finally severity-calibrated, written up, and (on a
fix branch) remediation-checked. Each transition is a typed artifact, so every
finding's journey is recorded.

## Before anything goes outward

Reports and disclosure packages can carry private RPC URLs, API keys or seed
mnemonics pulled from artifacts. `render.py` passes all Markdown through the
`redact.py` guard, and any outward-facing path (report, SARIF, disclosure)
should do the same. Redaction is fail-closed and conservative, because a false
positive is a redacted non-secret while a false negative is a leak.

---

See [tool-surface.md](tool-surface.md) for the CLI/MCP surface and its efficiency
controls, [phases.md](phases.md) for each phase's tools and playbook, and
[ecosystem-packs.md](ecosystem-packs.md) for the non-EVM packs.
