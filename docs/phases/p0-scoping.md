# Phase 0: Scoping

Establish the engagement's ground truth *before* any analysis: the effective in-scope and
out-of-scope surface, the upgrade and trust model, provenance integrity, and where effort should
concentrate.

**Position:** entry point, before [p1](p1-fingerprinting.md)

## What it does

Phase 0 answers four questions that decide whether every later phase is aimed at the right code.
It starts with a tool-environment pre-flight that confirms the pipeline can actually run what
those phases will ask of it:

- **Is the tooling properly installed, for every phase and not just this one?** A *report, install,
  re-verify* loop makes sure the tools the *later* phases need are present before analysis
  begins. `tools_report` probes the ~60 optional external binaries (Slither, Aderyn, Mythril,
  Semgrep, Foundry, Echidna, Medusa, Halmos, Heimdall, …), groups them by the phase that invokes
  each, and prints a per-tool install hint for what is missing. `check_external_server_env` confirms
  that the external data-source MCP servers (Etherscan, GitHub, …) have their API keys. Then
  `scripts/install-audit-toolchains.sh` installs the load-bearing static-analysis, fuzzing and
  formal toolchains, and a second `tools_report` records what is now installed and what is still
  degraded. Every audit-core tool degrades gracefully when its binary is absent, so a gap does not
  crash the run. The real risk is a *silently thinned* phase: p3 triage, p5 fuzzing, p2/p5 formal.
  Installing here turns those into real runs instead of no-ops.
- **What is actually in scope?** The *effective* file surface, with in-scope source separated from
  vendored, audited-upstream and out-of-scope code, plus a note of every place where in-scope code
  *trusts* an out-of-scope component.
- **What is the upgrade/trust model?** Proxy vs immutable, who can upgrade, and what that implies:
  an upgradeable system's real trusted computing base includes the upgrader.
- **Can the source be trusted?** Commit integrity, submodule pinning, build reproducibility and
  deployed-bytecode match. A provenance red flag caps how far the rest of the audit can trust the
  source, and it is a finding in its own right.
- **Where should the hours go?** Protocol type, attacker objectives and value at risk drive a
  ranked "where to concentrate effort" list, and for a formal engagement an hour budget.

Getting this wrong is the classic engagement failure: reviewing a battle-tested library instead of
the modified fork beside it, auditing the proxy instead of the implementation, or trusting a
compromised baseline. Phase 0 exists to make those mistakes loud instead of silent.

## Inputs

Phase 0 is the pipeline entry point, so its inputs are almost entirely **external**: the target
itself, rather than prior artifacts.

- **The repo / target**, build files (`foundry.toml`, `hardhat.config`), deploy scripts,
  `broadcast/` + `deployments/` run artifacts, git submodules, and vendored `lib/` dependencies.
- **Client-provided scope** (optional), the declared in-scope and out-of-scope list, target
  chains, previous-audit reports, known-issue carve-outs, and the platform severity rubric in force.
- **On-chain data** (optional), a `--rpc` endpoint lets `deployment_set` probe live proxy and
  implementation pairs and enumerate factory children, instead of trusting the client's summary.

## Methodology

The ordered approach, from repository facts outward to the signed engagement boundary:

0. **Tool-environment pre-flight (report, install, re-verify)**: before any scoping judgement,
   make sure the tools every *later* phase needs are installed, not just the Phase-0 ones.
   1. **Report**: `tools_report` returns a ✓/✗ table of the ~60 optional external binaries,
      grouped by the phase that invokes each, with a one-line **install hint for every missing
      tool**. `check_external_server_env` reports whether each external data-source MCP server has
      its required env vars. Call out the **load-bearing** gaps: a missing Slither, Aderyn, Mythril
      or Semgrep thins triage (p3), a missing Foundry, Echidna or Medusa thins fuzzing (p5), a
      missing Halmos or Mythril thins formal and symbolic work (p2/p5), and a missing API key means
      that data-source server will not connect.
   2. **Install**: run the bundled `bash scripts/install-audit-toolchains.sh`, or `--analysis` for
      just the static-analysis, fuzzing and formal set, or `--pip-only` for the Python tools. It is
      idempotent, so it skips what is already on PATH, and best-effort, so a blocked download is
      reported rather than fatal. Use the report's per-tool install hint for anything the script
      does not cover. For a non-EVM target, run the pack's `<pack>-doctor` and its hints too.
   3. **Re-verify**: run `tools_report` again and record what is now installed and what is still
      degraded.

   Nothing here blocks the run. It turns the load-bearing later-phase paths into real runs instead
   of silent no-ops, and it makes any residual gap, and the phase it thins, explicit going in.
1. **Engagement source**, `engagement_source` records where the audit *came from*: a bounty
   competition link (the contest or bounty page on Cantina, Code4rena, Sherlock, Immunefi or
   CodeHawks), a GitHub repo link, or both. At least one is required. It detects the platform from
   the competition URL and writes a `source` block into `scope.json`. The agent fetches the
   competition page to resolve and clone the repo, or clones a directly supplied repo link, because
   the framework makes no network calls. Run it first: it back-fills `target.repository` from the
   resolved link when the repo is not otherwise known.
2. **Scope recon**: `scope_recon` auto-populates `scope.json` with git metadata (credentials
   redacted), framework detection from config files, the in-scope source listing, dependencies from
   package manifests, and previous-audit and known-issue detection. It preserves the `source` block
   from step 1, and it supports diff-aware scoping (`--since`, `--until`, `--with-dependents`) for a
   PR-narrowed audit.
3. **Provenance & integrity**: `provenance_check` verifies that the commit exists and matches HEAD,
   that submodules are pinned, whether vendored deps carry local modifications, and that the build
   compiles. Note the honest limits: a clean compile is *not* byte-for-byte reproducibility, and a
   true bytecode match needs a local reference artifact to diff against. Surface any red flag
   **loudly**, and in `/audit` stop and alert the user.
4. **Target profile**: `target_profile` detects the protocol type from source patterns, maps it
   to priority attacker objectives, and pre-fills in/out-of-scope selection rationale from
   `scope.json`. `--protocol-type` overrides a mis-detection.
5. **Deployment enumeration**: `deployment_set` discovers the *full* deployed set (proxy-to-impl
   pairs, factory-spawned instances, beacons, diamonds and undeclared chains) from `broadcast/` and
   `deployments/`, and with `--rpc` from live same-address and factory-child probing. This closes
   the "auditing the proxy, not the implementation" and "missing chain" failure modes.
6. **SBOM**: `sbom` ingests lockfiles and resolves remappings to record what the compiler
   *actually* pulls in, pins direct/transitive/submodule deps, flags everything unpinned, checks
   the solc pin against known-buggy versions, and matches advisories.
7. **Engagement terms & sign-off**: for a formal engagement, run `effort_estimate` (the nSLOC ×
   complexity staffing model), `engagement_terms` (the RoE gate, which blocks touching live systems
   until signed), `intake` (the documentation-readiness gate), `scope_conflicts` (in-scope code that
   references out-of-scope components), and `scope_signoff` (the frozen, agreed boundary).
   `audit-core multi-target` folds several per-target scopes into one roll-up for a monorepo or
   multi-chain engagement. It is **CLI-only**: there is no `multi_target` MCP tool, so an agent
   driving p0 over MCP cannot produce `targets.json`. (#2945)

Step 0 is a pre-flight run on every target. Steps 1-4 are the load-bearing scoping core, also run on
every target. Steps 5-7 formalise a paid engagement and degrade gracefully when their inputs, such
as an RPC endpoint or client answers, are absent.

## Tools

The p0 MCP tool group (snake_case) mirrors the CLI subcommands (kebab-case). See the
[MCP reference](../mcp-reference.md) and [CLI reference](../cli-reference.md) for the full surface.

| Tool | What it does |
|---|---|
| `tools_report` | **Pre-flight**: ✓/✗ table of the ~60 optional external binaries, grouped by the phase that invokes each, with a per-tool install hint for what is missing, and surfaces (and makes fixable) load-bearing gaps before analysis begins |
| `check_external_server_env` | **Pre-flight**: confirms the external data-source MCP servers (Etherscan, GitHub, …) have their required env vars set |
| `scripts/install-audit-toolchains.sh` | **Pre-flight**: bundled installer that un-degrades the load-bearing static-analysis / fuzzing / formal toolchains (idempotent + best-effort) |
| `engagement_source` | Record the bounty competition link + resolved GitHub repo, writes `scope.json` (`source` block). Auto-detects the platform |
| `scope_recon` | Auto-populate `scope.json` from the repo: framework, contracts, deps, upgrade model, with diff-aware scoping |
| `provenance_check` | Verify commit integrity, submodule pinning, vendored-dep modification, build compile. Writes `provenance.json` |
| `target_profile` | Detect protocol type, map attacker objectives, pre-fill in/out-of-scope selection. Writes `target-profile.json` |
| `effort_estimate` | nSLOC × complexity staffing model. Writes `effort-estimate.json` |
| `deployment_set` | Enumerate proxies / factories / instances (optional on-chain probe). Writes `deployment-set.json` |
| `sbom` | Lockfile & remapping ingestion, dependency pins, advisory matching. Writes `sbom.json` |
| `engagement_terms` | Rules-of-engagement capture + RoE gate. Writes `engagement-terms.json` |
| `intake` | Kickoff questionnaire + documentation-readiness gate. Writes `intake.json` |
| `scope_conflicts` | Out-of-scope conflict detection + dependency-scope reconciliation. Writes `scope-conflicts.json` |
| `scope_signoff` | Client scope sign-off record. Writes `scope-signoff.json` |
| `rule_equivalence` | **Pre-flight**: check the packaged Datalog rule packs against their golden models, and against `souffle` when the binary is present. Writes `rule-equivalence.json`. A toolchain question, not a target question, so it takes no upstream artifact |

CLI aliases: `es`, `s0`, `pc`, `tpr`, `ee`, `dset`, `sb`, `roe`, `ik`, `scc`, `sso`,
`rule-check`.
`multi-target` (`targets`) rolls up a multi-target engagement.

## Outputs

All artifacts land under `audit-output/p0_scoping/` as `.json`. Most also get a
rendered `.md` sibling. `scope-conflicts.json` and `scope-signoff.json` have no
renderer, so no `.md` is written for them. Read the JSON directly. See
[artifacts](../artifacts.md) for the full schema of every file. (#2941)

| File | Class | Purpose |
|---|---|---|
| `scope.json` | `ScopeArtefact` | In/out-of-scope surface, chains, actors, dependencies, upgrade model, severity rubric, prior art |
| `provenance.json` | `Provenance` | Commit integrity, submodule/vendored-dep pin status, build reproducibility, bytecode-match posture |
| `target-profile.json` | `TargetProfile` | Protocol type, priority attacker objectives, selection rationale, where to dig |
| `effort-estimate.json` | `EffortEstimate` | nSLOC-driven hour/coverage budget, per-segment breakdown, staffing model, coverage gate |
| `sbom.json` | `Sbom` | Lockfiles, remappings, pinned deps, solc posture + known bugs, unpinned deps, matched advisories |
| `deployment-set.json` | `DeploymentSet` | Per-chain deployments, proxy-implementation pairs, factory children, unresolved addresses |
| `engagement-terms.json` | `EngagementTerms` | NDA / disclosure / safe-harbor / testing / infra terms + RoE gate, blocking gaps |
| `intake.json` | `Intake` | Kickoff questionnaire answers + documentation-readiness score |
| `scope-conflicts.json` | `ScopeConflicts` | In-scope code that trusts out-of-scope components, dependency reconciliation, boundary suggestions |
| `scope-signoff.json` | `ScopeSignoff` | Frozen agreed in-scope set, out-of-scope acknowledgements, signatories, gate flag |
| `targets.json` | `TargetsArtefact` | Multi-target / monorepo roll-up with cross-target risk view |

## Subagent team

Delegate the reading-heavy work to the p0 team so the main thread stays lean. See
[subagents](../subagents.md) for each brief and its least-privilege tool scope.

| Agent | Role |
|---|---|
| ★ `scope-analyst` | **Lead**: fixes the effective scope, names the upgrade/trust model, judges provenance, and ranks where to concentrate effort |
| `provenance-analyst` | Commit integrity, dependency pinning, build reproducibility, deployed-bytecode match: how far the source can be trusted |

The lead coordinates, fans out provenance to `provenance-analyst`, and synthesizes a single scope
verdict. It recommends `/fingerprint` next.

## Running it

The `/scope <repo>` slash command starts `set_phase("p0")` to narrow the visible tool surface, then
delegates the judgement to `scope-analyst`:

```
/scope ./target-protocol
```

Equivalent CLI / MCP surface for the core three steps:

```bash
# CLI
audit-core engagement-source ./target-protocol \
  --competition-url https://cantina.xyz/competitions/<slug> \
  --repo-url https://github.com/<owner>/<repo>
audit-core scope-recon ./target-protocol
audit-core provenance-check ./target-protocol
audit-core target-profile ./target-protocol
```

```
# MCP (Claude Code)
set_phase("p0")
tools_report()                 # pre-flight (report): what's installed + install hints for gaps
check_external_server_env()    # pre-flight (report): which data-source MCP servers have API keys
# pre-flight (install): un-degrade the later-phase toolchains, then re-verify:
#   bash scripts/install-audit-toolchains.sh   (or --analysis / --pip-only)
tools_report()                 # pre-flight (re-verify): what's now installed vs. still degraded
engagement_source(repo="./target-protocol",
                  competition_url="https://cantina.xyz/competitions/<slug>",
                  repo_url="https://github.com/<owner>/<repo>")
scope_recon(repo="./target-protocol")
provenance_check(repo="./target-protocol")
target_profile(repo="./target-protocol")
```

Read `scope.json`, `provenance.json` and `target-profile.json` after the run. With terse returns on,
which is the default in this repo, read the full artifact through its `audit://<name>` resource only
when you need field-level detail.

## What good looks like

- A **verified and installed tool environment.** The report, install, re-verify loop runs up
  front, the load-bearing later-phase toolchains are actually installed (Slither, Aderyn, Mythril
  and Semgrep for triage, Foundry, Echidna and Medusa for fuzzing, Halmos for formal), and every
  residual gap or unset data-source API key is surfaced with the phase it thins. Fixed before the
  audit, not discovered mid-run.
- A **defensible scope**, a crisp in-scope and out-of-scope boundary with reasons, battle-tested
  libraries excluded, and every in-scope file that is really a modified fork flagged for
  `/fork-delta`.
- A **named upgrade/trust model**, proxy vs immutable, the upgrader identified, and the trusted
  computing base made explicit.
- A **provenance verdict** that is either clean or *loudly flagged*. The typical surfacing is an
  unpinned dependency, an unreproducible build, a deployed-bytecode mismatch, or an in-scope file
  that is really a modified fork.
- A **ranked focus list**, where the value concentrates and which contracts to read first, so that
  p1 and p4 aim their effort correctly.

## Gotchas

- **Provenance issues are findings.** Unpinned deps, unreproducible builds and bytecode mismatches
  belong in the report. Surface them prominently, and in `/audit` **stop and alert the user**.
- **Out-of-scope ≠ irrelevant.** Note every place where in-scope code *trusts* an out-of-scope
  component. `scope_conflicts` automates the first pass.
- **A modified fork hides bugs in the diff.** Route any in-scope file that is really a fork of a
  known upstream to `/fork-delta`, because the modifications are where to look.
- **Honest provenance limits.** A clean compile is not byte-for-byte reproducibility, and a true
  bytecode match needs a local reference artifact to diff against. `provenance_check` records the
  posture rather than overclaiming.
- **Auditing the proxy, not the implementation.** Trust `deployment_set` rather than the client
  summary, and pass `--rpc` when you can, because it surfaces undeclared chains and factory-spawned
  children.
- **Do not start review before scope is locked.** `intake` and `scope_signoff` are the gates, and
  the RoE gate in `engagement_terms` blocks touching live or privileged systems until terms are
  signed.

## See also

- [Phase 1: Fingerprinting](p1-fingerprinting.md), the next phase, which consumes `p0_scoping/*.json`
- [The playbook](../phases.md), the p0 section and the full 11-phase overview
- [MCP reference](../mcp-reference.md), [CLI reference](../cli-reference.md), the complete p0 tool surface
- [Artifacts](../artifacts.md), schemas for every file this phase reads and writes
- [Subagents](../subagents.md), the `scope-analyst` / `provenance-analyst` briefs and tool scopes
