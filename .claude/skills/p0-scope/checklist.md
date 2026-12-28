# Phase 0 — Scoping · tool checklist

> **Generated** from the live MCP + external-tool registries by `.claude/skills/_generate_phase_checklists.py`. Do not edit by hand — re-run the generator after changing the tool surface, then commit.

Call `set_phase("p0")` first. **Run every tool below whose precondition the target meets** — route by what the target repo itself shows (framework and build system, contract layout, upgrade model, engagement type, whether an RPC endpoint or client answers are available). A tool is left unrun only when it is genuinely **N/A** for the target (record why) or its external binary is **absent** (it no-ops with a `skippedReason`). Close the phase by reconciling **run / N/A / skipped**. Lead: `scope-analyst` · command: `/scope`.

## MCP tools (15)

- [ ] `build_targets` — Phase 0M — Fold per-target scope.json files into one roll-up → targets.json.
- [ ] `check_external_server_env` — Check which external MCP servers have their required env vars set.
- [ ] `deployment_set` — Phase 0.6 — Enumerate proxies, factories, and instances → deployment-set.json.
- [ ] `effort_estimate` — Phase 0.5 — nSLOC × complexity staffing model → effort-estimate.json.
- [ ] `engagement_source` — Phase 0.0 — Record the bounty competition link + GitHub repo → scope.json.
- [ ] `engagement_terms` — Phase 0.8 — Rules-of-engagement capture + RoE gate → engagement-terms.json.
- [ ] `intake` — Phase 0.9 — Kickoff questionnaire + documentation-readiness gate → intake.json.
- [ ] `provenance_check` — Phase 0.2 — Verify commit, submodules, vendored deps, build reproducibility.
- [ ] `rule_equivalence` — Phase 0.10 — Check the packaged Datalog rule units against their goldens.
- [ ] `sbom` — Phase 0.7 — Lockfile & remapping ingestion → sbom.json.
- [ ] `scope_conflicts` — Phase 0B — Semi-automated scope reconciliation: out-of-scope conflicts, dependency scope.
- [ ] `scope_recon` — Phase 0.1 — Auto-populate scope.json from a repository.
- [ ] `scope_signoff` — Phase 0C — Client scope sign-off record: agreed in-scope set, out-of-scope acknowledgements.
- [ ] `target_profile` — Phase 0.3 — Build target-profile.json from repo analysis and scope.json.
- [ ] `tools_report` — Report which optional external tools are installed on PATH.

## External binaries this phase invokes (9)

From `tools_report` / the Phase-0 pre-flight. A missing binary degrades gracefully (its tool records a `skippedReason`); install it to un-degrade.

- [ ] `cargo` (cargo) — install: `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`
- [ ] `cast` (cast) — install: `curl -L https://foundry.paradigm.xyz | bash && foundryup`
- [ ] `diffyscan` (Diffyscan) — install: `pipx install git+https://github.com/lidofinance/diffyscan`
- [ ] `forge` (Foundry (forge)) — install: `curl -L https://foundry.paradigm.xyz | bash && foundryup   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `logos` (Logos) — install: `uv tool install git+https://github.com/KrasForge/Logos`
- [ ] `npx` (Hardhat (npx)) — install: `install Node.js 18+, npx ships with npm`
- [ ] `souffle` (Soufflé) — install: `installed with Logos: `logos toolchain``
- [ ] `stellar` (Stellar CLI) — install: `cargo install --locked stellar-cli`
- [ ] `typesafe` (Jev) — install: `pip install audit-core[jev]`
