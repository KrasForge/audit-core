# Phase 4 — Manual review · tool checklist

> **Generated** from the live MCP + external-tool registries by `.claude/skills/_generate_phase_checklists.py`. Do not edit by hand — re-run the generator after changing the tool surface, then commit.

Call `set_phase("p4")` first. **Run every tool below whose precondition the target meets** — route by what p1 fingerprinting and the p2 threat model found (protocol category, ERCs, upgrade model, cross-chain/bridge surface, oracle/AMM usage). A tool is left unrun only when it is genuinely **N/A** for the target (record why) or its external binary is **absent** (it no-ops with a `skippedReason`). Close the phase by reconciling **run / N/A / skipped**. Lead: `manual-reviewer` · command: `/review`.

## MCP tools (17)

- [ ] `add_finding` — Phase 4C — Record a manual review finding → findings.json.
- [ ] `add_suspicious_site` — Phase 4C — Record a suspicious code site → suspicious-sites.json.
- [ ] `add_untested_invariant` — Phase 4C — Record an untested invariant → untested-invariants.json.
- [ ] `apply_finding_proposals` — Phase 4C — apply your proposed findings into findings.json (MCP apply step).
- [ ] `apply_untested_invariant_expressions` — Phase 4C — apply your proposed expressions onto the p4 invariants.
- [ ] `async_composition` — Phase 4.8 — Async-composition review lane.
- [ ] `business_logic_review` — Phase 4.15 — Business-logic / spec-conformance review lane.
- [ ] `lane_briefing` — Phase 4.17 — Derive the briefing every review lane receives.
- [ ] `lane_convergence` — Phase 4.16 — Rank findings by independent-lane convergence.
- [ ] `lifecycle_review` — Phase 4.6 — Lifecycle-state review lane.
- [ ] `merge_lane_shards` — Phase 4.18 — Fold every per-lane shard into the shared p4 artefacts.
- [ ] `prepare_finding_proposals` — Phase 4C — prepare finding-proposal tasks from the review work-queue (MCP prepare step).
- [ ] `prepare_untested_invariant_expressions` — Phase 4C — prepare expression tasks for the p4 invariants (prepare step).
- [ ] `promote_to_exploit_candidate` — Phase 4C — Promote a finding to exploit candidate → exploit-candidates.json.
- [ ] `review_prep` — Phase 4A — Automated review prep: transfer sites, auth surface, CVEs, upgrade checks, gas patterns.
- [ ] `review_workspace` — Phase 4B — Semi-automated review: accounting equations, diff targets, MEV surface, fuzz scaffolds, cross-contract accounting.
- [ ] `surface_sweep` — Phase 4 — Enumerate every downstream consequence of each attacker-controlled / privileged entrypoint.

## External binaries this phase invokes (6)

From `tools_report` / the Phase-0 pre-flight. A missing binary degrades gracefully (its tool records a `skippedReason`); install it to un-degrade.

- [ ] `cargo-audit` (cargo-audit) — install: `cargo install cargo-audit`
- [ ] `forge` (Foundry (forge)) — install: `curl -L https://foundry.paradigm.xyz | bash && foundryup   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `npm` (npm) — install: `install Node.js 18+, npm ships with Node.js`
- [ ] `osv-scanner` (osv-scanner) — install: `go install github.com/google/osv-scanner/cmd/osv-scanner@latest`
- [ ] `slither` (Slither) — install: `pipx install slither-analyzer   (or bash scripts/install-audit-toolchains.sh)`
- [ ] `typesafe` (Jev) — install: `pip install audit-core[jev]`
