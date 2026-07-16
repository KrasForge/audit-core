---
description: Report which external data-source MCP servers have their API keys / env vars set and will connect (audit-core check_external_server_env)
argument-hint: <path-to-target-repo, optional>
---

Report external MCP data-source readiness for audit-core using the **audit-core** MCP tools. Run this **first**, alongside `/doctor` — where `/doctor` covers the CLI toolchain (are the binaries installed?), this covers the external data-source servers (are their keys set, will they connect?). Per CLAUDE.md gotcha #2, the servers wired in `.mcp.json` / `.vscode/mcp.json` (Etherscan, GitHub, Alchemy, …) **silently don't connect** when their API keys are absent from the environment — so a run can quietly degrade (no verified source, no on-chain data, no PR/commit history) with no error surfaced. This tells you before the run starts.

**Target repo:** $ARGUMENTS — optional; the check reads the *process* environment, not the repo, so no path is needed (use it only to note where a run would execute, or to pick the pack for a non-EVM target).

1. `list_external_servers` — the curated 6-tier catalogue of ~47 complementary servers (Tier 1 essential → Tier 6 niche-conditional). Each entry carries its `name`, `tier`, required `envVars`, and the `phases` / `feeds` it powers. For a bug-bounty engagement pass `engagement_type="bug_bounty"` to elevate `immunefi` to Tier 1.
2. `check_external_server_env` — for every server returns `{ ready, missing }`: `ready: true` when all its `envVars` are set (servers that need no key, e.g. `fetch`, are always ready), otherwise the list of `missing` vars.

Join the two and present a ✓/✗ table — server, tier, ✓/✗ ready, missing env var(s) — Tier 1 first. Call out **load-bearing** gaps: without `ETHERSCAN_API_KEY` (etherscan) Phase 0 provenance / Phase 1 metadata lose verified source + ABI; without `GITHUB_PERSONAL_ACCESS_TOKEN` (github) provenance and remediation lose PR/commit history. A missing key isn't fatal — those data sources just won't feed their artifacts — this only sets expectations. Fix by exporting the keys (see `.mcp.json` / `.vscode/mcp.json`), then re-run.
