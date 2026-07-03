---
name: phase-0-scoping
description: Run audit-core Phase 0 (Scoping) to analyze a target repository's framework, contracts, dependencies, upgrade model, and verify provenance integrity. Use when starting a new smart contract security audit to establish scope and check for supply chain issues.
---

# Phase 0 — Scoping

## When to use
- Starting a new smart contract security audit
- Need to understand the target repository's structure and dependencies
- Want to verify code provenance and build reproducibility
- Establishing audit scope before detailed analysis

## When NOT to use
- If you already have complete scope artifacts from a previous run
- For non-Solidity projects (use appropriate language-specific tools)
- When only needing high-level overview without detailed verification

## Inputs required
1. Target repository path (replace `/path/to/target` in the workflow)
2. Optional output directory (default: `./audit-output`)

## Workflow

### 1. Set target and output
Replace placeholders with actual values:
- `Target repo: /path/to/target` → your repository path
- `Output dir: ./audit-output` → desired output directory

### 2. Run scope_recon
Execute `scope_recon` tool to auto-populate scope from the repository.

Read `audit://scope.json` and summarize:
- Framework and build system (Foundry, Hardhat, etc.)
- In-scope contracts and total nSLOC
- Detected upgrade model (UUPS, transparent, beacon, diamond, immutable)
- External dependencies and their versions
- Git metadata: branch, commit, remotes

### 3. Run provenance_check
Execute `provenance_check` tool to verify commit integrity.

Read `audit://provenance.json` and check for:
- Commit hash mismatch between .git and declared scope
- Modified or unverified vendored dependencies
- Submodule integrity issues
- Build reproducibility: does `forge build` or `hardhat compile` produce deterministic output?

### 4. Run target_profile
Execute `target_profile` tool to build target profile.

Read `audit://target-profile.json` and review:
- Auto-detected protocol type and category
- Priority attacker objectives mapped to this protocol type
- Selection criteria for audit focus areas

### 5. Decision gate
If provenance reveals any of the following, STOP and alert the user before continuing:
- Vendored dependency bytecode differs from source
- Submodule pinned to an unexpected commit
- Build output differs from on-chain deployed bytecode (if deployment info provided)
- Git history shows force-pushes or rebases in scope window

If everything is clean, present a scope summary and recommend proceeding to Phase 1 (Fingerprinting).

### 6. External enrichment (optional)
- Use github MCP to check PR history and recent commits
- Use etherscan MCP to cross-reference deployed bytecode if deployment addresses are known
- Use fetch MCP to retrieve any linked documentation or whitepapers

## Tools reference
| Tool | Purpose | Output |
|------|---------|--------|
| `scope_recon` | Auto-populate scope from repo: framework, files, deps, upgrade model, git metadata | `scope.json` |
| `provenance_check` | Verify commit integrity, submodules, vendored deps, build reproducibility | `provenance.json` |
| `target_profile` | Build target profile: protocol type, attacker objectives, selection criteria | `target-profile.json` |

## Output artifacts
| Artifact | Description |
|----------|-------------|
| `audit://scope.json` | Framework, in-scope files, dependencies, upgrade model, git metadata |
| `audit://provenance.json` | Commit verification, submodule integrity, build reproducibility |
| `audit://target-profile.json` | Protocol type, attacker objectives, selection criteria |

## What to look for
**scope.json:**
- Is the in-scope file list complete? Cross-check against any provided scope document.
- Is the upgrade model correctly detected? Misclassification here cascades through the entire pipeline.
- Are all dependencies captured? Missing deps mean missing attack surface.

**provenance.json:**
- Any `FAIL` status items are potential supply chain issues.
- Vendored deps that differ from their registry versions could be backdoored or customized — both require investigation.
- Build non-reproducibility may indicate hidden compilation flags or optimizer differences.

## Common issues
1. **Monorepo with multiple projects:** Specify the subdirectory in the repo path to avoid scanning unrelated code.
2. **Missing build artifacts:** If the project hasn't been built yet, `scope_recon` will attempt to build it. If build fails, fix the build before continuing — fingerprinting depends on compiled artifacts.
3. **Private dependencies:** If the project uses private npm/git packages, ensure credentials are available in the environment before running.

## Examples
```
Target repo: /home/user/projects/defi-protocol
Output dir: ./audit-output

Run audit-core Phase 0 (Scoping) on the repo above.
[Follow workflow steps 2-6]
```

## Troubleshooting
- If tools fail, check that audit-core MCP server is running and accessible
- Ensure the target repository is readable and has necessary build dependencies installed
- For permission issues, verify the agent has appropriate access to the repository