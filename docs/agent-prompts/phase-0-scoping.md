# Phase 0 — Scoping

Paste the prompt below into VS Code Agent mode to run scoping on a target repository. Fill in the repo path on the first line.

---

## Prompt

```
Target repo: /path/to/target

Run audit-core Phase 0 (Scoping) on the repo above.

### Step 1: Scope Recon
Run scope_recon.
Read audit://scope.json. Summarize:
- Framework and build system
- In-scope contracts, total nSLOC
- Detected upgrade model (UUPS, transparent, beacon, diamond, immutable)
- External dependencies and their versions
- Git metadata: branch, commit, remotes

### Step 2: Provenance Check
Run provenance_check.
Read audit://provenance.json. Check for:
- Commit hash mismatch between .git and declared scope
- Modified or unverified vendored dependencies
- Submodule integrity issues
- Build reproducibility: does `forge build` or `hardhat compile` produce deterministic output?

### Decision Gate
If provenance reveals any of the following, STOP and alert me before continuing:
- Vendored dependency bytecode differs from source
- Submodule pinned to an unexpected commit
- Build output differs from on-chain deployed bytecode (if deployment info provided)
- Git history shows force-pushes or rebases in scope window

If everything is clean, present a scope summary and recommend proceeding to Phase 1 (Fingerprinting).

### External Enrichment (if available)
- Use github MCP to check PR history and recent commits
- Use etherscan MCP to cross-reference deployed bytecode if deployment addresses are known
- Use fetch MCP to retrieve any linked documentation or whitepapers
```

---

## Tools

| Tool | Purpose | Output |
|------|---------|--------|
| `scope_recon` | Auto-populate scope from repo: framework, files, deps, upgrade model, git metadata | `scope.json` |
| `provenance_check` | Verify commit integrity, submodules, vendored deps, build reproducibility | `provenance.json` |

---

## Input Artifacts

None — this is the first phase.

---

## Output Artifacts

| Artifact | Description |
|----------|-------------|
| `audit://scope.json` | Framework, in-scope files, dependencies, upgrade model, git metadata |
| `audit://provenance.json` | Commit verification, submodule integrity, build reproducibility |

---

## What To Look For

**scope.json:**
- Is the in-scope file list complete? Cross-check against any provided scope document.
- Is the upgrade model correctly detected? Misclassification here cascades through the entire pipeline.
- Are all dependencies captured? Missing deps mean missing attack surface.

**provenance.json:**
- Any `FAIL` status items are potential supply chain issues.
- Vendored deps that differ from their registry versions could be backdoored or customized — both require investigation.
- Build non-reproducibility may indicate hidden compilation flags or optimizer differences.

---

## Common Issues

1. **Monorepo with multiple projects:** Specify the subdirectory in the repo path to avoid scanning unrelated code.
2. **Missing build artifacts:** If the project hasn't been built yet, `scope_recon` will attempt to build it. If build fails, fix the build before continuing — fingerprinting depends on compiled artifacts.
3. **Private dependencies:** If the project uses private npm/git packages, ensure credentials are available in the environment before running.
