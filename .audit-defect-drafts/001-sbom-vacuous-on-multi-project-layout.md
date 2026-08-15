---
title: "p0: `sbom` is vacuous on a multi-project layout while reporting success"
labels: bug
---

## What happened

On a 3-project Hardhat monorepo, `sbom` returned an empty artifact and no failure signal:

```json
{
  "directDependencies": [],
  "transitiveDependencies": [],
  "remappings": [],
  "lockfiles": [],
  "compiler": "",
  "compilerPinned": false,
  "compilerKnownBugs": [],
  "unpinned": [{"name": "(repository)", "reason": "no-lockfile"}]
}
```

No `skippedReason`, no `degraded` flag.

Root cause: every probe in `src/audit_core/phases/p0_scoping/sbom_ingestion.py` is anchored at
the repo root — `parse_package_json` reads `repo / "package.json"` (:359), the lockfile scan
reads `repo / name` (:180), `_parse_foundry_toml` reads `repo / "foundry.toml"` (:150), and the
compiler resolver walks `repo / d` over a fixed set of source dirs (:752). In this target
everything lives one directory down under `projects/`.

This is the same shape as #3406 (`detect_framework` probing the root only), which was fixed in
`scope_recon`. `sbom_ingestion` was not.

## Expected

- 12 unique runtime deps (18 entries) plus 64 devDependencies, read from
  `projects/{mochi-core,mochi-cssr,mochi-library}/package.json`
- `compiler` = 0.8.7 / 0.8.7 / 0.8.6 with `compilerPinned: true`, read from the three
  `hardhat.config.ts`

## Repro

Target: Web3Bugs `042_mochi-contest` (Code4rena Mochi, Oct 2021), a 3-project Hardhat monorepo at
`/home/ik/audit-targets/web3bugs/targets/042_mochi-contest/code`, sub-projects
`projects/{mochi-core,mochi-cssr,mochi-library}`, 67 `.sol` files.

```
sbom(repo="<target>", output_dir="<target>-audit-output")
```

## Why it matters

1. `compilerKnownBugs` cannot run when `compiler == ""`. A target pinned to a known-buggy solc
   passes silently, and that cross-reference is the whole point of the tool.
2. `directDependencies: 0` reads as "no dependencies" rather than "I did not look". There is no
   `skippedReason` and no `degraded` flag to tell the two apart.
3. `scope_recon` on the SAME repo found 31 npm dependencies from those same `package.json` files.
   Two Phase-0 artifacts contradict each other and nothing flags it.

Any monorepo or Hardhat-workspace target silently loses its whole SBOM.
