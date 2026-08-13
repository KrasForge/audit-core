---
title: "p0: `provenance_check` reports `buildReproducible: false` without attributing the cause, conflating \"deps not installed\" with \"source does not compile\""
labels: bug
---

## What happened

`provenance_check` returned:

```json
{
  "buildReproducible": false,
  "notes": "... build failed to compile ..."
}
```

No cause is recorded. On this target `projects/*/node_modules` were all absent — dependencies were
never installed — so the build could not have succeeded regardless of source quality.

## Expected

The reason attached to the verdict. "Dependencies are not installed" and "the pinned source does
not compile" are different facts with opposite implications, and they are currently conflated under
one boolean plus one unattributed note.

The same tool already handles git correctly: an absent `.git` is reported explicitly as UNKNOWN
rather than as clean. The build check should say the same thing — `buildReproducible: null` /
UNKNOWN with `skippedReason: "dependencies not installed (no node_modules)"`, reserving `false` for
a build that was actually attempted with its dependencies present and failed.

## Repro

Target: Web3Bugs `042_mochi-contest` at
`/home/ik/audit-targets/web3bugs/targets/042_mochi-contest/code`, a 3-project Hardhat monorepo with
no `node_modules` in any sub-project at the time of the run, and no git history (dataset snapshot).

```
provenance_check(repo="<target>", output_dir="<target>-audit-output")
```

Read `p0_scoping/provenance-check.json` → `buildReproducible`, `notes`.

## Why it matters

Provenance is the artifact that says how far the audited source can be trusted. A bare
`buildReproducible: false` on a target whose deps were simply never installed reads to a reviewer,
and into the report, as "the pinned source does not build" — a real integrity signal. It is not
one here.

This is the same overstatement class as #1670 (`deployedBytecodeMatch` / `buildReproducible`
overstate what was actually checked) and #2719 (a commit-pin mismatch produces no note and no
degraded flag), both closed, neither covering the missing-dependencies attribution.
