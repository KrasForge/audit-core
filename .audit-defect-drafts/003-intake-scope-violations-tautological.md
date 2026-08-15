---
title: "p0: `intake.scopeViolations` is tautological — the out-of-scope list is reported as violating itself"
labels: bug
---

## What happened

`intake` stamped 20 scope violations, every one of them an entry of the out-of-scope list being
flagged for matching the glob it was derived from:

```json
{
  "count": 20,
  "references": [
    {
      "path": "node_modules/@chainlink/contracts/src/v0.4/Oracle.sol",
      "at": "questionnaire.outOfScope[10]",
      "reason": "listed in scope.outOfScope ('node_modules/')"
    }
  ]
}
```

`stamp_scope_violations` (`src/audit_core/scope_guard.py:106`) walks the whole artifact payload and
skips only the `scopeViolations` key itself (`_walk`, :71). It does not skip the artifact's own
out-of-scope list. `intake` copies `scope.outOfScope` into `questionnaire.outOfScope[]`, so the
walk re-reads the exclusion list and reports each entry against its own source glob.

## Expected

0 violations. A scope violation is an IN-SCOPE artifact referencing an out-of-scope path. An entry
of the out-of-scope list is the declaration, not a violation of it.

## Repro

Target: Web3Bugs `042_mochi-contest` at
`/home/ik/audit-targets/web3bugs/targets/042_mochi-contest/code` (has `node_modules/`, which
`scope.outOfScope` lists).

```
scope_recon(repo="<target>", output_dir="<target>-audit-output")
intake(repo="<target>", output_dir="<target>-audit-output")
```

Read `p0_scoping/intake.json` → `scopeViolations`. All 20 `at:` paths are
`questionnaire.outOfScope[N]`.

## Why it matters

20 guaranteed false positives on any repo with a `node_modules/` exclusion, which reduces a useful
check to zero signal — exactly the "wiring bug you can see" the guard was built for in #3521, now
drowned in noise. It propagates into `scope-signoff.scopeViolations`, so the signed scope record
carries 20 bogus violations a client reads.

The `at:` field naming `questionnaire.outOfScope[N]` is the tell: the location of a real violation
can never be the out-of-scope list. The fix is to have `_walk` skip any key path that IS the
exclusion list (`outOfScope`, and `scope.outOfScope` wherever it is mirrored), the same way it
already skips `scopeViolations`.
