---
title: "p0: `scope.severityRubric` is a dead field — nothing ever writes it, and every run surfaces it as an empty scoping gap"
labels: bug
---

## What happened

`scope.severityRubric` is declared on the model and shipped in the artifact template, but no
producer ever writes it. Every `scope_recon` run surfaces `"severityRubric": ""` in its summary.

Verified against the current tree (2026-08-07):

```
$ grep -rn "severityRubric" src/
src/audit_core/models.py:155:    severityRubric: str = ""
src/audit_core/json/p0_scoping/scope.json:47:  "severityRubric": "",
```

Two hits: the dataclass default and the artifact template. No assignment anywhere in `src/`. The
only other occurrence in the repo is `tests/test_scope_recon.py:139`, where a test constructs
`ScopeArtefact(severityRubric="code4rena")` by hand to exercise the round-trip.

Behaviour is fine: `engagement_source`'s docstring says the platform slug "picks the p7 severity
rubric", and p7 does key off `engagement.platform`, which IS set correctly (see
`automated_severity_prep.py`, and #1180 / #3441 for the history of that wiring).

## Expected

Either populate `severityRubric` from `engagement.platform` where the platform is known, or drop
the field from `models.py`, the `scope.json` template, the `scope_recon` summary and
`docs/artifacts.md:49`.

## Repro

```
scope_recon(repo="<any target>", output_dir="<out>")
```

The returned summary carries `"severityRubric": ""` even when `scope.engagement.platform` is
`"code4rena"` and the rubric is therefore fully determined.

```
grep -rn "severityRubric" src/          # 2 hits, both declarations, zero writes
```

## Why it matters

An empty field in the scope summary reads as an unfilled scoping gap on a target where the rubric
is fully determined. A reader deciding whether Phase 0 is complete cannot tell "not applicable"
from "we never filled this in", and `docs/artifacts.md` documents it as "Platform rubric in force"
— a claim the artifact never actually makes.

Low severity: no behaviour depends on it. It is dead surface that costs a reader attention on every
run.
