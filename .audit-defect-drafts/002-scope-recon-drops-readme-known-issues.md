---
title: "p0: `scope_recon` silently drops the README \"Known Issues\" section, so a Code4rena target reports 0 sponsor-declared issues"
labels: bug
---

## What happened

`scope_recon` returned `scope.knownIssues: []` and a summary of `"knownIssues": 0` on a Code4rena
target whose README carries a standard `### :closed_book: Known Issues` heading with two entries.
The empty list propagates unchanged into `intake.questionnaire.knownIssues: []`.

## Expected

The 2 items under `### :closed_book: Known Issues`:

- "Rebase tokens cannot be supported with the mochi vault"
- "Anyone can deploy vault by faking the uniswap liquidity ..."

and ideally the 2 under the adjacent `### :fire: Potential Concerns`. Both are standard Code4rena
contest-README headings.

## Repro

Target: Web3Bugs `042_mochi-contest` (Code4rena Mochi, Oct 2021) at
`/home/ik/audit-targets/web3bugs/targets/042_mochi-contest/code`.

```
scope_recon(repo="<target>", output_dir="<target>-audit-output")
```

Then read `p0_scoping/scope.json` → `knownIssues`, and compare against the README headings.

## Why it matters

On Code4rena, a finding that duplicates a sponsor-declared known issue is INVALID.
`scope.engagement.platform` is already set to `"code4rena"` on this run, so the tool knows the
ruleset applies. Reporting `knownIssues: 0` tells every downstream phase the sponsor declared
nothing, which routes review effort into pre-invalidated territory and produces findings a judge
will throw out.

This is silent data loss with a direct scoring consequence, and the fix is a heading grep on a
file `scope_recon` already reads. Related but distinct: #3008 (the known-issue regexes fabricate
acknowledged findings out of ordinary prose) and #3493 (linked prior audit reports are never
ingested). Neither covers the README's own `Known Issues` heading.
