---
title: "p0: the generated checklist and the phase ledger disagree on the phase surface (15 vs 13), so the completeness contract has two denominators"
labels: bug
---

## What happened

The two authorities on "what Phase 0 consists of" give different counts.

The generated skill checklist declares 15:

```
$ sed -n '7p' .claude/skills/p0-scope/checklist.md
## MCP tools (15)
```

The phase ledger expects 13:

```
phase_status(repo="<target>", phase="p0")
  -> {"expected": 13, "accounted": 13, "closed": true}
```

The 2-tool gap is exactly `tools_report` and `check_external_server_env`. `phase_surface.py`
registers 13 tools under phase `p0` (`build_targets`, `deployment_set`, `effort_estimate`,
`engagement_source`, `engagement_terms`, `intake`, `provenance_check`, `rule_equivalence`, `sbom`,
`scope_conflicts`, `scope_recon`, `scope_signoff`, `target_profile`) — that table is what
`phase_closure.expected_tools()` reads. `_generate_phase_checklists.py` additionally pulls the
always-on `core` group, which is what #2937 asked for and got.

So the fix for #2937 corrected one authority and left the other behind. Both are "correct" by their
own definition, and they disagree.

## Expected

One denominator. Both the checklist an agent reads and the ledger the phase-order gate enforces
should be generated from the same registry, so `phase_status` accounts for every line item on the
checklist — including the pre-flight tools, which should be reconcilable as run / N/A / skipped
like everything else rather than being invisible to closure.

## Repro

```
sed -n '7p' /home/ik/audit-core/.claude/skills/p0-scope/checklist.md
# ## MCP tools (15)

grep -c '"p0")' /home/ik/audit-core/src/audit_core/phase_surface.py
# 13 p0-tagged entries

phase_status(repo="<target>", phase="p0")
# expected: 13, accounted: 13, closed: true
```

Verified against the current tree on 2026-08-07.

## Why it matters

CLAUDE.md's completeness contract says to close a phase by reconciling run / N/A / skipped against
its surface. With two denominators, an agent that runs 13 of the checklist's 15 tools gets
`closed: true` from the ledger while its own checklist still has 2 unticked boxes — and the two
tools that fall in the gap are the toolchain pre-flight, whose omission is exactly what #2937 was
filed about. A phase can be reported complete having never probed which external binaries are
installed.

Same drift class as #2540 (p2 doc states 17 tools, live p2 gate has 21) and #3383 (generate the
external-tools tables so they stop drifting), both closed. This one is checklist-vs-ledger rather
than doc-vs-registry.
