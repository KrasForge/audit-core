# Phase 9: Remediation

Deep-dive companion to the [`## p9` section of the playbook](../phases.md). Phase 9 is the
pipeline's **fix-verification gate**: given a fix-branch, confirm each shipped fix resolves
its finding's **root cause** (not merely the symptom the PoC exercised), introduces no
regressions or new bugs, and is safe to deploy. Then it closes every finding with a defensible
per-finding status. Governing rule: **treat the fix diff as fresh, unaudited code**, and be
as skeptical of a fix as you were of the original.

**Position:** after [p8](p8-reporting.md), before [p10](p10-monitoring.md)

---

## What it does

1. **Verify the root cause is gone**. Check that each fix addresses the underlying *class* of
   bug, not just the one code path in the PoC. "The PoC no longer reproduces" is a necessary
   check, never a sufficient one.
2. **Read the fix diff adversarially**. A fix is new code. Classify each change and hunt the
   bugs it may have introduced: a new external call, altered access, a storage-layout shift on
   an upgradeable contract, a broken invariant elsewhere.
3. **Confirm upgrade safety**. For upgradeable systems, check storage-layout compatibility and
   initializer/authorization on the new implementation before it can deploy.
4. **Close each finding**. Assign a per-finding status, register what is knowingly left open,
   and sign off with the verified commit range and a fix-review letter.

The framework runs the diff and rescan tooling. **You** decide whether a fix truly closes a
finding. A green regression suite and a dead PoC are inputs to that judgment, not the
judgment itself.

---

## Inputs

| From | Artifact | Used for |
|---|---|---|
| [p7](../phases.md) | `triaged-findings.json` | The confirmed, severity-calibrated findings each fix must resolve |
| [p8](p8-reporting.md) | `report.json` | The delivered write-ups (impact / root cause / recommended fix) to check the fix against |
| [p6](../phases.md) | the PoC scaffolds | Re-run against the fix-branch. A PoC that no longer lands is one signal among several |
| none | the **fix-branch vs the audited baseline** | The diff itself (`fix_branch` / `base_branch`, base defaults to the audited commit) |

Phase 9 **consumes** `p7_severity_triage/triaged-findings.json` and `p8_reporting/report.json`
plus the fix-branch diff. Report-set findings carry no source locus, so the fix check
back-fills each locus from the upstream finding of the same id to stay locus-precise.

---

## Methodology

The phase runs in three tiers (**9A, then 9B, then 9C**) from fully automated proposals,
through tool-assisted diff review, to a human sign-off.

### 9A: Automated fix-verdict proposals (`remediation_check`)

Diff the fix-branch against the audited baseline and produce first-pass verdicts:
**fix verification** (locus-precise diff analysis, PoC re-run, regression check),
**deployment verification** (deployed-bytecode match, proxy wiring, constructor/params),
**operational readiness** (monitoring, emergency controls, multisig posture),
**knowledge capture** (bug patterns, new scanner rules, invariants worth keeping), and
**scanner health** (aggregate detector hit / false-positive rate). This writes the first
`remediation.json`.

### 9B: Diff-scoped review (`remediation_review`)

Tool-assisted review of the fixes 9A verified, before an auditor signs off. Each fix becomes
a `FixDiffReview`:

- **Fix-diff classification**. Bucket each fix into `fixCategory`
  (`guard-added` / `logic-rewrite` / `access-tightened` / `removal` / `unknown`).
- **Regression-risk scan**. Surface the `newExternalCalls`, `newStorageVars`, and
  `newPrivilegedPaths` the fix adds.
- **Storage-layout / upgrade-safety**. Set `storageLayoutSafe` per fix. A layout shift on an
  upgradeable contract is a deploy-blocker, not a note.
- **Incomplete-fix detection**. The same vulnerable pattern still present elsewhere lands in
  `incompleteFix` / `incompleteFixLocations`.
- **Diff-scoped rescan**. Run the curated detectors scoped to the diff's *added* lines
  (`fixInducedHits`, `diffScopedFindings`), so a bug the fix introduces is caught the same way
  the original code was. Both scans are also kept as structured rows (`fixInducedFindings`:
  detector, file, line). A non-empty list sets the finding to `partial` / `reject` in 9C, so a
  fix that adds a new bug cannot be signed off as `fixed`.
- **Fix-vs-mitigation classify**. `classification` = `fix` (root-cause) vs `mitigation`
  (compensating control), which separates a `fixed` from a `mitigated` status downstream.

Writes `remediation-review.json` (also embedded in `Remediation.review`).

### 9C: Finalisation (`remediation_finalize`)

The human sign-off that turns proposals + review into terminal state:

- **Per-finding status**. One of **`fixed` / `partial` / `mitigated` / `acknowledged` /
  `disputed`** (see below), each with a `verdict` (`accept` / `reject`) and a note.
- **Residual-risk register**. What is knowingly left open (`ResidualRisk`: description,
  severity, owner, mitigation).
- **Sign-off**. Auditor, date, `verifiedCommitRange`, and the **fix-review letter** section
  that feeds a [p8](p8-reporting.md) report addendum.

Rewrites `remediation.json` with `statuses`, `residualRisks`, `review`, and `signoff`
populated. The propose-then-apply pair `prepare_rootcause_verdicts` /
`apply_rootcause_verdicts` records your fix-review verdicts into a durable
`rootcause-verdicts.json` overlay (never clobbered).

**The status vocabulary** (`RemediationStatus.status`, from `models.py`):

| Status | Meaning |
|---|---|
| `fixed` | Root cause closed and verified against the diff |
| `partial` | Incomplete fix: root cause not fully closed, or the re-run PoC still lands / the regression suite fails |
| `mitigated` | A compensating control, not a root-cause fix |
| `acknowledged` | No fix found, or accepted as-is |
| `disputed` | A contested finding |

---

## Tools

`set_phase("p9")` narrows the surface to the five p9 tools. Full schemas are in the
[MCP reference › p9](../mcp-reference.md), and the CLI names and aliases in the
[CLI reference › p9](../cli-reference.md).

| Tool | CLI (alias) | Tier | What it does |
|---|---|---|---|
| `remediation_check` | `remediation-check` (`rc`) | 9A | Diff fix-branch vs baseline (`--fix-branch` / `--base-branch`), verify each root cause, deployment + operational readiness, detect regressions, writes `remediation.json` |
| `remediation_review` | `remediation-review` (`rr`) | 9B | Semi-automated fix-diff review: classify fixes, regression risk, incomplete fixes, diff-scoped rescan, writes `remediation-review.json` |
| `remediation_finalize` | `remediation-finalize` (`rfin`) | 9C | Per-finding status, residual risk, sign-off, writes terminal `remediation.json` (`--status-overrides`) |
| `prepare_rootcause_verdicts` | `rootcause-verdicts-prepare` (`rvp`) | 9 | Prepare fix-review tasks (diff + root cause + PoC result), no LLM call |
| `apply_rootcause_verdicts` | `rootcause-verdicts-apply` (`rcva`) | 9 | Apply your fix-review verdicts into the durable `rootcause-verdicts.json` overlay |

Every tool no-ops with a `skippedReason` when a required binary (git diff tooling, a
detector) is absent, and the review flags `degraded` when there was nothing to review.

---

## Outputs

All under `audit-output/p9_remediation/` (`.json` + rendered `.md`). Field-level schemas:
[artifacts › p9](../artifacts.md).

| File | Class | Load-bearing fields |
|---|---|---|
| `remediation.json` | `Remediation` | `fixes` (per-finding `FixVerification`), `deployment`, `operationalReadiness`, `review`, `statuses` (`list[RemediationStatus]`), `residualRisks`, `signoff` |
| `remediation-review.json` | `RemediationReview` | `reviews` (per-fix `FixDiffReview`), `regressionRiskNotes`, `incompleteFixes`, `degraded` |
| `rootcause-verdicts.json` | overlay | Durable fix-review verdicts (never clobbered) |

`remediation.json` is the phase's terminal artifact: its `statuses` list carries the finalized
per-finding outcomes (each from **`fixed` / `partial` / `mitigated` / `acknowledged` /
`disputed`**), and it is the deployed baseline [Phase 10](p10-monitoring.md) reads to derive
its monitor coverage.

---

## Subagent team

The `/remediate` command delegates the reading-heavy verification to a two-agent team so the
fix diff and re-run output never flood the main thread. See [subagents › p9](../subagents.md).

| Agent | Role |
|---|---|
| ★ `remediation-verifier` (lead) | Confirm each fix resolves the root cause, re-run the PoC, assign the per-finding status, sign off |
| `regression-upgrade-safety-reviewer` | Read the fix diff adversarially: new bugs the fix introduces, storage-layout / upgrade-safety breaks (`remediation_check`, `Bash`) |

The lead pairs its root-cause verdict with the regression/upgrade specialist's adversarial
read of the diff, then finalises. Neither agent trusts a dead PoC as proof on its own.

---

## Running it

- **Slash command:** `/remediate <repo> [fix-branch]`, starts `set_phase("p9")`, runs the
  9A-then-9B-then-9C chain, delegates to `remediation-verifier`, reads `remediation.json`.
- **CLI:** `remediation-check`, then `remediation-review`, then `remediation-finalize`.

```bash
# Phase 9, MCP-driven (inside a Claude Code session)
set_phase("p9")
remediation_check(repo="/path/to/target", fix_branch="fix/audit-2026", base_branch="audited-commit")
remediation_review(repo="/path/to/target")        # → remediation-review.json (9B)
remediation_finalize(repo="/path/to/target")      # → terminal remediation.json (9C)

# CLI equivalent
audit-core rc /path/to/target --fix-branch fix/audit-2026 --base-branch audited-commit
audit-core rr /path/to/target
audit-core rfin /path/to/target \
  --status-overrides audit-output/p9_remediation/status-overrides.json
```

`--status-overrides` takes a **path to a JSON file**, not an inline
`key=value`. The file maps each finding id to a nested override object:

```json
{
  "F-07": {
    "status": "partial",
    "verdict": "reject",
    "note": "root cause survives on the ETH path"
  }
}
```

A bare `F-07=partial` is coerced by argparse to `Path("F-07=partial")`, which
does not exist. The command then exits 0 having applied nothing. A flat
`{"F-07": "partial"}` is likewise ignored: `derive_statuses` only honours the
nested shape. The file is read from
`audit-output/p9_remediation/status-overrides.json` by default, so the flag is
only needed to point elsewhere.

Terse returns are on by default, so each tool writes its artifact and returns a compact
digest: counts plus an `audit://<name>` resource URI. Read the full `remediation.json`
through that resource only when you need per-finding detail. If the target is deploying,
hand off to [`/monitor`](p10-monitoring.md).

---

## What good looks like

A **per-finding verdict grounded in the fix diff**, where:

- Every finding carries one of **`fixed` / `partial` / `mitigated` / `acknowledged` /
  `disputed`**, backed by specific commit/diff evidence.
- Each `fixed` verdict has its **root cause** verified: the *class* of bug is prevented, not
  just the PoC's one path.
- **Upgrade safety is confirmed** (`storageLayoutSafe` holds, and the new implementation's
  initializer/authorization is sound).
- A fix that quietly introduces a **worse** bug than it closed is caught (the phase's
  highest-value result) via the diff-scoped rescan and the adversarial diff read.
- Residual risk is registered and the sign-off names the verified commit range.

---

## Gotchas

- **A PoC re-run is not required for `fixed`.** When the fix is identified and the root-cause
  review says the root cause is addressed, the finding is `fixed` even if the PoC was not
  re-run (`pocResult` empty or `not-runnable`, regression suite `not-run`). A re-run only
  holds a fix back: if the PoC still lands or the suite fails, the status is `partial`.
- **"The PoC no longer works" is necessary, not sufficient.** A dead PoC can mean the one path
  was patched while the root cause survives on another. Verify the class of bug is gone, or
  mark the fix `partial`.
- **A fix can introduce a worse bug than it closed.** Treat the diff as unaudited code: a new
  external call opens a reentrancy path, an over-tight access check locks out a legitimate
  caller, a rewrite breaks an invariant elsewhere. The `fixInducedHits` / `diffScopedFindings`
  rescan exists precisely to catch these.
- **Storage-layout shift on an upgradeable contract.** Reordering, inserting, or retyping a
  storage variable in a fix corrupts state through the proxy. `storageLayoutSafe` must hold
  before the fix is deployable.
- **`fixed` vs `mitigated` is a real distinction.** A compensating control (pause, cap, guard)
  is `mitigated`, not `fixed`. The root cause remains. The `FixDiffReview` `classification`
  (`fix` vs `mitigation`) keeps the two apart.
- **Empty ≠ clean.** A `degraded` review means there was nothing to review (missing/empty
  `remediation.json`), not that every fix passed.
- **The status set is closed.** Finalized outcomes are **exactly**
  `fixed / partial / mitigated / acknowledged / disputed`. `partial` is the one that covers an
  incomplete fix. Do not invent a sixth spelling.

---

## See also

- [The playbook › p9](../phases.md). The consolidated per-phase tool table.
- [MCP reference › p9](../mcp-reference.md), [CLI reference › p9](../cli-reference.md). Full tool/subcommand surface.
- [Artifacts › p9](../artifacts.md). `Remediation` / `RemediationReview` / `FixDiffReview` / `RemediationStatus` schemas.
- [Subagents › p9](../subagents.md). The `remediation-verifier` and `regression-upgrade-safety-reviewer` team.
- Neighbours: [Phase 8, Reporting](p8-reporting.md) and [Phase 10, Monitoring](p10-monitoring.md).
