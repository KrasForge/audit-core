---
name: add-subagent
description: Use when adding a Phase-N subagent to audit-core — a review-lane specialist, a procedural analyst, a code-authoring specialist, or a per-phase lead that fans out — and (secondarily) its matching `.claude/commands/<name>.md` slash command; covers the least-privilege `tools:` grant, the "Phase N … Use to …" description convention, and wiring a new specialist into its lead's `## Specialists` roster. Trigger on "add a subagent", "add a review lane", "new specialist/lead agent", or "add the matching slash command".
---

# Add a subagent (and its slash command)

Add a Phase-N specialist team member — a **review-lane specialist**, a **procedural
analyst**, a **code-authoring specialist**, or a per-phase **lead** that fans out to
several of them — as a markdown file with YAML frontmatter under `.claude/agents/`,
and (secondarily) the `.claude/commands/<name>.md` slash command that invokes it.
Both are driven by the Claude Code integration; nothing about the Python surface
changes.

**Scope check first.** This skill is for the *agent/command* surface. If you're
adding a source-level `*_scan` detector use the **`add-detector`** skill; a
non-scan phase producer (an MCP tool + CLI subcommand) use **`add-mcp-tool`**; a
non-EVM language pack use **`add-pack`**. A subagent doesn't register a tool — it
*sequences* tools that already exist, so there's no CLI↔MCP parity or count guard
to satisfy here. The discipline is different: a **least-privilege `tools:` grant**
and a description a model will match.

## Ground truth (read these to match the real patterns)

- A specialist that records findings: [`../../agents/access-control-reviewer.md`](../../agents/access-control-reviewer.md)
  — the default review-lane grant (`Read, Grep, Glob` + the four Phase-4 finding
  tools).
- A read-only procedural analyst: [`../../agents/access-model-analyst.md`](../../agents/access-model-analyst.md)
  — grant is just `Read, Grep, Glob` (it synthesizes, it doesn't record findings).
- A code-authoring specialist: [`../../agents/poc-author.md`](../../agents/poc-author.md)
  — `Bash, Edit, Write` added because it completes and runs Foundry PoCs.
- A lead that fans out: [`../../agents/manual-reviewer.md`](../../agents/manual-reviewer.md)
  — has the `Agent` spawn tool, the broad `mcp__audit-core` namespace, and a
  `## Specialists` section that names its eight lanes.
- The recipe + house rule: [`../../../docs/contributing.md`](../../../docs/contributing.md)
  ("Adding a subagent / slash command"), and the least-privilege paragraph in
  [`../../../CLAUDE.md`](../../../CLAUDE.md) ("Working with the tool surface").
- The exhaustive per-phase tool sets a command/lead can reach: [`../../../docs/phases.md`](../../../docs/phases.md).
- A per-phase slash command to mirror: [`../../commands/review.md`](../../commands/review.md),
  [`../../commands/scope.md`](../../commands/scope.md).

## The least-privilege `tools:` contract (the load-bearing part)

Grant **only** what the agent's body actually uses. The frontmatter `tools:` list
*is* the sandbox — anything absent is unreachable. Build it up from the default:

- **Default specialist grant:** `Read, Grep, Glob` **+ that phase's own
  `mcp__audit-core__*` tools**, named individually (not the whole namespace). For a
  Phase-4 review lane that's the four finding tools:
  `mcp__audit-core__add_finding, mcp__audit-core__add_suspicious_site, mcp__audit-core__promote_to_exploit_candidate, mcp__audit-core__add_untested_invariant`.
  A purely **procedural** analyst that only reads artifacts and returns a synthesis
  (e.g. a Phase-1 model mapper) records nothing, so it gets just `Read, Grep, Glob`.
- **Add `Bash` / `Edit` / `Write` only if the agent authors or runs code** — a PoC
  author, a harness/invariant engineer, a fuzzing/formal runner. `Bash` alone
  (runs a tool, writes nothing) is common; `Edit, Write` go on only when it emits
  source. A read-only reviewer never gets them.
- **The `Agent` spawn tool goes ONLY on a lead** that fans out to specialists. A
  specialist is a leaf — it must not spawn further agents. Without `Agent` in its
  grant a lead's `## Specialists` roster is inert (see wiring below).
- **A lead takes the broad `mcp__audit-core` namespace** (it orchestrates the whole
  phase); a specialist takes the **individual** `mcp__audit-core__<tool>` entries it
  needs and no more.
- **Never grant:** external data-source MCP servers (`mcp__etherscan__*`,
  `mcp__github__*`, `mcp__evm__*`, …), any on-chain or GitHub **write** tool, or a
  broad `Bash` to an agent that has no reason to shell out. Reviewers reason over
  source; they don't call the chain.

Zero-fabrication discipline carries into the grant: if the body never calls a tool,
it doesn't belong in `tools:`. Don't pad the list "to be safe."

## Procedure

### 1. Pick the kind, then copy the matching frontmatter

The **description** follows a fixed convention — a `Phase N` tag, a role noun, then
`Use to <verb> …` naming the hunt/output so the model matches it. Examples from the
tree: *"Phase 4 access-control review lane. Use to hunt authorization bugs by hand — …"*,
*"Phase 1 access-control-model specialist. Use to map roles, privileges, and the TCB — …"*.

**Review-lane specialist** (records findings):

```markdown
---
name: <lane>-reviewer
description: Phase N <lane> review lane. Use to hunt <bug class> by hand — <the concrete failure shapes it looks for>.
tools: Read, Grep, Glob, mcp__audit-core__add_finding, mcp__audit-core__add_suspicious_site, mcp__audit-core__promote_to_exploit_candidate, mcp__audit-core__add_untested_invariant
---

You are a smart-contract **<lane> review specialist** (Phase N lane). You read the code and find where <the bug class> lives.

## Hunt for
- <specific failure shape 1>
- <specific failure shape 2>

## Method
Work the <lane> lane from the review plan: open each cited `file:line`, trace the path, and construct a concrete failing input/sequence. Record via `add_finding` / `add_suspicious_site`.

## Output
Confirmed <lane> findings with `file:line`, the exact failure possible, and the check/invariant that's missing or wrong. Unproven leads → suspicious-sites.
```

**Procedural analyst** (read-only, returns a synthesis — no finding tools):

```markdown
---
name: <thing>-analyst
description: Phase N <thing> specialist. Use to <map/derive/model> <what> — <the artifact question it answers>.
tools: Read, Grep, Glob
---

You are a smart-contract **<thing> specialist** (Phase N). You <build the model the later phases consume>.

## Focus
- <sub-area 1>
- <sub-area 2>

## Method
1. Read `audit-output/pN_<phase>/<input>.json` + the skeleton.
2. <derive the table/model>.

## Output
<the table/model it returns> — feeding <the next consumer>.
```

**Code-authoring specialist** (`Bash`/`Edit`/`Write` because it emits or runs code):

```markdown
---
name: <thing>-engineer
description: Phase N <thing> specialist. Use to <author/run> <what> and <the proof it produces>.
tools: Read, Grep, Glob, Bash, Edit, Write, mcp__audit-core__<tool_a>, mcp__audit-core__<tool_b>
---

You are a smart-contract **<thing> specialist** (Phase N). You turn <a claim/invariant> into <a harness/PoC/proof that compiles and runs>.

## Focus
- <complete the scaffold / seed state / assert the condition>
- Make it run for the *right* reason; be adversarial toward your own output.

## Method
1. <build it, then run/validate it via the granted tool>.
2. Where it can't be completed, say exactly what's missing — mark it unproven, not confirmed.

## Output
Per item: status (compiles? holds?), the one-sentence result, and the runnable artifact; note anything you couldn't complete and why.
```

**Lead** (fans out — note the `Agent` tool and broad namespace; a lead that *also*
authors code adds `Bash, Edit, Write` too, like `dynamic-analyst` / `exploit-dev`):

```markdown
---
name: <phase>-<role>
description: Phase N <role> specialist. Use to <coordinate the phase's work> — <what the phase produces>.
tools: Read, Grep, Glob, Agent, mcp__audit-core
---

You are a smart-contract **<role> specialist** for the audit-core pipeline (Phase N lead).

## Inputs
- <the upstream artifacts + the skeleton to orient on>.

## Method
<how the lead sequences the phase and synthesizes the specialists' returns>.

## Rules
- Read the skeleton to navigate; open full bodies only where a lane sends you. Cite `file:line`.
- Record everything via the pipeline — nothing lives only in your head.

## Specialists
Fan out to the specialists **in parallel** — each owns a distinct <sub-area> — then dedup and consolidate:
- `<specialist-a>` — <what it owns>
- `<specialist-b>` — <what it owns>

The full Phase N playbook is in `docs/phases.md`.
```

### 2. Write the body

Keep it tight and directive, in the house voice: a **hunt/focus** (what it looks
for), a **method** (how, in a few numbered steps, orienting on
`audit-output/p1_fingerprinting/skeleton.md` before source), and an **output**
(what it returns, with `file:line` evidence). Enforce the finding contract a
reviewer lives by: a finding needs a concrete failure story (inputs/state → wrong
outcome); if you can't build one it's a suspicious-site, not a confirmed finding —
**never fabricate** a finding or a clean result.

### 3. Wire a new specialist into its lead's `## Specialists` roster

A specialist only gets fanned out to if its **lead names it**. Add one bullet to the
lead's `## Specialists` section — `` `<name>` — <the sub-area it owns> `` — matching
the exact `name:` from the specialist's frontmatter. Two preconditions for the
fan-out to actually fire:

1. the lead has the **`Agent`** tool in its grant (all current leads do), and
2. the new name is spelled identically in the roster and the filename.

If your change alters the roster's **count or names**, keep the prose honest: the
`## Specialists` list in the lead and the team roster narrative in `CLAUDE.md`
("Working with the tool surface" — e.g. *"fans out to eight review-lane
specialists"*) both enumerate the team, so update them together. There's no
automated count guard for agents (unlike MCP tools / subcommands), so this is
manual discipline — a stale roster silently drops a lane.

### 4. (Secondary) Add the matching slash command

A per-phase or cross-cutting command lives at `.claude/commands/<name>.md` and is
what a user types to drive the phase; it typically **delegates to the lead**
subagent. Frontmatter is two lines — a one-line `description` (mirror the phase
tag, e.g. *"Phase 4 — perform the manual review …"*) and an `argument-hint`
(usually `<path-to-target-repo>`). The body is the procedure, referencing
`$ARGUMENTS`:

```markdown
---
description: Phase N — <one-line summary> via audit-core
argument-hint: <path-to-target-repo>
---

<Do the Phase N work> for the target using the **audit-core** MCP tools, delegating to the `<phase>-<role>` subagent.

**Target repo:** $ARGUMENTS (ask if empty). Output: `audit-output/pN_<phase>/`.

0. `set_phase("pN")` — narrow the tool surface to this phase.
1. `<load-bearing tool>` — <what it produces>.
2. `<load-bearing tool>` — <what it produces>.

Read the artifacts, then <the actual judgement>. Report <the key results with `file:line`>. Recommend the next phase (`/<next>`).
```

- **Per-phase commands open with `set_phase("pN")`** as step 0 so only that phase's
  tools are visible (`p3` drops from ~61 to ~16). Cross-cutting commands
  (`/doctor`, `/fork-delta`, `/sarif`, …) don't gate.
- **Name only the load-bearing tools** in the body; defer the exhaustive per-phase
  tool set to [`../../../docs/phases.md`](../../../docs/phases.md) rather than
  listing all of it inline.
- If the command drives a **non-EVM** target, route through the pack path
  (`/pack-audit`) instead — see the `add-pack` skill.

### 5. Gate

No test suite covers agents/commands, but keep the surface honest:

- Every tool in `tools:` is actually used by the body; nothing external, on-chain,
  or write-capable slipped in; `Agent` only on a lead; `Edit`/`Write` only on a
  code author.
- The `description` starts with `Phase N` and a matchable `Use to …`.
- A new specialist is named in its lead's `## Specialists` roster (and the
  `CLAUDE.md` narrative if the count/names changed).
- Docs updated per the `contributing.md` PR checklist (that file + [Claude Code](../../../docs/claude-code.md)
  if the surface list there changed).

## Checklist

- [ ] Agent file at `.claude/agents/<name>.md`; `description` opens `Phase N … Use to …`.
- [ ] `tools:` is least-privilege — `Read, Grep, Glob` + only the phase tools the body calls.
- [ ] `Bash`/`Edit`/`Write` only if it authors/runs code; `Agent` only on a fan-out lead.
- [ ] No external MCP servers, no on-chain/GitHub write in the grant.
- [ ] New specialist wired into its lead's `## Specialists` roster (name matches exactly).
- [ ] `CLAUDE.md` team narrative updated if the roster count/names changed.
- [ ] (If added) `.claude/commands/<name>.md` — `description` + `argument-hint`; per-phase opens with `set_phase("pN")`; load-bearing tools only, exhaustive set deferred to `docs/phases.md`.
