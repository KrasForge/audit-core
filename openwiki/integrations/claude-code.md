---
type: integration
title: Claude Code setup
description: How the MCP servers, slash commands, subagents and skills in the repository work together, and how to configure keys and permissions for them.
tags: [claude-code, mcp, subagents, slash-commands, skills]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T21:41:46.709Z
sources:
  - id: openwiki-source-ffab72096cf278c203460657
    resource: repo://.claude/commands/audit.md
  - id: openwiki-source-5584e76405097ba433b40153
    resource: repo://src/audit_core/mcp_server.py
  - id: openwiki-source-723fd4aa5aede2d38b642924
    resource: repo://src/audit_core/phase_closure.py
  - id: openwiki-source-3f6b4a41cbd2d589be011df1
    resource: repo://src/audit_core/phase_specialists.py
generated: { by: "claude-code", at: "2026-12-23T21:41:46.709Z" }
---

# Claude Code setup

Open this repository in Claude Code and everything is there: the server, the commands, the subagents and the skills. Then:

```
/audit ./target
/audit <competition link>
/audit ./target --mode pr-diff --base main --head my-branch
```

## The parts

| Part | Where | Job |
|---|---|---|
| MCP servers | `.mcp.json` | The tools of audit-core, plus servers for source code, chain data and documentation |
| Commands | `.claude/commands/` | One per phase, `/audit` for all, and helpers |
| Subagents | `.claude/agents/` | One lead per phase and specialists for single questions |
| Skills | `.claude/skills/` | How each phase is done, with a generated checklist of its tools |
| Permissions | `.claude/settings.json` | What may run without a question |

`/audit` covers p0 to p9. Monitoring has its own command, `/monitor`. The [phases page](../pipeline/phases.md) lists the command and the lead of each phase. The helpers are `/validate`, `/doctor`, `/sarif`, `/review-diff`, `/fork-delta` and `/pack-audit`.

## How a run works

1. The command sets the [engagement mode](../operations/configuration.md#engagement-modes).
2. For each phase it calls `set_phase` and starts the lead subagent.
3. The lead reads `skeleton.json` instead of all the source, and starts specialists. In p4 each specialist is one lane with fresh eyes.
4. `phase_status` shows what is still open. The run goes on when nothing is.

**No judgment before p4.** Phases 0 to 3 collect. Whether something is a bug is decided from p4 on, proved in p6 and rated in p7.

`record_specialist` notes which subagents ran, and `phase_status` lists the missing ones. A missing specialist does not block a phase. Only tools do.

## The server

`.mcp.json` starts `audit-core` with terse output, so tools answer with a digest and a link. To limit the tool list from the start, set `AUDIT_CORE_MCP_PHASES`, for example to `p3,p4`. See [CLI and MCP tool surfaces](../architecture/tool-surfaces.md).

The other servers are optional. Some need a key. They read it from `~/.config/audit-core/env`, a file outside the repository:

```bash
mkdir -p ~/.config/audit-core
touch ~/.config/audit-core/env && chmod 600 ~/.config/audit-core/env
```

Never write a key into `.mcp.json`. It is under version control.

## If audit-core tools are missing

- Run `pip install -e .` in the environment from which Claude Code starts, and check with `python -c "import audit_core.mcp_server"`.
- Changes to `.mcp.json` need a restart of Claude Code.
- A tool that is not in the list may belong to another phase. Call `set_phase`.
