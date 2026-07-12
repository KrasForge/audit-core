# AI Tools for Smart Contract Auditing

**The framework never calls an LLM API.** There is no LLM adapter module, no
backend configuration, and no API keys in audit-core. The previous
`src/audit_core/llm.py` adapter (configure / complete / `complete_json` /
backend routing) and every `--llm` CLI flag / `llm=True` MCP parameter have been
retired.

## How generative assist works now: posture B (MCP prepare/apply)

Generative assistance is delivered **only** through **posture-B MCP
prepare/apply tools**. The reasoning lives entirely in the connected MCP
client's model (Claude, Copilot, a custom agent) that is already driving the
pipeline — audit-core only *prepares the task* deterministically and *applies
the answer*:

1. A `*_prepare` tool assembles a reasoning task deterministically, with **no
   LLM call** — it bundles the finding/context, target fields, and a schema hint
   into a task file.
2. The connected MCP agent reasons over the task (reading source itself via the
   provided references) and returns proposals.
3. An `apply_*` tool merges the answer as *proposed* — fill-empty-only and
   audited, so *proposed ≠ confirmed* stays visible and the auditor confirms by
   review.

Because there is no API key, no model routing, and no `TASK_MODELS` table, this
works with any MCP client — it is just tool calls exchanging JSON. When no agent
answers, the framework fabricates nothing and the prepared artifacts stay
available for manual authoring.

## Canonical reference

See **[docs/6. exploit-development/author-field-proposals.md](6.%20exploit-development/author-field-proposals.md)**
for the full description of the posture-B prepare/apply pattern, including the
handshake, data model, offline behaviour, and how it extends to the other manual
tiers (Phase 4 finding proposals, 7C severity, 8C writeups, 9 fix-completeness).
