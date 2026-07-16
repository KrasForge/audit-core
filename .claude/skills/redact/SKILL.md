---
name: redact
description: Use before you share, paste, export, hand off, or publish any audit artifact, report, finding, snippet, log, or disclosure package outward — scrub secrets (private RPC URLs, embedded API keys, seed mnemonics, tokens, private keys) with the mandatory redaction guard first, and never emit a secret into chat.
---

# Redact before it leaves the machine

The mandatory outward-facing gate. CLAUDE.md's *"Before sharing anything outward"* rule is
non-negotiable: reports, artifacts, and disclosure packages routinely carry private RPC URLs,
API keys, or seed mnemonics pulled from a target's `.env` or an artifact, so **anything about to
leave this machine — a report, an artifact, a single finding, a code snippet, a tool log, a
message you're about to paste into chat — passes through the redaction guard first.** Today that
guard is only wired into the `/report` renderer; this skill is the reusable gate for everything
else. When in doubt, redact — the pass is conservative and fail-closed.

Redaction (scrubbing *what* is sensitive) is a separate concern from disclosure (planning *when*
and *to whom* a finding is released). This skill runs both: the guard on the content, and
optionally the disclosure tool for the embargo plan.

## The guard is a library, not a command

The guard is `audit_core.redact` (`../../../src/audit_core/redact.py`) — a Python **module**, not a
CLI subcommand and not an MCP tool. There is no `audit-core redact` and no `python -m` entrypoint;
the report renderer (`render.py`) simply imports it and wraps its Markdown **and** HTML output in
`redact(...)`, which is why `/report` output is auto-scrubbed and `review_diff` comments are too.
For anything *else* you're about to share, drive the same library directly. It exposes three
functions:

- `redact(text) -> str` — mask every secret shape in a string as `[REDACTED]`.
- `redact_obj(obj) -> obj` — recurse a `dict`/`list`/`tuple`, scrubbing every string leaf while
  keeping structure and keys intact (use this on a JSON artifact).
- `contains_secret(text) -> bool` — the fail-closed gate: `True` if a detectable secret survives.

The module needs `src/` on `PYTHONPATH` (CLAUDE.md gotcha #1; `.mcp.json` sets `PYTHONPATH=src`) or
an editable install.

## Procedure

### 1. Name the target

Identify exactly what is about to be shared — an `audit://<name>` artifact / its `.json` under
`audit-output/`, a rendered `report.md` / `report.html`, a PoC or log, or a snippet you're about to
paste. Everything below takes that file (or that string) as its input.

### 2. Run the fail-closed gate, then scrub

Check first — `contains_secret` tells you whether anything sensitive is present:

```
PYTHONPATH=src python -c '
import sys
from audit_core.redact import contains_secret
print("SECRET PRESENT" if contains_secret(open(sys.argv[1]).read()) else "clean")
' <file>
```

Then produce the scrubbed copy. For free text (Markdown, a log, a PoC, a snippet) use `redact`; for
a structured artifact use `redact_obj` so keys and shape survive:

```
# free text → scrubbed text
PYTHONPATH=src python -c '
import sys
from audit_core.redact import redact
sys.stdout.write(redact(open(sys.argv[1]).read()))
' report.md > report.redacted.md

# JSON artifact → scrubbed JSON (structure preserved)
PYTHONPATH=src python -c '
import sys, json
from audit_core.redact import redact_obj
json.dump(redact_obj(json.load(open(sys.argv[1]))), sys.stdout, indent=2)
' audit-output/p4_manual_review/findings.json > findings.redacted.json
```

Share the scrubbed copy, never the original. Re-run the gate on the output and confirm it reports
`clean` before anything moves.

### 3. Report what was scrubbed

Say which classes the guard masked so the reader knows the gate ran. The headline three are
**private RPC URLs** (Infura/Alchemy `/vN/` keys, QuickNode/Ankr/Chainstack path keys, basic-auth
userinfo, over http(s) **and** ws(s)), **API keys / tokens** (`api_key=`/`secret=`/`password=`
assignments, bearer headers, AWS `AKIA…`, GitHub `ghp_…`, Slack `xoxb-`, Google `AIza…`, JWTs,
Stripe `sk_live_…`, OpenAI `sk-…`, Telegram bot tokens, Slack/Discord webhooks), and **seed
mnemonics** (labeled phrases and any run of 12+ BIP-39 words), plus PEM private keys and standalone
64-hex private keys. The pass is deliberately conservative — it leaves 40-hex addresses, 4-byte
selectors, and short hex literals untouched — so a `clean` result is meaningful, not a no-op. It is
pattern-based, not omniscient: still eyeball embedded PoCs, appendices, and tool logs for anything
shaped unusually (see the `disclosure-redaction-reviewer` specialist's manual scan).

### 4. Rendered reports scrub themselves

If the thing you're sharing *is* a `/report` output, the renderer already applied the guard on both
the Markdown and HTML paths (`report_write` / `report_write --html` → `report.md`,
`report.exec.html`, `report.submission.html`). Don't re-scrub those; do run step 2's gate over them
as a belt-and-suspenders check, and do scrub any artifact, log, or snippet you attach *alongside*
the report — those never went through the renderer.

### 5. Optional — the disclosure / embargo plan

Scrubbing decides what is safe to show; **disclosure** decides when and to whom. For a live or
deployed target, run the disclosure tool to build the responsible-disclosure plan — per-finding
embargo windows, the report → vendor-ack → fix → public-release timeline, the parties to notify,
and a public-release gate that stays CLOSED until the embargo elapses:

```
disclosure(repo)                       # MCP mcp__audit-core__disclosure
# or:  audit-core disclosure <repo>    # alias: disc
```

Signature: `disclosure(repo, output_dir=None, report_date="", today="", vendor_ack_days=3,
fix_days=30)`. It reads `p7_severity_triage/triaged-findings.json` and the engagement's disclosure
terms and writes `p8_reporting/disclosure.json`. This is the owning specialist's tool
(`disclosure-redaction-reviewer`); it plans the embargo, it does **not** scrub — that's step 2.

### 6. Final rule

Redact before you share, keep the scrubbed copy as the one that travels, and **never paste secrets
into chat or a report.**

## See also

- `../../commands/report.md` — the `/report` command; the renderer auto-applies this guard (steps 2–3)
- `../../agents/disclosure-redaction-reviewer.md` — the owning Phase 8 specialist (`mcp__audit-core__disclosure`)
- `../../../src/audit_core/redact.py` — the guard implementation (`redact`, `redact_obj`, `contains_secret`)
- `../../../docs/reporting.md` — the redaction guard in the reporting pipeline
- `../../../CLAUDE.md` — "Before sharing anything outward", the mandatory-gate rule
