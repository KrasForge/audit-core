# Reporting

Phase 8 turns the pipeline's artifacts into a client-ready report. It presents
the findings the pipeline confirmed. It does not invent them. The machinery
lives in `src/audit_core/phases/p8_reporting/` (assembly) and
`src/audit_core/render.py` (Markdown/HTML); `src/audit_core/sarif.py` exports for
CI and `src/audit_core/redact.py` is the outward-facing guard every path runs
through.

## Report assembly

Three sub-phases, each an MCP tool / CLI subcommand, build up `report.json`:

| Sub-phase | Tool | Module | Writes |
|---|---|---|---|
| 8A, automated prep | `report_prep` | `automated_report_prep.py` | `report-prep.json` |
| 8B, semi-automated validation | `report_validation` | `semi_automated_report_validation.py` | `report-validation.json` |
| 8C, manual writing | `report_write` | `manual_report_writing.py` | `report.json` (+ Markdown/HTML) |

Supporting Phase-8 tools:

| Tool | Module | What it does |
|---|---|---|
| `coverage_dashboard` | `coverage_dashboard.py` | Merges 7 siloed static/coverage/manual/fuzz/mutation/monitor/invariant signals into one per-contract matrix, writes `coverage.json` |
| `disclosure` | `disclosure_embargo.py` | Responsible-disclosure / embargo plan (per-finding embargo windows, coordinated timeline, public-release gate), writes `disclosure.json` |
| `export_sarif` | `sarif.py` | SARIF 2.1.0 for CI (see [SARIF export](#sarif-export-for-ci)) |

And two **posture-B** tools that let a connected agent draft the authoring-heavy
prose without the framework calling an LLM API:

| Tool | Module | What it does |
|---|---|---|
| `prepare_report_writeups` | `report_proposals.py` | One task per finding (+ a `summary` task) carrying structured data + target prose fields |
| `apply_report_writeups` | `report_proposals.py` | Fills only *blank* prose (title / impact / description / attackScenario / recommendation, exec summary, overview) on `report.json`, never overwriting the auditor |

What each sub-phase does:

- **8A prep**, cross-tier dedup (collapse the same locus+class reported by
  static/manual/dynamic into one finding carrying the union of evidence, #1305)
  then report skeleton/meta (commit, platform, scope, date, tools-used,
  methodology, coverage limitations), finding IDs (`C-01`/`H-01`/`M-01`/`L-01`/`I-01`,
  grouped by severity, sorted confidence-desc then title), template pre-fill,
  platform template selection, submission pre-sort (flags `low-confidence-review`,
  `low-value-pattern`, `possible-duplicate:<id>`), and carries each finding's
  vulnerability class for CWE/SWC tagging (8A.6, `cwe_swc.py`).
- **8B validation**, five auditor-triage checks: hardening (vague root cause,
  unquantified impact, missing PoC, missing code link, ambiguous wording,
  unstated precondition); completeness (the 8 required fields below); packaging
  mistakes (7 common ones, incl. impact inflation and dangerous "just add X"
  recommendations); platform compliance; and dispute pre-prep (per-pattern
  counterarguments + rebuttal templates for privileged-actor / rounding / DoS /
  oracle / reentrancy / design-issue).
- **8C writing**, executive summary + system overview, prose polishing (deriving
  the CWE/SWC tags via `cwe_swc.py` plus a per-finding status), platform formatting, submission
  ordering, dispute annotation, traceability, chained exploits (folded from
  p6.7, #1278), and token & signature compatibility (folded from p1 value-flow,
  #1276/#1297). `merge_report` upserts by finding id so a re-run preserves the
  auditor's hand-written summary, overview, and per-finding prose (#1195).

## Structure

The rendered report follows this order:

1. **Meta**, auditor, platform, commit, date, scope, tools used.
2. **Coverage & Limitations**, surfaced honestly when dynamic analysis (or any
   phase) degraded, so an *absence* of violations never reads as a clean pass
   (#1279).
3. **Executive summary**, the protocol in a paragraph, scope, methodology, and
   the headline result (counts by severity, key risk themes).
4. **System overview**, architecture, trust boundaries, key dependencies (from
   fingerprint + threat model).
5. **Findings**, ordered by severity (then confidence). Anatomy below.
6. **Informationals**, the p6 *discarded* candidates (each with its discard reason), i.e. items deliberately **not** in the numbered finding set. An informational-severity *finding* keeps its `I-` id and stays in Findings, so nothing appears in both sections (#2198).
7. **Chained exploits**, p6.7's multi-step chains (often the highest-severity
   narrative: individually-Medium findings that compose into a Critical).
8. **Token & signature compatibility**, p1's weird-ERC20 matrix, approval /
   Permit2 exposure, signature-scheme risks, unchecked return values.
9. **Traceability**, each finding to its source phase/id, PoC, and invariant / monitor.

### Per-finding anatomy

Each finding carries: title, severity + confidence, affected `file:line`, a
narrative description, impact, root cause, attack scenario,
proof of concept (or "no PoC, \<what is missing\>"), concrete
remediation, CWE/SWC tags, its cross-tier corroboration (`mergedFrom`, when
two tiers reported the same locus) and its disclosure track (when 8.6 matched
an embargo to it). All of them render in both `report.md` and `report.html`
(#2199, #2197). 8B's
completeness check enforces the eight required fields:

| # | Field | # | Field |
|---|---|---|---|
| 1 | Title | 5 | Attack scenario |
| 2 | Severity + justification | 6 | Impact (quantified) |
| 3 | Affected code | 7 | PoC (inline) |
| 4 | Root cause | 8 | Recommendation |

A calibrated severity table (counts by tier) and the tools-run appendix round
it out. A `poc` of `"see attached"` / `"tbd"` / `"n/a"` counts as *missing*, not
present (8B.1).

## Rules

- Every claim traces to an artifact or cited code: no unsupported assertions. If
  a finding lacks a PoC, say so plainly rather than overstating it.
- Write remediations as specific, actionable changes, not "consider reviewing",
  and do not blindly recommend "add nonReentrant" without saying why (8B.3 flags
  it).
- Be honest about coverage: name the phases/tools that were skipped and what that
  leaves unexamined.

## Rendering

`render.py` renders each JSON artifact to Markdown through `render(artifact_name,
data)`, and it passes every output through the redaction guard before returning
it. `report_write` produces `report.json` and its rendered Markdown.

HTML is a separate, self-contained path (`render_html(artifact_name, data, *,
theme, view)`). Currently, `report.json` is the one artifact with an HTML
renderer. Pass `--html` to the `report-write` (`rw`) CLI command to emit a
themed, offline HTML report next to `report.json`:

| Flag | Values | Effect |
|---|---|---|
| `--html` | none | Also write a self-contained `report.html` |
| `--view` | `full` \| `exec` \| `submission` \| `all` | Audience-tailored view(s) |
| `--theme` | path to `theme.json` | Branded output (`clientName` / `auditorName` / `primaryColor` / `accentTextColor` / `logo`) |

There are three views. full is the complete technical deliverable. exec is
condensed to impact and recommendation only, with no PoC, affected code or
traceability. submission is the per-platform body, with findings sequenced by
`submissionOrder`.
Severity distribution renders as coloured pills; each finding is a card
border-coloured by tier (critical `#8b0000` down to informational `#616a6b`). The
document embeds a print stylesheet, so any browser's "Print, then Save as PDF"
produces the PDF deliverable with no runtime dependency (#1306). A `theme.json`
`logo` must be a self-contained `data:` URI. Any other URL is dropped so the
document stays fully offline.

## SARIF export for CI

`export_sarif` (CLI `audit-core sarif <output-dir>`) maps findings to **SARIF
2.1.0** (`findings.sarif`) for GitHub code scanning, VS Code and CI annotations.
The source of truth is `static-analysis.json`, whose findings carry `file:line`.
`triaged-findings.json` is a location-less fallback used only when the former has
none (avoids double-counting).

| SARIF concept | audit-core mapping |
|---|---|
| result `level` | critical/high maps to `error`; medium maps to `warning`; low/info/gas maps to `note` |
| `security-severity` (GitHub ranks by this) | critical `9.5`, high `8.0`, medium `5.0`, low `3.0` |
| rule severity | a rule keeps the max security-severity seen, so a Critical hit under a rule first seen as Low still surfaces at the high score |
| `driver.name` | `audit-core` |

**Baseline fingerprints.** `result_fingerprint` hashes the identity-bearing parts
of a result (the `ruleId`, the physical location as URI plus region, and the
message) with SHA-256, independent of `ruleIndex` and presentation, so the same
finding fingerprints identically across runs. `sarif_baseline_diff` partitions
current-vs-baseline into `new` / `fixed` / `unchanged`; `write_sarif(dir,
baseline=…)` (CLI `--baseline OLD.SARIF`) filters the emitted doc to results new
relative to the baseline and stamps each with `baselineState: "new"`, so a
re-audit surfaces only what changed.

Two shipped GitHub Actions:

| Workflow | What it runs |
|---|---|
| `.github/workflows/code-scanning.yml` | `audit-core run` (phases 0 to 3), `audit-core sarif`, uploads `audit-output/` (with `findings.sarif`) as the `audit-core-sarif` build artifact, fails on `audit-core validate` errors, then `github/codeql-action/upload-sarif` into the Security tab when the code-scanning API says code scanning is available (a private repository needs GitHub Advanced Security for it) |
| `.github/workflows/pr-review.yml` | `review-diff` (the `/review-diff` detectors over a PR's changed Solidity), then posts findings as inline PR review comments on the changed lines |

The SARIF document is the most outward-facing artifact emitted (CI uploads it
straight to GitHub), so `findings_to_sarif` runs the whole document through
`redact_obj` before returning it, mirroring the render layer.

## Redaction: before anything leaves the machine

Reports, SARIF, and disclosure packages can carry private RPC URLs, API keys, or
seed mnemonics pulled from artifacts (embedded PoCs, tool logs, quoted source).
`audit_core.redact` is a conservative, fail-closed pass that scrubs the
distinctive shapes of real secrets while leaving ordinary audit content intact.
Both render paths (`render` producing Markdown, `render_html` producing HTML)
and the SARIF export route through it, so a credential that leaks into an
artifact never reaches an outward-facing deliverable.

**API.**

| Function | Purpose |
|---|---|
| `redact(text)` | Scrub one string; returns it with secrets masked as `[REDACTED]` |
| `redact_obj(obj)` | Recurse `dict` / `list` / `tuple`, scrubbing every string leaf; dict keys are preserved verbatim (only values are scrubbed), other scalars returned unchanged |
| `contains_secret(text)` | Fail-closed gate: `True` iff `redact(text) != text`; use before publishing an artifact |

**What it masks** (rules applied in order, structured secrets before standalone
high-entropy shapes, so key material is masked without clobbering context):

- **PEM private keys**, RSA / EC / OpenSSH / generic `BEGIN…PRIVATE KEY` blocks.
- **Provider RPC URLs with an embedded API key**, the `/vN/<key>` path form and
  the no-`/vN/` provider hosts (QuickNode, Ankr, Chainstack, p2pify, BlastAPI,
  NodeReal, GetBlock, BlockPI, rpcpool, Tenderly, POKT, Grove), including
  multi-segment paths (e.g. `/v1/rpc/<key>`, `/v1/lb/<key>`). All four
  schemes (`http`, `https`, `ws`, `wss`) because the same key rides the URL and
  monitoring/dynamic phases use `wss` subscriptions. The host is kept, only the
  key is masked.
- **Slack / Discord webhooks**, `hooks.slack.com/services/…` and Discord
  `api/webhooks/…`; the trailing path is a bearer-equivalent secret.
- **key=value / JSON secret assignments**, `api_key`, `apikey`, `access_token`,
  `auth_token`, `secret`, `client_secret`, `private_key`, `passphrase`,
  `password`, etc., including suffixed stems so `SECRET_ACCESS_KEY`,
  `secret_key_base`, `api_key_v2` all match; bare `token=` is caught while
  `tokenId` / `tokenURI` / `tokenAddress` are not. Also the JSON `"key": "value"`
  shape. The value must be ≥ 8 chars, so `token=DAI` is left alone.
- **Bearer / JWT / cloud tokens**, HTTP `Bearer …`, JWTs (`eyJ…​.eyJ…​.…`), AWS
  access key ids (`AKIA…` / `ASIA…` / …), GitHub PATs (`ghp_` / `gho_` / …),
  Slack tokens (`xoxb-`/`xoxp-`/`xapp-`/…), Google/GCP keys (`AIza…`).
- **64-hex private keys**, exactly 64 hex chars, optional `0x`/`0X` prefix.
- **BIP-39 seed mnemonics**, a run of ≥ 12 consecutive wordlist words, validated
  against the BIP-39 set; case-insensitive (a capitalised "Legal winner …"
  is caught), comma-tolerant, and the labeled `mnemonic="…"` / `seed_phrase:
  …` value forms (whose whole value spans spaces).

**What it deliberately leaves intact**, so ordinary audit content is not
over-redacted: 40-hex EVM addresses, 4-byte (8-hex) function selectors,
and short hex literals. These are not secrets and must survive into the report.

The mask token is the stable, greppable `[REDACTED]`. Redaction is the *machine*
backstop. The `disclosure-redaction-reviewer` (below) still hand-scans PoCs,
appendices, and tool logs for anything the shapes would not catch, and **never**
paste a secret into chat or a report.

## Subagents

| Subagent | Role | Tools |
|---|---|---|
| `report-writer` | Phase-8 lead: assemble the report from the artifacts, exec summary, per-finding write-ups (impact / root cause / PoC / remediation), calibrated severity table; presents, never invents | `Read, Grep, Glob, Bash, Agent, mcp__audit-core` |
| `disclosure-redaction-reviewer` | Last gate before anything leaves the machine: run the redaction guard, hand-scan PoCs/logs, plan responsible disclosure / embargo, confirm coverage honesty; returns a go/no-go | `Read, Grep, Glob, Bash, mcp__audit-core__disclosure` (effort: medium) |

`report-writer` fans out to `disclosure-redaction-reviewer` before anything is
shared outward. Both are least-privilege scoped: no external MCP servers, no
on-chain/GitHub write.
