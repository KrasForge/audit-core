# Phase 0 (scoping) — comprehensive review

Covers every file of Phase 0: the 12 implementation modules, the 6 JSON schema templates, the
CLI / MCP / render / validate wiring, the 14 test files, and the full prose surface (docs,
skill, generated checklist, slash command, subagents).

Per-finding detail is in [`docs/p0-review-findings.md`](../p0-review-findings.md).

## Method

13 independent reviewers, one per unit, each reading its files end-to-end together with the
matching tests, schema template and wiring. Every finding then went to two adversarial
verifiers — a refutation lens and a whole-system-context lens — and is listed only where a
verifier traced the code and reproduced the stated failure. A final completeness critic then
audited the review itself for gaps (below). 40 agents, all completed.

## Result

| | medium | low | nit | total |
|---|---|---|---|---|
| **Confirmed** | 27 | 76 | 45 | 148 |
| **Refuted** | 0 | 2 | 0 | 2 |

No finding survived at high severity — every high was downgraded by its verifiers.

## Baseline

- `pytest` over the 14 Phase-0 test files: **431 passed**, 0 failed (4.1 s).
- Coverage of `audit_core.phases.p0_scoping`: **92%** (2243 statements, 188 missed).
- That 92% is **statement-only** — `pyproject.toml:85` sets `branch = false`, so the untaken
  branches of `compute_roe_gate`, `compute_readiness` and `compute_coverage` (the three gates
  found to fail open) are invisible to it. `fail_under = 85` is a single repo-wide floor, so
  `rules_of_engagement.py` at **83%** cannot fail CI.

Nothing reported is a failing test — these are defects the green suite does not cover.

## Themes

**Gates that fail open.** The RoE gate returns `pass` on a string-valued boolean
(`"nda": {"signed": "no"}` is truthy); the coverage gate returns `pass` on an estimate rounded
to zero. Both are the gates meant to stop work from starting.

**Degradation that degrades into a lie.** `scope-recon --since <bad ref>` emits a
valid-looking `scope.json` with `inScope: []` and exit 0. A failed `cast` call is recorded as
the factual claim "No deployed bytecode at <addr>". Provenance reports `commitVerified: true`
over a dirty working tree, and the renderer prints "**Verified:** Yes".

**Parsing by regex where a parser exists.** `foundry.toml` is scraped with `re.search`, so
commented-out lines beat live settings — producing a fabricated compiler advisory, a suppressed
PUSH0 finding and the wrong remappings. `tomllib` is already used elsewhere in the repo.

**Type-blind artifact ingestion.** Several tools crash on a non-dict or non-string field in an
upstream artifact, against a framework contract that says a tool degrades rather than raises.

**Contract drift between docs and registry.** Five p0 artifacts are missing from the MCP
artifact map and from `validate`’s shape checks; two have no renderer; `git` is absent from the
tool registry entirely, so `/doctor` can never report it missing.

## Refuted

- `src/audit_core/run_pipeline.py:105` — `_run_step` invokes each pipeline step with `subprocess.run(...)` and no `timeout`, so a single hung external tool blocks the whole sweep indefinitely.
  - *Verdict:* [REFUTED/high] The code observation is literally true (run_pipeline.py:104 passes no timeout) but the stated failure does not occur. Every external tool invocation inside a step is already bounded one layer down: `audit_core.runner.run` takes `timeout: int = 600`, catches `subprocess.TimeoutExpired`, kills the child and returns rc=124 (rc=127 for a missing binary) — its docstring says exactly 'so 
- `tests/test_intake_readiness.py:16` — `_has_threat_model` and `_has_diagram` never take their True path in any test — no readiness-gate test supplies a threat-model doc or an architecture diagram.
  - *Verdict:* [REFUTED/high] Refuted for `_has_threat_model`. tests/test_process_defect_scan.py:159 `test_intake_gate_detects_present_threat_model` writes docs/threat-model.md and asserts `tm.passed is True` through compute_readiness. Coverage over all five readiness-touching test files shows intake_readiness.py missing 82, 98-99, 193, 197, 216, 241, 277 — line 214 (the filename True path) IS covered, contradic

## Completeness critique — what this review itself missed

Produced by a final critic that enumerated the real Phase-0 file set from disk and diffed it
against what the 13 units actually read. Its load-bearing claims were re-verified by hand.

# COMPLETENESS CRITIQUE — Phase 0 review of audit-core

Method: enumerated the real p0 file set from disk, diffed it against the union of the 13 units' `files_read`; enumerated every top-level function in `src/audit_core/phases/p0_scoping/*.py` via AST and diffed against the notes+findings text; then probed the cross-cutting classes nobody named. Everything below was executed, not inferred.

---

## 1. FILES IN NEITHER A UNIT NOR ANY `files_read`

Implementation / templates / skill are **complete** — all 12 modules, all 6 templates, both skill files are covered. The gaps are elsewhere.

**Code**
- `src/audit_core/phases/p0_scoping/__init__.py` — 0 bytes, never opened by any unit. Benign (every sibling phase `__init__.py` is also empty except `p10_monitoring/__init__.py` at 85 bytes), but `tests/test_target_profile.py:8` does `from audit_core.phases.p0_scoping import target_profile as tp_mod`, so it is on an import path someone should have at least confirmed.

**Tests**
- `tests/test_run_pipeline.py` — the wiring unit read `run_pipeline.py` and produced the finding "the Phase-0 leg runs 4 of the 11 producers", but never read the test that **pins** that behaviour. It does: `tests/test_run_pipeline.py:38` asserts `steps[0] == (0, "scope-recon")` and `:81` asserts `(out / "p0_scoping" / "scope.json").exists()` — i.e. the 4-of-11 Phase-0 leg is a *tested, locked-in* contract, not an oversight. That materially changes the severity/framing of that finding and nobody looked.
- `tests/test_process_defect_scan.py` — `intake.json` → `readiness_findings` is the only downstream consumer of Phase 0.9; the intake unit read the producer (`p3_automated_triage/process_defect_scan.py`) but not its test.

**Prose carrying p0 factual claims (none of these were opened by any unit)**
- `docs/external-tools.md` — the source of the p0 checklist's install hints; line 177 files `osv-scanner` under phase **4**, while `sbom_ingestion.py:9` claims it as a Phase-0.7 optional tool. Nobody reconciled the two.
- `docs/getting-started.md` — contains p0 CLI examples (`:99 audit-core scope-recon ./target`) and the `audit-output/` tree (`:203`). **New stale-count defect the prose unit could not have found:** `docs/getting-started.md:115` says the MCP server exposes "**190**" tools, while lines 4/5/34/35 of the *same file* say 212 and the live registry has 212. The prose unit found the 199/212 drift in `mcp-reference.md` and the 350/367 drift in `phases.md`; this third one is in a file nobody read.
- `docs/architecture.md` — `:137` asserts the p0→p1 artifact contract (`surface_scan` reads `p0_scoping/scope.json`); `:69,72,90,91` carry the headline counts.
- `docs/troubleshooting.md` (`:320` output tree), `docs/configuration.md` (`:227` output tree), `docs/glossary.md` (`:254` "see the p0 playbook"), `docs/bug-taxonomy.md` (`:270-272` map three bug classes onto `p0 sbom` / `p0 provenance_check`), `docs/README.md`, root `README.md`.
- `.claude/agents/report-writer.md:13` — consumes `audit-output/p0_scoping/` for the executive summary. The prose unit read `scope-analyst.md` and `provenance-analyst.md` but not the agent that actually *renders p0 artifacts to the client*.
- `.claude/settings.json` — CLAUDE.md says it pre-approves the Phase-0 toolchain. Relevant because it grants `Bash(git:*)` (see §3.3).
- `.github/workflows/ci.yml` + `[tool.coverage]` in `pyproject.toml` — see §3.7; the test-suite unit quoted a "92% / gate 85%" number without checking how that gate is configured.

*(`docs/reviews/p0-scoping-review.md` is the review's own 175 KB output, not a gap.)*

---

## 2. PHASE-0 PUBLIC FUNCTIONS NO COVERAGE NOTE MENTIONS

`scope_recon.py`
- **`detect_dependencies_foundry`** — zero mentions anywhere. The sibling `detect_dependencies_cargo` got two findings; the Foundry path (the dominant install shape) got none.
- **`detect_dependencies_npm`** — zero mentions.
- **`get_git_commit` / `get_git_branch` / `get_git_remote_url`** — zero mentions. These are the three functions that stamp `scope.target.{commit,branch}`, which `provenance_check.verify_commit` then verifies and every later phase trusts. `get_git_remote_url` is also the only p0 call site of `redact()` besides `engagement_source` (`scope_recon.py:529`) — nobody checked whether that redaction is sufficient (see §3.4).
- **`detect_framework`** — appears in one unit's `files_read` as a line-range ("framework/source-file detection, lines 45-135"), but no note or finding analyses it. Its precedence logic (foundry vs hardhat vs both vs soroban) decides which of `detect_solidity_files` / `detect_rust_source_files` runs, i.e. it gates the two functions that *do* have `inScope: []` findings.

`provenance_check.py`
- **`detect_generated_files`** — zero mentions, despite the unit claiming an end-to-end read. It hard-codes `src/contracts/solidity/protocol` (`provenance_check.py:242`), exactly the blind spot the review filed against `scope_recon.detect_solidity_files:97` — and it ignores `scope.inScope` entirely, so a monorepo reports `generatedFiles: []`. That is the same "empty ≠ clean" defect the review filed against `models.py:124` for `ScopeArtefact`, unapplied to `Provenance.generatedFiles`.

`target_profile.py`
- **`map_priority_objectives`** — zero mentions. Unknown `protocol_type` silently yields `priorityObjectives: []`, which feeds p2 attack-tree ranking.

`engagement_source.py`
- **`normalize_repo_url`** and **`build_engagement_source`** — zero mentions by name. The unit probed `detect_platform` (lookalike hosts, schemeless fallback) and `record_engagement_source` (clobber), but the git@/ssh→https and `.git`-stripping normalisation that produces `source.githubRepoUrl` is unexamined.

`sbom_ingestion.py` — **an entire subsystem is unexamined.** All 12 sbom findings concern lockfile/remapping/compiler/.gitmodules parsing. Nothing touches the dependency-advisory cross-reference: `_match_dependency_advisories`, `_resolve_advisory_target`, `_read_vendored_manifest`, `_version_in_range`, `_is_exact_pin`, `_classify_targets`, `_detect_evm_version`, `_emits_push0_by_default`, and the `_DEPENDENCY_ADVISORIES` / `_ADVISORY_NAME_ALIASES` tables. Test-mention counts: `_match_dependency_advisories` **0**, `_version_in_range` **0**, `_detect_evm_version` **0**, `_emits_push0_by_default` **0**, `_read_vendored_manifest` **0**, `_resolve_advisory_target` **0**. Two concrete things fall out of that gap (both executed):
  - **Path traversal, verified:** `sb._read_vendored_manifest(repo, "../outside")` returns `('@openzeppelin/contracts', '4.7.0')` from a `package.json` **outside the repo**. `resolvedPath` originates from `parse_remappings` (remappings.txt / foundry.toml) and `parse_submodules` (.gitmodules) — all attacker/target-controlled. This is the same containment class the review filed against `effort_estimation:153`, `deployment_enumeration:126` and `semi_automated_scoping:47`, but nobody applied it to `sbom_ingestion`.
  - **The advisory DB is a 2-key hardcoded table** (`_DEPENDENCY_ADVISORIES` = `@openzeppelin/contracts`, `@openzeppelin/contracts-upgradeable`) with no freshness marker in `sbom.json`, and `sbom_ingestion.py:9` promises "External tools (npm ls, osv-scanner) are optional; their absence degrades gracefully" — **neither is ever invoked**. The only `which()` call in the module is `which("git")` at line 323. So "no advisories" in the SBOM means "not in a 2-entry table", with no `skippedReason`, violating the repo's own graceful-degradation *and* completeness contracts.

`intake_readiness.py`
- **`_natspec_coverage`**, **`_has_deploy_scripts`**, **`_has_rust_tests`** — zero direct test mentions and zero note mentions. `_has_rust_tests` is the Soroban half of the BLOCKING "runnable tests" gate that the review *did* file a finding about (`:263`) — but it filed against the Cargo.toml-at-root check, not the function that decides pass/fail.

---

## 3. CROSS-CUTTING RISKS NOBODY CHECKED

**3.1 Concurrency / lost updates on `scope.json` — flagged "NOT verified" by one unit, checked by none.** Two Phase-0 producers both read-modify-write the *same* file: `engagement_source.record_engagement_source` and `scope_recon.run_scope_recon` (via `_merge_prior_source`). Writes are non-atomic truncate-in-place — `cli.py:50 path.write_text(json.dumps(...))` and `mcp_server.py:146 path.write_text(json.dumps(...) + "\n")` — with no temp+rename, no lock, no `flock`. CLAUDE.md instructs leads to "fan out to specialists **in parallel where independent**" and the generated p0 checklist says "run every tool below". A parallel p0 fan-out therefore produces (a) last-writer-wins clobber of the `source` block, and (b) a reader (`target_profile`, `effort_estimate`, `sbom`, `deployment_set`, `intake` — 63 `_upstream(o, "p0_scoping", "scope.json")` sites in `mcp_server.py`, 42 in `cli.py`) able to observe a truncated/half-written `scope.json`. Nobody modelled the fan-out the framework's own docs prescribe.

**3.2 CLI and MCP emit byte-different artifacts.** `cli._emit` writes `json.dumps(data, indent=2)` with **no trailing newline**; `mcp._write_and_return` writes `json.dumps(data, indent=2) + "\n"`. Every parity check in the review compared *arguments passed to the orchestrator*, never the bytes on disk. This defeats byte-level artifact diffing between a CLI run and an MCP run (relevant to `reaudit_delta` / `remediation_check`). `cli._emit` additionally `print()`s the entire artifact to stdout — there is no CLI equivalent of terse mode, so a `scope.chains[].rpcUrl` carrying an API key is echoed to the terminal/CI log.

**3.3 `git` is not in the tool registry at all.** `grep 'ToolSpec("git"' src/audit_core/tools_report.py` → **no match**. Only `cast`, `cargo` and `stellar` are tagged `p0`. Yet git is the hard dependency of the entire Phase 0.2 (`provenance_check` — commit, submodules, vendored deps), of `scope_recon`'s commit/branch/remote, and of `sbom_ingestion.py:323`. `.claude/settings.json` pre-approves `Bash(git:*)`, confirming it is a real p0 binary. Consequence: `/doctor` (`tools_report`) can never tell you git is missing, and the generated `.claude/skills/p0-scope/checklist.md:21` "External binaries this phase invokes (3)" omits it. The review filed the `forge` omission from that same line — it missed the more load-bearing one.

**3.4 Redaction coverage across p0 (CLAUDE.md's outward-facing rule).** Only **two** of twelve p0 modules call `redact()`: `scope_recon.py:529` (remote URL) and `engagement_source.py:97,113`. Unredacted content that reaches `scope.json` / `sbom.json` / `intake.json` and thence `render.py` → the client report includes: `parse_remappings` targets (foundry.toml can carry `[rpc_endpoints]` with keyed URLs adjacent to the remappings array it regex-scrapes), `detect_known_issues`' verbatim parsed text from a repo-supplied known-issues file, and `manual_scoping`'s `save_raw` byte-copy of the sign-off (client/auditor names). Only `deployment_enumeration` reasons about this explicitly (its `run_deployment_set` docstring, lines 483-488, deliberately refuses to `save_raw` the probe transcript). Nobody audited the other eleven modules against the redaction rule; the provenance unit checked exactly one channel (`rpcUrl` in notes).

**3.5 Locale-dependent encoding on the rendered `.md` siblings.** Every artifact write uses `write_text()` with **no `encoding=`**, so it follows the process locale. The `.json` side is safe (`json.dumps` defaults `ensure_ascii=True`, verified: `{"c": "Cl\u00edent \u03a9"}`), but `path.with_suffix(".md").write_text(md + "\n")` (`cli.py:55`, `mcp_server.py:149`) is **not** escaped. Reproduced: writing `"Clíent Ünicode – contract Ω.sol"` under an ASCII codec raises `UnicodeEncodeError`. A non-ASCII client name (`engagement.client`), auditor name, or source path aborts artifact rendering under `LANG=C` / a Windows cp1252 console. One unit noted the *read*-side convention (`read_text(errors="replace")`); nobody looked at the write side.

**3.6 Non-ASCII / homoglyph paths in `inScope` — the scope-integrity angle.** The repo ships a `unicode_scan` detector for p3 source, but nothing normalises the **paths** that define scope. A repo-supplied path containing an RTL override or a Cyrillic homoglyph enters `scope.inScope` verbatim from `detect_solidity_files`, is rendered into the client-facing scope table by `render._render_scope`, and is compared with `==` / `str.startswith` by `semi_automated_scoping._covers` and `effort_estimation._in_scope_files` — so a file can display as in-scope while never matching. Unexamined by every unit.

**3.7 The quoted coverage number over-states gate coverage.** `pyproject.toml:85` sets `branch = false` and `:91` sets a single repo-wide `fail_under = 85`. So (a) the test-suite unit's "p0 = 92%" is **statement-only** — the untaken branches of exactly the constructs the review found broken (`compute_roe_gate`, `compute_readiness`, `compute_coverage`'s `coverageGate`) are invisible to it; and (b) because the floor is global, `rules_of_engagement.py` at **83%** — the module with the fail-open RoE gate — is below the stated floor and can never fail CI. Nobody checked how the gate is configured before citing it.

**3.8 No end-to-end Phase-0 chaining test exists.** Scanned all of `tests/` for files invoking ≥3 p0 orchestrators: exactly one (`test_phase0_expansion.py`, 5 of 12). Nothing anywhere runs the documented p0 order (`engagement_source → scope_recon → provenance_check → target_profile → effort_estimate → deployment_set → sbom → engagement_terms → intake → scope_conflicts → scope_signoff`) against one repo and then `validate`s. Every artifact-chaining defect the review found — the `engagement_source`→`scope_recon` source clobber, `effort_estimate` reading `target-profile.json`, `intake` reading `engagement-terms.json`, `deployment_set` reading `intake.json` — lives precisely in the seams that no test exercises. The test-suite unit reported per-file adequacy and per-module coverage but never asked whether the *sequence* is tested.

**3.9 Windows.** Correctly disclaimed by two units, checked by none. Beyond the `_within_repo` drive-letter guard already noted, the untested surfaces are `semi_automated_scoping._norm_rel` and `_covers` (separator-sensitive string comparison of `inScope` prefixes) and `deployment_enumeration`'s `deployments/<network>/` directory-name parse.

---

## VERIFIED NON-GAPS (ruled out, so the parent doesn't re-spend on them)

- **Symlink-cycle DoS in the p0 filesystem walks** — not a risk on this runtime. On Python 3.11 `Path.rglob("**")` does not follow directory symlinks; reproduced with a `src/a/b/loop -> src` cycle, returned 1 file in 0.00 s. `intake_readiness.py:76` additionally uses `os.walk(followlinks=False)` explicitly.
- **Packaging of the JSON templates** — `pyproject.toml:66` ships `src/audit_core/json/**/*.json`, so `validate`/`init` work from a built wheel, not just an editable install.
- **Timezone/clock non-determinism in p0 artifacts** — `effort_estimation` is the only p0 module importing `datetime`, and `_Artefact.generatedAt` defaults to `""` and is stamped only by `manifest.py`/`provenance.py`, so p0 artifacts are not wall-clock-dependent.