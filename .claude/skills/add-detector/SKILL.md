---
name: add-detector
description: Use when adding a new source-level `*_scan` detector (a new vulnerability / bug-class detection pass) to audit-core — scaffolds the Phase-3 module against the real scan API, wires the CLI (`_SCAN_SPECS`) and MCP (`_SCAN_TOOL_SPECS`) registration and phase sub-group, folds into `static-analysis.json` / `scan_all`, and adds the golden good/bad regression test. Trigger on requests like "add a detector for X", "write a new `*_scan` pass", or "detect <bug class> in the triage phase".
---

# Add a source-level detector

A source-level detector is a **compiler-free static pass** under
`src/audit_core/phases/p3_automated_triage/<name>_scan.py`. It exposes a uniform
API, gets reached identically from the CLI (`audit-core <name>-scan`) and the MCP
server (`mcp__audit-core__<name>_scan`), and folds its findings into
`p3_automated_triage/static-analysis.json` so they flow through triage → severity
→ report. This skill operationalizes the canonical procedure in
[`../../../openwiki/development/contributing.md`](../../../openwiki/development/contributing.md) ("Adding a
source-level detector"); see also [`../../../openwiki/pipeline/detectors.md`](../../../openwiki/pipeline/detectors.md)
(detector catalog + zero-false-positive discipline) and
[`../../../openwiki/architecture/tool-surfaces.md`](../../../openwiki/architecture/tool-surfaces.md) (the MCP tool
surface).

**Golden rule:** detectors are **sink-anchored** and, where relevant,
**fingerprint-gated** — the deliberately-safe shape must stay quiet. Zero false
positives is the discipline: a `good` fixture that flags is a bug in the
detector. And `empty != clean` — never fabricate a finding to look "wired".

## Start with the scaffold

Run the generator (dry-run first to preview names/paths/edits):

```bash
python .claude/skills/add-detector/scaffold_detector.py <name> \
    [--domain core|erc|aa|crypto] [--severity medium] [--tag <bug-class-tag>]
# then, to create the two files:
python .claude/skills/add-detector/scaffold_detector.py <name> --domain core --write
```

`<name>` is the base (e.g. `flashloan_guard`); a trailing `-scan`/`_scan` is
stripped. It writes `<name>_scan.py` and `tests/test_<name>_scan.py`, both
matching the real API below, and **prints** the exact `_SCAN_SPECS` and
`_SCAN_TOOL_SPECS` rows for you to paste (it never edits those large hand-managed
files). Re-running is safe: it won't overwrite an existing module without
`--force`. Then follow the steps below.

## The six wiring points

### 1. The module — implement the uniform scan API

`src/audit_core/phases/p3_automated_triage/<name>_scan.py` must expose exactly
these three public entry points (the scaffold stubs all three; you fill in the
detection):

- `scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]`
  — the pure core over `(path, text)` pairs. This is what golden tests and
  `scan_all` drive.
- `scan_repo(repo: Path) -> list[StaticAnalysisFinding]` — one-liner:
  `return scan_findings(gather_sources(Path(repo)))` (import `gather_sources`
  from `p1_fingerprinting.fork_delta`).
- `fold_into_static_analysis(existing: dict | None, findings) -> dict` — append
  one `StaticAnalysisRun(tool="<name>-scan", command="audit-core <name>-scan", …)`
  to `existing["runs"]`, coercing/guarding per the house rule (below).

Emit `StaticAnalysisFinding(detector, severity, file, line, description,
confidence)` where `description` opens with a bracketed bug-class / DASP tag
(e.g. `f"[{_TAG}] {rationale}"`, mirroring `access_scan`'s `[DASP-2 Access
Control]` and `vault_scan`'s `[erc4626-vault]`). Severity is lower-case
(`"high"`/`"medium"`/`"low"`); the runner normalizes it downstream.

Reuse the shared parsing helpers instead of re-deriving line math: from
`._solparse` import `strip_noncode` (blanks comments/string literals in a
length- and line-number-preserving way, so a match inside a comment isn't a
false positive) and `line_of(text, pos)`. Keep internal helpers private
(`_`-prefixed). Study `access_scan.py`, `vault_scan.py`, and `dos_scan.py` as
reference implementations.

### 2. CLI + MCP registration — keep parity

Add **both** rows (the scaffold prints them verbatim). Names must correspond:
CLI dash-case ↔ MCP snake_case.

- **CLI** — one row in `_SCAN_SPECS` in `src/audit_core/cli.py`:
  ```python
  ('<name>-scan', (), 'Phase 3.1.NN — <summary> → static-analysis.json',
   'audit_core.phases.p3_automated_triage.<name>_scan', '<name>-scan'),
  ```
  `_register_scan_subcommands` builds the `repo` + `--output-dir` parser and the
  fold handler from the row — no hand-written subcommand.
- **MCP** — one row in `_SCAN_TOOL_SPECS` in `src/audit_core/mcp_server.py`:
  ```python
  ('<name>_scan', 'audit_core.phases.p3_automated_triage.<name>_scan',
   'Phase 3.1.NN — <summary>.'),
  ```
  `_register_scan_tool` generates the `@mcp.tool()` coroutine, and terse-mode
  digest handling is automatic (the tool writes `static-analysis.json` and
  returns via `_write_and_return`).

`tests/test_cli_mcp_scan_parity.py` fails CI if either row is missing.

### 3. Phase grouping — the `Phase 3` marker + the domain bucket

Two independent mechanisms in `src/audit_core/mcp_phases.py::group_for` place the
tool under `set_phase("p3")`:

- **It's a phase-3 tool** because the **MCP docstring** (the third element of the
  `_SCAN_TOOL_SPECS` row) starts with `Phase 3`. This marker is load-bearing —
  `group_for` regex-matches `Phase\s+(\d+)` on the tool description. (Keep the
  module docstring's `Phase 3 - …` first line too, by convention.)
- **Its sub-group** (`p3-scan:{core,erc,aa,crypto}`) is decided by a **keyword
  match on the tool NAME** in `_P3_SCAN_DOMAINS` (first match wins; no match →
  `core`). If your `--domain` is `erc`/`aa`/`crypto` but the name contains no
  matching keyword, add your keyword to `_P3_SCAN_DOMAINS` — the scaffold detects
  this and prints the exact edit. A `core` detector needs no `mcp_phases` change.

The finding folds into `p3_automated_triage/static-analysis.json` and is picked
up by `scan_all` once step 4 is done.

### 4. `scan_all` (if curated)

To fold into the one-shot sweep, add a row to `_PASSES` in
`src/audit_core/phases/p3_automated_triage/scan_all.py`:
`("<name>-scan", "<name>_scan", "scan_findings")`. Leave standalone / advisory
detectors out (as `vyper_scan`, `code_hygiene_scan`, `pause_coverage_scan` are)
so the aggregate stays a zero-false-positive vulnerability sweep.

### 5. Golden good/bad regression test (required)

Ship `tests/test_<name>_scan.py` (the scaffold writes a skeleton). Every `bad`
fixture must flag ≥ 1 and every `good` fixture must be quiet, plus a check that
findings land in `static-analysis.json` via
`fold_into_static_analysis(None, scan_findings(...))`. Two accepted shapes,
both in the repo:

- **Inline** — `BAD` / `GOOD` module constants + per-scenario asserts (see
  `tests/test_vault_scan.py`). The scaffold uses this.
- **Golden dict** — a `tests/<name>_golden.py` `GOLDEN = {scenario: {"bad":
  …, "good": …}}` plus a parametrized `tests/test_<name>_fixtures.py` (see
  `tests/rounding_golden.py` + `tests/test_rounding_fixtures.py`). Prefer this
  when you have several scenarios.

Replace the scaffold's placeholder `BAD`/`GOOD` with real vulnerable/safe
Solidity and delete the `pytest.skip` guard so `test_bad_fixture_flags` becomes a
hard assertion.

### 6. Graceful degradation (house rule — never crash a phase)

Coerce, then guard every access: `find_<name>_issues(None)`, a non-`dict`
`existing`, a non-iterable, a malformed `(path, text)` row, or a non-`str` body
must all no-op, never raise. `fold_into_static_analysis` must work whether or not
`static-analysis.json` already exists (`data = dict(existing) if existing else
StaticAnalysis().to_dict()`; `runs = list(data.get("runs") or [])`). The
scaffold's stub already encodes these guards and ships a
`test_malformed_input_does_not_crash` test — preserve them.

## Run the gate before finishing

```bash
python -m pytest -q -p no:cacheprovider
ruff check --select E,W,F,I,B,C4,UP --ignore E501 .
```

Both are blocking in CI (so is `mypy` over `src/audit_core`). Green means: the
golden fixtures pass, the CLI↔MCP parity guard passes, and no lint regressions.
Finally, update the docs the change touches —
[`../../../openwiki/development/contributing.md`](../../../openwiki/development/contributing.md) and
[`../../../openwiki/pipeline/detectors.md`](../../../openwiki/pipeline/detectors.md) (detector catalog).

A new `*_scan` detector also lands in the Phase-3 skill checklist —
**regenerate it** and commit the result, or `tests/test_phase_checklists.py`
fails:

```bash
PYTHONPATH=src python .claude/skills/_generate_phase_checklists.py
```
