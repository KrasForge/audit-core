---
name: add-external-tool
description: Use when wrapping a new external analyzer/binary (a SAST tool, fuzzer, decompiler, or prover — Slither/Semgrep/Aderyn/Echidna/Halmos-style) into audit-core so it degrades gracefully — probe with `which`, build the `{tool, ran, ok, skippedReason}` envelope via `tool_envelope`, register a `ToolSpec` so `/doctor` auto-discovers it, and no-op cleanly when the binary is absent. For a pure-Python source-level `*_scan` detector use the `add-detector` skill; for a phase producer that calls a `run_*` orchestrator use `add-mcp-tool`.
---

# Wrap a new external tool (graceful-degradation contract)

Orchestrate a new optional binary — a static analyzer, fuzzer, decompiler,
prover, coverage/mutation tool — so it enriches a phase when installed and
**silently no-ops when it isn't**. audit-core bundles none of these tools; every
wrapped binary is optional and the framework's own phases never require one to be
present. Your wrapper's whole job is to run the tool when available, normalize its
output into an artefact's finding shape, and leave an honest `skippedReason`
behind when it can't run.

**Scope check first.** If you're adding a *pure-Python* compiler-free detection
pass (a `*_scan` that folds into `p3_automated_triage/static-analysis.json`),
STOP and use **`add-detector`** — those always run and have a golden-fixture
contract. If you're exposing a phase *orchestrator* as an MCP tool / CLI
subcommand, use **`add-mcp-tool`**. This skill is specifically for wrapping a
third-party **binary** whose presence is uncertain.

## The house rule (read this before writing any code)

The load-bearing invariant of the whole framework: **a tool never aborts a
phase.** Two facets your wrapper must preserve:

1. **A missing binary is normal, not a failure.** It no-ops and returns a
   `skippedReason` naming what was absent — never a crash, never a stack trace,
   never a fabricated clean result. A skipped tool is expected on a bare machine;
   surface it and keep going.
2. **"Skipped" must never read as "clean."** `empty ≠ clean`. An artefact records
   what actually *ran* (via a `degraded` flag / `RunProvenance`), so a downstream
   consumer can tell "scanner found nothing" from "scanner never ran." Don't dodge
   a guard by inventing an empty-but-clean payload.

All of this is centralized in `runner.py` so you don't re-implement it:
`run(...)` **never raises** — a timeout comes back as a return-code-124
`CompletedProcess`, a missing/non-executable binary as return-code-127 — so even
a stale `which` guard can't abort the phase. `which(name)` probes `PATH`.
`tool_skip_reason(binary, ...)` returns the standard reason string
(`"<binary> not found on PATH"` / `"skipped (--skip-tools)"`, with an optional
`(install hint)` appended). `tool_envelope(tool, binary, ...)` returns the base
`{tool, ran, ok, skippedReason}` envelope plus a `should_run` flag — use it and
the skip guard is automatic.

## Ground truth (read these to match the real patterns)

- `src/audit_core/runner.py` — the shared machinery: `run` (never raises;
  rc 124/127), `which`, `SKIP_TOOLS_REASON`, `tool_skip_reason`,
  `tool_envelope` (returns `(env, should_run)`), and `save_raw` (persists raw
  tool output under `<output_dir>/raw/<name>.txt`).
- `src/audit_core/scout_common.py` — `run_scout`: the **canonical minimal
  wrapper**. `tool_envelope("scout", "cargo-scout-audit", …)` → `if not
  should_run: return result` → `run([...])` → set `ran`/`ok`, parse into the
  pack's finding shape. Copy this shape.
- `src/audit_core/phases/p5_dynamic_analysis/halmos_harness.py` — `run_halmos`
  + `fold_into_test_results`: the inline-envelope variant (builds the result dict
  by hand, guards `skip_tools` then `shutil.which("halmos") is None`), plus the
  "**exited 0 but emitted no parseable verdicts ≠ clean**" guard worth imitating
  when a zero exit is ambiguous.
- `src/audit_core/phases/p3_automated_triage/standard_static_analyzers.py` — the
  multi-tool dispatch: each analyzer is `which`-gated (`if which("slither"):
  runs.append(run_slither(...)) else: _log("… not found — skipping")`),
  `_run_meta` derives `status`/`returnCode` from the process result, and the
  artefact sets `degraded=not any(r.status != "error" for r in runs)` — the
  empty≠clean rule in code.
- `src/audit_core/phases/p5_dynamic_analysis/formal_verify.py` —
  `run_formal_verify`: an aggregator that catches a tool that *raises* and records
  it as `available: False, ran: False, ok: False, skippedReason: "<Error>"`, so
  one broken engine never fails the run.
- `src/audit_core/tools_report.py` — discovery: the `ToolSpec(name, binary,
  category, phases)` dataclass and the `TOOLS` registry (source of truth),
  `probe_tools` (`which(t.binary)` → `available`), `report_dict` / `format_report`
  (backs `audit-core tools` / the `tools_report` MCP tool / `/doctor`).
- `src/audit_core/ink/integrations/scout.py` + `.../ink/toolspec.py` — how a
  **pack** registers its own tool: `register_tool(ToolSpec(name, binary, purpose,
  install_hint))`, surfaced by `<pack>-doctor`.
- `tests/test_scout_integration.py` — the mock pattern for the three states.
- Docs: [`../../../docs/contributing.md`](../../../docs/contributing.md)
  ("Adding an external-tool wrapper" and "The graceful-degradation contract
  (house rule)") and
  [`../../../docs/external-tools.md`](../../../docs/external-tools.md)
  (the inventory + the naming gotcha below).

## Procedure

### 1. Decide where the wrapper lives

Put it under the phase that consumes it: `src/audit_core/phases/pN_<phase>/<tool>.py`
(e.g. a new p3 SAST tool sits beside `standard_static_analyzers.py`; a p5 prover
beside `halmos_harness.py`). A binary reused across ecosystem packs gets a shared
top-level wrapper (`scout_common.py`, `clippy_common.py`) that each
`src/audit_core/<pack>/integrations/<tool>.py` binds to its own `Finding` shape.

### 2. Probe and build the envelope with `tool_envelope`

Don't hand-roll the skip guard — that's what `tool_envelope` centralizes:

```python
from audit_core.runner import run, save_raw, tool_envelope

def run_mytool(repo: Path, *, skip_tools: bool = False, timeout: int = 600) -> dict:
    env, should_run = tool_envelope(
        "mytool", "mytool-bin",              # display name, binary probed on PATH
        skip_tools=skip_tools,
        install_hint="pipx install mytool",  # appended to the not-found reason
    )
    env["findings"] = []                     # tool-specific keys start empty
    if not should_run:
        return env                           # {tool, ran:False, ok:False, skippedReason:"…"}
    ...
```

`should_run` is `True` only when the binary is on `PATH` **and** `skip_tools` is
off. When it's `False`, `env` already carries the correct `skippedReason` — just
return it. Never crash, never `raise`.

### 3. Run the binary through `runner.run` (never `subprocess` directly)

```python
    proc = run(["mytool-bin", "--json", "."], cwd=repo, timeout=timeout)
    save_raw(output_dir, "mytool", (proc.stdout or "") + "\n" + (proc.stderr or ""))
    env["ran"] = True
    findings = _parse(proc.stdout or "")
    env["ok"] = proc.returncode == 0 and not findings   # honest "clean" only
    env["findings"] = findings
    return env
```

`run` guarantees a `CompletedProcess` even on timeout (rc 124) or a
missing/non-executable binary (rc 127), so this branch can't blow up the phase.
Set `ok` to a *real* clean signal: exit 0 **and** the run actually produced usable
output (no findings, or — like `run_halmos` — at least one recognized verdict). If
a zero exit with empty/unparseable output is ambiguous, treat it as not-clean and
say so in `skippedReason` rather than reporting a false clean pass.

### 4. Normalize output into the artefact's finding shape and fold it in

Map the tool's native output onto the consuming artefact's finding record and
merge it through that artefact's guarded fold helper — e.g.
`fold_into_static_analysis(existing, run)` for p3 (append a `StaticAnalysisRun`)
or `fold_into_test_results(existing, result)` for p5. Do **not** invent a clean
run when the binary is missing: leave the `skippedReason` and set the artefact's
`degraded=True` when nothing actually executed, so `RunProvenance` / completeness
stay honest. (Curated Semgrep rules live in `semgrep-rules/solidity/<category>/*.yaml`
and custom Slither detectors in `slither-plugin/slither_audit_core/detectors/` —
both ship as wheel artifacts.)

### 5. Register a `ToolSpec` so `/doctor` auto-discovers it

`doctor`/availability reporting is registry-driven — add one row and it appears
everywhere:

- **Core (EVM) tools:** add a `ToolSpec("MyTool", "mytool-bin", "<category>",
  ("p3",))` to `TOOLS` in `src/audit_core/tools_report.py` (phases are the ones
  your wrapper's `which`-guard lives in). It now shows in `audit-core tools` /
  the `tools_report` MCP tool / the `/doctor` slash command, and counts toward the
  per-phase and grand `Total: X/NN` summary.
- **Pack tools:** `register_tool(ToolSpec(name, binary, purpose, install_hint))`
  in the pack's `integrations/<tool>.py`, surfaced by that pack's `<pack>-doctor`.

> **Naming gotcha.** The availability report is `audit-core **tools**` /
> `tools_report` / `/doctor`. `audit-core **doctor**` is a *different* command —
> a cross-artefact consistency linter (`audit_core.doctor`). Don't confuse the
> two; you're wiring into the former.

### 6. Reach the wrapper from its phase

Call it from the phase's dispatch, `which`-gated so a missing binary is a logged
skip, not an error (see the `standard_static_analyzers.py` dispatch). Where the
capability should also be individually invokable, mirror it as a CLI subcommand /
MCP tool per `add-mcp-tool` (name parity: `snake_case` ⇄ `dash-case`).

### 7. Test with a mocked binary (three states)

The suite mocks **every** external binary, so a bare checkout stays green.
External-tool wrappers don't need golden fixtures (those are for `*_scan`
detectors) — they need a mock-based test asserting all three states, modeled on
`tests/test_scout_integration.py`:

```python
def test_absent(tmp_path, monkeypatch):
    monkeypatch.setattr("audit_core.runner.which", lambda name: False)   # patch where tool_envelope looks
    res = run_mytool(tmp_path)
    assert res["ran"] is False and "not found" in res["skippedReason"]

def test_skip_tools(tmp_path):
    assert run_mytool(tmp_path, skip_tools=True)["ran"] is False

def test_seeded(tmp_path, monkeypatch):
    class _Proc: returncode, stdout, stderr = 1, MYTOOL_JSON, ""
    monkeypatch.setattr("audit_core.runner.which", lambda name: True)
    monkeypatch.setattr("audit_core.phases.pN_<phase>.mytool.run", lambda *a, **k: _Proc())
    res = run_mytool(tmp_path)
    assert res["ran"] is True and res["findings"]
```

Patch `which` in the namespace the skip guard reads it from — `audit_core.runner`
for `tool_envelope`/`tool_skip_reason` (or `shutil.which` / the module's own
`which` import for the inline `run_halmos`/dispatch style). Patch the `run` symbol
**imported into your wrapper's module** (not `audit_core.runner.run`) so the fake
process is used. Also exercise the parser directly against captured output, so a
seeded finding is caught even with the binary absent.

### 8. Gate and update docs

```bash
python -m pytest -q -p no:cacheprovider
ruff check .
```

Both must be clean (CI also runs `mypy`, both blocking). Then update
[`docs/external-tools.md`](../../../docs/external-tools.md)'s inventory (its
category count and a row for your tool) and tick the PR checklist's **Graceful
degradation preserved** box in `contributing.md`.

## Checklist

- [ ] Wrapper lives under `phases/pN_<phase>/` (or a shared/pack integration).
- [ ] Skip guard via `tool_envelope` (or an inline `which`/`skip_tools` guard);
      absent/skipped path returns `{tool, ran:False, ok:False, skippedReason:"…"}`
      and never raises.
- [ ] Binary invoked through `runner.run`; `ok` reflects a *real* clean run, not a
      bare exit-0; ambiguous zero-exit output is flagged, not reported clean.
- [ ] Output normalized and folded into the phase artefact; `degraded=True` when
      nothing ran (empty ≠ clean).
- [ ] `ToolSpec` registered (`TOOLS` for core / `register_tool` for a pack) so
      `/doctor` / `tools_report` picks it up.
- [ ] Mock-based test covers absent / `skip_tools` / seeded-present; parser tested
      against captured output.
- [ ] `pytest` + `ruff` green; `docs/external-tools.md` inventory updated.
