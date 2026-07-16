# Contributing

How to set up, test, and extend `audit-core` without breaking the pipeline's core guarantees. This expands on [`AGENTS.md`](../AGENTS.md) (build/test/style) with the recipes for adding each kind of surface — a source detector, an external-tool wrapper, an MCP tool, an ecosystem pack, a subagent — and the one house rule they all share. For the *shape* of what you're adding see [architecture](architecture.md), [detectors](detectors.md), [external tools](external-tools.md), [ecosystem packs](ecosystem-packs.md), [tool surface](tool-surface.md), [artifacts](artifacts.md), and the [MCP reference](mcp-reference.md).

## Dev setup

Python **3.11+** (`requires-python = ">=3.11"`; CI runs 3.11, 3.12, 3.13 — 3.11 is load-bearing because its f-string/syntax rules are strictest).

```bash
git clone https://github.com/KrasForge/audit-core && cd audit-core
python -m pip install --upgrade pip
pip install -e ".[dev]"        # pytest, pytest-cov, ruff, mypy, pyyaml
```

The `[dev]` extra is the only one you need to run the suite. `[sim]` (`nashpy`, `radcad`) is optional and import-guarded — without it the economic-simulation paths fall back to their pure-Python branch, so skip it unless you touch `incentive_sim` / `economic_modeling`.

**`PYTHONPATH` / editable install.** The package lives under `src/`, so `import audit_core` needs either the editable install above **or** `PYTHONPATH=src` on the process. The editable install wires the two console scripts (`audit-core`, `audit-core-mcp`); the MCP server started from `.mcp.json` relies on `PYTHONPATH=src` instead (see [Gotchas in CLAUDE.md](../CLAUDE.md) and [MCP reference](mcp-reference.md)).

## Running the checks

Everything runs offline — the test suite **mocks every external binary** (`unittest.mock.patch`), so a bare checkout with no Slither/Foundry/etc. installed still goes fully green.

| Check | Command | Notes |
|---|---|---|
| Full suite | `python -m pytest -q -p no:cacheprovider` | `-p no:cacheprovider` keeps the tree clean of `.pytest_cache`; CI runs `pytest -q` (and `pytest -q --cov` on 3.11, enforcing the `fail_under = 85` floor) |
| One test | `python -m pytest tests/test_scope_recon.py::test_scope_defaults -v` | test files mirror source (`test_<module>.py`); detectors add `*_golden.py` fixtures + `test_*_fixtures.py` |
| Lint | `ruff check .` | selection is fixed in `pyproject.toml`: `--select E,W,F,I,B,C4,UP --ignore E501`; `tests/*` additionally ignore `E402` (they import mid-file after `sys.path` tweaks). Line length 100, but `E501` is **not** enforced |
| Types | `mypy` | `files = ["src/audit_core"]`, `ignore_missing_imports = true` (optional third-party tools ship no stubs) |
| Parse-check | `python -m compileall -q src tests` | fails fast on interpreter-specific syntax errors CI would otherwise only hit at import time |

CI (`.github/workflows/ci.yml`) treats **ruff and mypy as blocking** — the tree currently reports zero for both, so a new violation fails the build.

## The graceful-degradation contract (house rule)

The load-bearing invariant of the whole framework: **a tool never aborts a phase.** New code must preserve it. Two facets:

1. **A missing external binary no-ops with a `skippedReason`** — never a crash, never a stack trace. Availability is checked centrally in `runner.py`: `which(name)` guards, `tool_skip_reason(binary, ...)` returns the standard reason string (`"<binary> not found on PATH"` / `"skipped (--skip-tools)"`), and `tool_envelope(tool, binary, ...)` returns the `{tool, ran, ok, skippedReason}` result envelope plus a `should_run` flag. `runner.run()` itself is belt-and-suspenders: a timeout or a missing/non-executable binary comes back as a return-code-124/127 `CompletedProcess`, never a raised exception. A skipped tool is *normal* — surface it, keep going.

2. **Every consumer coerces + guards its input** — nothing crashes on `None`, a non-`dict`, a non-iterable, or otherwise malformed upstream JSON. Fold/merge helpers coerce before they index, and internal helpers are private (`_`-prefixed, e.g. `_infer_direction`, `_function_spans`, `_match_brace`). The `fold_into_static_analysis` pattern is the canonical example — a detector's findings must fold in whether or not `static-analysis.json` already exists:

```python
# BEFORE — crashes on a first run (existing is None) or a malformed artefact
def fold_into_static_analysis(existing, findings):
    existing["runs"].append(asdict(build_run(findings)))   # TypeError / KeyError
    return existing

# AFTER — coerce, then guard every access
def fold_into_static_analysis(existing: dict | None, findings) -> dict:
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])          # None / missing → []
    runs.append(asdict(build_run(findings)))
    data["runs"] = runs
    return data
```

Contract in one line: **empty ≠ clean** — an artefact records what actually ran (`RunProvenance`), so a downstream consumer can tell "scanner found nothing" from "scanner never ran". Don't fabricate a clean result to dodge a guard.

## Adding a source-level detector (`*_scan`)

A detector is a compiler-free static pass under `src/audit_core/phases/p3_automated_triage/<name>_scan.py`. Keep it **sink-anchored and, where relevant, fingerprint-gated** so the deliberately-safe shape stays quiet (zero-false-positive is the detector discipline — see [detectors](detectors.md)). Five wiring points, all table-driven:

1. **Module.** Reuse `._solparse` (`strip_noncode`, `line_of`) and `p1_fingerprinting.fork_delta.gather_sources`. Expose the uniform public API the two entrypoints call:
   - `scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]` — the pure core over `(path, text)` pairs (this is also what golden tests drive and what `scan_all` calls).
   - `scan_repo(repo: Path) -> list[StaticAnalysisFinding]` — `return scan_findings(gather_sources(Path(repo)))`.
   - `fold_into_static_analysis(existing: dict | None, findings) -> dict` — append a `StaticAnalysisRun` to `runs` (guarded coerce, per the house rule above).
   Emit `StaticAnalysisFinding(detector, severity, file, line, description, confidence)` with a DASP / bug-class tag in the description.

2. **CLI subcommand.** Add one row to `_SCAN_SPECS` in `cli.py` — `('<name>-scan', (aliases), helptext, 'audit_core.phases.p3_automated_triage.<name>_scan', '<name>-scan')`. `_register_scan_subcommands` builds the parser (`repo` + `--output-dir`) and the fold handler from the row; no hand-written subcommand needed.

3. **MCP tool.** Add one row to `_SCAN_TOOL_SPECS` in `mcp_server.py` — `('<name>_scan', 'audit_core.phases.p3_automated_triage.<name>_scan', doc)`. The `_register_scan_tool` loop generates the `@mcp.tool()` coroutine. **The docstring must start with `Phase 3…`** — that's how the next step tags it.

4. **Phase group.** `mcp_phases.group_for` reads the `Phase N` in the docstring; a `p3` tool whose name ends in `_scan` is bucketed into `p3-scan:{aa,erc,crypto,core}` by keyword match in `_P3_SCAN_DOMAINS`. Add your keyword there if it belongs to `aa`/`erc`/`crypto`; otherwise it falls to `core` automatically. This keeps the phase-3 surface small under `set_phase("p3")` (see [tool surface](tool-surface.md)).

5. **`scan_all` (if curated).** To fold into the one-shot sweep, add `("<name>-scan", "<name>_scan", "scan_findings")` to the registry in `scan_all.py`. Standalone/opt-in detectors (e.g. `vyper-scan`, `code-hygiene-scan`) deliberately stay out.

**Regression test (required).** Ship golden good/bad fixtures — `tests/<name>_golden.py` (a `GOLDEN` dict of `{scenario: {"bad": src, "good": src}}`) plus `tests/test_<name>_fixtures.py` asserting **every `bad` flags ≥ 1 and every `good` is quiet**, and that findings land in `static-analysis.json` via `fold_into_static_analysis(None, scan_findings(...))`. `tests/test_cli_mcp_scan_parity.py` independently fails CI if the CLI row and MCP row don't both exist (it requires ≥ 50 on each side).

## Adding an external-tool wrapper

External analyzers (Slither, Aderyn, Wake, Semgrep, Mythril, …) are orchestrated, never required. Wrap one through `runner.py` so the graceful-skip is automatic:

```python
env, should_run = tool_envelope("slither", "slither", skip_tools=skip_tools,
                                install_hint="pip install slither-analyzer")
if should_run:
    proc = run(cmd, cwd=repo, timeout=timeout)   # never raises
    env["ran"], env["ok"] = True, proc.returncode == 0
    # …parse proc.stdout into normalized findings…
# env already carries {tool, ran:False, ok:False, skippedReason:"…"} when absent
```

Normalize the tool's output into the artefact's finding shape and merge it; do **not** invent a clean run when the binary is missing — leave the `skippedReason` so `RunProvenance`/`completeness` stay honest. Curated Semgrep rules live in `semgrep-rules/solidity/<category>/*.yaml` and custom Slither detectors in `slither-plugin/slither_audit_core/detectors/` (registered via the `slither_analyzer.plugin` entry point); both are packaged as wheel artifacts. See [external tools](external-tools.md) for the per-phase tool inventory and `doctor`/`tools_report` for availability reporting.

## Adding an MCP tool / CLI subcommand (keep CLI ↔ MCP parity)

Every capability should be reachable both ways. For non-scan tools:

- **CLI:** add a `sub.add_parser(...)` in `build_parser` (or a table it drives) with a `_cmd_*` handler set via `p.set_defaults(func=...)`. `build_parser(include_packs=False)` must still count your subcommand — the README/AGENTS capability-count guard introspects the parser, not the source.
- **MCP:** add an `@mcp.tool()` coroutine in `mcp_server.py`. Tag its phase by opening the docstring with `Phase N …` (`mcp_phases.group_for` reads it; no match → `core`, always visible). Write the artefact **and** return via the shared `_write_and_return` helper so terse-mode returns a digest + `audit://<name>` URI.
- **Parity:** resolve upstream inputs through `phase_inputs.load_phase_artifacts` so the CLI handler and MCP tool consume the *same* artifact set — `tests/test_phase_inputs.py` asserts they don't drift, and `test_cli_mcp_scan_parity.py` covers the `*-scan` family specifically. Match names exactly (CLI dash-case ↔ MCP snake_case). See the [MCP reference](mcp-reference.md).

## Adding an ecosystem pack

Non-EVM targets live self-contained under `src/audit_core/<pack>/` (existing packs: `solana`, `cairo`, `move_lang`, `cosmwasm`, `ink`, `soroban`, `stylus`, `sway`, `ton`, `cardano`, plus generic `rust_wasm`). A pack's `cli.py` exposes a single `register(subparsers)` that adds its `<pack>-*` subcommands (`<pack>-init`, `-fingerprint`, `-detect`, `-threat-model`, `-exploit-gen`, `-dynamic`, and where tooling exists `-sast` / `-doctor`). Wire it into the core parser by importing that `register` in `cli._register_language_packs` (packs are gated behind `include_packs=True` so the core count stays isolable).

Each pack emits a flat `<pack>/findings.json` (records of `detector`/`category`/`severity`/`confidence`/`message`/`file`/`line`) and then stops. `pack_bridge.bridge_findings` is a pure function that folds any pack's findings into a `validated-findings.json`-compatible dict, so pack findings flow through the **reused** p7→p10 (severity → report → remediation → monitoring) pipeline unchanged. Templates ship as wheel artifacts (`src/audit_core/<pack>/templates/**/*.json` in `pyproject.toml`). Full layout and per-pack tool matrix: [ecosystem packs](ecosystem-packs.md).

## Adding a subagent / slash command

Both are markdown with YAML frontmatter, driven by the Claude Code integration ([Claude Code](claude-code.md)).

- **Subagent** — `.claude/agents/<name>.md`. Frontmatter: `name`, `description` (one line, "Phase N … Use to …"), and a **least-privilege `tools:`** list. Grant only what the agent needs: read/search (`Read, Grep, Glob`) plus its phase's `mcp__audit-core__*` tools; add `Bash`/`Edit`/`Write` only if it authors or runs code, and the `Agent` spawn tool only on a lead that fans out to specialists. No external MCP servers, no on-chain/GitHub write. The body states the hunt, method, and output.
- **Slash command** — `.claude/commands/<name>.md`. Frontmatter: `description` and `argument-hint`; the body is the procedure, referencing `$ARGUMENTS`. Per-phase commands start with `set_phase("pN")` to narrow the visible tool set; keep them pointing at the load-bearing tools and defer the exhaustive lists to [phases.md](phases.md).

## Artifacts & models

Every phase artefact is a typed dataclass in `src/audit_core/models.py` inheriting the `_Artefact` mixin (which supplies `to_dict()` via `asdict`). Adding a new artefact:

1. Define the `@dataclass(... , _Artefact)` with `field(default_factory=...)` for collections so it constructs empty.
2. Add its init template JSON so `tests/test_init.py` can assert the template matches the dataclass fields exactly.
3. Have `validate` cover its schema and cross-phase integrity (run `audit-core validate <repo>` / the `validate` MCP tool). Route the phase's upstream reads through `phase_inputs` so both entrypoints agree.

See [artifacts](artifacts.md) for the full artefact catalog and the consume/produce flow between phases.

## PR checklist

- [ ] `python -m pytest -q -p no:cacheprovider` green (new detectors/tools ship golden good/bad fixtures; parity + `test_init` pass).
- [ ] `ruff check .` and `mypy` clean (both are blocking in CI).
- [ ] `audit-core validate` passes for any artefact/model change.
- [ ] **Graceful degradation preserved** — no new path crashes on a missing binary or `None`/malformed input; skips carry a `skippedReason`.
- [ ] **CLI ↔ MCP parity** — a new capability is reachable both ways, names matched, inputs via `phase_inputs`.
- [ ] Docs updated — this file and the relevant reference doc ([detectors](detectors.md), [external tools](external-tools.md), [ecosystem packs](ecosystem-packs.md), [tool surface](tool-surface.md), [MCP reference](mcp-reference.md)).
