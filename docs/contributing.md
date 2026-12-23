# Contributing

How to set up, test and extend `audit-core` without breaking the pipeline's core guarantees. This expands on [`AGENTS.md`](../AGENTS.md), which covers build, test and style, with the recipes for adding each kind of surface (a source detector, an external-tool wrapper, an MCP tool, an ecosystem pack, a subagent) and the one house rule they all share. For the *shape* of what you are adding, see [architecture](architecture.md), [detectors](detectors.md), [external tools](external-tools.md), [ecosystem packs](ecosystem-packs.md), [tool surface](tool-surface.md), [artifacts](artifacts.md), and the [MCP reference](mcp-reference.md).

## Dev setup

Python 3.11+ (`requires-python = ">=3.11"`). CI runs 3.11, 3.12 and 3.13. Version 3.11 is load-bearing, because its f-string and syntax rules are the strictest.

```bash
git clone https://github.com/KrasForge/audit-core && cd audit-core
python -m pip install --upgrade pip
pip install -e ".[dev]"        # pytest, pytest-cov, ruff, mypy, pyyaml
```

The `[dev]` extra is the only one you need to run the suite. `[sim]` (`nashpy`, `radcad`) is optional and import-guarded: without it the economic-simulation paths fall back to their pure-Python branch. Skip it unless you touch `incentive_sim` or `economic_modeling`.

**`PYTHONPATH` / editable install.** The package lives under `src/`, so `import audit_core` needs either the editable install above or `PYTHONPATH=src` on the process. The editable install wires the two console scripts, `audit-core` and `audit-core-mcp`. The MCP server started from `.mcp.json` relies on `PYTHONPATH=src` instead. See [Gotchas in CLAUDE.md](../CLAUDE.md) and the [MCP reference](mcp-reference.md).

## Running the checks

Everything runs offline. The test suite mocks every external binary (`unittest.mock.patch`), so a bare checkout with no Slither, Foundry or anything else installed still goes fully green.

| Check | Command | Notes |
|---|---|---|
| Full suite | `python -m pytest -q -p no:cacheprovider` | `-p no:cacheprovider` keeps the tree clean of `.pytest_cache`; CI runs `pytest -q` (and `pytest -q --cov` on 3.11, enforcing the `fail_under = 85` floor) |
| One test | `python -m pytest tests/test_scope_recon.py::test_scope_defaults -v` | test files mirror source (`test_<module>.py`); detectors add `*_golden.py` fixtures + `test_*_fixtures.py` |
| Lint | `ruff check .` | selection is fixed in `pyproject.toml`: `--select E,W,F,I,B,C4,UP --ignore E501`; `tests/*` additionally ignore `E402` (they import mid-file after `sys.path` tweaks). Line length 100, but `E501` is not enforced |
| Types | `mypy` | `files = ["src/audit_core"]`, `ignore_missing_imports = true` (optional third-party tools ship no stubs) |
| Parse-check | `python -m compileall -q src tests` | fails fast on interpreter-specific syntax errors CI would otherwise only hit at import time |

CI (`.github/workflows/ci.yml`) treats ruff and mypy as blocking. The tree currently reports zero for both, so a new violation fails the build.

## The graceful-degradation contract (house rule)

The load-bearing invariant of the whole framework is that **a tool never aborts a phase.** New code must preserve it. There are two facets:

1. **A missing external binary no-ops with a `skippedReason`**, never a crash and never a stack trace. `runner.py` checks availability centrally: `which(name)` guards, `tool_skip_reason(binary, ...)` returns the standard reason string (`"<binary> not found on PATH"` or `"skipped (--skip-tools)"`), and `tool_envelope(tool, binary, ...)` returns the `{tool, ran, ok, skippedReason}` result envelope plus a `should_run` flag. `runner.run()` itself is belt-and-suspenders: a timeout, or a missing or non-executable binary, comes back as a return-code-124 or 127 `CompletedProcess` rather than a raised exception. A skipped tool is *normal*, so surface it and keep going.

2. **Every consumer coerces and guards its input.** Nothing crashes on `None`, a non-`dict`, a non-iterable, or otherwise malformed upstream JSON. Fold and merge helpers coerce before they index, and internal helpers are private, `_`-prefixed, such as `_infer_direction`, `_function_spans` and `_match_brace`. The `fold_into_static_analysis` pattern is the canonical example: a detector's findings must fold in whether or not `static-analysis.json` already exists:

```python
# BEFORE: crashes on a first run (existing is None) or a malformed artefact
def fold_into_static_analysis(existing, findings):
    existing["runs"].append(asdict(build_run(findings)))   # TypeError / KeyError
    return existing

# AFTER: coerce, then guard every access
def fold_into_static_analysis(existing: dict | None, findings) -> dict:
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])          # None / missing → []
    runs.append(asdict(build_run(findings)))
    data["runs"] = runs
    return data
```

The contract in one line: **empty ≠ clean.** An artefact records what actually ran (`RunProvenance`), so a downstream consumer can tell "scanner found nothing" from "scanner never ran". Do not fabricate a clean result to dodge a guard.

## Adding a source-level detector (`*_scan`)

A detector is a compiler-free static pass under `src/audit_core/phases/p3_automated_triage/<name>_scan.py`. Keep it sink-anchored and, where relevant, fingerprint-gated so the deliberately-safe shape stays quiet. Zero false positives is the detector discipline; see [detectors](detectors.md). There are five wiring points, all table-driven:

1. **Module.** Reuse `._solparse` (`strip_noncode`, `line_of`) and `p1_fingerprinting.fork_delta.gather_sources`. Expose the uniform public API the two entrypoints call:
   - `scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]`, the pure core over `(path, text)` pairs (this is also what golden tests drive and what `scan_all` calls).
   - `scan_repo(repo: Path) -> list[StaticAnalysisFinding]`: `return scan_findings(gather_sources(Path(repo)))`.
   - `fold_into_static_analysis(existing: dict | None, findings) -> dict`: append a `StaticAnalysisRun` to `runs` (guarded coerce, per the house rule above).
   Emit `StaticAnalysisFinding(detector, severity, file, line, description, confidence)` with a DASP / bug-class tag in the description.

2. **CLI subcommand.** Add one row to `_SCAN_SPECS` in `cli.py`: `('<name>-scan', (aliases), helptext, 'audit_core.phases.p3_automated_triage.<name>_scan', '<name>-scan')`. `_register_scan_subcommands` builds the parser (`repo` + `--output-dir`) and the fold handler from that row, so no hand-written subcommand is needed.

3. **MCP tool.** Add one row to `_SCAN_TOOL_SPECS` in `mcp_server.py`: `('<name>_scan', 'audit_core.phases.p3_automated_triage.<name>_scan', doc)`. The `_register_scan_tool` loop generates the `@mcp.tool()` coroutine. The docstring must start with `Phase 3…`, because that is how the next step tags it.

4. **Phase group.** `mcp_phases.group_for` reads the `Phase N` in the docstring. A `p3` tool whose name ends in `_scan` is bucketed into `p3-scan:{aa,erc,crypto,core}` by keyword match in `_P3_SCAN_DOMAINS`. Add your keyword there if it belongs to `aa`, `erc` or `crypto`; otherwise it falls to `core` automatically. This keeps the phase-3 surface small under `set_phase("p3")`. See [tool surface](tool-surface.md).

5. **`scan_all` (if curated).** To fold into the one-shot sweep, add `("<name>-scan", "<name>_scan", "scan_findings")` to the registry in `scan_all.py`. Standalone opt-in detectors such as `vyper-scan` and `code-hygiene-scan` deliberately stay out.

**Regression test (required).** Ship golden good and bad fixtures: `tests/<name>_golden.py`, a `GOLDEN` dict of `{scenario: {"bad": src, "good": src}}`, plus `tests/test_<name>_fixtures.py` asserting that every `bad` flags ≥ 1 and every `good` is quiet, and that findings land in `static-analysis.json` through `fold_into_static_analysis(None, scan_findings(...))`. `tests/test_cli_mcp_scan_parity.py` independently fails CI if the CLI row and the MCP row do not both exist; it requires ≥ 50 on each side.

## Adding an external-tool wrapper

External analyzers such as Slither, Aderyn, Wake, Semgrep and Mythril are orchestrated, never required. Wrap one through `runner.py` so the graceful skip is automatic:

```python
env, should_run = tool_envelope("slither", "slither", skip_tools=skip_tools,
                                install_hint="pip install slither-analyzer")
if should_run:
    proc = run(cmd, cwd=repo, timeout=timeout)   # never raises
    env["ran"], env["ok"] = True, proc.returncode == 0
    # …parse proc.stdout into normalized findings…
# env already carries {tool, ran:False, ok:False, skippedReason:"…"} when absent
```

Normalize the tool's output into the artefact's finding shape and merge it. Do not invent a clean run when the binary is missing: leave the `skippedReason` so `RunProvenance` and `completeness` stay honest. Curated Semgrep rules live in `semgrep-rules/solidity/<category>/*.yaml`, and custom Slither detectors in `slither-plugin/slither_audit_core/detectors/`, registered through the `slither_analyzer.plugin` entry point. Both are packaged as wheel artifacts. See [external tools](external-tools.md) for the per-phase tool inventory, and `doctor` or `tools_report` for availability reporting.

## Adding an MCP tool / CLI subcommand (keep CLI and MCP parity)

Every capability should be reachable both ways. For non-scan tools:

- **CLI:** add a `sub.add_parser(...)` in `build_parser`, or in a table it drives, with a `_cmd_*` handler set through `p.set_defaults(func=...)`. `build_parser(include_packs=False)` must still count your subcommand, because the README/AGENTS capability-count guard introspects the parser rather than the source.
- **MCP:** add an `@mcp.tool()` coroutine in `mcp_server.py`. Tag its phase by opening the docstring with `Phase N …`; `mcp_phases.group_for` reads it, and no match falls to `core`, which is always visible. Write the artefact and return through the shared `_write_and_return` helper, so terse mode returns a digest and an `audit://<name>` URI.
- **Parity:** resolve upstream inputs through `phase_inputs.load_phase_artifacts` so the CLI handler and MCP tool consume the *same* artifact set. `tests/test_phase_inputs.py` asserts they do not drift, and `test_cli_mcp_scan_parity.py` covers the `*-scan` family specifically. Match names exactly: CLI dash-case to MCP snake_case. See the [MCP reference](mcp-reference.md).

## Adding an ecosystem pack

Packs live in the `audit-packs` repository, not in this one. A pack is a package below `active/` there, with a `cli.py` that exposes a single `register(subparsers)`. That adds its `<pack>-*` subcommands: `<pack>-init`, `-fingerprint`, `-detect`, `-threat-model`, `-exploit-gen`, `-dynamic`, and where tooling exists `-sast` and `-doctor`. It announces itself with a `PackDescriptor` in the `audit_core.packs` entry-point group.

The core side is `src/audit_core/pack_api.py`. Add the name of a new pack to `ACTIVE_PACKS`, so that a pack that is not installed can be told apart from a misspelt one. `cli._register_language_packs` registers whatever is installed, and `build_parser(include_packs=False)` leaves the packs out, so the core count stays isolable. Change `PACK_BRIDGE_API` only when `pack_bridge` accepts something else or routes it elsewhere: every pack is pinned to it.

Each pack emits a flat `<pack>/findings.json` (records of `detector`, `category`, `severity`, `confidence`, `message`, `file` and `line`) and then stops. `pack_bridge.bridge_findings` is a pure function that folds any pack's findings into a `validated-findings.json`-compatible dict, so pack findings flow unchanged through the reused p7 to p10 pipeline of severity, report, remediation, monitoring. A detector hit arrives as a candidate; only a `pack-verify` receipt validates it. The verbs and the tool matrix are in [ecosystem packs](ecosystem-packs.md).

## Adding a subagent / slash command

Both are markdown with YAML frontmatter, driven by the Claude Code integration ([Claude Code](claude-code.md)).

- **Subagent**, `.claude/agents/<name>.md`. The frontmatter carries `name`, a one-line `description` in the form "Phase N … Use to …", and a least-privilege `tools:` list. Grant only what the agent needs: read and search (`Read, Grep, Glob`) plus its phase's `mcp__audit-core__*` tools. Add `Bash`, `Edit` or `Write` only if it authors or runs code, and the `Agent` spawn tool only on a lead that fans out to specialists. No external MCP servers, and no on-chain or GitHub write. The body states the hunt, the method and the output.
- **Slash command**, `.claude/commands/<name>.md`. The frontmatter carries `description` and `argument-hint`, and the body is the procedure, referencing `$ARGUMENTS`. Per-phase commands start with `set_phase("pN")` to narrow the visible tool set. Keep them pointing at the load-bearing tools, and defer the exhaustive lists to [phases.md](phases.md).

## Artifacts & models

Every phase artefact is a typed dataclass in `src/audit_core/models.py` inheriting the `_Artefact` mixin, which supplies `to_dict()` through `asdict`. To add a new artefact:

1. Define the `@dataclass(... , _Artefact)` with `field(default_factory=...)` for collections so it constructs empty.
2. Add its init template JSON so `tests/test_init.py` can assert the template matches the dataclass fields exactly.
3. Have `validate` cover its schema and cross-phase integrity: run `audit-core validate <repo>` or the `validate` MCP tool. Route the phase's upstream reads through `phase_inputs` so both entrypoints agree.

See [artifacts](artifacts.md) for the full artefact catalog and the consume/produce flow between phases.

## PR checklist

- [ ] `python -m pytest -q -p no:cacheprovider` green (new detectors/tools ship golden good/bad fixtures; parity + `test_init` pass).
- [ ] `ruff check .` and `mypy` clean (both are blocking in CI).
- [ ] `audit-core validate` passes for any artefact/model change.
- [ ] **Graceful degradation preserved**: no new path crashes on a missing binary, on `None`, or on malformed input, and every skip carries a `skippedReason`.
- [ ] **CLI and MCP parity**: a new capability is reachable both ways, the names match, and inputs resolve through `phase_inputs`.
- [ ] Docs updated, this file and the relevant reference doc: [detectors](detectors.md), [external tools](external-tools.md), [ecosystem packs](ecosystem-packs.md), [tool surface](tool-surface.md), [MCP reference](mcp-reference.md).
