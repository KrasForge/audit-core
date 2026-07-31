# AGENTS.md

This file provides guidance to agents when working with code in this repository.

## Project Overview
- **audit-core**: Web3 security automation framework with 11-phase pipeline (scoping → fingerprinting → threat modeling → triage → review → dynamic analysis → exploit development → severity → reporting → remediation → monitoring)
- **Language**: Python 3.11+
- **Build system**: Hatchling (pyproject.toml)
- **Key dependencies**: MCP (Model Context Protocol) for LLM agent integration

## Non-Obvious Commands
- Main CLI: `audit-core` or `python -m audit_core.cli` (227 subcommands)
- MCP server: `audit-core-mcp` or `python -m audit_core.mcp_server` (exposes tools to LLM agents)
- Install in dev mode: `pip install -e .` (required for MCP server to find local modules)
- Test single test: `python -m pytest tests/test_scope_recon.py::test_scope_defaults -v`
- Run all tests: `python -m pytest tests/`

## Project-Specific Patterns
- **JSON artifacts**: All phase outputs go to `audit-output/p{N}_{phase}/` with `.json` and `.md` versions
- **Phase structure**: Each phase lives in `src/audit_core/phases/p{phase_number}_{name}/`
- **MCP integration**: Tools are defined in `src/audit_core/mcp_server.py` and map to CLI subcommands
- **Claude Code commands**: One slash command per phase in `.claude/commands/` (`/audit` orchestrates all; `/scope`, `/fingerprint`, `/threat-model`, `/triage`, `/review`, `/dynamic`, `/exploit`, `/severity`, `/report`, `/remediate`, `/monitor` run a single phase). The exhaustive per-phase playbooks live in `docs/phases.md`.
- **External tool wrapping**: Many CLI tools (Slither, Aderyn, etc.) are optional; code gracefully degrades when binaries missing

## Critical Gotchas
1. **PYTHONPATH**: MCP server requires `PYTHONPATH` to include `src/` directory, or an editable install (see `docs/getting-started.md`)
2. **Output directory**: Default is `audit-output/` in target repo, not current directory
3. **Phase dependencies**: Later phases depend on JSON artifacts from earlier phases (check `audit-output/`)
4. **MCP server auth**: External MCP servers (GitHub, Etherscan, etc.) need API keys in environment
5. **Testing**: Tests use extensive mocking of external tools; real tool execution requires binaries installed

## Code Style
- **Value-object dataclasses are frozen (#2046)**: a dataclass that is
  *constructed then only read* (a detector `Site`/`Finding`/`Result` record) is a
  value object and must be `@dataclass(frozen=True, slots=True)` — immutable
  (removes aliasing bugs), hashable (set-based dedup), and lower-memory (`slots`).
  Genuinely-mutable **builders/accumulators** (a stateful engine that memoizes,
  an artefact assembled field-by-field across a phase) stay a plain `@dataclass`
  and carry a `# mutable builder: <why>` marker so the mutability is a decision,
  not an accident. The curated guard in `tests/test_value_object_immutability.py`
  asserts the migrated value objects stay frozen; add new ones there.
- **Type hints**: Extensive use of Python type hints (dataclass models in `src/audit_core/models.py`)
- **Imports**: Follow standard Python conventions; no unusual import patterns
- **Formatting**: No specific formatter config; follow PEP 8
- **Naming**: CLI subcommands are kebab-case; the mirroring MCP tool is the same name snake-cased (`scope-recon` ⇄ `scope_recon`)

## Testing Specifics
- **Framework**: pytest with configuration in `pyproject.toml`
- **Test paths**: All tests in `tests/` directory; test files mirror source structure
- **Mocking**: Heavy use of `unittest.mock.patch` to avoid external tool dependencies
- **Fixtures**: Minimal use of pytest fixtures; tests are mostly self-contained

## Architecture Notes
- **Functional core / imperative shell (#2050)**: analysis logic lives in **pure**
  functions — no subprocess, file, network, or clock — that take source
  text / data and return value objects. The **shell** (a thin `run_*` / `scan_repo`
  wrapper) does *all* the I/O: it reads files, calls the pure core, and writes the
  artifact. Keeping the two apart is what makes a core trivially unit- and
  property-testable (#2049) and isolates the effectful surface (#2045 `Outcome`,
  #2048 `Redacted`). **Reference exemplar**: `phases/p3_automated_triage/rounding_scan.py`
  — pure core (`find_rounding_sites`, `classify_rounding`, `find_precision_shapes`,
  `scan_findings`, `build_run`, `fold_into_static_analysis`) under a shell
  (`scan_repo`, which is the only function that touches the filesystem). Other
  phases converge to this shape opportunistically; the interleaved
  standard-analyzer wrappers are the shape to fix, not to copy.
- **Core flow**: CLI → phase modules → external tool execution → JSON artifact generation
- **MCP layer**: Parallel to CLI, exposes same functionality via MCP protocol
- **Data models**: Centralized dataclasses in `src/audit_core/models.py`; used across phases
- **Renderer**: `src/audit_core/render.py` converts JSON artifacts to Markdown reports