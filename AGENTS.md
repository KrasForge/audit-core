# AGENTS.md

This file provides guidance to agents when working with code in this repository.

## Project Overview
- **audit-core**: a Web3 security automation framework built on an 11-phase pipeline: scoping, fingerprinting, threat modeling, triage, review, dynamic analysis, exploit development, severity, reporting, remediation, monitoring
- **Language**: Python 3.11+
- **Build system**: Hatchling (pyproject.toml)
- **Key dependencies**: MCP (Model Context Protocol) for LLM agent integration

## Non-Obvious Commands
- Main CLI: `audit-core` or `python -m audit_core.cli` (275 subcommands)
- MCP server: `audit-core-mcp` or `python -m audit_core.mcp_server` (exposes tools to LLM agents)
- Install in dev mode: `pip install -e .`, which the MCP server needs to find local modules
- Test single test: `python -m pytest tests/test_scope_recon.py::test_scope_defaults -v`
- Run all tests: `python -m pytest tests/`

## Project-Specific Patterns
- **JSON artifacts**: All phase outputs go to `audit-output/p{N}_{phase}/` with `.json` and `.md` versions
- **Phase structure**: Each phase lives in `src/audit_core/phases/p{phase_number}_{name}/`
- **MCP integration**: Tools are defined in `src/audit_core/mcp_server.py` and map to CLI subcommands
- **Claude Code commands**: one slash command per phase in `.claude/commands/`. `/audit` orchestrates all of them, and `/scope`, `/fingerprint`, `/threat-model`, `/triage`, `/review`, `/dynamic`, `/exploit`, `/severity`, `/report`, `/remediate` and `/monitor` each run a single phase. The exhaustive per-phase playbooks live in `openwiki/pipeline/phases.md`.
- **External tool wrapping**: many CLI tools such as Slither and Aderyn are optional, and the code degrades gracefully when a binary is missing

## Critical Gotchas
0. **Proof, prerequisites, redaction, sandbox**: `openwiki/pipeline/proof-and-sandbox.md` lists what the code enforces. Launch tools through `audit_core.runner.run` and write artifacts through `audit_core.artifact_io`; tests fail otherwise.
1. **PYTHONPATH**: the MCP server needs `PYTHONPATH` to include the `src/` directory, or an editable install. See `openwiki/operations/configuration.md`.
2. **Output directory**: the default is `<repo>-audit-output/`, a sibling of the target repo (not inside it, and not the current directory) — a source walk of the target must not be able to reach audit-core's own output (#3509)
3. **Phase dependencies**: later phases depend on JSON artifacts from earlier phases, so check `audit-output/`
4. **MCP server auth**: external MCP servers such as GitHub and Etherscan need API keys in the environment
5. **Testing**: tests mock external tools extensively, and real tool execution needs the binaries installed

## Code Style
- **Value-object dataclasses are frozen (#2046)**: a dataclass that is
  *constructed then only read*, such as a detector `Site`, `Finding` or `Result`
  record, is a value object and must be `@dataclass(frozen=True, slots=True)`.
  That makes it immutable, which removes aliasing bugs; hashable, which allows
  set-based dedup; and lower-memory, through `slots`. Genuinely mutable
  builders and accumulators (a stateful engine that memoizes, or an artefact
  assembled field-by-field across a phase) stay a plain `@dataclass` and carry a
  `# mutable builder: <why>` marker, so the mutability is a decision rather than
  an accident. The curated guard in `tests/test_value_object_immutability.py`
  asserts that the migrated value objects stay frozen. Add new ones there.
- **Type hints**: used extensively, with the dataclass models in `src/audit_core/models.py`
- **Imports**: follow standard Python conventions; there are no unusual import patterns
- **Formatting**: there is no specific formatter config, so follow PEP 8
- **Naming**: CLI subcommands are kebab-case, and the mirroring MCP tool is the same name snake-cased (`scope-recon` corresponds to `scope_recon`)

## Testing Specifics
- **Framework**: pytest, configured in `pyproject.toml`
- **Test paths**: all tests live in the `tests/` directory, and the test files mirror the source structure
- **Mocking**: heavy use of `unittest.mock.patch` to avoid external tool dependencies
- **Fixtures**: pytest fixtures are used sparingly, and tests are mostly self-contained

## Architecture Notes
- **Functional core / imperative shell (#2050)**: analysis logic lives in pure
  functions (no subprocess, file, network or clock) that take source text or
  data and return value objects. The shell, a thin `run_*` or `scan_repo`
  wrapper, does *all* the I/O: it reads files, calls the pure core, and writes the
  artifact. Keeping the two apart is what makes a core trivially unit-testable and
  property-testable (#2049), and what isolates the effectful surface (#2045
  `Outcome`, #2048 `Redacted`). **Reference exemplar**:
  `phases/p3_automated_triage/rounding_scan.py`, whose pure core
  (`find_rounding_sites`, `classify_rounding`, `find_precision_shapes`,
  `scan_findings`, `build_run`, `fold_into_static_analysis`) sits under a shell
  (`scan_repo`, the only function that touches the filesystem). Other phases
  converge to this shape opportunistically. The interleaved standard-analyzer
  wrappers are the shape to fix, not to copy.
- **Core flow**: CLI, then phase modules, then external tool execution, then JSON artifact generation
- **MCP layer**: parallel to the CLI, exposing the same functionality over the MCP protocol
- **Data models**: centralized dataclasses in `src/audit_core/models.py`, used across phases
- **Renderer**: `src/audit_core/render.py` converts JSON artifacts to Markdown reports

<!-- OPENWIKI:START -->

## OpenWiki

This repository has a generated `openwiki/` evidence index. It is optional just-in-time context, not required startup reading.

- Do not enumerate, preload, or search wikis at task start. Use retrieval when the user asks for it, when unfamiliar architecture or dependency behavior materially affects the task, or when source inspection leaves an important uncertainty. Stop once the question is grounded.
- When those conditions apply and OpenWiki retrieval tools are available, use `openwiki_search` for just-in-time context and `openwiki_read` for the relevant complete sections. If search returns `workspace_required`, ask which listed workspace to use and retry with its ID.
- Use `openwiki_list_workspaces` or `openwiki_list_wikis` when workspace membership itself needs to be discovered.
- If the retrieval tools are unavailable, read `openwiki/quickstart.md` and follow its links to the relevant pages.
- Treat source code and tests as authoritative. A brief's unknowns and review items are verification gaps, not automatic requirements.
- Prefer the narrowest quiet validation that proves the changed behavior. Preserve complete failure output.

Use the repository's documented maintenance process to refresh generated pages after source changes. Check its configuration and completed runs before relying on automatic updates. Do not hand-edit generated OpenWiki pages unless explicitly asked; prefer updating source code/docs and letting OpenWiki regenerate.

<!-- OPENWIKI:END -->
