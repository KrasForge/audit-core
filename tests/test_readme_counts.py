"""Guard against the README / AGENTS.md capability counts drifting from source.

These headline numbers (CLI subcommands, MCP tools) were manually maintained
and silently fell out of date (#1658). This test recomputes them from the
source of truth and asserts the docs match, so a new command or tool that
forgets to update the docs fails CI instead of shipping stale numbers.

Counts are taken by **introspecting the actual registered surface**, not by
counting ``add_parser`` / ``@mcp.tool()`` source literals (#1683). Literal
counting broke as soon as subcommands/tools were registered from a table: a
loop that calls ``add_parser`` once still registers N commands, and literal
counting would make the docs understate the real surface. Introspection counts
what is actually registered regardless of how it is wired.
"""

from __future__ import annotations

from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_README = _ROOT / "README.md"
_AGENTS = _ROOT / "AGENTS.md"
_WIKI = _ROOT / "openwiki"


def _cli_subcommand_count() -> int:
    """Core CLI subcommands = distinct subparsers registered in
    ``build_parser(include_packs=False)`` (the seamed language packs are
    counted separately and excluded here, matching the README's "N CLI
    subcommands" headline). Aliases point at the same subparser object, so
    distinct objects — not choice keys — is the true command count."""
    from audit_core.cli import _subparser_action, build_parser

    sub = _subparser_action(build_parser(include_packs=False))
    return len({id(parser) for parser in sub.choices.values()})


def _mcp_tool_count() -> int:
    """MCP tools = the tools actually registered on the server."""
    from audit_core.mcp_server import mcp

    return len(mcp._tool_manager._tools)


def test_readme_cli_subcommand_count_matches_source() -> None:
    n = _cli_subcommand_count()
    assert f"{n} CLI subcommands" in _README.read_text(), (
        f"README.md must state '{n} CLI subcommands' (found {n} core "
        f"subcommands registered in build_parser); update README when "
        f"adding/removing a subcommand."
    )


def test_readme_mcp_tool_count_matches_source() -> None:
    n = _mcp_tool_count()
    assert f"{n} MCP tools" in _README.read_text(), (
        f"README.md must state '{n} MCP tools' (found {n} tools registered on "
        f"the MCP server); update README when adding/removing an MCP tool."
    )


def test_agents_md_cli_subcommand_count_matches_source() -> None:
    n = _cli_subcommand_count()
    assert f"{n} subcommands" in _AGENTS.read_text(), (
        f"AGENTS.md must state '{n} subcommands' (found {n} core subcommands "
        f"registered in build_parser); keep it in sync with the README."
    )


def test_no_document_states_another_total() -> None:
    """Each pinned file above was added after it had drifted. Three others still
    said 249 tools, one of them twenty lines below a correct 276."""
    import re

    totals = {"tools": _mcp_tool_count(), "sub": _cli_subcommand_count()}
    said = re.compile(r"\b(\d{3}) (?:core )?(?:(?:MCP )?(tools)|(?:CLI )?(sub)c(?:ommand|md)s)\b")
    wrong = [
        f"{path.relative_to(_ROOT)}: {m.group(0)}"
        for path in [_README, _AGENTS, _ROOT / "CLAUDE.md", *sorted(_WIKI.rglob("*.md"))]
        for m in said.finditer(path.read_text(encoding="utf-8"))
        if int(m.group(1)) != totals[m.group(2) or m.group(3)]]
    assert not wrong, f"stale totals, the live ones are {totals}: {wrong}"


def test_no_document_places_a_pack_in_this_repository() -> None:
    from audit_core.pack_api import KNOWN_PACKS

    names = "|".join(["<pack>", *KNOWN_PACKS])
    import re

    wrong = [str(path.relative_to(_ROOT)) for path in sorted(_WIKI.rglob("*.md"))
             if re.search(rf"src/audit_core/(?:{names})/", path.read_text(encoding="utf-8"))]
    assert not wrong, f"the packs ship from audit-packs: {wrong}"


# The drift check keyed only on "N MCP tools" / "**N tools**" / "N-tool
# surface", so CLAUDE.md's "(`audit-core-mcp`, 249 tools)", openwiki/quickstart.md's
# "MCP server (239 tools)", tool-surface.md's "registers 221 tools",
# architecture.md's "248 core subcmds" and CLAUDE.md's "391 counting packs" all
# sat beside a correct headline while the check said "no drift". Pin the
# phrasings positively, against a fixture, so a rule that stops firing fails
# here rather than going quiet.
_STALE_PHRASINGS = [
    "an MCP server (`audit-core-mcp`, {n} tools) designed",
    "a CLI (N core subcommands), an MCP server ({n} tools),",
    "registers {n} tools named `mcp__audit-core__*`",
    "The same pipeline appears as {n}\ntools named `mcp__audit-core__*`.",
    "CLI  (cli.py, {n} core subcmds)",
    "subcommands, which is {n} counting packs.",
]


def _drift_on(tmp_path, monkeypatch, text: str) -> list[str]:
    import importlib.util

    path = _ROOT / ".claude" / "skills" / "sync-references" / "generate_references.py"
    spec = importlib.util.spec_from_file_location("_gen_refs_counts", path)
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    doc = tmp_path / "doc.md"
    doc.write_text(text)
    monkeypatch.setattr(gen, "_REPO_ROOT", tmp_path)
    monkeypatch.setattr(gen, "_drift_files", lambda: [doc])
    monkeypatch.setattr(gen, "_p3_drift_files", lambda: [])
    counts = dict.fromkeys(
        ("core_cli", "with_packs", "pack_only", "mcp_tools", "artefacts",
         "p3_scanners", "p3_gate", "scan_all_passes", "scan_all_modules"), 0
    )
    counts.update(core_cli=900, with_packs=901, mcp_tools=902)
    return [ln for ln in gen.run_drift_check(counts) if ln.strip().startswith("DRIFT")]


def test_drift_check_flags_every_headline_phrasing(tmp_path, monkeypatch) -> None:
    for phrase in _STALE_PHRASINGS:
        stale = phrase.format(n=100)
        assert _drift_on(tmp_path, monkeypatch, stale), (
            f"the drift check does not flag a stale count in {stale!r}"
        )


def test_drift_check_ignores_phase_local_tool_counts(tmp_path, monkeypatch) -> None:
    # Phase-local numbers are legitimately small and different from the total;
    # the bare "N tools" rule is three-digit-only so they never read as drift.
    text = "the p2 surface is 21 tools, and p3 exposes 38 tools; 30+ external tools"
    assert not _drift_on(tmp_path, monkeypatch, text)
