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
# The canonical tool-surface reference under docs/. It restates the same two
# headline counts and — because only README/AGENTS were pinned — silently
# drifted out of date while they stayed correct. Pin it too so the whole docs/
# tree can't repeat #1658.
_TOOL_SURFACE = _ROOT / "docs" / "tool-surface.md"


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


def test_tool_surface_doc_counts_match_source() -> None:
    text = _TOOL_SURFACE.read_text()
    n_cli = _cli_subcommand_count()
    n_mcp = _mcp_tool_count()
    assert f"{n_cli} core subcommands" in text, (
        f"docs/tool-surface.md must state '{n_cli} core subcommands'; the docs/ "
        f"tree drifted from the live surface once because only README/AGENTS "
        f"were pinned — update it when adding/removing a subcommand."
    )
    assert f"{n_mcp} tools" in text, (
        f"docs/tool-surface.md must state '{n_mcp} tools'; update it when "
        f"adding/removing an MCP tool."
    )


def test_no_document_states_another_total() -> None:
    """Each pinned file above was added after it had drifted. Three others still
    said 249 tools, one of them twenty lines below a correct 276."""
    import re

    totals = {"tools": _mcp_tool_count(), "sub": _cli_subcommand_count()}
    said = re.compile(r"\b(\d{3}) (?:core )?(?:(?:MCP )?(tools)|(?:CLI )?(sub)c(?:ommand|md)s)\b")
    wrong = [
        f"{path.relative_to(_ROOT)}: {m.group(0)}"
        for path in [_README, _AGENTS, _ROOT / "CLAUDE.md", *sorted((_ROOT / "docs").rglob("*.md"))]
        for m in said.finditer(path.read_text(encoding="utf-8"))
        if int(m.group(1)) != totals[m.group(2) or m.group(3)]]
    assert not wrong, f"stale totals, the live ones are {totals}: {wrong}"


def test_no_document_places_a_pack_in_this_repository() -> None:
    from audit_core.pack_api import KNOWN_PACKS

    names = "|".join(["<pack>", *KNOWN_PACKS])
    import re

    wrong = [str(path.relative_to(_ROOT)) for path in sorted((_ROOT / "docs").rglob("*.md"))
             if re.search(rf"src/audit_core/(?:{names})/", path.read_text(encoding="utf-8"))]
    assert not wrong, f"the packs ship from audit-packs: {wrong}"


# ── per-group tables in the MCP reference (#2662, #2663, #2699, #2704) ──────
# The headline "N MCP tools" was pinned, but the per-phase section headers and
# the `p3-scan:*` sub-group lists were not — so docs/mcp-reference.md carried a
# `p1` header saying 30 with a 30-row table while the registry had 31, listed
# `taint_scan` under `p3` when its live gate is `p3-scan:core`, and
# docs/cli-reference.md labelled four detectors with the wrong sub-group. The
# reference doc is the one place that promises exhaustiveness (docs/phases.md
# defers to it for "the phase's full MCP/CLI surface"), so an agent building a
# run list from it silently skipped tools.

_MCP_REF = _ROOT / "docs" / "mcp-reference.md"
_CLI_REF = _ROOT / "docs" / "cli-reference.md"


def _group_counts() -> dict[str, int]:
    from collections import Counter

    from audit_core.mcp_server import _GROUP_MAP

    return Counter(_GROUP_MAP.values())


def test_mcp_reference_section_headers_match_group_sizes() -> None:
    import re

    text = _MCP_REF.read_text()
    live = _group_counts()
    stale = []
    for group, name, stated in re.findall(
            r"### `(p\d+|core)`[ ]?[—:] ([^(]+?) \((\d+)", text):
        if group == "p3":
            continue  # spelled "(14 + 63 scanners)" — covered by the p3 test below
        if int(stated) != live.get(group, 0):
            stale.append(f"{group} ({name.strip()}): doc says {stated}, "
                         f"registry has {live.get(group, 0)}")
    assert not stale, "docs/mcp-reference.md section headers drifted: " + "; ".join(stale)


def test_mcp_reference_scan_subgroups_match_registry() -> None:
    import re

    from audit_core.mcp_server import _GROUP_MAP

    text = _MCP_REF.read_text()
    for group in ("p3-scan:core", "p3-scan:erc", "p3-scan:aa", "p3-scan:crypto"):
        live = {t for t, g in _GROUP_MAP.items() if g == group}
        m = re.search(
            # The count may sit inside or outside the bold, and the separator
            # after it is prose ("- general..." / "covers general..."). The
            # NUMBER and the tool list are the contract.
            rf"\*\*`{re.escape(group)}`(?: \((\d+)\))?\*\*(?: \((\d+)\))?"
            rf"[^\n]*\n((?:(?!\n\*\*|\n#)[^\n]*\n)*)",
            text)
        assert m, f"docs/mcp-reference.md has no `{group}` block"
        stated = m.group(1) or m.group(2)
        assert stated and int(stated) == len(live), (
            f"`{group}` block says {stated}, registry has {len(live)}")
        listed = set(re.findall(r"`(\w+)`", m.group(3)))
        assert listed == live, (
            f"`{group}` block drifted: missing {sorted(live - listed)}, "
            f"extra {sorted(listed - live)}")


def test_every_mcp_tool_appears_in_the_reference() -> None:
    from audit_core.mcp_server import _GROUP_MAP

    text = _MCP_REF.read_text()
    missing = [t for t in _GROUP_MAP if f"`{t}`" not in text]
    assert not missing, (
        "docs/mcp-reference.md is the catalogue docs/phases.md defers to for the "
        f"full surface, but these tools have no entry: {sorted(missing)}")


def test_every_core_cli_subcommand_appears_in_the_reference() -> None:
    from audit_core.cli import build_parser

    text = _CLI_REF.read_text()
    action = next(a for a in build_parser(include_packs=False)._actions
                  if hasattr(a, "choices") and a.choices)
    seen: set[int] = set()
    missing = []
    for name, parser in action.choices.items():
        if id(parser) in seen:
            continue  # an alias of a command already checked
        seen.add(id(parser))
        if f"`{name}`" not in text:
            missing.append(name)
    assert not missing, (
        "docs/cli-reference.md claims to be the subcommand catalogue, but these "
        f"registered subcommands have no row: {sorted(missing)}")


def test_cli_reference_does_not_relabel_scan_subgroups() -> None:
    """The detector section groups by theme, which is not the gating partition —
    labelling a thematic block with a `p3-scan:*` group made it a second, wrong
    copy of the registry. (#2662)"""
    text = _CLI_REF.read_text()
    section = text[text.index("## Source-level detectors"):]
    section = section[:section.index("\n## ", 10)]
    assert "p3-scan:erc" not in section
    assert "p3-scan:aa" not in section
    assert "p3-scan:crypto" not in section


# The drift check keyed only on "N MCP tools" / "**N tools**" / "N-tool
# surface", so CLAUDE.md's "(`audit-core-mcp`, 249 tools)", docs/README.md's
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
