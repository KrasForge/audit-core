"""Guards for the Phase-0 reference prose that a run is actually driven from.

`docs/artifacts.md`, `docs/phases/p0-scoping.md`, `CLAUDE.md` and `AGENTS.md`
are hand-maintained, and all carry claims an agent (or an auditor budgeting an
engagement) acts on directly: how many `EffortEstimate` fields exist beyond the
documented ones, which CLI aliases the p0 subcommands answer to, which command
reports installed binaries, how subagent tool grants are scoped, and how CLI
subcommands are named. Each had drifted from the source of truth. These pin
them the way `test_readme_counts.py` pins the headline counts.
"""

from __future__ import annotations

import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_ARTIFACTS = _ROOT / "docs" / "artifacts.md"
_P0_DOC = _ROOT / "docs" / "phases" / "p0-scoping.md"
_CLAUDE_MD = _ROOT / "CLAUDE.md"
_AGENTS_MD = _ROOT / "AGENTS.md"


def _flat(path: Path) -> str:
    """Doc text with the hard wrapping collapsed, so a claim can be matched
    without caring which column the author broke the line at."""
    return " ".join(path.read_text(encoding="utf-8").split())


def _bullet(path: Path, prefix: str) -> str:
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith(prefix):
            return line
    raise AssertionError(f"{path.name} lost its '{prefix}' bullet")


def _effort_estimate_section() -> str:
    text = _ARTIFACTS.read_text(encoding="utf-8")
    start = text.index("### `effort-estimate.json`")
    return text[start:text.index("\n### ", start + 5)]


def test_effort_estimate_remainder_count_matches_the_model() -> None:
    # The field table said "(+9 more)" while showing 10 of the 16 fields on
    # `EffortEstimate`, so only 6 remain. A reader budgeting a formal
    # engagement goes to models.py expecting nine undocumented fields and finds
    # six — and it is the only explicit arithmetic claim in the p0 section of
    # artifacts.md. (#3110)
    import dataclasses

    from audit_core.models import EffortEstimate

    fields = {f.name for f in dataclasses.fields(EffortEstimate)}
    section = _effort_estimate_section()
    # Only the first column of each table row names fields.
    documented = set()
    for row in re.findall(r"^\| (.+?) \|", section, re.M):
        documented |= {n for n in re.findall(r"`(\w+)`", row) if n in fields}
    stated = re.search(r"\(\+(\d+) more", section)
    assert stated, "the effort-estimate table lost its '(+N more)' remainder note"
    assert int(stated.group(1)) == len(fields) - len(documented), (
        f"docs/artifacts.md says '+{stated.group(1)} more' but EffortEstimate has "
        f"{len(fields)} fields and the table documents {len(documented)}"
    )


def _p0_alias_paragraph() -> str:
    text = _P0_DOC.read_text(encoding="utf-8")
    start = text.index("CLI aliases:")
    return text[start:text.index("\n\n", start)]


def test_p0_alias_line_covers_every_registered_alias() -> None:
    # The alias line listed a short form for every tool in the p0 table except
    # `engagement-source` (`es`) — the first row, and the tool Phase 0 says to
    # run first — leaving the entry point's alias undiscoverable from the page
    # that documents the phase. (#3118)
    from audit_core.cli import _subparser_action, build_parser

    sub = _subparser_action(build_parser(include_packs=False))
    aliases_by_parser: dict[int, list[str]] = {}
    for name, parser in sub.choices.items():
        aliases_by_parser.setdefault(id(parser), []).append(name)

    doc = _P0_DOC.read_text(encoding="utf-8")
    tools_section = doc[doc.index("## Tools"):doc.index("CLI aliases:")]
    listed = re.findall(r"^\| `(\w+)` \|", tools_section, re.M)

    paragraph = _p0_alias_paragraph()
    missing = []
    for tool in listed:
        parser = sub.choices.get(tool.replace("_", "-"))
        if parser is None:
            continue  # documented as an MCP-only tool or a script, not a subcommand
        for alias in aliases_by_parser[id(parser)]:
            if alias != tool.replace("_", "-") and f"`{alias}`" not in paragraph:
                missing.append(f"{tool} → `{alias}`")
    assert not missing, (
        "docs/phases/p0-scoping.md's 'CLI aliases:' line omits: " + ", ".join(missing)
    )


def test_binaries_gotcha_names_the_tool_availability_command() -> None:
    # CLAUDE.md's "real tool runs need the binaries installed" gotcha sent the
    # reader to `audit-core doctor`, which is the cross-artefact consistency
    # linter: in a fresh checkout it exits "is not a directory", and on a real
    # run it exits 1 on any red artefact — reading as a broken toolchain rather
    # than a tool table. The availability report is `audit-core tools`. (#2954)
    from audit_core.cli import _cmd_tools, _subparser_action, build_parser

    text = _flat(_CLAUDE_MD)
    start = text.index("real tool runs need the binaries installed")
    # End the segment where the `audit-core doctor` contrast begins. The gotcha
    # deliberately names `doctor` in the *next* sentence, to say it is NOT the
    # availability report, so the segment must stop before it or this guard
    # flags the very sentence that exists to prevent the confusion. Anchoring on
    # that contrast is also stabler than the old trailing prose phrase, which
    # this doc has already reworded once. (#2954)
    segment = text[start:text.index("`audit-core doctor`", start)]
    named = re.findall(r"`audit-core ([a-z-]+)`", segment)
    assert named, "the binaries gotcha no longer names an `audit-core <cmd>`"

    sub = _subparser_action(build_parser(include_packs=False))
    for cmd in named:
        parser = sub.choices.get(cmd)
        assert parser is not None, f"CLAUDE.md names unregistered `audit-core {cmd}`"
        assert parser.get_default("func") is _cmd_tools, (
            f"CLAUDE.md sends a reader to `audit-core {cmd}` for tool availability, "
            "but that is not the availability report (`audit-core tools`)"
        )


def test_least_privilege_paragraph_matches_the_agent_front_matter() -> None:
    # CLAUDE.md claimed every subagent is scoped to "its phase's audit-core
    # tools ... and nothing else", but each phase lead's front matter carries a
    # bare `mcp__audit-core` entry — a whole-server grant covering every tool,
    # including p6 exploit_validation and p9 remediation_finalize. A reader
    # auditing the least-privilege story, or an author copying the stated rule
    # into a new lead, is misled about what a lead can reach. (#3115)
    front_matter = re.compile(r"^tools:.*\bmcp__audit-core\b", re.M)
    whole_server = sorted(
        path.stem
        for path in (_ROOT / ".claude" / "agents").glob("*.md")
        if front_matter.search(path.read_text(encoding="utf-8"))
    )
    assert whole_server, (
        "no subagent holds a whole-server `mcp__audit-core` grant any more — "
        "CLAUDE.md's least-privilege paragraph needs revisiting"
    )

    text = _flat(_CLAUDE_MD)
    assert "whole `mcp__audit-core` server" in text, (
        "CLAUDE.md's least-privilege paragraph does not record that the leads "
        f"({', '.join(whole_server)}) hold the whole audit-core server"
    )
    assert "phase's audit-core tools plus read/search, and nothing else" not in text, (
        "CLAUDE.md still states the refuted per-phase scoping claim"
    )


def test_agents_naming_rule_matches_the_registered_subcommands() -> None:
    # AGENTS.md's Naming bullet said "CLI commands use snake_case" — the
    # opposite of every registered subcommand (`scope-recon`, `provenance-check`,
    # …) and of the dash-cased-CLI ⇄ snake-cased-MCP mapping docs/cli-reference.md
    # states as the invariant. An agent following it registers `scope_conflicts`
    # and a mirrored MCP name that cannot be a kebab-cased identifier. (#2958)
    from audit_core.cli import _subparser_action, build_parser

    sub = _subparser_action(build_parser(include_packs=False))
    snake = sorted(name for name in sub.choices if "_" in name)
    assert not snake, f"snake_cased subcommands registered: {', '.join(snake)}"

    bullet = _bullet(_AGENTS_MD, "- **Naming**")
    assert "kebab-case" in bullet and "snake_case" not in bullet, (
        "AGENTS.md's Naming bullet contradicts the kebab-cased CLI surface: " + bullet
    )


def test_agents_artifact_path_matches_the_phase_directories() -> None:
    # AGENTS.md said phase outputs land in `audit-output/{phase_name}/`; the
    # real layout is `audit-output/p{N}_{phase}/` (p0_scoping, p3_automated_triage,
    # …), so an agent resolving a prior phase's artifact by the documented path
    # finds nothing and reads the missing input as an empty one. (#2958)
    phases = sorted(
        path.name
        for path in (_ROOT / "src" / "audit_core" / "phases").iterdir()
        if path.is_dir() and re.fullmatch(r"p\d+_\w+", path.name)
    )
    assert phases, "no p{N}_{phase} phase packages found"

    bullet = _bullet(_AGENTS_MD, "- **JSON artifacts**")
    assert "`audit-output/p{N}_{phase}/`" in bullet, (
        "AGENTS.md's artifact-path bullet does not match the on-disk layout "
        f"({phases[0]}, …): " + bullet
    )
