"""Guards for the Phase-0 reference prose that a run is actually driven from.

`docs/artifacts.md` and `docs/phases/p0-scoping.md` are hand-maintained, and
both carry claims an agent (or an auditor budgeting an engagement) acts on
directly: how many `EffortEstimate` fields exist beyond the documented ones,
and which CLI aliases the p0 subcommands answer to. Both had drifted from the
source of truth. These pin them the way `test_readme_counts.py` pins the
headline counts.
"""

from __future__ import annotations

import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_ARTIFACTS = _ROOT / "docs" / "artifacts.md"
_P0_DOC = _ROOT / "docs" / "phases" / "p0-scoping.md"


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
