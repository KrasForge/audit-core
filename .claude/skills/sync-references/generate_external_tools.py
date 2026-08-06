#!/usr/bin/env python3
"""Generate the external-tool registry section of ``docs/external-tools.md``.

The doc calls itself "the authoritative inventory (the source of truth is
``src/audit_core/tools_report.py``)" and says "the categories and phase wiring
below are exactly those in ``tools_report.py::TOOLS``" — while the tables under
that sentence were typed by hand and drifted from the registry in every
direction at once: category counts that disagreed with the rows beneath them,
phase columns missing a phase the registry tags, and six registered tools that
were never added to any table at all.

The drift was self-inflicting rather than one-off. Three separate cleanups in
one cycle each had to hand-edit category headers, tool rows and a grand total in
prose, and each round missed something, because nothing compared the doc against
the registry. So the tables are generated, exactly the way
``.claude/skills/_generate_phase_checklists.py`` generates each phase skill's
``checklist.md`` — the precedent is in-tree and works. (#3383)

Only the marker-delimited registry section is generated. Every hand-written part
of the doc (the graceful-degradation contract, the ``tools`` vs ``doctor``
gotcha, the installer walkthrough, the external-MCP-server sections) is left
byte-for-byte alone.

    PYTHONPATH=src python .claude/skills/sync-references/generate_external_tools.py [--check]

``--check`` writes nothing and exits non-zero when the committed doc is stale.
"""

from __future__ import annotations

import argparse
import sys
import textwrap
from pathlib import Path

_SKILL_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _SKILL_DIR.parents[2]
_DOC = _REPO_ROOT / "docs" / "external-tools.md"

#: One marker pair per generated region. HTML comments, so they render as
#: nothing and a human reading the doc still sees where the boundary is.
BEGIN = "<!-- BEGIN GENERATED: {name} (do not edit; see {gen}) -->"
END = "<!-- END GENERATED: {name} -->"

_GEN_REL = ".claude/skills/sync-references/generate_external_tools.py"


#: Prose is wrapped to the width the rest of `docs/` is written at, so a
#: generated paragraph does not sit in the file as one 600-column line beside
#: hand-wrapped ones. Tables are never wrapped.
_WRAP = 78


def _markers(name: str) -> tuple[str, str]:
    return BEGIN.format(name=name, gen=_GEN_REL), END.format(name=name)


def _wrap(text: str, *, initial: str = "", subsequent: str = "") -> str:
    return textwrap.fill(
        " ".join(text.split()), width=_WRAP,
        initial_indent=initial, subsequent_indent=subsequent,
        break_long_words=False, break_on_hyphens=False,
    )


def render_intro() -> str:
    """The opening paragraph, which states the tool count.

    Generated because it is a count: "60+" was written when the registry held
    more than it does now, and a stale headline is the same defect as a stale
    table.
    """
    from audit_core.tools_report import TOOLS

    return _wrap(
        f"`audit-core` orchestrates {len(TOOLS)} industry analysis tools but "
        f"bundles none of them. Every wrapped binary is optional: the framework "
        f"is offline-first and its own phases never require an external tool to "
        f"be present. When a tool is missing the wrapping subcommand no-ops with "
        f"a `skippedReason` and the run keeps going, so audit-core works on a "
        f"bare machine and gets richer as you install tools."
    )


def _phase_column(phases: tuple[str, ...]) -> str:
    """``("p1", "p3")`` -> ``"1, 3"`` — the doc's own phase spelling."""
    return ", ".join(p.removeprefix("p") for p in phases)


def _escape_cell(text: str) -> str:
    """Keep a role string from breaking out of its markdown table cell."""
    return text.replace("|", "\\|").replace("\n", " ").strip()


def render_registry() -> str:
    """The whole "registry, by category" section: tables, counts, grand total."""
    from audit_core.tools_report import (
        APPLICABILITY,
        CATEGORY_HEADINGS,
        CATEGORY_NOTES,
        TOOLS,
        categories,
    )

    lines: list[str] = []
    lines.append("## The registry, by category")
    lines.append("")
    lines.append(_wrap(
        "The categories and phase wiring below are exactly those in "
        "`tools_report.py::TOOLS` — this section is generated from that registry, "
        "so a tool added or removed there updates this page by regeneration "
        "rather than by hand. Phase numbers map to the pipeline (`0`=scoping … "
        "`9`=remediation); a tool listed for several phases is reused across them."
    ))
    lines.append("")

    for category in categories():
        rows = [t for t in TOOLS if t.category == category]
        heading = CATEGORY_HEADINGS.get(category, category)
        lines.append(f"### {heading} ({len(rows)})")
        lines.append("")
        lines.append("| Tool | Binary | Phases | Role |")
        lines.append("|---|---|---|---|")
        for t in rows:
            lines.append(
                f"| {_escape_cell(t.name)} | `{t.binary}` | "
                f"{_phase_column(t.phases)} | {_escape_cell(t.role)} |"
            )
        lines.append("")
        # A target-side precondition is generated, never typed: `applies_when`
        # is what decides whether a phase checklist reconciles the tool to N/A
        # for free (#3393), and a doc that omitted it would send a reader to
        # install a decompiler for a repo that ships source.
        conditions = sorted({t.applies_when for t in rows if t.applies_when})
        for key in conditions:
            named = [t.name for t in rows if t.applies_when == key]
            lines.append(_wrap(
                f"**Only when {APPLICABILITY.get(key, key)}.** "
                f"{', '.join(named)} carry that precondition, so on any other "
                f"target they reconcile as N/A rather than as a gap. "
                f"`audit-core tools --repo <repo>` answers it per target.",
                initial="> ", subsequent="> ",
            ))
            lines.append("")
        note = CATEGORY_NOTES.get(category)
        if note:
            lines.append(_wrap(note, initial="> ", subsequent="> "))
            lines.append("")

    lines.append(_wrap(
        f"**{len(TOOLS)} tools in all.** `audit-core tools` probes every one of "
        f"them and reports the same categories, phases and counts; the two "
        f"cannot disagree because both read `tools_report.py::TOOLS`."
    ))
    return "\n".join(lines)


#: ``region name -> renderer``. Ordered as they appear in the doc.
REGIONS: dict[str, callable] = {
    "external-tools-intro": render_intro,
    "external-tools-registry": render_registry,
}


def splice(text: str, name: str, body: str) -> str:
    """Replace the *name* region of *text* with *body*, keeping the markers.

    Raises when the markers are absent or out of order: a generator that
    silently appended (or silently did nothing) would leave the doc looking
    generated while carrying whatever was typed into it, which is the failure
    this whole mechanism exists to make impossible.
    """
    begin, end = _markers(name)
    i = text.find(begin)
    j = text.find(end)
    if i == -1 or j == -1 or j < i:
        raise ValueError(
            f"docs/external-tools.md is missing a well-formed "
            f"'{name}' marker pair; expected\n  {begin}\n  ...\n  {end}"
        )
    return text[:i] + begin + "\n\n" + body.rstrip() + "\n\n" + text[j:]


def render_doc(current: str) -> str:
    """Pure core: the doc's current text in, the regenerated text out."""
    out = current
    for name, renderer in REGIONS.items():
        out = splice(out, name, renderer())
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true",
                    help="write nothing; exit 1 if the committed doc is stale")
    args = ap.parse_args(argv)

    current = _DOC.read_text(encoding="utf-8")
    updated = render_doc(current)

    rel = _DOC.relative_to(_REPO_ROOT)
    if args.check:
        if updated != current:
            print(f"STALE {rel} (re-run the generator and commit):", file=sys.stderr)
            print(f"  PYTHONPATH=src python {_GEN_REL}", file=sys.stderr)
            return 1
        print(f"  {rel} matches the live tool registry.")
        return 0

    if updated == current:
        print(f"  {rel} already matches the live tool registry.")
        return 0
    _DOC.write_text(updated, encoding="utf-8")
    print(f"  wrote {rel}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
