"""Guards for the Phase-4 reference prose that a run is actually driven from.

`docs/phases.md`, `docs/phases/p4-manual-review.md`, `docs/subagents.md` and
`docs/artifacts.md` are hand-maintained, and each carries a claim an agent acts
on directly: which tools the p4 gate actually holds (the completeness contract
is reconciled against that list), which artifacts p4 writes and what their
fields are, and which review lanes `manual-reviewer` fans out to. All four had
drifted from the source of truth. These pin them against the live registry and
against `.claude/agents/manual-reviewer.md` the way
`test_p2_docs_review.py` pins the Phase-2 page.

The same guards extend to the *agent surface* an agent actually loads at the
start of the phase — `.claude/skills/p4-review/SKILL.md` and
`.claude/commands/review.md` — because those, not the docs, are what drive the
fan-out.
"""

from __future__ import annotations

import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_PHASES = _ROOT / "docs" / "phases.md"
_P4_DOC = _ROOT / "docs" / "phases" / "p4-manual-review.md"
_SUBAGENTS = _ROOT / "docs" / "subagents.md"
_ARTIFACTS = _ROOT / "docs" / "artifacts.md"
_MCP_REF = _ROOT / "docs" / "mcp-reference.md"
_LEAD_AGENT = _ROOT / ".claude" / "agents" / "manual-reviewer.md"
_SKILL = _ROOT / ".claude" / "skills" / "p4-review" / "SKILL.md"
_COMMAND = _ROOT / ".claude" / "commands" / "review.md"


def _p4_gated_tools() -> set[str]:
    """The tools `set_phase("p4")` actually leaves visible."""
    from audit_core import mcp_server

    return {name for name, groups in mcp_server._GROUP_MAP.items() if "p4" in groups}


def _p4_artifacts() -> set[str]:
    """The artifact filenames registered as living in `p4_manual_review/`."""
    from audit_core.mcp_server import _ARTIFACT_MAP

    return {
        name for name, entry in _ARTIFACT_MAP.items()
        if entry[0] == "p4_manual_review"
    }


def _section(path: Path, start: str, end: str) -> str:
    """The slice of *path* between the `start` and `end` headings.

    The separator inside a heading is prose, not contract: these pages have
    written "## p4 - Manual review" with an em dash and with a colon. Match on
    either so a style pass over the docs cannot break a guard that is really
    about the tool and artifact lists inside the section.
    """
    text = path.read_text(encoding="utf-8")

    def find(needle: str, from_: int = 0) -> int:
        for variant in (needle, needle.replace(" \u2014 ", ": "),
                        needle.replace(": ", " \u2014 ")):
            at = text.find(variant, from_)
            if at != -1:
                return at
        raise AssertionError(f"{path.name} has no heading like {needle!r}")

    head = find(start)
    return text[head:find(end, head)]


def _lead_specialists() -> list[str]:
    """The lane names `manual-reviewer.md` lists under `## Specialists`."""
    text = _LEAD_AGENT.read_text(encoding="utf-8")
    body = text[text.index("## Specialists"):]
    return re.findall(r"^- `([a-z0-9-]+-reviewer)`", body, re.M)


def test_p4_playbook_and_phase_page_name_every_p4_gated_tool() -> None:
    # `surface_sweep` is registered in the p4 gate and writes a p4 artifact,
    # but appeared in no p4 doc table — so an agent closing the phase against
    # docs/phases.md or the phase page reconciled its surface with a
    # registered review-completeness tool neither run nor recorded as N/A,
    # which is exactly the oversight the completeness contract exists to
    # prevent. (#2421)
    tools = _p4_gated_tools()
    playbook = _section(_PHASES, "## p4 — Manual review", "## p5 — Dynamic analysis")
    page = _P4_DOC.read_text(encoding="utf-8")

    for label, text in (("docs/phases.md p4 section", playbook), (_P4_DOC.name, page)):
        missing = sorted(t for t in tools if f"`{t}`" not in text)
        assert not missing, f"p4-gated tools absent from {label}: {missing}"


def test_p4_playbook_produces_list_covers_every_p4_artifact() -> None:
    # The "Produces:" line is the hand-off contract a later phase reads to know
    # what p4 left on disk; it omitted `surface-sweep.json` entirely, so the
    # artifact was invisible to anyone driving off the playbook. (#2421)
    playbook = _section(_PHASES, "## p4 — Manual review", "## p5 — Dynamic analysis")
    produces = playbook[playbook.index("**Produces:**"):]
    produces = produces[: produces.index("\n\n")]

    # The propose→apply audit-trail files are covered by the `prepare_*`/`apply_*`
    # row rather than named individually; everything else must be listed.
    expected = _p4_artifacts() - {
        "finding-proposal-tasks.json", "finding-proposals-applied.json",
    }
    missing = sorted(name for name in expected if f"`{name}`" not in produces)
    assert not missing, (
        f"p4 artifacts missing from the docs/phases.md 'Produces:' list: {missing}"
    )


def test_every_p4_artifact_has_a_documented_schema() -> None:
    # `surface-sweep.json` had no entry in docs/artifacts.md at all, so an agent
    # reading the sweep output had no field-level schema — it could not tell
    # `multiConsequenceCount` from a coverage number, nor that `status` is where
    # a degraded sweep announces itself rather than an empty `entrypoints`
    # list reading as "no attack surface". (#2421)
    text = _ARTIFACTS.read_text(encoding="utf-8")
    missing = sorted(name for name in _p4_artifacts() if f"`{name}`" not in text)
    assert not missing, (
        f"p4 artifacts with no schema in docs/artifacts.md: {missing}"
    )


def test_surface_sweep_schema_lists_its_real_fields() -> None:
    # A schema entry that names the file but not its fields is no better than
    # none: the sweep's whole point is the `multiConsequence` flag, and the
    # `status` field is how a degraded run stays distinguishable from a clean
    # one. Pin the documented fields to the live dataclass. (#2421)
    import dataclasses

    from audit_core.models import SurfaceSweep

    text = _ARTIFACTS.read_text(encoding="utf-8")
    head = text.find("### `surface-sweep.json`")
    assert head != -1, "docs/artifacts.md has no `surface-sweep.json` schema section"
    entry = text[head:]
    entry = entry[: entry.index("\n### ")]

    missing = sorted(
        f.name for f in dataclasses.fields(SurfaceSweep) if f"`{f.name}`" not in entry
    )
    assert not missing, (
        f"SurfaceSweep fields undocumented in docs/artifacts.md: {missing}"
    )


def test_mcp_reference_p4_heading_count_matches_the_gate() -> None:
    # The `p4` subsection carries a hard-written tool count in its heading; it
    # is the number an agent cross-checks the phase doc against, so pin it to
    # the live registry rather than to a literal that drifts. (#2421)
    tools = _p4_gated_tools()
    heading = re.search(
        r"^### `p4`[ ]?[—:] Manual review \((\d+)\)$",
        _MCP_REF.read_text(encoding="utf-8"),
        re.M,
    )
    assert heading, "docs/mcp-reference.md lost its '### `p4` — Manual review (N)' heading"
    assert int(heading.group(1)) == len(tools), (
        f"docs/mcp-reference.md says the p4 group holds {heading.group(1)} tools but "
        f"{len(tools)} are registered"
    )


def test_docs_list_every_review_lane_the_lead_fans_out_to() -> None:
    # `.claude/agents/manual-reviewer.md` dispatches nine lanes, but every
    # reference doc listed eight and gave `spec-conformance-reviewer` no row —
    # so an agent reconciling "which lanes ran vs. were N/A" off the docs never
    # learned the wrong-policy lane exists, and its bug class (code that is
    # self-consistent but implements the wrong intent) silently sat out. (#2475)
    lanes = _lead_specialists()
    assert "spec-conformance-reviewer" in lanes, (
        "manual-reviewer.md no longer lists spec-conformance-reviewer — update "
        "the p4 docs tables to match before relaxing this guard"
    )

    sections = {
        "docs/phases.md": _section(
            _PHASES, "## p4 — Manual review", "## p5 — Dynamic analysis"
        ),
        "docs/subagents.md": _section(
            _SUBAGENTS, "## p4 — Manual review", "## p5 — Dynamic analysis"
        ),
        _P4_DOC.name: _P4_DOC.read_text(encoding="utf-8"),
    }
    for label, text in sections.items():
        missing = sorted(lane for lane in lanes if f"`{lane}`" not in text)
        assert not missing, f"review lanes absent from {label}: {missing}"


def test_p4_docs_do_not_hard_code_a_stale_lane_count() -> None:
    # The lane count was spelled out in prose at six sites ("eight lanes",
    # "the 8 lanes", "eight bug-class lanes"). A number that contradicts the
    # table beneath it tells the reader the table is complete when it isn't,
    # so keep the written count in step with `manual-reviewer.md`. (#2475)
    words = {
        8: ("eight", "8"), 9: ("nine", "9"), 10: ("ten", "10"),
        11: ("eleven", "11"), 12: ("twelve", "12"),
    }
    count = len(_lead_specialists())
    allowed = words.get(count, (str(count),))
    pattern = re.compile(
        r"\b(\w+)[- ](?:bug-class )?(?:lanes|lane specialists|review lanes|"
        r"review-lane specialists)\b",
        re.I,
    )

    offenders: list[str] = []
    for path in (_PHASES, _P4_DOC, _SUBAGENTS):
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for m in pattern.finditer(line):
                word = m.group(1).lower()
                if word in {w for pair in words.values() for w in pair} and (
                    word not in allowed
                ):
                    offenders.append(f"{path.name}:{n}: {line.strip()}")
    assert not offenders, (
        f"p4 docs state a lane count other than {allowed[0]}: {offenders}"
    )


def _lane_in_prose(lane: str) -> re.Pattern[str]:
    """`lane` as the agent surface spells it in prose.

    The skill and the command name the lanes in shorthand — no `-reviewer`
    suffix, and `-` written freely as `/` (`oracle/pricing`,
    `reentrancy/composition`, `MEV/ordering`).
    """
    stem = lane[: -len("-reviewer")] if lane.endswith("-reviewer") else lane
    return re.compile(stem.replace("-", "[-/]"), re.I)


def test_agent_surface_lists_every_review_lane_the_lead_fans_out_to() -> None:
    # `.claude/skills/p4-review/SKILL.md` and `.claude/commands/review.md` are
    # what an agent actually loads to drive the phase, and both enumerated only
    # eight lanes — omitting `spec-conformance-reviewer`, which
    # `manual-reviewer.md` mandates whenever `expected-policies.json`
    # reconstructed a policy. So the lane that catches code which is
    # self-consistent but implements the wrong intent never got dispatched, and
    # its absence was invisible to the run / N/A / skipped reconciliation the
    # phase closes on. (#2419)
    lanes = _lead_specialists()
    assert "spec-conformance-reviewer" in lanes, (
        "manual-reviewer.md no longer lists spec-conformance-reviewer — update "
        "the p4 skill and command enumerations to match before relaxing this guard"
    )

    for path in (_SKILL, _COMMAND):
        text = path.read_text(encoding="utf-8")
        missing = sorted(
            lane for lane in lanes if not _lane_in_prose(lane).search(text)
        )
        assert not missing, f"review lanes absent from {path.name}: {missing}"


def test_agent_surface_does_not_hard_code_a_stale_lane_count() -> None:
    # Both files also spelled the count out ("its eight lane specialists"). A
    # number that contradicts the enumeration beside it reads as a completeness
    # claim, so an agent stops at eight lanes even when the ninth is listed —
    # keep the written count in step with `manual-reviewer.md`. (#2419)
    words = {
        8: ("eight", "8"), 9: ("nine", "9"), 10: ("ten", "10"),
        11: ("eleven", "11"), 12: ("twelve", "12"),
    }
    count = len(_lead_specialists())
    allowed = words.get(count, (str(count),))
    pattern = re.compile(
        r"\b(\w+)[- ](?:bug-class )?(?:lanes|lane specialists|review lanes|"
        r"review-lane specialists)\b",
        re.I,
    )

    offenders: list[str] = []
    for path in (_SKILL, _COMMAND):
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for m in pattern.finditer(line):
                word = m.group(1).lower()
                if word in {w for pair in words.values() for w in pair} and (
                    word not in allowed
                ):
                    offenders.append(f"{path.name}:{n}: {line.strip()}")
    assert not offenders, (
        f"the p4 agent surface states a lane count other than {allowed[0]}: "
        f"{offenders}"
    )
