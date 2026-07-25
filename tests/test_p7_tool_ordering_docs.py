"""Every ordered p7 tool listing must put `severity_triage` before the
prepare/apply severity-decision pair. (#2219, #1959)

`apply_severity_decisions` matches proposals against the finding records
`severity_triage` (7C) writes into `triaged-findings.json`. Run it first and
every proposal is skipped — the file holds no records yet — and, because
`apply_severity_decisions` writes `triaged-findings.json` itself, a records-less
file is left on disk for the subsequent `severity_triage` to merge over. The code
emits an actionable diagnostic for exactly this sequence (#1959), the skill,
`docs/phases.md` and the phase deep-dive all state the constraint...

...except `docs/phases/p7-severity-triage.md` numbered the severity-decision loop
step 4 and triaged findings step 5, and its runnable snippet did the same — so
following the deep-dive verbatim silently discarded every severity decision the
agent produced. Separately, `.claude/commands/severity.md` never mentioned the
two proposal tools at all, while its own step 0 instructs the agent to reconcile
against a checklist that lists all five — guaranteeing two unreconciled tools on
every `/severity` run, against the completeness contract in CLAUDE.md.

This pins the constraint everywhere it is stated, so a doc edit that reintroduces
the #1959 ordering fails CI.
"""

from __future__ import annotations

from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent

# Every ordered listing of the p7 tool sequence.
_ORDERED_LISTINGS = (
    "docs/phases.md",
    "docs/phases/p7-severity-triage.md",
    ".claude/skills/p7-severity/SKILL.md",
    ".claude/commands/severity.md",
)

_TRIAGE = "severity_triage"
_PREPARE = "prepare_severity_decisions"
_APPLY = "apply_severity_decisions"


def _text(rel: str) -> str:
    path = _ROOT / rel
    assert path.is_file(), f"missing p7 doc: {rel}"
    return path.read_text()


@pytest.mark.parametrize("rel", _ORDERED_LISTINGS)
def test_severity_triage_precedes_the_decision_loop(rel: str) -> None:
    text = _text(rel)
    if _APPLY not in text and _PREPARE not in text:
        pytest.skip(f"{rel} does not list the severity-decision tools")

    first_triage = text.find(_TRIAGE)
    assert first_triage != -1, (
        f"{rel} lists the severity-decision tools but never mentions "
        f"{_TRIAGE} — the ordering constraint cannot be stated"
    )
    for tool in (_PREPARE, _APPLY):
        pos = text.find(tool)
        if pos == -1:
            continue
        assert first_triage < pos, (
            f"{rel} mentions {tool} before {_TRIAGE}. Running the "
            f"prepare/apply pair first silently discards every severity "
            f"decision: apply matches proposals against the records "
            f"{_TRIAGE} writes. (#1959)"
        )


@pytest.mark.parametrize("rel", _ORDERED_LISTINGS)
def test_the_ordering_constraint_is_stated_where_the_sequence_is(rel: str) -> None:
    text = _text(rel)
    if _APPLY not in text:
        pytest.skip(f"{rel} does not list the severity-decision tools")
    lowered = text.lower()
    # Any of the phrasings the repo actually uses to state the constraint.
    stated = (
        "#1959" in text
        or "must run" in lowered
        or "order matters" in lowered
        or "severity_triage` first" in lowered
        or "must precede" in lowered
    )
    assert stated, (
        f"{rel} lists the severity-decision loop without stating that "
        f"{_TRIAGE} must run first — the constraint has to be where the "
        f"sequence is, not only in a sibling doc"
    )


def test_severity_command_runs_its_whole_checklist() -> None:
    """`/severity` step 0 tells the agent to reconcile run / N/A / skipped
    against the generated checklist; the command must therefore name every tool
    that checklist lists, or it guarantees unreconciled tools on every run."""
    command = _text(".claude/commands/severity.md")
    checklist = _text(".claude/skills/p7-severity/checklist.md")

    listed = {
        line.split("`")[1]
        for line in checklist.splitlines()
        if line.strip().startswith("- [ ] `")
    }
    assert listed, "p7 checklist parsed as empty — the format changed"

    missing = sorted(t for t in listed if t not in command)
    assert not missing, (
        f".claude/commands/severity.md omits checklist tools {missing}, so a "
        f"/severity run leaves them unreconciled against the CLAUDE.md "
        f"completeness contract"
    )
