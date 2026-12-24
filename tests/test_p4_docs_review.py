"""Guards for the review lanes an agent loads at the start of Phase 4.

`.claude/skills/p4-review/SKILL.md` and `.claude/commands/review.md` drive the
fan-out, so both must name every lane of `.claude/agents/manual-reviewer.md`.
"""

from __future__ import annotations

import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_LEAD_AGENT = _ROOT / ".claude" / "agents" / "manual-reviewer.md"
_SKILL = _ROOT / ".claude" / "skills" / "p4-review" / "SKILL.md"
_COMMAND = _ROOT / ".claude" / "commands" / "review.md"


def _lead_specialists() -> list[str]:
    """The lane names `manual-reviewer.md` lists under `## Specialists`."""
    text = _LEAD_AGENT.read_text(encoding="utf-8")
    body = text[text.index("## Specialists"):]
    return re.findall(r"^- `([a-z0-9-]+-reviewer)`", body, re.M)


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
