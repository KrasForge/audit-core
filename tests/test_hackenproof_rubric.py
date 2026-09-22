"""Regression: the `hackenproof` platform slug must resolve to the funded ladder.

Phase 0 `engagement_source` writes `platform: hackenproof` from the bounty URL
so p7 grades on the platform ladder (#3441). The slug had no rubric block, so
`severity_prep` fell through to the generic `default` ladder -- the exact
"blank slug -> generic ladder" failure #3441 guards, arriving through a
present-but-unbacked slug. HackenProof reuses the Immunefi impact-first shape
(#3742-style mapping).
"""
from audit_core.phases.p7_severity_triage.automated_severity_prep import (
    _PLATFORM_ALIASES,
    _RUBRIC_NOTES,
    PLATFORM_RULES,
    apply_platform_rubric,
)
from audit_core.severity_rubrics import tiers_for


def test_hackenproof_tiers_are_the_funded_ladder():
    assert tiers_for("hackenproof") == ["Critical", "High", "Medium", "Low"]


def test_hackenproof_slug_is_wired_end_to_end():
    assert _PLATFORM_ALIASES.get("hackenproof") == "hackenproof"
    assert "hackenproof" in _RUBRIC_NOTES
    assert "hackenproof" in PLATFORM_RULES


def test_hackenproof_grades_like_immunefi_poc_gate():
    # No PoC + no impact floor caps Critical/High at Medium (the Immunefi gate).
    sev, rules = apply_platform_rubric(
        typical_sev="High", access_level="unprivileged", scope="protocol",
        confidence="high", has_poc=False, impact_category="griefing",
        platform="hackenproof",
    )
    assert sev == "Medium"
    # A value-at-risk floor suppresses the PoC cap.
    sev2, _ = apply_platform_rubric(
        typical_sev="High", access_level="unprivileged", scope="protocol",
        confidence="high", has_poc=False, impact_category="theft",
        platform="hackenproof", impact_floor="high",
    )
    assert sev2 == "High"
