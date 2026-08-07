"""Lock-in tests for calibrated confidence propagation (#1301).

A per-finding confidence that PROPAGATES and COMPOUNDS across
detection → validation → economics:

  * detector AND fuzzer AND profitable economics > lone detector hit,
  * an auditor override wins,
  * missing components degrade sensibly (no crash, use available signals),
  * a finding p5 ran against but could NOT reproduce is demoted (the fix vs
    the old ``bool(poc)`` = always-true signal).
"""

from __future__ import annotations

import audit_core.confidence as conf
from audit_core.confidence import (
    _DETECTION_BASE_MANUAL,
    _DETECTION_BASE_STATIC,
    _origin,
    band_for,
    compute_confidence,
)
from audit_core.models import CalibratedConfidence


class TestCompounding:
    def test_detector_fuzzer_economics_beats_lone_detector(self):
        """The headline property: three corroborating phases > one."""
        compounded = compute_confidence(
            {
                "sourcePhase": "p3_automated_triage",
                "economics": {"profitable": True, "notes": "flash-loan drain"},
            },
            reproduced=True,
            p5_ran=True,
        )
        lone = compute_confidence({"sourcePhase": "p3_automated_triage"})

        assert compounded.value > lone.value
        assert compounded.band == "high"
        assert lone.band == "low"
        # component breakdown is exposed
        assert compounded.detection > 0
        assert compounded.validation == 1.0
        assert compounded.economic > 0

    def test_more_detectors_raise_detection(self):
        one = compute_confidence({"sourcePhase": "p3", "detectors": ["slither"]})
        many = compute_confidence(
            {"sourcePhase": "p3", "detectors": ["slither", "mythril", "aderyn"]},
        )
        assert many.detection > one.detection
        assert many.value > one.value

    def test_manual_origin_outranks_lone_static(self):
        manual = compute_confidence({"sourcePhase": "p4_manual_review"})
        static = compute_confidence({"sourcePhase": "p3_automated_triage"})
        assert manual.detection > static.detection


class TestValidationSignal:
    def test_reproduced_is_strong_validation(self):
        r = compute_confidence({"sourcePhase": "p3"}, reproduced=True, p5_ran=True)
        assert r.validation == 1.0

    def test_real_poc_is_validation(self):
        r = compute_confidence(
            {"sourcePhase": "p3", "poc": {"file": "test/Exploit.t.sol", "command": "forge test"}},
        )
        assert r.validation == 0.8

    def test_empty_poc_dict_is_not_validation(self):
        # bool(poc) was always True; an empty PoCInfo must NOT count. (#1179)
        r = compute_confidence(
            {"sourcePhase": "p3", "poc": {"file": "", "command": "", "expectedOutput": ""}},
        )
        assert r.validation == 0.0

    def test_p5_ran_but_unreproduced_is_demoted(self):
        """A lone detector hit p5 could not reproduce scores BELOW one where
        p5 never ran — negative evidence, not merely absent evidence."""
        unreproduced = compute_confidence(
            {"sourcePhase": "p3"}, reproduced=False, p5_ran=True,
        )
        not_run = compute_confidence({"sourcePhase": "p3"})
        assert unreproduced.value < not_run.value
        assert unreproduced.band == "low"

    def test_dynamically_confirmed_flag(self):
        r = compute_confidence({"sourcePhase": "p3", "dynamicallyConfirmed": True})
        assert r.validation == 1.0


class TestEconomic:
    def test_profitable_raises_confidence(self):
        prof = compute_confidence(
            {"sourcePhase": "p3", "economics": {"profitable": True, "notes": "x"}},
            reproduced=True, p5_ran=True,
        )
        no_econ = compute_confidence(
            {"sourcePhase": "p3"}, reproduced=True, p5_ran=True,
        )
        assert prof.value > no_econ.value

    def test_assessed_unprofitable_lowers_confidence(self):
        unprof = compute_confidence(
            {
                "sourcePhase": "p3",
                "economics": {"profitable": False, "capitalRequired": "$5M"},
            },
            reproduced=True, p5_ran=True,
        )
        no_econ = compute_confidence(
            {"sourcePhase": "p3"}, reproduced=True, p5_ran=True,
        )
        # An explicit "not profitable at $5M capital" drags confidence down.
        assert unprof.value < no_econ.value
        assert unprof.economic > 0  # observed

    def test_empty_economics_is_unobserved(self):
        # default FindingEconomics {profitable:False, ...all empty} must not be
        # read as "assessed and unprofitable" — degrade, don't penalise.
        empty = compute_confidence(
            {"sourcePhase": "p3", "economics": {"profitable": False, "notes": ""}},
            reproduced=True, p5_ran=True,
        )
        no_econ = compute_confidence(
            {"sourcePhase": "p3"}, reproduced=True, p5_ran=True,
        )
        assert empty.value == no_econ.value


class TestOverride:
    def test_explicit_override_wins(self):
        r = compute_confidence({"sourcePhase": "p3"}, override=0.95)
        assert r.overridden is True
        assert r.value == 0.95
        assert r.band == "high"

    def test_override_from_finding_field(self):
        r = compute_confidence({"sourcePhase": "p3", "confidenceOverride": 0.1})
        assert r.overridden is True
        assert r.value == 0.1
        assert r.band == "low"

    def test_band_string_override(self):
        r = compute_confidence({"sourcePhase": "p3", "auditorConfidence": "high"})
        assert r.overridden is True
        assert r.band == "high"

    def test_override_beats_evidence(self):
        # a strong-evidence finding an auditor manually downgrades follows the
        # auditor, not the model.
        r = compute_confidence(
            {"sourcePhase": "p3", "economics": {"profitable": True, "notes": "x"}},
            reproduced=True, p5_ran=True, override="low",
        )
        assert r.band == "low"


class TestDegradeGracefully:
    def test_empty_finding_does_not_crash(self):
        r = compute_confidence({})
        assert isinstance(r, CalibratedConfidence)
        assert 0.0 <= r.value <= 1.0

    def test_missing_phases_use_available_signals(self):
        # only detection observed → value equals the detection sub-score.
        r = compute_confidence({"sourcePhase": "p3_automated_triage"})
        assert r.value == r.detection
        assert r.validation == 0.0
        assert r.economic == 0.0

    def test_low_confidence_flagged_for_review(self):
        r = compute_confidence({"sourcePhase": "p3"})
        assert r.band == "low"
        assert r.flaggedForReview is True

    def test_high_confidence_not_flagged(self):
        r = compute_confidence(
            {"sourcePhase": "p3", "economics": {"profitable": True, "notes": "x"}},
            reproduced=True, p5_ran=True,
        )
        assert r.flaggedForReview is False


class TestOriginVocabulary:
    """The origin classifier must speak the vocabulary the pipeline emits.

    ``sourcePhase`` for a review-derived finding is written as "4C" / "4.x" /
    "4S" / "4.1" by automated_exploit_prep and carried through
    ValidatedFinding into p7 — not as the prose "p4" / "manual" the keyword
    match looked for. (#2375)
    """

    def test_pipeline_phase4_literals_are_manual(self):
        # The literals automated_exploit_prep actually writes ("4C", "4.x",
        # "4S", "4.1") all classified as `unknown`, so a human-confirmed p4
        # finding was scored with the unknown prior (0.40) instead of the
        # manual one (0.55) and its rationale read "unknown". (#2375)
        for phase in ("4C", "4.x", "4S", "4.1"):
            assert _origin({"sourcePhase": phase}) == "manual", phase
            r = compute_confidence({"sourcePhase": phase})
            assert r.detection == _DETECTION_BASE_MANUAL
            assert any("manual" in line for line in r.rationale)

    def test_pipeline_phase3_literals_are_static(self):
        # A bare triage designator ("3", "3.x") likewise carried no keyword,
        # so a lone static hit was scored ABOVE its own prior (0.40 > 0.35) —
        # the unknown fallback flattered automated noise. (#2375)
        for phase in ("3", "3.x"):
            assert _origin({"sourcePhase": phase}) == "static", phase
            assert compute_confidence({"sourcePhase": phase}).detection == (
                _DETECTION_BASE_STATIC
            )

    def test_manual_phase4_literal_outranks_static_phase3_literal(self):
        manual = compute_confidence({"sourcePhase": "4C"})
        static = compute_confidence({"sourcePhase": "3.x"})
        assert manual.detection > static.detection

    def test_unmappable_phase_stays_unknown(self):
        # Only phases 3 and 4 imply a detection prior. A p5 violation, a pack
        # bridge import and an absent phase must not be guessed at. (#2375)
        for phase in ("5.x", "pack-bridge", "", "10", None):
            assert _origin({"sourcePhase": phase}) == "unknown", phase


class TestBands:
    def test_band_thresholds(self):
        assert band_for(0.9) == "high"
        assert band_for(0.66) == "high"
        assert band_for(0.5) == "medium"
        assert band_for(0.4) == "medium"
        assert band_for(0.39) == "low"
        assert band_for(0.0) == "low"


class TestAnUnmeasuredEconomicsBlockIsNotAVerdict:
    """#3492 — every finding scored `economic = 0.25` while its own note said
    profitability was undetermined.

    The heuristic inferred "assessed" from any adjacent content, including
    `notes` — and `_build_economics` writes a note saying "these are defaults
    and not a verdict" on exactly the runs where nothing was measured. So the
    sentence disclaiming the verdict was the thing that made it count as one.
    """

    UNDETERMINED = {
        "economics": {
            "profitable": False, "determined": False,
            "capitalRequired": "unknown",
            "notes": ("profitability is undetermined (incentive screen said "
                      "nothing), so the flags below are defaults and not a "
                      "verdict"),
        },
    }

    def test_it_is_unobserved_not_scored_unprofitable(self):
        score, observed = conf._economic_score(self.UNDETERMINED)
        assert observed is False and score == 0.0

    def test_a_real_negative_verdict_still_scores(self):
        score, observed = conf._economic_score({"economics": {
            "profitable": False, "determined": True,
            "capitalRequired": "10 ETH", "notes": "gas exceeds the take"}})
        assert observed is True and 0.0 < score < 1.0

    def test_a_uniform_constant_no_longer_caps_the_band(self):
        # 0.25 across every finding is a constant, not a signal: it cannot
        # discriminate, so it only subtracts. On the reported run all 47
        # findings were capped at medium, one of them against a measured
        # +1833 bps ROI.
        finding = {
            "sourcePhase": "4C", "detectors": ["a", "b"],
            "poc": {"file": "t.sol", "command": "forge test"},
            **self.UNDETERMINED,
        }
        with_note = conf.compute_confidence(finding, reproduced=True, p5_ran=True)
        without = conf.compute_confidence(
            {k: v for k, v in finding.items() if k != "economics"},
            reproduced=True, p5_ran=True)
        assert with_note.value == without.value
        assert "economic=unobserved" in " ".join(with_note.rationale)

    def test_destruction_drops_the_profit_axis_entirely(self):
        # Zero attacker profit BY CONSTRUCTION; ranking it on profit penalises
        # the finding for the shape of its impact.
        score, observed = conf._economic_score({"economics": {
            "profitable": False, "determined": True, "outcome": "destruction",
            "capitalRequired": "1 wei", "notes": "100% of TVL frozen"}})
        assert observed is False and score == 0.0
