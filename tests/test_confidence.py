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

from audit_core.confidence import band_for, compute_confidence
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


class TestBands:
    def test_band_thresholds(self):
        assert band_for(0.9) == "high"
        assert band_for(0.66) == "high"
        assert band_for(0.5) == "medium"
        assert band_for(0.4) == "medium"
        assert band_for(0.39) == "low"
        assert band_for(0.0) == "low"
