"""4-target validation benchmark: a found mechanism must not calibrate below its
graded severity (#1978).

The LEND run detected 18/24 Highs at mechanism level but surfaced only 5 — the
recall bottleneck was severity calibration (#1972), not detection. These
regressions pin the calibration *floor* the #1964 fix established: given the
correct mechanism/classification, the p7 model must never assign a severity
below what the contest judges graded. If someone weakens the classification
table or drops the impact floor, the buried-High regression fails here instead
of shipping silently.

Cross-chain and single-chain findings are scored separately, per the issue.
"""

from __future__ import annotations

from audit_core.phases.p7_severity_triage.automated_severity_prep import (
    categorise_impact,
)

from .validation_targets import TARGETS, all_findings

# Severity ranking (higher index = more severe), matching the p7 model.
_RANK = {"informational": 0, "info": 0, "low": 1, "medium": 2, "high": 3,
         "critical": 4}


def _rank(sev: str) -> int:
    return _RANK.get((sev or "").strip().lower(), -1)


# A threat model whose unenforced fund-loss assumption floors impact at High —
# the #1964 path that anchors severity to what the finding can cost, not to
# PoC-presence. Every benchmark finding is a loss-of-funds mechanism, so the
# floor applies.
_FUND_LOSS_TM = {
    "environmentAssumptions": [
        {"assumption": "user funds and collateral remain solvent and recoverable",
         "breakageConsequence": "an attacker can steal or permanently freeze user "
                                "funds and collateral",
         "enforcedInCode": False},
    ],
}


def _calibrated_severity(finding: dict, threat_model: dict | None = None) -> str:
    prep = categorise_impact([finding], threat_model)
    assert prep, "categorise_impact returned nothing"
    spf = prep[0]
    # the effective calibrated severity is the typical severity already raised to
    # any threat-model impact floor.
    return spf.typicalSeverity


def _finding_dict(gf) -> dict:
    return {
        "id": gf.id,
        "title": gf.title,
        "classification": gf.classification,
        "impact": gf.mechanism,
    }


class TestSeverityFloorPerFinding:
    def test_no_graded_finding_calibrates_below_its_grade(self):
        """The core #1972 guard: over all four targets, a correctly-classified
        mechanism is never calibrated below its graded severity."""
        violations = []
        for target, gf in all_findings():
            calibrated = _calibrated_severity(_finding_dict(gf))
            if _rank(calibrated) < _rank(gf.gradedSeverity):
                violations.append(
                    f"{target.key}/{gf.id}: graded {gf.gradedSeverity} but "
                    f"calibrated {calibrated} ({gf.classification})"
                )
        assert not violations, "severity under-rating regressions:\n" + "\n".join(
            violations
        )

    def test_floor_holds_with_fund_loss_threat_model(self):
        # The #1964 threat-context floor path must also never demote below grade.
        for target, gf in all_findings():
            calibrated = _calibrated_severity(
                _finding_dict(gf), threat_model=_FUND_LOSS_TM,
            )
            assert _rank(calibrated) >= _rank(gf.gradedSeverity), (
                f"{target.key}/{gf.id}: floor path calibrated {calibrated} "
                f"below graded {gf.gradedSeverity}"
            )


class TestCrossChainScoredSeparately:
    def test_cross_chain_and_single_chain_both_covered(self):
        cross = [gf for _, gf in all_findings() if gf.crossChain]
        single = [gf for _, gf in all_findings() if not gf.crossChain]
        # the benchmark must exercise both axes (the issue scores them apart)
        assert cross, "no cross-chain findings in the benchmark"
        assert single, "no single-chain findings in the benchmark"

    def test_cross_chain_highs_not_demoted(self):
        # the cross-chain Highs are exactly the ones the LEND run demoted; guard
        # them as their own cohort so a cross-chain-specific regression is visible.
        for target, gf in all_findings():
            if not (gf.crossChain and gf.gradedSeverity == "High"):
                continue
            calibrated = _calibrated_severity(_finding_dict(gf))
            assert _rank(calibrated) >= _rank("High"), (
                f"{target.key}/{gf.id}: cross-chain High demoted to {calibrated}"
            )


class TestBenchmarkShape:
    def test_all_four_targets_present(self):
        keys = {t.key for t in TARGETS}
        assert keys == {"lend", "coinbase", "karak", "revert"}

    def test_lend_has_the_buried_highs(self):
        lend = next(t for t in TARGETS if t.key == "lend")
        highs = [f for f in lend.findings if f.gradedSeverity == "High"]
        # the LEND cohort is the headline evidence — keep it substantial
        assert len(highs) >= 8

    def test_classifications_are_known_vocabulary(self):
        from audit_core.phases.p7_severity_triage.automated_severity_prep import (
            _CLASSIFICATION_TO_IMPACT,
        )
        for _, gf in all_findings():
            assert gf.classification in _CLASSIFICATION_TO_IMPACT, (
                f"{gf.id}: unknown classification {gf.classification!r}"
            )
