"""Rule/query packs + pure-Python↔Soufflé equivalence harness (#2078)."""

from __future__ import annotations

from audit_core.logic.equivalence import (
    NEGATION_SINK,
    PACKS,
    REACHABILITY,
    RulePack,
    check_all,
    check_equivalence,
    evaluate,
)


class TestPacks:
    def test_reachability_matches_golden(self):
        result = check_equivalence(REACHABILITY)
        assert result.matches_golden
        assert result.ok

    def test_negation_pack_matches_golden(self):
        result = check_equivalence(NEGATION_SINK)
        assert result.matches_golden

    def test_all_packs_pass(self):
        results = check_all()
        assert results
        assert all(r.ok for r in results)

    def test_result_records_backend(self, no_logos):
        # Without Logos: compared against golden, the other arm recorded as skipped.
        result = check_equivalence(REACHABILITY)
        assert result.compared_backend == "python-only"
        assert result.skipped_reason


class TestEvaluate:
    def test_python_backend_matches_expected(self):
        out = evaluate(REACHABILITY, backend="python")
        assert out["reach"] == REACHABILITY.expected["reach"]

    def test_golden_mismatch_is_detected(self):
        # A pack whose golden is wrong must fail the harness.
        bad = RulePack(
            name="wrong-golden",
            rules="p(X) :- q(X).\n",
            facts={"q": [("a",)]},
            outputs=["p"],
            expected={"p": {("b",)}},  # wrong on purpose
        )
        assert not check_equivalence(bad).matches_golden


def test_to_dict(no_logos):
    d = check_equivalence(REACHABILITY).to_dict()
    assert d["pack"] == "reachability"
    assert d["matchesGolden"] is True
    assert "skippedReason" in d


def test_packs_registry_nonempty():
    assert {p.name for p in PACKS} == {"reachability", "negation-sink"}
