"""Negative-space rules as a first-class declarative family (#2071)."""

from __future__ import annotations

from audit_core.logic.negative_space import (
    family_predicates,
    run_family,
)


def _kinds(facts):
    return {d.kind for d in run_family(facts)}


class TestFamily:
    def test_family_predicates_grown(self):
        preds = family_predicates()
        assert {
            "sink_no_drain", "lock_never_cleared", "write_only_mapping",
            "read_never_written", "unguarded_sink", "oracle_no_staleness",
            "unpausable_mutation",
        } == set(preds)

    def test_unguarded_sink(self):
        facts = {"sensitive_sink": [("withdraw",)], "has_guard": []}
        defects = run_family(facts)
        assert any(d.kind == "unguarded-sink" and d.subject == "withdraw" for d in defects)

    def test_guarded_sink_is_not_flagged(self):
        facts = {"sensitive_sink": [("withdraw",)], "has_guard": [("withdraw",)]}
        assert "unguarded-sink" not in _kinds(facts)

    def test_missing_staleness(self):
        facts = {"oracle_read": [("getPrice",)], "staleness_check": []}
        assert "missing-staleness-check" in _kinds(facts)

    def test_staleness_present_suppresses(self):
        facts = {"oracle_read": [("getPrice",)], "staleness_check": [("getPrice",)]}
        assert "missing-staleness-check" not in _kinds(facts)

    def test_missing_pause_coverage(self):
        facts = {"mutating_entry": [("deposit",)], "has_pause_gate": []}
        assert "missing-pause-coverage" in _kinds(facts)

    def test_uninitialized_read(self):
        facts = {"reads": [("s1", "balances")], "writes": []}
        assert "uninitialized-read" in _kinds(facts)

    def test_original_templates_still_work(self):
        facts = {"inflow": [("vault", "s1")], "outflow": []}
        assert "stuck-value" in _kinds(facts)


class TestProvenance:
    def test_defect_carries_because(self):
        facts = {"sensitive_sink": [("withdraw",)], "has_guard": []}
        d = next(x for x in run_family(facts) if x.kind == "unguarded-sink")
        assert any("sensitive_sink" in fact for fact in d.because)

    def test_to_dict(self):
        facts = {"oracle_read": [("p",)], "staleness_check": []}
        d = run_family(facts)[0].to_dict()
        assert set(d) == {"kind", "subject", "message", "because"}


def test_existing_p1_driver_unaffected():
    # Adding rules must not change the original p1 negative-space driver.
    from audit_core.phases.p1_fingerprinting.negative_space_rules import (
        NegativeSpaceFacts,
        derive_negative_space,
    )
    facts = NegativeSpaceFacts(inflow=[("vault", "s1")], outflow=[], intentional_sink=[],
                               sets_lock=[], clears_lock=[], writes=[], reads=[])
    findings = derive_negative_space(facts)
    # The original sink-no-drain template still fires (adding rules didn't break it).
    assert isinstance(findings, list) and findings
