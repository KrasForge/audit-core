"""Finding dedup as minimal set-cover over root causes (#2093)."""

from __future__ import annotations

from audit_core.logic.dedup_cover import (
    candidates_from_findings,
    minimal_representatives,
)


class TestCover:
    def test_one_representative_per_cause(self):
        # F1 and F2 share root cause R1; F3 is R2. Minimal cover = {one of F1/F2, F3}.
        candidates = {"F1": {"R1"}, "F2": {"R1"}, "F3": {"R2"}}
        cover = minimal_representatives(candidates)
        assert len(cover.chosen) == 2
        assert cover.covers(candidates) == {"R1", "R2"}

    def test_finding_covering_two_causes_wins(self):
        # F1 covers both causes → the minimal cover is just {F1}.
        candidates = {"F1": {"R1", "R2"}, "F2": {"R1"}, "F3": {"R2"}}
        cover = minimal_representatives(candidates)
        assert cover.chosen == ("F1",)
        assert cover.optimal

    def test_full_coverage(self):
        candidates = {"F1": {"R1"}, "F2": {"R2"}, "F3": {"R3"}}
        cover = minimal_representatives(candidates)
        assert cover.covers(candidates) == {"R1", "R2", "R3"}

    def test_empty(self):
        assert minimal_representatives({}).chosen == ()


class TestGreedyFallback:
    def test_large_instance_greedy(self):
        candidates = {f"F{i}": {f"R{i}"} for i in range(20)}
        cover = minimal_representatives(candidates)
        assert cover.method == "greedy"
        assert cover.covers(candidates) == set(candidates_universe(candidates))


def candidates_universe(candidates):
    u = set()
    for s in candidates.values():
        u |= s
    return u


class TestExtraction:
    def test_candidates_from_findings(self):
        findings = [
            {"id": "F1", "rootCause": "rounding"},
            {"id": "F2", "rootCause": "rounding"},
            {"id": "F3"},  # no root cause → self-keyed
        ]
        cand = candidates_from_findings(findings)
        assert cand["F1"] == {"rounding"} and cand["F2"] == {"rounding"}
        assert cand["F3"] == {"self:F3"}

    def test_dedup_via_cover(self):
        findings = [
            {"id": "F1", "rootCause": "rounding"},
            {"id": "F2", "rootCause": "rounding"},
            {"id": "F3", "rootCause": "reentrancy"},
        ]
        cover = minimal_representatives(candidates_from_findings(findings))
        # 2 distinct causes → 2 representatives.
        assert len(cover.chosen) == 2
