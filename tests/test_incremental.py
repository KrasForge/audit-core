"""Incremental diff-review: re-derive only what changed (#2057)."""

from __future__ import annotations

from audit_core.incremental import (
    ReviewState,
    content_hash,
    incremental_map,
)


class TestContentHash:
    def test_stable_and_sensitive(self):
        assert content_hash("a") == content_hash("a")
        assert content_hash("a") != content_hash("b")


class TestIncrementalMap:
    def _compute_counter(self):
        calls: list[str] = []

        def compute(path: str, text: str) -> dict:
            calls.append(path)
            return {"path": path, "len": len(text)}

        return compute, calls

    def test_first_run_computes_everything(self):
        compute, calls = self._compute_counter()
        sources = [("A.sol", "aaa"), ("B.sol", "bb")]
        state, stats = incremental_map(None, sources, compute)
        assert set(calls) == {"A.sol", "B.sol"}
        assert stats.recomputed == ("A.sol", "B.sol")
        assert stats.reused == ()
        assert state.result_for("A.sol") == {"path": "A.sol", "len": 3}

    def test_unchanged_files_are_reused(self):
        compute, calls = self._compute_counter()
        sources = [("A.sol", "aaa"), ("B.sol", "bb")]
        state1, _ = incremental_map(None, sources, compute)
        calls.clear()
        state2, stats = incremental_map(state1, sources, compute)
        assert calls == []  # nothing recomputed
        assert stats.reused == ("A.sol", "B.sol")
        assert stats.recomputed == ()
        assert stats.hit_rate == 1.0

    def test_only_changed_file_recomputes(self):
        compute, calls = self._compute_counter()
        state1, _ = incremental_map(None, [("A.sol", "aaa"), ("B.sol", "bb")], compute)
        calls.clear()
        # B changed, A unchanged.
        state2, stats = incremental_map(state1, [("A.sol", "aaa"), ("B.sol", "bbbb")], compute)
        assert calls == ["B.sol"]
        assert stats.reused == ("A.sol",)
        assert stats.recomputed == ("B.sol",)
        assert state2.result_for("B.sol")["len"] == 4

    def test_removed_file_is_dropped(self):
        compute, _ = self._compute_counter()
        state1, _ = incremental_map(None, [("A.sol", "aaa"), ("B.sol", "bb")], compute)
        state2, stats = incremental_map(state1, [("A.sol", "aaa")], compute)
        assert stats.removed == ("B.sol",)
        assert state2.result_for("B.sol") is None

    def test_new_file_is_computed(self):
        compute, calls = self._compute_counter()
        state1, _ = incremental_map(None, [("A.sol", "aaa")], compute)
        calls.clear()
        _, stats = incremental_map(state1, [("A.sol", "aaa"), ("C.sol", "c")], compute)
        assert calls == ["C.sol"]
        assert stats.recomputed == ("C.sol",)
        assert stats.reused == ("A.sol",)


class TestSerialization:
    def test_round_trip_preserves_reuse(self):
        compute_calls: list[str] = []

        def compute(path: str, text: str) -> dict:
            compute_calls.append(path)
            return {"n": len(text)}

        sources = [("A.sol", "aaa")]
        state1, _ = incremental_map(None, sources, compute)
        # Persist and reload (as a re-audit would across runs).
        reloaded = ReviewState.from_dict(state1.to_dict())
        compute_calls.clear()
        _, stats = incremental_map(reloaded, sources, compute)
        assert compute_calls == []  # the persisted hash still matches
        assert stats.reused == ("A.sol",)

    def test_stats_to_dict(self):
        _, stats = incremental_map(None, [("A.sol", "x")], lambda p, t: 1)
        d = stats.to_dict()
        assert d["recomputed"] == ["A.sol"] and d["hitRate"] == 0.0
