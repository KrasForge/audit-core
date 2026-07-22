"""Tests for the ``Outcome[T]`` graceful-degradation Result type (#2045)."""

from __future__ import annotations

from audit_core.outcome import (
    FAIL_KEY,
    SKIP_KEY,
    Failed,
    Outcome,
    Produced,
    Skipped,
    as_artifact,
    failed,
    from_dict,
    produced,
    skipped,
)


class TestVariantPredicates:
    def test_produced_predicates(self):
        o = Produced(42)
        assert o.is_produced() and not o.is_skipped() and not o.is_failed()
        assert o.reason is None

    def test_skipped_predicates(self):
        o = Skipped("no binary")
        assert o.is_skipped() and not o.is_produced() and not o.is_failed()
        assert o.reason == "no binary"

    def test_failed_predicates(self):
        o = Failed("boom")
        assert o.is_failed() and not o.is_produced() and not o.is_skipped()
        assert o.reason == "boom"


class TestCombinators:
    def test_map_on_produced_transforms(self):
        assert Produced(2).map(lambda x: x + 1).unwrap_or(0) == 3

    def test_map_on_skip_is_identity(self):
        s = Skipped("x")
        assert s.map(lambda x: x + 1) is s

    def test_map_on_fail_is_identity(self):
        f = Failed("x")
        assert f.map(lambda x: x + 1) is f

    def test_and_then_chains_produced(self):
        result = Produced(2).and_then(lambda x: Produced(x * 10))
        assert result.unwrap_or(0) == 20

    def test_and_then_short_circuits_skip(self):
        s = Skipped("x")
        assert s.and_then(lambda x: Produced(x)) is s

    def test_and_then_short_circuits_fail(self):
        f = Failed("x")
        assert f.and_then(lambda x: Produced(x)) is f

    def test_unwrap_or(self):
        assert Produced(5).unwrap_or(0) == 5
        assert Skipped("x").unwrap_or(0) == 0
        assert Failed("x").unwrap_or(0) == 0

    def test_unwrap_or_else_passes_reason(self):
        assert Produced(5).unwrap_or_else(lambda r: -1) == 5
        assert Skipped("why").unwrap_or_else(lambda r: r.upper()) == "WHY"
        assert Failed("err").unwrap_or_else(lambda r: r.upper()) == "ERR"


class TestAsArtifact:
    def test_produced_dict_merges_over_base(self):
        base = {"tool": "t", "ran": False, "ok": False, "skippedReason": ""}
        out = as_artifact(Produced({"ran": True, "ok": True}), base)
        assert out == {"tool": "t", "ran": True, "ok": True, "skippedReason": ""}

    def test_skipped_sets_skip_key(self):
        base = {"tool": "t", "ran": False, "ok": False, "skippedReason": ""}
        out = as_artifact(Skipped("no binary"), base)
        assert out[SKIP_KEY] == "no binary"
        assert out["ran"] is False

    def test_failed_sets_fail_key(self):
        out = as_artifact(Failed("boom"), {"tool": "t"})
        assert out[FAIL_KEY] == "boom"

    def test_base_is_not_mutated(self):
        base = {"a": 1}
        as_artifact(Skipped("x"), base)
        assert base == {"a": 1}

    def test_none_base_defaults_empty(self):
        assert as_artifact(Skipped("x")) == {"skippedReason": "x"}


class TestRoundTrip:
    def test_skipped_round_trip(self):
        d = as_artifact(Skipped("reason here"))
        back = from_dict(d)
        assert isinstance(back, Skipped) and back.reason == "reason here"

    def test_failed_round_trip(self):
        d = as_artifact(Failed("err here"))
        back = from_dict(d)
        assert isinstance(back, Failed) and back.error == "err here"

    def test_produced_round_trip(self):
        d = as_artifact(Produced({"ran": True, "ok": True}))
        back = from_dict(d)
        assert isinstance(back, Produced) and back.value["ran"] is True

    def test_empty_skip_reason_is_produced(self):
        # The "key present but blank" convention means produced, not skipped.
        assert isinstance(from_dict({"ran": True, "skippedReason": ""}), Produced)


class TestConstructorsAndImmutability:
    def test_constructors(self):
        assert produced(1) == Produced(1)
        assert skipped("s") == Skipped("s")
        assert failed("f") == Failed("f")

    def test_frozen(self):
        import dataclasses

        import pytest

        with pytest.raises(dataclasses.FrozenInstanceError):
            Produced(1).value = 2  # type: ignore[misc]

    def test_hashable_for_set_dedup(self):
        assert len({Skipped("a"), Skipped("a"), Skipped("b")}) == 2

    def test_union_alias_exists(self):
        # The Outcome alias is importable and usable as an annotation.
        o: Outcome[int] = Produced(1)
        assert o.is_produced()
