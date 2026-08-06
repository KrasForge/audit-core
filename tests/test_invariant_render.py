"""Tests for the absint -> harness-assertion wiring (#3268)."""

from __future__ import annotations

from audit_core.phases.p5_dynamic_analysis.invariant_render import (
    discharge_and_render,
    init_store_from_samples,
    render_predicate,
    transitions_from_writes,
)

SRC = '''\
pragma solidity 0.8.0;
contract V {
    function totalAssets() external view returns (uint256) {}
    function totalDebt() external view returns (uint256) {}
    function unrelated() external view returns (uint256) {}
    function hidden() internal view returns (uint256) {}
    function poke(uint256 x) external {}
}
'''

SAMPLES = [
    {"totalAssets": 100, "totalDebt": 10},
    {"totalAssets": 150, "totalDebt": 20},
    {"totalAssets": 120, "totalDebt": 5},
]


def _render(pred: str) -> str:
    return render_predicate(pred, source_text=SRC, target_contract="V")


class TestRenderPredicate:
    """A mined predicate is over analysis variables; it only becomes Solidity
    when every variable binds to a getter the target really exposes."""

    def test_relational_binds_both_sides(self):
        assert _render("totalDebt <= totalAssets") == (
            "target.totalDebt() <= target.totalAssets()")

    def test_literal_form(self):
        assert _render("totalAssets >= 0") == "target.totalAssets() >= 0"

    def test_unknown_variable_is_refused(self):
        """Rendering it would emit an uncompilable assertion and take the whole
        generated suite down — the #1803/#2270 failure mode."""
        assert _render("mystery <= totalAssets") == ""

    def test_internal_getter_is_refused(self):
        assert _render("hidden <= totalAssets") == ""

    def test_affine_karr_shape_is_refused(self):
        """Houdini's interval domain cannot represent `a + b == k`, so it cannot
        be discharged, so it must not be rendered into an assertion."""
        assert _render("totalAssets + totalDebt == 100") == ""

    def test_garbage_is_refused(self):
        assert _render("not a predicate at all") == ""


class TestInitStoreFromSamples:
    def test_hull_of_observed_values(self):
        store = init_store_from_samples(SAMPLES)
        assert (store["totalDebt"].lo, store["totalDebt"].hi) == (5, 20)
        assert (store["totalAssets"].lo, store["totalAssets"].hi) == (100, 150)

    def test_non_integer_cells_ignored(self):
        store = init_store_from_samples([{"a": "x", "b": True, "c": 3}])
        assert set(store) == {"c"}

    def test_no_samples_is_empty(self):
        assert init_store_from_samples([]) == {}


class TestDischargeGate:
    """Only a seed that is representable, bindable AND inductive is promoted."""

    SEED_REL = [{"invariant": "totalDebt <= totalAssets", "kind": "ordering",
                 "source": "invariant-synthesis"}]

    def _run(self, seeds, writes, samples=SAMPLES):
        return discharge_and_render(
            seeds, source_text=SRC, target_contract="V",
            writes_by_function=writes, state_samples=samples)

    def test_promotes_when_inductive(self):
        r = self._run(self.SEED_REL, {"poke": ["unrelated"]})
        assert [p["expression"] for p in r["promoted"]] == [
            "target.totalDebt() <= target.totalAssets()"]

    def test_withholds_when_a_written_cell_breaks_induction(self):
        r = self._run(self.SEED_REL, {"borrow": ["totalDebt"]})
        assert r["promoted"] == []
        assert r["verdicts"][0]["verdict"] != "proven"

    def test_no_transition_model_promotes_nothing(self):
        """Houdini refuses without transitions — every candidate would be
        vacuously inductive, 'the loudest possible false green'."""
        r = self._run(self.SEED_REL, {})
        assert r["status"] == "skipped"
        assert r["promoted"] == []

    def test_unrenderable_seed_never_reaches_the_filter(self):
        r = self._run(
            [{"invariant": "mystery <= totalAssets", "kind": "ordering"}],
            {"poke": ["unrelated"]})
        assert r["promoted"] == []
        assert r["status"] == "skipped"
        assert "bindable" in r["skippedReason"]

    def test_promoted_entry_carries_provenance(self):
        p = self._run(self.SEED_REL, {"poke": ["unrelated"]})["promoted"][0]
        assert p["predicate"] == "totalDebt <= totalAssets"
        assert p["kind"] == "ordering"
        assert p["source"] == "invariant-synthesis"

    def test_without_samples_the_zone_lane_still_orders_two_top_cells(self):
        # This used to assert no promotion, because Houdini's only domain was
        # non-relational and two ⊤ cells cannot be ordered by independent ranges.
        # The zone lane (#3356) holds `totalDebt - totalAssets <= 0` directly, so
        # a transition that writes neither cell provably preserves it and the
        # candidate is decided rather than handed to the fuzz lane unproven.
        # Without samples there is still no initial state, so this is
        # inductiveness and not invariance, which the verdict has to keep saying.
        r = self._run(self.SEED_REL, {"poke": ["unrelated"]}, samples=[])
        assert [p["predicate"] for p in r["promoted"]] == ["totalDebt <= totalAssets"]
        assert r["verdicts"][0]["domain"] == "zone"
        assert "inductive" in r["verdicts"][0]["reason"]


class TestTransitionsFromWrites:
    def test_one_transition_per_function(self):
        assert len(transitions_from_writes({"a": ["x"], "b": ["y"]})) == 2

    def test_empty_model_yields_no_transitions(self):
        assert transitions_from_writes({}) == []


# ── Karr affine lane: the conservation shape intervals cannot reach ────────

from audit_core.phases.p5_dynamic_analysis.invariant_render import (  # noqa: E402
    discharge_affine,
    render_affine,
)

CONS = "totalIdle + totalDebt == totalAssets"
CONS_SRC = '''\
pragma solidity 0.8.0;
contract V {
    function totalIdle() external view returns (uint256) {}
    function totalDebt() external view returns (uint256) {}
    function totalAssets() external view returns (uint256) {}
    function unrelated() external view returns (uint256) {}
}
'''
CONS_SAMPLES = [
    {"totalIdle": 70, "totalDebt": 30, "totalAssets": 100, "unrelated": 1},
    {"totalIdle": 50, "totalDebt": 50, "totalAssets": 100, "unrelated": 2},
    {"totalIdle": 20, "totalDebt": 60, "totalAssets": 80, "unrelated": 3},
]


def _raff(pred: str) -> str:
    return render_affine(pred, source_text=CONS_SRC, target_contract="V")


class TestRenderAffine:
    def test_conservation_renders(self):
        assert _raff(CONS) == (
            "target.totalDebt() + target.totalIdle() == target.totalAssets()")

    def test_integer_coefficient_renders(self):
        assert _raff("2*totalIdle + totalDebt == totalAssets") == (
            "target.totalDebt() + 2 * target.totalIdle() == target.totalAssets()")

    def test_constant_right_hand_side(self):
        assert _raff("totalIdle + totalDebt == 1000") == (
            "target.totalDebt() + target.totalIdle() == 1000")

    def test_negative_terms_move_to_the_other_side(self):
        """Unsigned Solidity would revert on an intermediate negative, so a
        subtraction is rendered as an addition on the opposite side."""
        out = _raff("totalAssets - totalDebt == totalIdle")
        assert "-" not in out
        assert out.count("==") == 1

    def test_unknown_variable_refused(self):
        assert _raff("mystery + totalDebt == totalAssets") == ""

    def test_inequality_refused(self):
        """Karr is an EQUALITY domain; an ordering is the interval lane's job."""
        assert _raff("totalIdle <= totalAssets") == ""

    def test_rational_coefficient_refused(self):
        """`a / 2 == b` would truncate under integer division — 'compiles but
        means something else' is the failure this module exists to avoid."""
        assert _raff("totalIdle == totalAssets / 2") == ""


class TestDischargeAffine:
    def test_entailed_and_preserved_is_proven(self):
        ok, reason = discharge_affine(
            CONS, state_samples=CONS_SAMPLES,
            writes_by_function={"poke": ["unrelated"]})
        assert ok and "preserved" in reason

    def test_write_to_a_member_cell_breaks_preservation(self):
        ok, reason = discharge_affine(
            CONS, state_samples=CONS_SAMPLES,
            writes_by_function={"borrow": ["totalDebt"]})
        assert not ok and "not preserved across borrow" in reason

    def test_relation_not_supported_by_samples_is_refused(self):
        ok, reason = discharge_affine(
            "totalIdle + totalDebt == unrelated", state_samples=CONS_SAMPLES,
            writes_by_function={"poke": ["totalAssets"]})
        assert not ok and "do not entail" in reason

    def test_no_transition_model_proves_nothing(self):
        ok, reason = discharge_affine(
            CONS, state_samples=CONS_SAMPLES, writes_by_function={})
        assert not ok and "vacuously preserved" in reason

    def test_no_samples_is_bottom_not_clean(self):
        ok, reason = discharge_affine(
            CONS, state_samples=[], writes_by_function={"poke": ["unrelated"]})
        assert not ok


class TestAffineLaneIsRoutedIntoTheResult:
    def test_promoted_via_karr_with_domain_tag(self):
        r = discharge_and_render(
            [{"invariant": CONS, "kind": "conservation", "source": "karr-affine"}],
            source_text=CONS_SRC, target_contract="V",
            writes_by_function={"poke": ["unrelated"]},
            state_samples=CONS_SAMPLES)
        assert [p["expression"] for p in r["promoted"]] == [
            "target.totalDebt() + target.totalIdle() == target.totalAssets()"]
        assert r["verdicts"][0]["domain"] == "karr-affine"
        assert r["status"] == "run"

    def test_both_lanes_promote_together(self):
        """An interval candidate and an affine one in the same pool both land."""
        r = discharge_and_render(
            [{"invariant": CONS, "kind": "conservation"},
             {"invariant": "totalDebt <= totalAssets", "kind": "ordering"}],
            source_text=CONS_SRC, target_contract="V",
            writes_by_function={"poke": ["unrelated"]},
            state_samples=CONS_SAMPLES)
        domains = {v["domain"] for v in r["verdicts"]}
        assert domains == {"interval", "karr-affine"}
        assert len(r["promoted"]) == 2
