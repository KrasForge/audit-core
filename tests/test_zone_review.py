"""Zone domain — relational ordering invariants as a difference-bound matrix (#3099)."""

from __future__ import annotations

from math import inf

from audit_core.logic.absint.engine import CFG, fixpoint_result
from audit_core.logic.absint.interval import Interval, IntervalDomain
from audit_core.logic.absint.zone import Zone, ZoneDomain, format_bound


def _shares_domain() -> ZoneDomain:
    return ZoneDomain(["userShares", "totalShares"])


class TestZoneExpressesRelations:
    def test_ordering_the_interval_domain_cannot_represent(self):
        # `userShares <= totalShares` is a relation between two variables, and the
        # interval domain is non-relational: it bounds each one independently, so
        # both sit in [0, 255] and the ordering — the invariant an accounting bug
        # actually breaks — is simply not representable. The zone proves it. (#3099)
        intervals = IntervalDomain(8)
        user, total = Interval(0, 255), Interval(0, 255)
        assert not intervals.sub(user, total).safe  # nothing rules out user > total

        dom = _shares_domain()
        z = dom.assume(dom.top(), "userShares", "totalShares", 0)
        assert dom.entails(z, "userShares", "totalShares")
        assert not dom.entails(z, "totalShares", "userShares")

    def test_guard_is_what_establishes_the_ordering(self):
        # Without guard filtering a zone entering a function at ⊤ learns nothing:
        # most Solidity orderings are *established* by a `require`, so ⊤ must not
        # be read as "the ordering holds". (#3099)
        dom = _shares_domain()
        assert not dom.entails(dom.top(), "userShares", "totalShares")

    def test_closure_derives_the_transitive_ordering(self):
        # `withdrawn <= claimed` and `claimed <= deposited` entail
        # `withdrawn <= deposited` — a bound no guard wrote down. Reading a
        # relation straight off an unclosed matrix would miss it. (#3099)
        dom = ZoneDomain(["withdrawn", "claimed", "deposited"])
        z = dom.assume(dom.top(), "withdrawn", "claimed", 0)
        z = dom.assume(z, "claimed", "deposited", 0)
        assert dom.entails(z, "withdrawn", "deposited")

    def test_difference_bound_is_tightened_by_closure(self):
        # `a - b <= 3` and `b - c <= 4` give `a - c <= 7`; the zone carries the
        # coefficient-free *offset*, not just the sign of the relation. (#3099)
        dom = ZoneDomain(["a", "b", "c"])
        z = dom.assume(dom.assume(dom.top(), "a", "b", 3), "b", "c", 4)
        assert dom.bound(z, "a", "c") == 7

    def test_contradictory_guards_are_empty_not_merely_unordered(self):
        # `a <= b` and `b <= a - 1` cannot both hold: a negative diagonal after
        # closure is exactly ⊥. Returning a satisfiable-looking zone there would
        # let a proof rest on an unreachable state. (#3099)
        dom = ZoneDomain(["a", "b"])
        z = dom.assume(dom.top(), "a", "b", 0)
        z = dom.assume(z, "b", "a", -1)
        assert z.is_empty
        assert str(z) == "⊥"


class TestZoneLattice:
    def test_join_keeps_only_the_shared_relation(self):
        # One branch has `a - b <= 0`, the other `a - b <= 5`; the merge must keep
        # the weaker bound, never the stronger one from a single path. (#3099)
        dom = ZoneDomain(["a", "b"])
        left = dom.assume(dom.top(), "a", "b", 0)
        right = dom.assume(dom.top(), "a", "b", 5)
        merged = dom.join(left, right)
        assert dom.bound(merged, "a", "b") == 5
        assert not dom.entails(merged, "a", "b")

    def test_bottom_and_top_order(self):
        dom = ZoneDomain(["a", "b"])
        z = dom.assume(dom.top(), "a", "b", 0)
        assert dom.leq(dom.bottom(), z) and dom.leq(z, dom.top())
        assert not dom.leq(dom.top(), z)
        assert dom.join(dom.bottom(), z) == z

    def test_widening_drops_a_growing_bound_and_the_loop_terminates(self):
        # The domain has infinite height: a counter incremented in a loop tightens
        # its own upper bound one step at a time, so without widening the fixpoint
        # would only stop at the max_iterations backstop — which is not a proof.
        # The bound that grows is dropped; `i >= 0`, which does not grow, must
        # survive rather than being widened away with it. (#3099)
        dom = ZoneDomain(["i"])
        entry = dom.assume_eq(dom.top(), "i", None, 0)
        cfg = CFG("start", {"start": ("head",), "head": ("body",), "body": ("head",)})

        def transfer(node: str, z: Zone) -> Zone:
            return dom.shift(z, "i", 1) if node == "body" else z

        result = fixpoint_result(cfg, dom, transfer, entry, max_iterations=500)
        assert result.converged
        assert result.iterations < 20
        head = result.states["head"]
        assert dom.upper(head, "i") == inf  # the growing bound was widened away
        assert dom.lower(head, "i") == 0    # the stable one was not


class TestZoneTransfers:
    def test_assignment_keeps_the_relation_to_its_source(self):
        # `shadow := balance` must make the two provably equal, so a later check
        # on one carries over to the other. (#3099)
        dom = ZoneDomain(["balance", "shadow"])
        z = dom.assign(dom.top(), "shadow", "balance")
        assert dom.entails(z, "shadow", "balance") and dom.entails(z, "balance", "shadow")

    def test_assignment_forgets_the_targets_old_relations(self):
        # `total := 0` must not leave `total >= user` standing from before the
        # write — a stale relation is a false proof. (#3099)
        dom = _shares_domain()
        z = dom.assume(dom.top(), "userShares", "totalShares", 0)
        z = dom.assign_const(z, "totalShares", 0)
        assert not dom.entails(z, "userShares", "totalShares")
        assert dom.upper(z, "totalShares") == 0 and dom.lower(z, "totalShares") == 0

    def test_shift_is_invertible_so_no_relation_is_lost(self):
        # `a := a + 5` when `a <= b` leaves `a - b <= 5`: an invertible update is
        # exact, and re-deriving it from scratch would forget the pair. (#3099)
        dom = ZoneDomain(["a", "b"])
        z = dom.assume(dom.top(), "a", "b", 0)
        assert dom.bound(dom.shift(z, "a", 5), "a", "b") == 5

    def test_forget_drops_every_bound_on_the_havocked_variable(self):
        dom = ZoneDomain(["a", "b"])
        z = dom.assume(dom.top(), "a", "b", 0)
        assert dom.bound(dom.forget(z, "a"), "a", "b") == inf

    def test_untracked_variable_degrades_instead_of_raising(self):
        # A state sample gaining a field must not crash the analysis: a name the
        # domain does not track carries no information, so a guard over it is
        # dropped and a query over it answers "unbounded". (#3099)
        dom = ZoneDomain(["a"])
        z = dom.assume(dom.top(), "a", "ghost", 0)
        assert dom.bound(z, "a", "ghost") == inf
        assert dom.forget(z, "ghost") == z
        assert dom.assign(z, "a", "ghost") == dom.forget(z, "a")


class TestZoneSamples:
    def test_samples_bound_the_difference_from_both_sides(self):
        # The observed states pin `totalShares - userShares` into [30, 40]; a
        # non-relational abstraction of the same samples keeps only [10, 30] and
        # [50, 60] and cannot say the gap never closes. (#3099)
        dom = _shares_domain()
        z = dom.from_samples([
            {"userShares": 10, "totalShares": 50},
            {"userShares": 30, "totalShares": 60},
        ])
        assert dom.bound(z, "totalShares", "userShares") == 40
        assert dom.bound(z, "userShares", "totalShares") == -30
        assert dom.entails(z, "userShares", "totalShares")

    def test_a_token_scale_sample_is_not_rounded_into_a_tighter_bound(self):
        # The DBM used to coerce every entry to float. float64 is exact only to
        # 2**53, which is BELOW a single 1e18-scaled token, so `60e18 + 1`
        # rounded down to `60e18` and the zone reported an upper bound one wei
        # tighter than the state it was built from — a bound that is false of
        # the observed sample, which is the one thing a sound domain may never
        # emit. Entries are exact integers now. (#3351)
        e = 10**18
        dom = _shares_domain()
        z = dom.from_samples([
            {"userShares": 60 * e + 1, "totalShares": 100 * e},
            {"userShares": 30 * e, "totalShares": 100 * e},
        ])
        assert dom.upper(z, "userShares") == 60 * e + 1
        assert dom.bound(z, "totalShares", "userShares") == 70 * e
        # …and at the full uint256 range, where float64 is off by ~2**203.
        wide = ZoneDomain(["a"])
        top = 2**256 - 1
        assert wide.upper(wide.from_samples([{"a": top}]), "a") == top

    def test_no_samples_is_bottom_not_top(self):
        # "empty ≠ clean": zero sampled states must not read as "every relation
        # holds everywhere" — that is ⊤'s meaning, and ⊥ is the honest one. (#3099)
        dom = _shares_domain()
        assert dom.from_samples([]).is_empty

    def test_constraints_render_the_finite_bounds(self):
        dom = ZoneDomain(["a", "b"])
        z = dom.assume(dom.assume_eq(dom.top(), "b", None, 7), "a", "b", 0)
        assert "b <= 7" in z.constraints()
        assert "a - b <= 0" in z.constraints()
        assert dom.top().constraints() == [] and str(dom.top()) == "⊤"

    def test_format_bound_reads_as_an_integer(self):
        assert format_bound(40.0) == "40"
        assert format_bound(2.5) == "2.5"
        assert format_bound(inf) == "∞"
