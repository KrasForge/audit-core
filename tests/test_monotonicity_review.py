"""Monotonicity domain over the transition relation (#3101)."""

from __future__ import annotations

from audit_core.frontend import parse
from audit_core.invariant_monitor import lower_invariants
from audit_core.logic.absint.invariant_synth import monotonic
from audit_core.logic.absint.monotonicity import (
    CONST,
    NONDEC,
    NONINC,
    TOP,
    MonotonicityDomain,
    analyze,
)
from audit_core.logic.typed_ir import lower_function

SRC = """
contract Rewards {
    uint256 public rewardIndex;
    uint256 public lastUpdateTime;
    uint256 public totalSupply;
    uint256 public nonce;
    uint256 public feeBps;
    uint256 public floor;
    mapping(address => uint256) public balances;
    uint256 public constant MAX_BPS = 10000;

    function accrue(uint256 delta) external {
        rewardIndex += delta;
        lastUpdateTime = block.timestamp;
    }
    function mint(uint256 a) external {
        totalSupply += a;
        nonce++;
    }
    function burn(uint256 a) external {
        totalSupply -= a;
    }
    function setFee(uint256 bps) external {
        feeBps = bps;
    }
    function syncIndex(uint256 v) external {
        rewardIndex = v;
    }
    function poke(uint256 a) external {
        require(a > 0); floor -= a;
    }
}
"""


def _analyze(source: str = SRC, **kwargs):
    unit = parse(source)
    contract = unit.contracts[0]
    fns = [lower_function(f, {v.name for v in contract.state_vars})
           for f in contract.functions]
    return analyze(fns, contract.state_vars, **kwargs)


def _verdict(result, name: str) -> str:
    return next(v.verdict for v in result.verdicts if v.variable == name)


class TestDomain:
    def test_const_is_the_least_element(self):
        dom = MonotonicityDomain()
        assert dom.bottom() == CONST
        assert dom.join(CONST, NONDEC) == NONDEC
        assert dom.join(NONINC, CONST) == NONINC
        assert dom.leq(CONST, NONINC) and dom.leq(NONDEC, TOP)

    def test_the_two_directions_are_incomparable(self):
        # A contract with one growing and one shrinking path has no direction at
        # all; collapsing that to either one would be a manufactured proof. (#3101)
        dom = MonotonicityDomain()
        assert dom.join(NONDEC, NONINC) == TOP
        assert not dom.leq(NONDEC, NONINC)
        assert dom.widen(NONDEC, NONINC) == TOP


class TestVerdicts:
    def test_increment_only_variable_is_non_decreasing(self):
        assert _verdict(_analyze(), "nonce") == NONDEC

    def test_a_resetting_path_defeats_the_direction(self):
        # `rewardIndex += delta` in one entry point and `rewardIndex = v` in
        # another: the index can be moved backwards, which is exactly the bug a
        # concrete-trace miner only catches if the fuzzer produced the decreasing
        # sequence. The joined verdict must be ⊤, never non-decreasing. (#3101)
        assert _verdict(_analyze(), "rewardIndex") == TOP

    def test_mint_and_burn_join_to_top(self):
        assert _verdict(_analyze(), "totalSupply") == TOP

    def test_block_timestamp_checkpoint_is_non_decreasing(self):
        # `lastUpdateTime = block.timestamp` is the standard checkpoint idiom and
        # the chain keeps that value non-decreasing; reading it as ⊤ would emit a
        # name/behaviour mismatch on nearly every staking contract. (#3101)
        assert _verdict(_analyze(), "lastUpdateTime") == NONDEC

    def test_unreadable_assignment_is_top_not_a_direction(self):
        assert _verdict(_analyze(), "feeBps") == TOP

    def test_write_on_a_line_the_typed_ir_tagged_revert_is_not_dropped(self):
        # `require(a > 0); floor -= a;` is one source line, which the typed IR
        # classifies by its *first* effect — REVERT. Filtering the writes on the
        # SWRITE tag would drop the decrement and report `floor` as constant, and
        # a missed write is what turns a decreasing path into a proof. (#3101)
        assert _verdict(_analyze(), "floor") == NONINC

    def test_comparisons_and_reads_are_not_mistaken_for_writes(self):
        # `require(counter == 0)`, `counter >= a` and `emit Seen(counter)` all put
        # the variable next to an `=`. Reading any of them as a write it cannot
        # classify would drive every guarded variable to ⊤ — one manufactured
        # review lead per guard. (#3101)
        src = """
        contract Guards {
            uint256 public counter;
            event Seen(uint256 v);
            function bump(uint256 a) external {
                require(counter == 0);
                require(counter >= a);
                if (counter != a) { emit Seen(counter); }
                counter += a;
            }
        }
        """
        assert _verdict(_analyze(src), "counter") == NONDEC

    def test_aggregate_and_constant_declarations_are_withheld(self):
        # A mapping's monotonicity is per key — a different claim from the one the
        # verdict states — and a constant is not storage at all. Both are recorded
        # as outside the domain rather than approximated. (#3101)
        result = _analyze()
        withheld = dict(result.withheld)
        assert "balances" in withheld and "MAX_BPS" in withheld
        assert not any(v.variable in ("balances", "MAX_BPS") for v in result.verdicts)


class TestCandidates:
    def test_only_decided_directions_become_candidates(self):
        preds = {c["invariant"] for c in _analyze().candidates()}
        assert "nonce is non-decreasing" in preds
        assert "lastUpdateTime is non-decreasing" in preds
        assert not any(p.startswith(("rewardIndex", "totalSupply", "feeBps"))
                       for p in preds)

    def test_candidates_carry_the_entry_points_they_were_read_off(self):
        # A monotonicity is only as good as the function set it was joined over,
        # so the provenance travels with the candidate. (#3101)
        cand = next(c for c in _analyze().candidates() if c["variable"] == "nonce")
        assert cand["kind"] == "monotonic"
        assert cand["source"] == "monotonicity-domain"
        assert cand["entryPoints"] == ["mint"]

    def test_an_unwritten_variable_emits_no_candidate(self):
        # `slot` is `const` only because no supplied function writes it — which is
        # also the shape an incomplete function list takes. Emitting "slot is
        # non-decreasing" there would be a proof read off the caller's omission.
        # (#3101)
        src = """
        contract Idle {
            uint256 public slot;
            function peek() external view returns (uint256) { return slot; }
        }
        """
        result = _analyze(src)
        assert _verdict(result, "slot") == CONST
        assert result.candidates() == []


class TestReviewLeads:
    def test_named_monotone_quantity_with_a_resetting_path_is_a_lead(self):
        # A `...Index` that an entry point can set to an arbitrary value is a
        # question for a reviewer, not a fuzz target — and the lead has to name
        # the entry point to look at. (#3101)
        leads = {lead["variable"]: lead for lead in _analyze().review_leads()}
        assert "rewardIndex" in leads
        assert leads["rewardIndex"]["expected"] == NONDEC
        assert [e["function"] for e in leads["rewardIndex"]["evidence"]] == ["syncIndex"]

    def test_a_sanctioned_decrease_is_not_a_lead(self):
        # `totalSupply` joins to ⊤ only because of `burn` — the designed
        # counterpart of the mint. Reporting a mismatch there would fire on every
        # burnable token, and a lead that fires on every target is worth nothing
        # to the auditor. (#3101)
        assert "totalSupply" not in {x["variable"] for x in _analyze().review_leads()}

    def test_an_unnamed_quantity_is_not_a_lead(self):
        assert "feeBps" not in {x["variable"] for x in _analyze().review_leads()}


class TestDegradation:
    def test_no_functions_is_skipped_not_a_contract_of_constants(self):
        # An empty function set joins every variable to ⊥ = `const`. Reporting
        # that as "nothing in this contract moves" is the loudest possible false
        # green — empty is not clean. (#3101)
        unit = parse(SRC)
        result = analyze([], unit.contracts[0].state_vars)
        assert result.status == "skipped"
        assert result.verdicts == () and result.candidates() == []
        assert "no functions supplied" in result.skipped_reason

    def test_unchecked_pragma_arithmetic_skips_the_run(self):
        # Under wrapping arithmetic `v += a` can move a value down, so no
        # direction survives at all. (#3101)
        result = _analyze(checked_arithmetic=False)
        assert result.status == "skipped" and result.candidates() == []

    def test_assembly_write_is_top_not_a_proof(self):
        # An `sstore` names a slot, not a variable, so a function with assembly
        # may move any of them; claiming the visible writes are the whole
        # transition would be unsound. (#3101)
        src = """
        contract Asm {
            uint256 public counter;
            function bump() external { counter += 1; }
            function raw(uint256 s, uint256 v) external { assembly { sstore(s, v) } }
        }
        """
        result = _analyze(src)
        assert _verdict(result, "counter") == TOP
        assert any(e.reason for v in result.verdicts for e in v.opaque())

    def test_delegatecall_is_top(self):
        src = """
        contract Proxyish {
            uint256 public counter;
            function bump() external { counter += 1; }
            function exec(address t, bytes calldata d) external {
                (bool ok,) = t.delegatecall(d);
                require(ok);
            }
        }
        """
        assert _verdict(_analyze(src), "counter") == TOP

    def test_unchecked_block_is_top(self):
        # The line-oriented IR cannot tell which writes sit inside the block, so
        # the function's writes are all ⊤ rather than read as if they reverted on
        # overflow. (#3101)
        src = """
        contract Wrapper {
            uint256 public counter;
            function bump(uint256 a) external { unchecked { counter += a; } }
        }
        """
        assert _verdict(_analyze(src), "counter") == TOP

    def test_an_unchecked_function_that_never_names_the_variable_stays_const(self):
        src = """
        contract Wrapper {
            uint256 public counter;
            uint256 public other;
            function bump(uint256 a) external { counter += a; }
            function fast(uint256 a) external { unchecked { other += a; } }
        }
        """
        assert _verdict(_analyze(src), "counter") == NONDEC


class TestMonitorLowering:
    def test_direction_lowers_to_a_per_block_monitor(self):
        # A proven direction is a genuine incident signal: fire on any block where
        # the value moved the wrong way. (#3101)
        seeds = [s for s in _analyze().monitor_seeds()
                 if s["invariant"].startswith("nonce")]
        lowered = lower_invariants(list(seeds))
        assert lowered["summary"]["monitors"] == 1
        assert lowered["summary"]["skipped"] == 0
        constraint = lowered["monitors"][0]["body"]["constraints"][0]
        assert (constraint["field"], constraint["op"], constraint["value"]) == (
            "nonce", "<", "prev_nonce")


class TestAgainstConcreteTraceMining:
    def test_static_verdict_withholds_what_an_ordered_trace_asserts(self):
        # The concrete-trace miner sees a run in which `rewardIndex` only grew and
        # reports it as non-decreasing; the transition domain sees the entry point
        # that can set it to an arbitrary value and withholds the claim. That gap
        # is the whole point of abstracting the transition instead of a trace.
        # (#3101)
        trace = [{"rewardIndex": 1}, {"rewardIndex": 5}, {"rewardIndex": 9}]
        assert [i.predicate for i in monotonic(trace)] == [
            "rewardIndex is non-decreasing"]
        assert _verdict(_analyze(), "rewardIndex") == TOP


class TestArtifact:
    def test_to_dict_reports_the_basis_of_every_verdict(self):
        out = _analyze().to_dict()
        assert out["status"] == "run"
        assert "poke" in out["entryPoints"]
        assert {w["variable"] for w in out["withheld"]} >= {"balances", "MAX_BPS"}
        assert "supplied function set" in out["notes"]
