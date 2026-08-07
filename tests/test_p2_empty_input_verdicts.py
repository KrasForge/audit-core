"""Four p2 producers that issued a verdict from an empty input.
(#3510, #3511, #3512, #3513)

All four ran on the same target, where the p1 `test/`-path classifier (#3499)
had already zeroed the artefacts they read. That makes honest degradation MORE
important, not less: a producer whose inputs were emptied by an upstream bug is
exactly the one that must not report a confident empty result.

The shape to match is `privilege_minimization`'s on the same target -- "the
control-plane scan recorded no actor ... This is UNKNOWN about the target's
privileges." An affirmative verdict is a claim; a `skippedReason` is an
admission. The first removes the surface from review, the second sends someone
to look.
"""

from __future__ import annotations

# ── #3510 config_interaction_analysis ──────────────────────────────────────

class TestZeroConfigSurfacesIsNotLowRisk:
    def _summary(self, scenarios, surfaces):
        from audit_core.phases.p2_threat_modeling.config_interaction_analysis import (
            compute_risk_summary,
        )
        return compute_risk_summary(scenarios, surfaces)

    def test_nothing_found_is_unknown_not_low(self):
        summary = self._summary([], [])
        assert summary.startswith("unknown:")
        assert "no verdict was reached" in summary
        assert "NOT 'no dangerous config interactions'" in summary

    def test_it_names_the_upstream_to_check(self):
        assert "control-plane" in self._summary([], [])

    def test_surfaces_found_and_cleared_is_low(self):
        summary = self._summary([], [object()])
        assert summary.startswith("low:")
        assert "1 config surface(s) found and assessed" in summary

    def test_a_real_scenario_still_scores(self):
        class _S:
            severity = "high"
        summary = self._summary([_S()], [object()])
        assert summary.startswith("high:")

    def test_the_legacy_one_argument_call_is_unchanged(self):
        # Callers that do not pass surfaces keep the old behaviour rather than
        # silently flipping to "unknown".
        assert self._summary([], None).startswith("low:")

    def test_an_empty_input_says_so_in_the_report(self, tmp_path):
        from audit_core.phases.p2_threat_modeling.config_interaction_analysis import (
            ConfigInteractionInput,
            analyze_config_interactions,
        )
        report = analyze_config_interactions(ConfigInteractionInput())
        assert "UNKNOWN, not clean" in report.notes
        assert report.riskSummary.startswith("unknown:")


# ── #3511 trust_boundaries ─────────────────────────────────────────────────

class TestNoFabricatedGovernanceBoundary:
    """Swivel has no governance surface at all -- no proposals, no voting, no
    timelock, no governor. `cancel` on an order book was enough to fabricate an
    "Async boundary: governance-proposal". A fabricated boundary is worse than a
    missing one: it makes the output look populated and architectural."""

    def _governance_tokens(self, source: str) -> list[str]:
        from audit_core.phases.p1_fingerprinting.fingerprinting_questions import (
            scan_text,
        )
        return scan_text(source, "Swivel.sol").async_governance

    def test_a_lone_order_book_cancel_is_not_governance(self):
        src = ("contract Swivel {\n"
               "    function cancel(Order calldata o) external {}\n}\n")
        assert self._governance_tokens(src) == []

    def test_a_lone_router_execute_is_not_governance(self):
        src = "contract Router { function execute(bytes calldata d) external {} }"
        assert self._governance_tokens(src) == []

    def test_a_real_governor_is_still_governance(self):
        src = ("contract Governor {\n"
               "    function propose(address[] calldata t) external {}\n"
               "    function queue(uint256 id) external {}\n"
               "    function execute(uint256 id) external {}\n}\n")
        assert self._governance_tokens(src)

    def test_one_discriminating_token_is_enough(self):
        src = "contract T { uint256 public votingPeriod; }"
        assert self._governance_tokens(src) == ["votingPeriod"]


class TestAnEmptyAuthModelIsNotABoundary:
    def _boundaries(self, actors):
        from audit_core.phases.p2_threat_modeling.trust_boundaries import (
            _boundaries_from_actors,
        )
        return _boundaries_from_actors(actors)

    def test_none_detected_emits_nothing(self):
        # A boundary whose whole crossing data is "Auth model: none detected",
        # with empty assumptions and empty validation, carries no information.
        assert self._boundaries({"authModel": "none detected"}) == []

    def test_a_real_auth_model_still_emits(self):
        out = self._boundaries({"authModel": "custom role modifiers"})
        assert [b.name for b in out] == ["User to protocol accounting"]

    def test_the_empty_upstream_is_named(self):
        from audit_core.phases.p2_threat_modeling.trust_boundaries import (
            _empty_upstream_note,
        )
        note = _empty_upstream_note({"authModel": "none detected"}, {}, {})
        assert "control_plane_scan" in note
        assert "surface_scan" in note
        assert "UNKNOWN, not clean" in note
        assert "#3499" in note

    def test_a_populated_upstream_records_nothing(self):
        from audit_core.phases.p2_threat_modeling.trust_boundaries import (
            _empty_upstream_note,
        )
        assert _empty_upstream_note(
            {"authModel": "custom role modifiers", "actors": [{"name": "admin"}]},
            {"scope": {"sourceContracts": 15}}, {},
        ) == ""


# ── #3512 design_model_check / the CTL pass ────────────────────────────────

class TestTheControlGraphSaysWhatItDecided:
    """The model is a graph over state NAMES with no arithmetic and no revert
    semantics. The real permanent lock on the reported target is not a missing
    edge -- the edge exists and is taken, and the transition reverts forever."""

    def _report(self):
        from audit_core.modelcheck.ctl import Fsm, check_funds_recoverable
        fsm = Fsm(
            name="VaultTracker",
            states=("open", "matured"),
            edges=(("open", "matured", "matureMarket"),),
            entry="open",
            declared_terminals=("matured",),
        )
        return check_funds_recoverable(fsm).to_dict()

    def test_it_names_what_was_actually_decided(self):
        assert self._report()["decides"] == "exit_state_reachable_in_control_graph"

    def test_it_marks_the_guard_unmodelled(self):
        assert self._report()["guardUnmodelled"] is True
        assert self._report()["modelScope"] == "control-graph"

    def test_the_caveat_names_the_reverting_transition(self):
        caveat = self._report()["scopeCaveat"]
        assert "modelled as taken" in caveat
        assert "always reverts" in caveat
        assert "no balance term" in caveat

    def test_a_completion_named_terminal_is_undecided_not_cleared(self):
        from audit_core.modelcheck.ctl import Fsm, check_no_permanent_lock
        fsm = Fsm(
            name="VaultTracker",
            states=("open", "matured"),
            edges=(("open", "matured", "matureMarket"),),
            entry="open",
            declared_terminals=("matured",),
        )
        out = check_no_permanent_lock(fsm).to_dict()
        assert out["undecidedTerminals"] == ["matured"]
        assert "undecided, not cleared" in out["skippedReason"]
        assert "by NAME alone" in out["skippedReason"]

    def test_a_machine_with_no_terminal_names_nothing_undecided(self):
        from audit_core.modelcheck.ctl import Fsm, check_no_permanent_lock
        fsm = Fsm(
            name="M", states=("open", "paused"),
            edges=(("open", "paused", "pause"), ("paused", "open", "unpause")),
            entry="open",
        )
        assert "undecidedTerminals" not in check_no_permanent_lock(fsm).to_dict()


# ── #3513 adversary_hypotheses ─────────────────────────────────────────────

class TestZeroLensesIsNotARun:
    """A pass that evaluated zero lenses is reported identically to one that
    evaluated all of them and found nothing."""

    def _run(self, actors, tmp_path):
        from audit_core.phases.p2_threat_modeling.adversary_hypotheses import (
            run_adversary_hypotheses,
        )
        return run_adversary_hypotheses(
            tmp_path, actors=actors, fingerprint={}, value_flow={},
            output_dir=tmp_path)

    def test_no_actors_degrades(self, tmp_path):
        out = self._run({"actors": []}, tmp_path)
        assert out["lensesEvaluated"] == 0
        assert out["status"] == "degraded"
        assert "no named actor" in out["notes"]
        assert "#3499" in out["notes"]

    def test_actors_that_match_no_lens_name_the_unmet_precondition(self, tmp_path):
        out = self._run({"actors": [{"name": "admin"}]}, tmp_path)
        assert out["status"] == "degraded"
        assert "collusion needs >=2 named parties" in out["notes"]

    def test_a_real_surface_still_runs(self, tmp_path):
        out = self._run({"actors": [
            {"name": "admin", "privileged": True},
            {"name": "user", "permissionless": True},
        ]}, tmp_path)
        assert out["lensesEvaluated"] >= 1
        assert out["status"] == "run"

    def test_no_actors_artifact_at_all_is_still_planned(self, tmp_path):
        from audit_core.phases.p2_threat_modeling.adversary_hypotheses import (
            run_adversary_hypotheses,
        )
        out = run_adversary_hypotheses(
            tmp_path, actors=None, fingerprint={}, value_flow={},
            output_dir=tmp_path)
        assert out["status"] == "planned"
