"""Mutation kill-rate as the evaluation axis for generated invariants. (#3372)

`mutation_testing` measures the TARGET's test-suite adequacy. This measures
audit-core's own derivation layer: seed a fault, ask whether a *derived*
invariant catches it. Corpus recall (#3305) is bounded by corpus coverage (92 of
102 Web3Bugs targets unrun); kill-rate is not, so it is the axis that works on
any target at all.

The traps these pin down, in order of how badly each would lie:

1. A property that is already red scores every mutant as killed.
2. An unmeasured run reported as 0% reads as "our invariants catch nothing".
3. A kill credited to a harness that never ran.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from audit_core.phases.p5_dynamic_analysis.invariant_kill_rate import (
    HarnessProperty,
    bench_metric,
    build_gate,
    cross_check_discharge,
    harness_properties,
    killers,
    method_labels,
    parse_forge_test_status,
    run_invariant_kill_rate,
    scorable_properties,
    score_methods,
)

# ── pure core ───────────────────────────────────────────────────────────────


class TestParseForgeTestStatus:
    RAW = json.dumps({
        "test/audit-core/ConsolidatedInvariants.t.sol:ConsolidatedInvariants": {
            "test_results": {
                "invariant_supplyConserved()": {"status": "Success"},
                "invariant_kNeverDecreases()": {"status": "Failure"},
            },
        },
    })

    def test_maps_bare_function_names_to_pass_fail(self):
        # Keyed by the bare name because that is what ties a harness result back
        # to the property that generated it; the JSON key carries the signature.
        assert parse_forge_test_status(self.RAW) == {
            "invariant_supplyConserved": "pass",
            "invariant_kNeverDecreases": "fail",
        }

    def test_a_fuzz_signature_is_stripped_to_the_name(self):
        raw = json.dumps({"s": {"test_results": {
            "invariant_x(uint256,address)": {"status": "Success"}}}})
        assert parse_forge_test_status(raw) == {"invariant_x": "pass"}

    def test_the_list_shape_is_accepted(self):
        raw = json.dumps({"s": {"test_results": [
            {"test": "invariant_y()", "status": "Failure"}]}})
        assert parse_forge_test_status(raw) == {"invariant_y": "fail"}

    @pytest.mark.parametrize("raw", ["", "   ", "not json", "[]", "null"])
    def test_unparseable_output_yields_nothing_measured(self, raw):
        # A mutant whose run produced nothing readable is NOT MEASURED.
        # Inventing "no invariant killed it" from a parse failure would fill the
        # derivation-gap list with phantoms.
        assert parse_forge_test_status(raw) == {}


class TestMethodAttribution:
    CONSOLIDATED = {"invariants": [
        {"id": "I-1", "sources": [
            {"artifact": "p5_dynamic_analysis/invariant-derivation.json", "id": "D-1"}]},
        {"id": "I-2", "sources": [
            {"artifact": "p2_threat_modeling/invariants.json", "id": "T-9"}]},
        {"id": "I-3", "sources": []},
    ]}
    DERIVATION = {"candidateInvariants": [
        {"id": "D-1", "family": "accounting-conservation"}]}

    def test_a_derivation_sourced_invariant_carries_its_family(self):
        # "invariant-derivation.json" is too coarse to gate on: every
        # #3351-#3366 method lands in that one file, so the family is what
        # actually distinguishes one method from the next.
        labels = method_labels(self.CONSOLIDATED, self.DERIVATION)
        assert labels["I-1"] == ("invariant-derivation:accounting-conservation",)

    def test_other_sources_are_labelled_by_their_artefact(self):
        labels = method_labels(self.CONSOLIDATED, self.DERIVATION)
        assert labels["I-2"] == ("invariants",)

    def test_a_source_less_invariant_is_unattributed_not_dropped(self):
        labels = method_labels(self.CONSOLIDATED, self.DERIVATION)
        assert labels["I-3"] == ("unattributed",)

    def test_absent_artefacts_degrade_to_no_labels(self):
        assert method_labels(None, None) == {}


class TestScorableProperties:
    def test_a_property_that_is_red_on_the_original_is_excluded(self):
        # THE load-bearing gate. A permanently-red property "kills" every
        # mutant, and the resulting 100% is a number about nothing — the same
        # trap `_forge_suite_is_green` closes for the adequacy score.
        props = [HarnessProperty("I-1", "invariant_a"),
                 HarnessProperty("I-2", "invariant_b")]
        keep, excluded = scorable_properties(
            props, {"invariant_a": "pass", "invariant_b": "fail"})
        assert [p.id for p in keep] == ["I-1"]
        assert excluded[0]["id"] == "I-2"
        assert "unmutated" in excluded[0]["reason"]

    def test_a_regression_property_is_excluded_by_construction(self):
        # Emitted as a fix-branch gate and EXPECTED to fail on the audited
        # commit. Counting that failure as a kill would score the derivation
        # layer on properties a PoC already proved violable.
        props = [HarnessProperty("I-1", "invariant_a", evidence="proven-violable")]
        keep, excluded = scorable_properties(props, {"invariant_a": "fail"})
        assert keep == []
        assert "regression property" in excluded[0]["reason"]

    def test_a_property_that_never_ran_is_excluded_with_a_reason(self):
        props = [HarnessProperty("I-1", "invariant_a")]
        keep, excluded = scorable_properties(props, {})
        assert keep == []
        assert "no observation" in excluded[0]["reason"]


class TestKillers:
    PROPS = [HarnessProperty("I-1", "invariant_a"), HarnessProperty("I-2", "invariant_b")]

    def test_a_failure_on_the_mutant_is_a_kill(self):
        assert killers(self.PROPS, {"invariant_a": "fail", "invariant_b": "pass"}) \
            == ["I-1"]

    def test_a_property_that_did_not_run_is_not_a_kill(self):
        # A harness that failed to compile under the mutation reports nothing;
        # reading silence as a kill credits the derivation layer for the
        # compiler's work.
        assert killers(self.PROPS, {}) == []


class TestScoreMethods:
    def test_kills_roll_up_per_method(self):
        props = [
            HarnessProperty("I-1", "a", methods=("derivation:acct",)),
            HarnessProperty("I-2", "b", methods=("derivation:acct",)),
            HarnessProperty("I-3", "c", methods=("invariants",)),
        ]
        rows = {m.method: m for m in score_methods(props, {"I-1": 3, "I-2": 1}, 10)}
        assert rows["derivation:acct"].mutantsKilled == 4
        assert rows["derivation:acct"].killRate == 0.4
        assert rows["invariants"].mutantsKilled == 0

    def test_nothing_executed_means_unmeasured_not_zero(self):
        props = [HarnessProperty("I-1", "a", methods=("m",))]
        assert score_methods(props, {}, 0)[0].killRate is None


class TestGate:
    def test_an_unmeasured_method_fails_the_gate(self):
        # The #3304 parallel: a method with no number must not ship on a zero
        # nobody produced.
        rows = score_methods([HarnessProperty("I-1", "a", methods=("m",))], {}, 0)
        gate = build_gate(rows)
        assert gate["methodsUnmeasured"] == ["m"]
        assert gate["satisfied"] is False

    def test_a_measured_method_satisfies_it(self):
        rows = score_methods([HarnessProperty("I-1", "a", methods=("m",))],
                             {"I-1": 2}, 4)
        gate = build_gate(rows)
        assert gate["methodsMeasured"] == ["m"]
        assert gate["satisfied"] is True


class TestDischargeCrossCheck:
    def test_a_tautology_that_kills_is_flagged(self):
        # Discharge proved it checks nothing, so it must kill zero. Killing
        # something means one of the two passes is wrong.
        rows = cross_check_discharge(
            {"verdicts": [{"id": "I-1", "verdict": "tautology"}]}, {"I-1": 3}, 10)
        assert rows[0].divergence is True
        assert "checks nothing" in rows[0].note

    def test_a_tautology_that_kills_nothing_agrees(self):
        rows = cross_check_discharge(
            {"verdicts": [{"id": "I-1", "verdict": "tautology"}]}, {"I-1": 0}, 10)
        assert rows[0].divergence is False

    def test_a_contingent_that_kills_nothing_is_flagged(self):
        rows = cross_check_discharge(
            {"verdicts": [{"id": "I-1", "verdict": "contingent"}]}, {"I-1": 0}, 10)
        assert rows[0].divergence is True

    def test_a_contingent_that_kills_agrees(self):
        rows = cross_check_discharge(
            {"verdicts": [{"id": "I-1", "verdict": "contingent"}]}, {"I-1": 2}, 10)
        assert rows[0].divergence is False

    def test_no_measurement_means_no_cross_check(self):
        # With zero mutants executed every invariant "kills nothing", so every
        # contingent would be flagged. That is an artefact of not measuring.
        assert cross_check_discharge(
            {"verdicts": [{"id": "I-1", "verdict": "contingent"}]}, {"I-1": 0}, 0) == []

    def test_an_invariant_the_harness_never_scored_is_skipped(self):
        assert cross_check_discharge(
            {"verdicts": [{"id": "I-9", "verdict": "tautology"}]}, {"I-1": 0}, 5) == []


class TestBenchMetric:
    def test_an_unmeasured_run_contributes_no_number(self):
        assert bench_metric({"invariantKillRate": None}) is None
        assert bench_metric(None) is None

    def test_the_metric_declares_its_corpus_independence(self):
        m = bench_metric({
            "invariantKillRate": 0.5, "mutantsScored": 10, "mutantsKilled": 5,
            "invariantsScored": 3, "perMethod": [{"method": "m", "killRate": 0.5}],
        })
        assert m["corpusIndependent"] is True
        assert m["labelledBugsRequired"] is False
        assert m["byMethod"] == [{"method": "m", "killRate": 0.5}]


# ── the offline-first shell ─────────────────────────────────────────────────


_SUITE = {
    "status": "generated",
    "testDir": "/repo/test/audit-core",
    "files": [{"path": "ConsolidatedInvariants.t.sol", "engine": "foundry"}],
    "properties": [
        {"id": "I-1", "function": "invariant_supplyConserved", "evidence": ""},
    ],
}
_MUTATION = {"mutants": [
    {"id": "M0001", "file": "src/Vault.sol", "line": 12, "operator": "ROR",
     "original": ">=", "mutated": "<=", "snippet": "require(a >= b);"},
]}


class TestDegradation:
    def test_no_forge_still_emits_the_plan_and_says_why(self, tmp_path):
        with patch("audit_core.runner.which", return_value=None):
            r = run_invariant_kill_rate(tmp_path, mutation=_MUTATION, suite=_SUITE)
        assert r.status == "planned"
        assert r.invariantKillRate is None       # unmeasured, never zero
        assert r.skippedReason == "forge is not installed"
        assert r.mutantsPlanned == 1
        assert r.invariantsPlanned == 1
        # "which invariants WOULD run" is part of the offline output.
        assert [p.invariantId for p in r.perInvariant] == ["I-1"]
        assert "UNMEASURED, not zero" in r.notes

    def test_skip_tools_is_a_recorded_reason(self, tmp_path):
        r = run_invariant_kill_rate(
            tmp_path, mutation=_MUTATION, suite=_SUITE, skip_tools=True)
        assert r.status == "planned"
        assert "skip_tools" in r.skippedReason

    def test_no_generated_invariants_is_its_own_status(self, tmp_path):
        r = run_invariant_kill_rate(tmp_path, mutation=_MUTATION, suite=None)
        assert r.status == "no-invariants"
        assert r.invariantKillRate is None

    def test_no_mutants_is_its_own_status(self, tmp_path):
        r = run_invariant_kill_rate(tmp_path, mutation=None, suite=_SUITE)
        assert r.status == "no-mutants"

    def test_a_non_foundry_target_degrades_with_a_reason(self, tmp_path):
        with patch("audit_core.runner.which", return_value="/usr/bin/forge"):
            r = run_invariant_kill_rate(tmp_path, mutation=_MUTATION, suite=_SUITE)
        assert r.status == "planned"
        assert "Foundry project" in r.skippedReason

    def test_every_degraded_result_is_marked_degraded(self, tmp_path):
        r = run_invariant_kill_rate(
            tmp_path, mutation=_MUTATION, suite=_SUITE, skip_tools=True)
        assert r.degraded is True


class TestCampaign:
    def _repo(self, tmp_path: Path) -> Path:
        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text(
            "contract Vault {\n" + "\n" * 10 + "    require(a >= b);\n}\n")
        # The harness pair as `invariant_suite` writes it. The concrete binder
        # has to be on disk: the campaign runs THAT, never the abstract half.
        # (#3372)
        _write_generated_harness(tmp_path, bound_body="        return new V();")
        return tmp_path

    def _suite(self, repo: Path) -> dict:
        return {**_SUITE, "testDir": str(repo / "test" / "audit-core")}

    def test_a_killed_mutant_is_attributed_to_the_invariant_that_killed_it(
            self, tmp_path):
        repo = self._repo(tmp_path)
        # Baseline green, mutant red: the mutant is killed by invariant I-1.
        runs = [
            {"invariant_supplyConserved": "pass"},   # baseline
            {"invariant_supplyConserved": "fail"},   # under the mutant
        ]
        with patch("audit_core.runner.which", return_value="/usr/bin/forge"), \
             patch("audit_core.phases.p5_dynamic_analysis.invariant_kill_rate."
                   "_run_harness", side_effect=[(r, "", 0.0) for r in runs]):
            r = run_invariant_kill_rate(
                repo, mutation=_MUTATION, suite=self._suite(repo))
        assert r.status == "run"
        assert r.mutantsScored == 1
        assert r.mutantsKilled == 1
        assert r.invariantKillRate == 1.0
        assert r.perMutant[0].killedBy == ["I-1"]
        assert r.perInvariant[0].mutantsKilled == 1

    def test_a_mutant_no_invariant_kills_is_a_derivation_gap(self, tmp_path):
        repo = self._repo(tmp_path)
        with patch("audit_core.runner.which", return_value="/usr/bin/forge"), \
             patch("audit_core.phases.p5_dynamic_analysis.invariant_kill_rate."
                   "_run_harness",
                   side_effect=[({"invariant_supplyConserved": "pass"}, "", 0.0)] * 2):
            r = run_invariant_kill_rate(
                repo, mutation=_MUTATION, suite=self._suite(repo))
        assert r.mutantsKilled == 0
        assert r.invariantKillRate == 0.0
        assert [m.mutantId for m in r.unkilled] == ["M0001"]
        assert "coverage gap in the DERIVATION" in r.notes

    def test_a_red_baseline_property_cannot_score_anything(self, tmp_path):
        # Without this gate a permanently-red property reports a perfect
        # kill-rate while measuring nothing at all.
        repo = self._repo(tmp_path)
        with patch("audit_core.runner.which", return_value="/usr/bin/forge"), \
             patch("audit_core.phases.p5_dynamic_analysis.invariant_kill_rate."
                   "_run_harness",
                   return_value=({"invariant_supplyConserved": "fail"}, "", 0.0)):
            r = run_invariant_kill_rate(
                repo, mutation=_MUTATION, suite=self._suite(repo))
        assert r.status == "planned"
        assert r.invariantKillRate is None
        assert "HOLDS on the unmutated tree" in r.skippedReason
        assert r.excludedInvariants[0]["id"] == "I-1"

    def test_the_source_is_restored_after_the_campaign(self, tmp_path):
        repo = self._repo(tmp_path)
        before = (repo / "src" / "Vault.sol").read_text()
        with patch("audit_core.runner.which", return_value="/usr/bin/forge"), \
             patch("audit_core.phases.p5_dynamic_analysis.invariant_kill_rate."
                   "_run_harness",
                   return_value=({"invariant_supplyConserved": "pass"}, "", 0.0)):
            run_invariant_kill_rate(
                repo, mutation=_MUTATION, suite=self._suite(repo))
        # A mutated contract left behind would corrupt every later phase.
        assert (repo / "src" / "Vault.sol").read_text() == before

    def test_a_mutant_that_does_not_apply_is_not_scored(self, tmp_path):
        repo = self._repo(tmp_path)
        stale = {"mutants": [{**_MUTATION["mutants"][0], "line": 999}]}
        with patch("audit_core.runner.which", return_value="/usr/bin/forge"), \
             patch("audit_core.phases.p5_dynamic_analysis.invariant_kill_rate."
                   "_run_harness",
                   return_value=({"invariant_supplyConserved": "pass"}, "", 0.0)):
            r = run_invariant_kill_rate(
                repo, mutation=stale, suite=self._suite(repo))
        assert r.perMutant[0].status == "unapplied"
        assert r.mutantsScored == 0

    def test_an_unreadable_baseline_run_is_unmeasured(self, tmp_path):
        repo = self._repo(tmp_path)
        with patch("audit_core.runner.which", return_value="/usr/bin/forge"), \
             patch("audit_core.phases.p5_dynamic_analysis.invariant_kill_rate."
                   "_run_harness", return_value=({}, "timed out", 0.0)):
            r = run_invariant_kill_rate(
                repo, mutation=_MUTATION, suite=self._suite(repo))
        assert r.status == "planned"
        assert "baseline" in r.skippedReason

    def test_the_discharge_cross_check_runs_on_a_real_campaign(self, tmp_path):
        repo = self._repo(tmp_path)
        with patch("audit_core.runner.which", return_value="/usr/bin/forge"), \
             patch("audit_core.phases.p5_dynamic_analysis.invariant_kill_rate."
                   "_run_harness",
                   side_effect=[({"invariant_supplyConserved": "pass"}, "", 0.0),
                                ({"invariant_supplyConserved": "fail"}, "", 0.0)]):
            r = run_invariant_kill_rate(
                repo, mutation=_MUTATION, suite=self._suite(repo),
                discharge={"verdicts": [{"id": "I-1", "verdict": "tautology"}]})
        # Discharge said it checks nothing; it killed a mutant. Flag, do not
        # decide which pass is wrong.
        assert r.dischargeCrossCheck[0].divergence is True


#: A suite artefact shaped like the one `invariant_suite` writes.
def _suite_artefact(tmp_path: Path) -> dict:
    return {
        "testDir": str(tmp_path / "test" / "audit-core"),
        "files": [
            {"path": "EchidnaConsolidated.sol", "engine": "echidna"},
            {"path": "ConsolidatedInvariants.t.sol", "engine": "foundry"},
            {"path": "ConsolidatedInvariantsBound.t.sol", "engine": "regression"},
        ],
    }


def _write_generated_harness(tmp_path: Path, *, bound_body: str) -> Path:
    """The two files `invariant_suite` emits, as it emits them."""
    d = tmp_path / "test" / "audit-core"
    d.mkdir(parents=True, exist_ok=True)
    (tmp_path / "foundry.toml").write_text('[profile.default]\ntest = "test"\n')
    (d / "ConsolidatedInvariants.t.sol").write_text(
        "/// @dev Bind it by implementing the one hook, e.g.\n"
        "///        contract MyInvariants is ConsolidatedInvariants {\n"
        "///        }\n"
        "abstract contract ConsolidatedInvariants is StdInvariant, Test {\n"
        "    function invariant_INV_001() public {}\n}\n")
    (d / "ConsolidatedInvariantsBound.t.sol").write_text(
        "contract ConsolidatedInvariantsBound is ConsolidatedInvariants {\n"
        f"    function _deployTarget() internal override returns (V) {{\n{bound_body}\n    }}\n}}\n")
    return d


class TestHarnessMatchPath:
    """#3372: the router pointed `--match-path` at an ABSTRACT contract.

    `render_foundry` emits `ConsolidatedInvariants` abstract over a
    `_deployTarget()` hook, and `forge test` instantiates nothing abstract, so
    the baseline collected 0 tests on every target and the kill-rate could never
    be measured on audit-core's own harness.
    """

    def test_the_abstract_harness_is_never_the_match_path(self, tmp_path):
        from audit_core.phases.p5_dynamic_analysis.invariant_kill_rate import (
            _harness_match_path,
        )

        _write_generated_harness(tmp_path, bound_body="        return new V();")
        path, reason = _harness_match_path(tmp_path, _suite_artefact(tmp_path))
        assert path.endswith("ConsolidatedInvariantsBound.t.sol")
        assert not reason

    def test_an_implemented_binder_outranks_the_unimplemented_stub(self, tmp_path):
        # The generated binder REVERTS until someone writes the fixture, so
        # running it measures the revert. An auditor's own binding elsewhere in
        # the test tree is the file with something to score.
        from audit_core.phases.p5_dynamic_analysis.invariant_kill_rate import (
            _harness_match_path,
        )
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            BIND_REVERT,
        )

        d = _write_generated_harness(
            tmp_path, bound_body=f'        revert("{BIND_REVERT}");')
        (d.parent / "BindConsolidated.t.sol").write_text(
            "contract BindConsolidated is ConsolidatedInvariants, Fixture {\n"
            "    function _deployTarget() internal override returns (V) {\n"
            "        return _deploySystem();\n    }\n}\n")
        path, _ = _harness_match_path(tmp_path, _suite_artefact(tmp_path))
        assert path.endswith("BindConsolidated.t.sol")

    def test_no_concrete_subclass_says_so_instead_of_matching_nothing(self, tmp_path):
        # Reporting "matched no test" blamed the glob. The cause is that the
        # suite is UNBOUND, which is what an auditor has to act on.
        from audit_core.phases.p5_dynamic_analysis.invariant_kill_rate import (
            _harness_match_path,
        )

        d = tmp_path / "test" / "audit-core"
        d.mkdir(parents=True)
        (tmp_path / "foundry.toml").write_text('[profile.default]\ntest = "test"\n')
        (d / "ConsolidatedInvariants.t.sol").write_text(
            "abstract contract ConsolidatedInvariants is StdInvariant, Test {}\n")
        path, reason = _harness_match_path(tmp_path, _suite_artefact(tmp_path))
        assert path == ""
        assert "abstract" in reason and "_deployTarget" in reason

    def test_a_suite_with_no_foundry_file_matches_nothing(self, tmp_path):
        from audit_core.phases.p5_dynamic_analysis.invariant_kill_rate import (
            _harness_match_path,
        )

        path, reason = _harness_match_path(tmp_path, {"testDir": "x", "files": []})
        assert path == ""
        assert "no Foundry harness file" in reason


class TestHarnessProperties:

    def test_properties_carry_their_methods(self):
        props = harness_properties(_SUITE, {"I-1": ("derivation:acct",)})
        assert props[0].methods == ("derivation:acct",)

    def test_a_property_with_no_function_is_dropped(self):
        assert harness_properties({"properties": [{"id": "I-1"}]}, {}) == []


class TestBugbenchFold:
    def test_kill_rate_is_reported_for_a_target_with_no_labelled_bugs(self, tmp_path):
        # The corpus-independence proof: a run that is not a corpus target at
        # all still contributes a number, where recall is undefined.
        from audit_core.bugbench import collect_kill_rates

        out = tmp_path / "unlabelled" / "p5_dynamic_analysis"
        out.mkdir(parents=True)
        (out / "invariant-kill-rate.json").write_text(json.dumps({
            "invariantKillRate": 0.75, "mutantsScored": 8, "mutantsKilled": 6,
            "invariantsScored": 4, "perMethod": [],
        }))

        rolled = collect_kill_rates({"unlabelled": tmp_path / "unlabelled"}, {})
        assert rolled["killRate"] == 0.75
        assert rolled["byTarget"][0]["inCorpus"] is False
        assert rolled["byTarget"][0]["labelledBugs"] == 0
        assert any("no labelled bugs" in n for n in rolled["notes"])

    def test_an_unmeasured_run_contributes_nothing(self, tmp_path):
        from audit_core.bugbench import collect_kill_rates

        out = tmp_path / "t" / "p5_dynamic_analysis"
        out.mkdir(parents=True)
        (out / "invariant-kill-rate.json").write_text(
            json.dumps({"invariantKillRate": None}))
        assert collect_kill_rates({"t": tmp_path / "t"}, {}) == {}

    def test_a_missing_artefact_is_not_an_error(self, tmp_path):
        from audit_core.bugbench import collect_kill_rates

        assert collect_kill_rates({"t": tmp_path / "nope"}, {}) == {}


class TestRendering:
    def test_an_unmeasured_run_renders_as_unmeasured_not_zero(self, tmp_path):
        from audit_core.render import render

        r = run_invariant_kill_rate(
            tmp_path, mutation=_MUTATION, suite=_SUITE, skip_tools=True)
        md = render("invariant-kill-rate.json", r.to_dict())
        assert "UNMEASURED" in md
        assert "0.0%" not in md


class TestKillRateRunsOffTheEngagementTree3819:
    """This pass seeds the same mutants, so it carried the same defect. (#3819)

    `mutation-test` and `invariant-kill-rate` share `applied_mutant`, and both
    used to hand it the engagement working tree. Fixing one and leaving the
    other is the failure this class exists to prevent: the observable damage
    (a concurrent p5 lane compiling a seeded fault as the target's own source)
    is identical whichever pass applied it.

    The assertion is made from INSIDE the harness run, while the mutant is
    applied. Checked afterwards, the `finally` restore hides the defect.
    """

    def _repo(self, tmp_path: Path) -> Path:
        repo = tmp_path / "target"
        repo.mkdir()
        src = repo / "src"
        src.mkdir()
        (src / "Vault.sol").write_text(
            "contract Vault {\n" + "\n" * 10 + "    require(a >= b);\n}\n")
        _write_generated_harness(repo, bound_body="        return new V();")
        return repo

    def test_the_mutant_is_applied_to_a_copy_not_to_the_target(self, tmp_path):
        repo = self._repo(tmp_path)
        source = repo / "src" / "Vault.sol"
        pristine = source.read_text()
        seen: list[tuple[Path, str, str]] = []

        def _harness(tree: Path, _match_path: str, _timeout: int | None = None):
            seen.append((tree, source.read_text(),
                         (tree / "src" / "Vault.sol").read_text()))
            return {"invariant_supplyConserved": "pass"}, "", 0.0

        with patch("audit_core.runner.which", return_value="/usr/bin/forge"), \
             patch("audit_core.phases.p5_dynamic_analysis.invariant_kill_rate."
                   "_run_harness", side_effect=_harness):
            r = run_invariant_kill_rate(
                repo, mutation=_MUTATION,
                suite={**_SUITE, "testDir": str(repo / "test" / "audit-core")})

        assert r.mutantsScored == 1, "the campaign must actually have run"
        assert len(seen) == 2, "one baseline run, one run under the mutant"
        for _tree, in_target, _in_copy in seen:
            assert in_target == pristine, (
                "the engagement tree carried a mutant while the harness ran"
            )
        for tree, _in_target, _in_copy in seen:
            assert tree != repo and repo not in tree.parents
        assert seen[1][2] != pristine, (
            "the mutant must really be applied in the tree the harness runs "
            "in, or this test passes against a campaign that mutates nothing"
        )
        assert not seen[0][0].exists(), "the copy must not outlive the campaign"

    def test_the_baseline_is_measured_in_the_same_tree_as_the_mutants(
            self, tmp_path):
        """A baseline read from one tree and mutants from another compares a
        mutant against a build that is not its own."""
        repo = self._repo(tmp_path)
        seen: list[Path] = []

        def _harness(tree: Path, _match_path: str, _timeout: int | None = None):
            seen.append(tree)
            return {"invariant_supplyConserved": "pass"}, "", 0.0

        with patch("audit_core.runner.which", return_value="/usr/bin/forge"), \
             patch("audit_core.phases.p5_dynamic_analysis.invariant_kill_rate."
                   "_run_harness", side_effect=_harness):
            run_invariant_kill_rate(
                repo, mutation=_MUTATION,
                suite={**_SUITE, "testDir": str(repo / "test" / "audit-core")})
        assert len(set(seen)) == 1 and seen[0] != repo

    def test_no_isolated_copy_means_unmeasured_not_in_place(self, tmp_path):
        repo = self._repo(tmp_path)
        pristine = (repo / "src" / "Vault.sol").read_text()

        def _forbidden(*_a, **_kw):
            raise AssertionError("no harness run without an isolated tree")

        with patch("audit_core.runner.which", return_value="/usr/bin/forge"), \
             patch("audit_core.phases.p5_dynamic_analysis.mutation_testing."
                   "_make_sandbox", return_value=(None, "no space left")), \
             patch("audit_core.phases.p5_dynamic_analysis.invariant_kill_rate."
                   "_run_harness", side_effect=_forbidden):
            r = run_invariant_kill_rate(
                repo, mutation=_MUTATION,
                suite={**_SUITE, "testDir": str(repo / "test" / "audit-core")})
        assert r.status == "planned"
        assert r.invariantKillRate is None       # unmeasured, never zero
        assert "no space left" in r.skippedReason
        assert (repo / "src" / "Vault.sol").read_text() == pristine


class TestHarnessCeilingAndIntensity3880:
    """The 180s ceiling and the unrecorded intensity, in the SECOND copy. (#3880)

    `mutation_testing` and this pass each carried their own `= 180` and each ran
    the baseline under it, so fixing one would have left the other reporting a
    large harness as one that "executed 0 tests" and scoring the derivation
    layer at an intensity nothing recorded.
    """

    def _repo(self, tmp_path: Path) -> Path:
        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text(
            "contract Vault {\n" + "\n" * 10 + "    require(a >= b);\n}\n")
        _write_generated_harness(tmp_path, bound_body="        return new V();")
        return tmp_path

    def _suite(self, repo: Path) -> dict:
        return {**_SUITE, "testDir": str(repo / "test" / "audit-core")}

    def test_the_ceiling_is_the_shared_one_and_not_a_second_180(self):
        from audit_core.phases.p5_dynamic_analysis import (
            invariant_kill_rate as ikr,
        )
        from audit_core.phases.p5_dynamic_analysis import mutation_testing as mt

        assert ikr._test_timeout() == mt.run_timeout()
        assert ikr._test_timeout() > mt._FORGE_TEST_TIMEOUT
        assert not hasattr(ikr, "_TEST_TIMEOUT"), (
            "a second copy of the constant is how one of them stays broken"
        )

    def test_each_mutant_is_bounded_by_the_measured_baseline(self, tmp_path):
        """Not by a constant: the baseline just ran the SAME harness."""
        repo = self._repo(tmp_path)
        seen: list[int | None] = []

        def _harness(_tree: Path, _match: str, timeout: int | None = None):
            seen.append(timeout)
            # 400s baseline, so every mutant may take up to 1200s.
            return {"invariant_supplyConserved": "pass"}, "", 400.0

        with patch("audit_core.runner.which", return_value="/usr/bin/forge"), \
             patch("audit_core.phases.p5_dynamic_analysis.invariant_kill_rate."
                   "_run_harness", side_effect=_harness):
            run_invariant_kill_rate(
                repo, mutation=_MUTATION, suite=self._suite(repo))
        assert seen[0] is None, "the baseline takes the baseline ceiling"
        assert seen[1:] == [1200] * len(seen[1:])

    def test_a_timed_out_baseline_is_not_reported_as_zero_tests(self, tmp_path):
        """It runs UNMUTATED, so it cannot be hung by a mutation. Calling it
        "executed 0 tests" named the wrong cause and sent the operator looking
        at `--match-path`."""
        from audit_core.phases.p5_dynamic_analysis import mutation_testing as mt

        repo = self._repo(tmp_path)
        with patch("audit_core.runner.which", return_value="/usr/bin/forge"), \
             patch("audit_core.phases.p5_dynamic_analysis.invariant_kill_rate."
                   "_run_harness",
                   return_value=({}, "timed out after 1800s", 1800.0)):
            r = run_invariant_kill_rate(
                repo, mutation=_MUTATION, suite=self._suite(repo))
        assert r.status == "planned"
        assert "executed 0 tests" not in r.skippedReason
        assert "timed out after 1800s" in r.skippedReason
        assert mt.TEST_TIMEOUT_VAR in r.skippedReason

    def test_the_intensity_reaches_the_kill_rate_artefact(self, tmp_path):
        repo = self._repo(tmp_path)

        class _Cfg:
            returncode = 0
            stdout = '{"fuzz": {"runs": 256}, "invariant": {"runs": 16, "depth": 25}}'
            stderr = ""

        with patch("audit_core.runner.which", return_value="/usr/bin/forge"), \
             patch("audit_core.runner.run", return_value=_Cfg()), \
             patch("audit_core.phases.p5_dynamic_analysis.invariant_kill_rate."
                   "_run_harness",
                   side_effect=[({"invariant_supplyConserved": "pass"}, "", 1.0),
                                ({"invariant_supplyConserved": "fail"}, "", 1.0)]):
            r = run_invariant_kill_rate(
                repo, mutation=_MUTATION, suite=self._suite(repo))
        assert r.invariantKillRate == 1.0
        assert r.campaignIntensity is not None
        assert r.campaignIntensity.invariantRuns == 16
        assert r.campaignIntensity.invariantDepth == 25
        assert "measured at fuzz 256 run(s), invariant 16x25" in r.notes
