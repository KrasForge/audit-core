"""The economics lane runs where its output is consumed. (#3545, #3546, #3548)

Five tools sat in p6 doing three different jobs, and only one of those jobs was
p6's:

- **Hypothesis generation** — *which* attack shapes apply here? That is an input
  to choosing which findings get a PoC, so in p6 it arrived after the decision it
  should inform and could only confirm choices already made. → p2 (#3545)
- **Profitability modelling** — is *this* attack net-profitable? Needs attacker
  capital, gas profile and flash-loan availability, none concrete until the PoC
  exists. → stays in p6.
- **Ranking** — how does profitability weight severity? Profitability IS
  likelihood for a rational attacker, so this is one of the two axes p7 already
  scores on. → p7 (#3546)

Model the economics where the PoC is; enumerate the shapes before the PoCs are
chosen; rank where severity is decided.
"""

from __future__ import annotations

import pytest

from audit_core.phase_surface import TOOLS
from audit_core.phases.p6_exploit_development.exploit_frontier import (
    build_exploit_frontier,
    proven_single_step_exploits,
)

_PHASE = {name: phase for name, _cli, phase in TOOLS}


class TestPhaseAssignment:

    def test_enumeration_runs_before_the_poc_set_is_chosen(self):
        assert _PHASE["economic_attack_paths"] == "p2", (
            "in p6 it lands after the decision it should inform"
        )

    def test_ranking_runs_where_severity_is_decided(self):
        assert _PHASE["economic_optimum"] == "p7"
        assert _PHASE["exploit_frontier"] == "p7"

    def test_profitability_modelling_stays_with_the_poc(self):
        assert _PHASE["economic_modeling"] == "p6", (
            "net profitability needs attacker capital and gas profile, neither "
            "concrete until the PoC exists; moving it earlier makes it "
            "speculation"
        )
        assert _PHASE["profitability_ledger"] == "p6"

    def test_incentive_sim_is_left_where_it_was(self):
        """#3547 offered three options and named the SPLIT as the best fit: p2
        enumerates the incentive surfaces, p5 exercises them. That split is what
        `_activates` already implements, so the resolution is to make the
        enumeration side legible (`activatedBy` / `enumeratedBy`), not to move
        the simulation out of the phase that drives it."""
        assert _PHASE["incentive_sim"] == "p5"

    def test_the_enumeration_sits_with_its_p2_neighbours(self):
        assert _PHASE["adversary_hypotheses"] == "p2"
        assert _PHASE["attack_scenarios"] == "p2"


# ── #3546 — a frontier is over the exploit set, not the chain set ───────


_PROVEN = {"findings": [
    {"id": "C-01", "title": "post-maturity mint then redeem",
     "severity": "critical",
     "poc": {"file": "test/S3.t.sol", "verified": True}},
    {"id": "M-04", "title": "splitUnderlying residue mint",
     "severity": "medium",
     "poc": {"file": "test/M4.t.sol", "verified": False}},
]}

_LEDGER = {"entries": [
    {"assumption": "post-maturity mint then redeem", "attackProfit": 1912.0,
     "attackCost": 0.0, "confidence": "high"},
]}


@pytest.mark.usefixtures("reference_logos")
class TestSingleStepExploitsAreRanked:

    def test_a_proven_finding_becomes_a_frontier_candidate(self):
        rows = proven_single_step_exploits(_PROVEN)
        assert [r["id"] for r in rows] == ["C-01"], (
            "the four exploits that mattered on the reported run were all "
            "single-step, and the frontier saw none of them"
        )
        assert rows[0]["singleStep"] is True

    def test_an_unverified_poc_is_not_ranked(self):
        """Putting an undemonstrated exploit on a trade-off surface ranks it
        against ones that were demonstrated."""
        rows = proven_single_step_exploits(
            {"findings": [{"id": "X", "poc": {"file": "e.t.sol",
                                              "scaffold": True}}]})
        assert rows == []

    def test_malformed_input_is_a_no_op(self):
        for junk in (None, {}, {"findings": "nope"}, {"findings": [None, 3]}):
            assert proven_single_step_exploits(junk) == []

    def test_the_frontier_ranks_findings_with_no_chains_at_all(self):
        result = build_exploit_frontier(None, _LEDGER, _PROVEN)
        assert result.status == "run", (
            "a target whose exploits are all single-step used to skip with "
            "'there is nothing to rank'"
        )
        assert result.exploitsConsidered == 1
        assert [e.id for e in result.entries] == ["C-01"]

    def test_chains_and_findings_rank_against_each_other(self):
        chains = {"chains": [
            {"id": "CH-1", "title": "post-maturity mint then redeem",
             "combinedSeverity": "high", "steps": [{"a": 1}, {"b": 2}]},
        ]}
        result = build_exploit_frontier(chains, _LEDGER, _PROVEN)
        assert result.exploitsConsidered == 2
        assert {e.id for e in result.entries} == {"CH-1", "C-01"}

    def test_no_findings_reads_exactly_as_before(self):
        chains = {"chains": [
            {"id": "CH-1", "title": "post-maturity mint then redeem",
             "combinedSeverity": "high", "steps": [{"a": 1}]},
        ]}
        assert build_exploit_frontier(chains, _LEDGER).exploitsConsidered == 1
        assert build_exploit_frontier(None, _LEDGER).status == "skipped"
