"""#3547 — p2 enumerates the incentive surfaces, p5 exercises them.

Filed after a full `/audit` on Web3Bugs 039 (Code4rena Swivel, Sept 2021), where
the three real incentive findings — an unincentivized permissionless
`matureMarket`, an unbounded admin fee outside the signed order, and two fill
routes that mis-route it — were all static properties of the design, found by the
p2/p4 reasoning lanes. None needed a simulation, which prompted the question of
whether `incentive_sim` belongs in p5 at all.

It does. The split the issue named as its best-fitting option is the one already
built: `_activates` routes on a p2 class-22 row OR a p1 category OR a p1
value-flow marker, exactly the enumerate-then-drive shape p2's invariants have
with p5's fuzz campaign. What the issue was looking at was a run where all three
were empty and the tool reported zeros anyway (#3529).

What was missing is that the artefact could not tell the two apart. A template
the p2 threat model NAMED and a template the protocol's category merely suggested
produced identical rows, so a category-level guess read as a design finding. That
is what these tests pin.
"""

from __future__ import annotations

from audit_core.phases.p5_dynamic_analysis.incentive_simulation import (
    _TEMPLATES,
    activation_routes,
    enumeration_note,
    run_incentive_simulation,
)


def _template(bug_class: str):
    return next(t for t in _TEMPLATES if t.bug_class == bug_class)


class TestActivationRoutes:

    def test_a_p2_row_is_reported_first(self):
        """Strongest evidence first: p2 named it, so `category` never speaks for
        a row the design was actually shown to exhibit."""
        t = _TEMPLATES[0]
        routes = activation_routes(
            t, next(iter(t.categories)), {t.bug_class}, "")
        assert routes[0] == "threat-model"
        assert "category" in routes

    def test_recon_alone_says_recon(self):
        t = _TEMPLATES[0]
        assert activation_routes(
            t, next(iter(t.categories)), set(), "") == ["category"]

    def test_a_value_flow_marker_is_its_own_route(self):
        t = next(t for t in _TEMPLATES if t.markers)
        assert activation_routes(
            t, "", set(), next(iter(t.markers))) == ["value-flow"]

    def test_nothing_enumerated_is_nothing_run(self):
        assert activation_routes(_TEMPLATES[0], "", set(), "") == []


class TestEnumerationNote:

    def test_a_p2_contribution_is_counted(self):
        note = enumeration_note(
            {"threat-model": 2, "category": 3, "value-flow": 0}, 4)
        assert "2 of 4" in note
        assert "the design itself" in note

    def test_recon_only_names_the_p2_gap(self):
        """The load-bearing case: the templates that fired are the ones the
        protocol's TYPE suggests, not the ones its DESIGN exhibits."""
        note = enumeration_note(
            {"threat-model": 0, "category": 5, "value-flow": 1}, 5)
        assert "NO class-22 row" in note
        assert "not ones its design was shown to exhibit" in note
        assert "p2 gap" in note

    def test_an_empty_search_says_nothing_was_exercised(self):
        note = enumeration_note(
            {"threat-model": 0, "category": 0, "value-flow": 0}, 0)
        assert "nothing was exercised" in note
        assert "empty threat model" in note

    def test_a_route_that_let_nothing_in_is_not_listed(self):
        note = enumeration_note(
            {"threat-model": 1, "category": 0, "value-flow": 0}, 1)
        assert "value-flow: 0" not in note
        assert "category: 0" not in note


class TestTheArtefactCarriesIt:

    def test_a_recon_only_run_is_marked_as_one(self, tmp_path):
        result = run_incentive_simulation(
            tmp_path, fingerprint={"category": "lending"}, skip_tools=True)
        assert result["enumeratedBy"]["threat-model"] == 0
        assert result["templatesEvaluated"] > 0
        assert "p2 gap" in result["notes"]
        assert all(
            "threat-model" not in s["activatedBy"] for s in result["strategies"])

    def test_a_p2_named_row_carries_its_provenance(self, tmp_path):
        t = _template("22.4")
        result = run_incentive_simulation(
            tmp_path,
            fingerprint={"category": "unmatched-protocol-type"},
            threat_model={"topBugClasses": [{"bugClass": t.bug_class}]},
            skip_tools=True,
        )
        assert result["enumeratedBy"]["threat-model"] >= 1
        named = [s for s in result["strategies"]
                 if "threat-model" in s["activatedBy"]]
        assert named, "the row p2 named has to be distinguishable in the artefact"
        assert "the design itself" in result["notes"]

    def test_the_totals_reconcile_against_the_evaluated_count(self, tmp_path):
        """`enumeratedBy` counts ROUTES, not templates, so a template enumerated
        twice is counted twice — the sum is a floor on the evaluated count, and
        every evaluated template got in on at least one route."""
        result = run_incentive_simulation(
            tmp_path, fingerprint={"category": "lending"},
            threat_model={"topBugClasses": [{"bugClass": "22.4"}]}, skip_tools=True)
        assert (sum(result["enumeratedBy"].values())
                >= result["templatesEvaluated"] > 0)
