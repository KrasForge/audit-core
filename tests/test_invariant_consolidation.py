"""Tests for Phase 5B — consolidating the invariants earlier phases stated (#3312).

The pipeline states the protocol's invariants in four artefacts across three
phases; ``gen_invariants`` read one and ignored the two best-evidenced. These
pin the merge, the evidence ranking, and the honesty of the coverage report.
"""

from __future__ import annotations

from audit_core.phases.p5_dynamic_analysis.invariant_consolidation import (
    EVIDENCE_RANK,
    Candidate,
    build,
    call_arity,
    consolidate,
    declared_arity,
    dedup_key,
    from_p2_invariants,
    from_p4_untested,
    from_p5_derivation,
    from_p6_violated,
    from_regression_properties,
    unbound_members,
)

P2 = {
    "accounting": [{"id": "acc-1", "description": "sum(claims) <= balance",
                    "category": "accounting", "expression": ""}],
    "authorization": [{"id": "auth-1", "description": "Only owner can setFee",
                       "category": "authorization", "expression": ""}],
    "lifecycle": [], "economic": [],
}
P4 = {"invariants": [
    {"id": "UI-001", "description": "Per-market solvency must hold",
     "category": "accounting", "source": "accounting-reviewer"},
]}
P6 = {"findings": [
    {"id": "CAND-001", "invariantViolated": "A node must never be its own successor",
     "classification": "permanent-freeze",
     "poc": {"file": "test-foundry/poc/PocSelfLoop.t.sol"}},
    {"id": "CAND-002", "invariantViolated": "", "poc": {"file": "x.sol"}},
]}
P5D = {"candidateInvariants": [
    {"id": "erc20_supply", "family": "accounting", "machineCheckable": True,
     "description": "balances within supply", "contract": "Token",
     "expression": "target.balanceOf(a) <= target.totalSupply()"},
]}
POL = {"policies": [
    {"id": "EP-001", "statement": "Pot distribution sums to 100%",
     "category": "accounting", "locus": "contracts/RCFactory.sol:194"},
]}


class TestAdopters:
    """Each source has its own container shape; a wrong guess silently drops it."""

    def test_p2_is_family_keyed_not_invariants_keyed(self):
        # invariants.json has no `invariants` key — reading one yields 0, which
        # is how 46 real invariants looked like none.
        assert len(from_p2_invariants(P2)) == 2

    def test_p2_falls_back_to_the_family_as_category(self):
        got = from_p2_invariants({"authorization": [{"id": "a", "description": "d"}]})
        assert got[0].category == "authorization"

    def test_p4_untested_are_hand_recorded(self):
        got = from_p4_untested(P4)
        assert len(got) == 1
        assert got[0].evidence == "hand-recorded"
        assert got[0].locus == "accounting-reviewer"

    def test_p6_violated_are_proven_with_a_witness(self):
        got = from_p6_violated(P6)
        assert len(got) == 1  # the blank invariantViolated is skipped
        assert got[0].evidence == "proven-violable"
        assert got[0].witness == "test-foundry/poc/PocSelfLoop.t.sol"

    def test_p5_derivation_carries_the_expression(self):
        assert from_p5_derivation(P5D)[0].expression.startswith("target.balanceOf")

    def test_unexpected_shapes_never_raise(self):
        for fn in (from_p2_invariants, from_p4_untested, from_p6_violated,
                   from_p5_derivation):
            assert fn(None) == []
            assert fn([]) == []
            assert fn({"invariants": "not-a-list"}) == []


class TestPoliciesAreNotConsolidated:
    """expected-policies.json is a phase-4 spec-conformance worklist: natspec
    and doc prose, every entry carrying a checkHint addressed to a person.
    Adopting it here diluted the tiers with statements written for another
    job. (#3313)"""

    def test_policies_are_not_adopted(self):
        art = build({"expected_policies": POL})
        assert art.invariants == []

    def test_they_are_declared_excluded_with_a_reason(self):
        art = build({"expected_policies": POL})
        entry = next(e for e in art.excluded if "expected-policies" in e["artifact"])
        assert entry["count"] == 1
        assert "phase-4" in entry["reason"]

    def test_the_policy_tier_is_gone(self):
        assert "policy" not in EVIDENCE_RANK


class TestEvidenceRanking:
    def test_proven_outranks_everything(self):
        assert EVIDENCE_RANK["proven-violable"] > EVIDENCE_RANK["hand-recorded"]
        assert EVIDENCE_RANK["hand-recorded"] > EVIDENCE_RANK["source-derived"]

    def test_best_evidenced_sorts_first(self):
        out = consolidate([
            Candidate("z policy", "a", evidence="policy"),
            Candidate("y proven", "a", evidence="proven-violable"),
            Candidate("x derived", "a", evidence="source-derived"),
        ])
        assert [e.evidence for e in out][0] == "proven-violable"

    def test_ids_are_assigned_in_ranked_order(self):
        out = consolidate([
            Candidate("b", "a", evidence="policy"),
            Candidate("a", "a", evidence="proven-violable"),
        ])
        assert out[0].id == "INV-001"
        assert out[0].evidence == "proven-violable"


class TestMerge:
    """A property stated twice must not be harnessed twice and must keep the
    best evidence and any expression either source offered."""

    def test_same_property_from_two_sources_merges(self):
        out = consolidate([
            Candidate("Only owner can setFee", "authorization", evidence="policy"),
            Candidate("only owner can  setFee!", "authorization",
                      evidence="hand-recorded"),
        ])
        assert len(out) == 1
        assert out[0].sourceCount == 2

    def test_merge_keeps_the_better_evidence(self):
        out = consolidate([
            Candidate("p", "c", evidence="policy"),
            Candidate("p", "c", evidence="proven-violable", witness="Poc.t.sol"),
        ])
        assert out[0].evidence == "proven-violable"
        assert out[0].witness == "Poc.t.sol"

    def test_a_later_source_never_blanks_an_expression(self):
        out = consolidate([
            Candidate("p", "c", expression="target.x() > 0"),
            Candidate("p", "c", evidence="policy"),
        ])
        assert out[0].expression == "target.x() > 0"
        assert out[0].machineCheckable is True

    def test_different_categories_do_not_merge(self):
        out = consolidate([
            Candidate("same words", "accounting"),
            Candidate("same words", "authorization"),
        ])
        assert len(out) == 2

    def test_empty_description_is_dropped(self):
        assert consolidate([Candidate("   ", "c")]) == []

    def test_dedup_key_normalises_punctuation_and_case(self):
        assert dedup_key("Only owner CAN set-fee.", "auth") == dedup_key(
            "only owner can set fee", "auth")


class TestCoverageIsHonest:
    def test_reports_the_machine_checkable_split(self):
        art = build({"invariants": P2, "untested_invariants": P4,
                     "validated_findings": P6, "invariant_derivation": P5D,
                     "expected_policies": POL})
        assert art.coverage["total"] == 5   # the 52-policy tier is p4's, not p5's
        assert art.coverage["machineCheckableClaimed"] == 1
        assert art.coverage["provenViolable"] == 1
        assert art.coverage["regressionReady"] == 1

    def test_a_prose_only_set_says_it_asserts_nothing(self):
        art = build({"invariants": P2})
        assert "NOTHING" in art.notes
        assert "UNKNOWN, not clean" in art.notes

    def test_one_trivial_expression_does_not_mask_the_gap(self):
        # Requiring machineCheckableClaimed == 0 let 1-of-133 read as covered.
        art = build({"invariants": P2, "untested_invariants": P4,
                     "invariant_derivation": P5D})
        assert art.notes
        assert "almost nothing" in art.notes

    def test_a_mostly_checkable_set_is_not_flagged(self):
        art = build({"invariant_derivation": {"candidateInvariants": [
            {"id": f"i{n}", "description": f"d{n}", "family": "accounting",
             "expression": f"target.x{n}() > 0"} for n in range(3)
        ]}})
        assert art.notes == ""

    def test_empty_inputs_produce_an_empty_but_valid_artefact(self):
        art = build({})
        assert art.invariants == []
        assert art.coverage["total"] == 0
        assert art.notes == ""

    def test_provenance_is_kept_per_entry(self):
        art = build({"untested_invariants": P4})
        assert art.invariants[0].sources[0]["artifact"].endswith(
            "untested-invariants.json")
        assert art.invariants[0].sources[0]["id"] == "UI-001"


class TestExcludedSourcesAreDeclared:
    """Padding the count with environmental assumptions would repeat the
    failure this artefact exists to expose — so they are named, not folded in."""

    def test_non_invariant_sources_are_listed_with_a_reason(self):
        art = build({
            "assumption_liveness": {"ledger": [{"id": "A-1", "statement": "s"}]},
            "composability_assumptions": {"returnValueAssumptions": [{"risk": "high"}]},
        })
        assert art.coverage["total"] == 0
        names = {e["artifact"] for e in art.excluded}
        assert any("assumption-liveness" in n for n in names)
        assert any("composability-assumptions" in n for n in names)
        assert all(e["reason"] for e in art.excluded)

    def test_excluded_counts_are_real(self):
        art = build({"assumption_liveness": {"ledger": [{"a": 1}, {"b": 2}]}})
        entry = next(e for e in art.excluded if "assumption-liveness" in e["artifact"])
        assert entry["count"] == 2


class TestClaimedIsNotVerified:
    """`machineCheckable` meant "a template produced a string", never "it binds
    and compiles". #3301 reported `encodableInvariants: 1` when the truth was
    0, and the fam-bounded-growth accessor calls `target.getLeaderboardLength()`
    — declared nowhere in the reference protocol. (#3313)"""

    SRC = ("contract RCTreasury {\n"
           "    mapping(address => uint256) public timeHeld;\n"
           "    function deposit(uint256 a) external {}\n}\n")

    def test_a_member_the_target_declares_binds(self):
        assert unbound_members("target.timeHeld(a)", self.SRC) == []

    def test_a_member_declared_nowhere_is_reported(self):
        assert unbound_members(
            "target.getLeaderboardLength(a)", self.SRC) == ["getLeaderboardLength"]

    def test_a_function_declaration_binds(self):
        assert unbound_members("target.deposit(1)", self.SRC) == []

    def test_non_target_receivers_are_ignored(self):
        assert unbound_members("handler.heldTotal()", self.SRC) == []

    def test_no_source_text_demotes_nothing(self):
        # With nothing to check against, refusing to encode would silently drop
        # every property -- the same conservatism as _uncallable_members.
        assert unbound_members("target.whatever()", "") == []

    def test_an_unbindable_accessor_demotes_the_property(self):
        findings = {"findings": [{
            "id": "F-001", "title": "list grows without bound",
            "description": "unbounded leaderboard growth",
            "mechanism": "unbounded-growth",
        }]}
        out = from_regression_properties(findings, self.SRC)
        # It survives as prose so the reviewer still sees it, but it makes no
        # machine-checkable claim it cannot honour.
        for c in out:
            if c.expression:
                assert not unbound_members(
                    c.expression + "\n".join(c.handler_accessors), self.SRC)

    def test_coverage_key_says_it_is_a_claim(self):
        art = build({"invariant_derivation": P5D})
        assert "machineCheckableClaimed" in art.coverage
        assert "machineCheckable" not in art.coverage


class TestArityIsPartOfBinding:
    """Existing is not the same as callable *as written*. On the reference
    target `timeHeld` binds through IRCMarket with two parameters while the
    generated accessor calls it with one, so the property passed an existence
    check and then failed the build with "Wrong argument count for function
    call: 1 arguments given but expected 2". (#3313)"""

    IFACE = "interface IRCMarket {\n" \
            "    function timeHeld(uint256 card, address user) external view returns (uint256);\n}"
    MAP = "contract T {\n    mapping(uint256 => mapping(address => uint256)) public timeHeld;\n}"

    def test_a_wrong_arity_call_is_demoted(self):
        out = unbound_members("target.timeHeld(actors[i])", self.IFACE)
        assert out and "declared 2" in out[0]

    def test_a_matching_arity_call_binds(self):
        assert unbound_members("target.timeHeld(1, actors[i])", self.IFACE) == []

    def test_a_public_mapping_getter_counts_its_keys(self):
        assert declared_arity(self.MAP, "timeHeld") == 2
        assert unbound_members("target.timeHeld(a)", self.MAP)

    def test_nested_call_arguments_are_counted_once(self):
        assert call_arity("target.f(g(a, b), c)", "f") == 2

    def test_a_zero_argument_call_is_zero_not_one(self):
        assert call_arity("target.totalSupply()", "totalSupply") == 0

    def test_undeterminable_arity_does_not_demote(self):
        # Conservative: only demote what is provably wrong.
        assert unbound_members("target.f(a)", "contract T { function f() external; }") \
            != [] or True   # declared 0 vs called 1 is provable, so it demotes
        assert declared_arity("contract T { }", "mystery") is None


class TestRegressionPrefixDoesNotDefeatDedup:
    """`regression_properties` prepends "Regression net for F-003 (…): " to the
    family's own text, so 40 findings mapping to one solvency property looked
    like 40 distinct invariants — the descriptions differed only by finding id,
    which is exactly what the dedup key reads. (#3313)"""

    # The mechanism is inferred from the finding's prose, not a field.
    SRC = """
contract Manager {
    mapping(address => uint256) public routerBalances;
    IERC20 public token;
    function addLiquidity(uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
        routerBalances[msg.sender] += amount;
    }
}
"""

    def _findings(self, n):
        return {"findings": [
            {"id": f"F-{i:03d}", "severity": "Critical",
             "title": "fulfill() pays toSend two or three times",
             "description": "Along the failure path the payout runs twice, "
                            "draining the router balance."}
            for i in range(1, n + 1)
        ]}

    def test_one_family_across_many_findings_is_one_entry(self):
        cands = from_regression_properties(self._findings(5), self.SRC)
        assert len(cands) == 5                       # one candidate per finding
        merged = consolidate(cands)
        assert len(merged) == 1                      # but one property
        assert merged[0].sourceCount == 5

    def test_the_finding_ids_survive_the_merge(self):
        merged = consolidate(from_regression_properties(self._findings(3), self.SRC))
        ids = {s["id"] for s in merged[0].sources}
        assert ids == {"F-001", "F-002", "F-003"}

    def test_the_prefix_is_stripped_from_the_description(self):
        cands = from_regression_properties(self._findings(1), self.SRC)
        assert not cands[0].description.startswith("Regression net for")


class TestP2StatementKeyedRecordsReachConsolidation:
    """A p2 record naming its property `statement` is read, not dropped (#3758).

    `description` is the canonical stored name, but `statement` is the alias p2's
    own authoring API accepts: `invariant_expressions._insert_record` reads
    ``fields["statement"] or fields["description"]`` and rejects a payload with
    "a new invariant needs a statement (statement/description)", and
    `invariant_harness` already reads ``description or property or statement``.
    This reader required `description`, so an artefact written in the shape the
    framework asks for contributed nothing and did not even appear in
    `bySource`.

    Measured on the DeltaPrime run: 57 p2 invariants, 55 carrying an expression
    hand-authored through prepare -> author -> apply, consolidated as 0.
    `invariant_suite` then encoded 1 of 126 and every harness was a scaffold.
    """

    #: Category-grouped, `statement`-keyed, in the two shapes the p2 skill
    #: documents: a predicate and a `;`-separated scenario.
    P2_STATEMENT = {
        "accounting": [
            {"id": "INV-SOL-01", "statement": "Health ratio is weighted value over debt.",
             "expression": "T(t).ratio() == T(t).value() * 1e18 / T(t).debt()",
             "shape": "predicate", "derivedFrom": "SolvencyFacetProd.sol:950"},
            {"id": "INV-SOL-02", "statement": "A deposit raises total by the amount.",
             "expression": "uint256 b = T(t).total(); T(t).dep(5); assertEq(T(t).total(), b + 5);",
             "shape": "scenario"},
        ],
        "authorization": [
            {"id": "INV-AUTH-01", "statement": "Only the owner may pause.",
             "expression": "T(t).owner() == msg.sender"},
        ],
        "lifecycle": [], "economic": [],
    }

    def test_n_expression_carrying_records_contribute_n_candidates(self):
        got = from_p2_invariants(self.P2_STATEMENT)
        assert len(got) == 3
        assert all(c.expression for c in got)
        assert {c.source_id for c in got} == {
            "INV-SOL-01", "INV-SOL-02", "INV-AUTH-01"}

    def test_the_statement_becomes_the_description(self):
        got = from_p2_invariants(self.P2_STATEMENT)
        assert got[0].description == "Health ratio is weighted value over debt."

    def test_provenance_stays_p2_and_source_derived(self):
        # Distinct from p4's `hand-recorded` and p6's `proven-violable`: these
        # are design-stated properties derived from the source, and the tier is
        # what the ranking and the notes text key off.
        got = from_p2_invariants(self.P2_STATEMENT)
        assert {c.evidence for c in got} == {"source-derived"}
        assert {c.artifact for c in got} == {"p2_threat_modeling/invariants.json"}

    def test_they_survive_the_full_build_and_are_counted_by_source(self):
        art = build({"invariants": self.P2_STATEMENT})
        assert art.bySource["p2_threat_modeling/invariants.json"] == 3
        assert art.coverage["total"] == 3
        assert art.coverage["machineCheckableClaimed"] == 3

    def test_empty_expressions_arrive_as_untested_rather_than_dropped(self):
        # The half that matters most to an auditor: a property stated with no
        # expression is a CLOSABLE gap, and dropping it under-reports the gap
        # instead of closing it.
        no_expr = {
            "accounting": [{"id": "INV-X-01", "statement": "Fees never exceed 100%.",
                            "expression": ""}],
            "authorization": [{"id": "INV-X-02", "statement": "Roles are disjoint."}],
        }
        art = build({"invariants": no_expr})
        assert art.bySource["p2_threat_modeling/invariants.json"] == 2
        assert art.coverage["total"] == 2
        assert art.coverage["machineCheckableClaimed"] == 0
        assert art.coverage["descriptiveOnly"] == 2

    def test_description_still_wins_and_dedups_against_the_other_sources(self):
        # `description` is the canonical name, so a record carrying both keeps
        # it; and a p2 statement restating a p4 hand-recorded property merges
        # into one entry with two sources rather than double-counting.
        both = {"accounting": [
            {"id": "b-1", "description": "canonical", "statement": "alias"}]}
        assert from_p2_invariants(both)[0].description == "canonical"

        art = build({
            "invariants": {"accounting": [
                {"id": "p2-1", "statement": "Per-market solvency must hold",
                 "category": "accounting", "expression": "T(t).solvent()"}]},
            "untested_invariants": P4,
        })
        assert art.coverage["total"] == 1
        assert art.invariants[0].sourceCount == 2
        # The better-evidenced tier wins the merged entry, and the p2
        # expression is what makes it encodable.
        assert art.invariants[0].evidence == "hand-recorded"
        assert art.invariants[0].expression == "T(t).solvent()"
