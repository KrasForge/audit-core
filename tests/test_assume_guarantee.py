"""Assume-guarantee interface contracts and their discharge (#3364, #3365, #3366).

Three things are asserted here, and they are the three ways the representation
can go wrong:

1. An assumption becomes a ``(component, assume, guarantee)`` triple built from
   what the existing producers already recorded, not from a second detector.
2. An internal callee that does not establish the guarantee is a finding, one
   that does is silent, and **everything undecided is residual** — there is no
   path from "could not decide" to "discharged".
3. A callee guarantee used as a cross-call transition model decides a candidate
   the opaque-call abstraction could not, and says which assumption it rested
   on. Remove the guarantee and the result degrades to ``unknown``, never to a
   false proven.
"""

from __future__ import annotations

import json

import pytest

from audit_core.logic.absint.houdini import (
    PROVEN,
    PROVEN_UNDER,
    UNKNOWN,
    guarantee_transition,
    havoc_transition,
    houdini,
    opaque_call_transition,
    parse_candidate,
)
from audit_core.logic.absint.interval import Interval
from audit_core.logic.assume_guarantee import (
    DISCHARGED,
    EXTERNAL,
    INTERNAL,
    RESIDUAL,
    UNKNOWN_CALLEE,
    VIOLATED,
    bridge_disposition,
    bridge_pairs,
    callee_guarantees,
    contract_body,
    contracts_from_assumption_ledger,
    contracts_from_boundary_assumptions,
    contracts_from_return_value_assumptions,
    contracts_from_token_compatibility,
    declared_types,
    discharge_contracts,
    establishes_return_true,
    function_body,
    residuals_from,
    resolve_callee_kind,
    source_side_audited,
)
from audit_core.phases.p5_dynamic_analysis.bridge_contracts import (
    run_bridge_contracts,
)
from audit_core.phases.p5_dynamic_analysis.interface_contracts import (
    run_interface_contracts,
)
from audit_core.phases.p5_dynamic_analysis.two_instance_harness import (
    run_two_instance_harness,
)
from audit_core.phases.p8_reporting.manual_report_writing import (
    build_residual_trust_assumptions,
)

# ── fixture: one external callee, one good internal, one silent-failure ──────

_SOURCE = """
pragma solidity ^0.8.0;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

contract Ledger {
    function credit(address a, uint256 x) public returns (bool) { return true; }
}

contract SilentFailer {
    function pay(address a, uint256 x) public returns (bool) {
        if (x == 0) { return false; }
        return true;
    }
}

contract Vault {
    IERC20 public token;
    Ledger public ledger;
    SilentFailer public failer;

    function a(address to, uint256 amt) external { token.transfer(to, amt); }
    function b(address to, uint256 amt) external { ledger.credit(to, amt); }
    function c(address to, uint256 amt) external { failer.pay(to, amt); }
}
"""

_SOURCES = {"src/Vault.sol": _SOURCE}

_COMPOSABILITY = {"returnValueAssumptions": [
    {"file": "src/Vault.sol", "line": 22,
     "externalCall": "token.transfer(to, amt);", "returnHandling": "discarded",
     "risk": "high", "note": "ERC-20 transfer return value not checked"},
    {"file": "src/Vault.sol", "line": 23,
     "externalCall": "ledger.credit(to, amt);", "returnHandling": "discarded",
     "risk": "high", "note": "return value not checked"},
    {"file": "src/Vault.sol", "line": 24,
     "externalCall": "failer.pay(to, amt);", "returnHandling": "discarded",
     "risk": "high", "note": "return value not checked"},
]}


# ── the representation ──────────────────────────────────────────────────────


def test_declared_types_splits_contracts_from_interfaces() -> None:
    contracts, interfaces = declared_types(_SOURCE)
    assert {"Ledger", "SilentFailer", "Vault"} <= contracts
    assert "IERC20" in interfaces
    assert "IERC20" not in contracts


def test_abstract_contract_is_treated_as_external() -> None:
    # A partial body cannot establish a guarantee, so "abstract contract" must
    # not read as internal just because the keyword `contract` is present.
    contracts, interfaces = declared_types("abstract contract Base { }")
    assert "Base" in interfaces
    assert "Base" not in contracts


def test_resolve_callee_kind() -> None:
    contracts, interfaces = declared_types(_SOURCE)
    kw = {"contract_types": contracts, "interface_types": interfaces}
    assert resolve_callee_kind("token", _SOURCE, **kw) == (EXTERNAL, "IERC20")
    assert resolve_callee_kind("ledger", _SOURCE, **kw) == (INTERNAL, "Ledger")
    # An unresolvable receiver is UNKNOWN, never guessed internal: guessing
    # would manufacture a discharge out of a failed lookup.
    assert resolve_callee_kind("mystery", _SOURCE, **kw) == (UNKNOWN_CALLEE, "")


def test_contracts_from_return_value_assumptions_reuses_the_recorded_assume() -> None:
    contracts, interfaces = declared_types(_SOURCE)
    triples = contracts_from_return_value_assumptions(
        _COMPOSABILITY["returnValueAssumptions"],
        source_by_file=_SOURCES,
        contract_types=contracts, interface_types=interfaces)
    assert [t.component for t in triples] == [
        "IERC20.transfer", "Ledger.credit", "SilentFailer.pay"]
    # The assume side is verbatim what p1 recorded. Nothing is re-detected.
    assert triples[0].assume == "ERC-20 transfer return value not checked"
    assert triples[0].source == "return_value_assumptions"
    assert triples[0].calleeKind == EXTERNAL
    assert triples[1].calleeKind == INTERNAL


def test_a_checked_return_states_no_contract() -> None:
    # A caller that checks the return assumes nothing, so there is nothing to
    # pair. Emitting a contract there would invent an assumption.
    assert contracts_from_return_value_assumptions([
        {"file": "f.sol", "line": 1, "externalCall": "t.transfer(a, b);",
         "returnHandling": "checked"},
    ]) == ()


def test_contracts_from_assumption_ledger_uses_owner_as_the_component() -> None:
    triples = contracts_from_assumption_ledger([
        {"id": "A-001", "statement": "The price feed updates every hour",
         "owner": "oracle-provider", "impactClass": "exploitability",
         "whatBreaksIfFalse": "Stale price data leads to incorrect valuations"},
        {"id": "A-002", "statement": "x", "owner": "unspecified"},
    ])
    assert triples[0].component == "oracle-provider"
    assert triples[0].calleeKind == EXTERNAL
    assert "Stale price data" in triples[0].guarantee.predicate
    # An owner nobody named cannot be classified, and unknown routes to
    # residual rather than to a guessed external party.
    assert triples[1].calleeKind == UNKNOWN_CALLEE


def test_contracts_from_boundary_assumptions_never_reads_validation_as_discharge() -> None:
    triples = contracts_from_boundary_assumptions([
        {"name": "oracle boundary", "riskLevel": "high",
         "validation": "staleness window",
         "assumptions": ["price can be stale", "decimals may differ"]},
    ])
    assert len(triples) == 2
    assert all(t.calleeKind == EXTERNAL for t in triples)
    assert "does not discharge the callee" in triples[0].guarantee.predicate


def test_contracts_from_token_compatibility_only_pairs_the_unsafe_rows() -> None:
    triples = contracts_from_token_compatibility([
        {"function": "deposit", "file": "src/Vault.sol",
         "feeOnTransfer": {"status": "unsafe", "note": "no balance delta"},
         "rebasing": {"status": "safe"},
         # `unknown` says the pass could not follow the value movement, so there
         # is no assumption on record to pair.
         "noReturnTransfer": {"status": "unknown"}},
    ])
    assert [t.component for t in triples] == ["token::feeOnTransfer"]
    assert triples[0].calleeKind == EXTERNAL


# ── the discharge ───────────────────────────────────────────────────────────


def test_function_body_is_brace_balanced() -> None:
    body = function_body(_SOURCE, "pay")
    assert "return false" in body
    assert "contract Vault" not in body
    assert function_body(_SOURCE, "nosuch") == ""


def test_a_shared_method_name_resolves_inside_the_declaring_contract() -> None:
    # Two contracts defining `credit` is the normal case. A whole-file search on
    # the bare method name would decide `Second.credit` against `First.credit`'s
    # body, discharging a contract against code its caller never reaches.
    source = """
    contract First { function credit(uint256 x) public returns (bool) { return true; } }
    contract Second {
        function credit(uint256 x) public returns (bool) {
            if (x == 0) { return false; }
            return true;
        }
    }
    """
    assert establishes_return_true(
        function_body(contract_body(source, "First"), "credit")) is True
    assert establishes_return_true(
        function_body(contract_body(source, "Second"), "credit")) is False
    assert contract_body(source, "Missing") == ""


@pytest.mark.parametrize(("body", "expected"), [
    ("return true;", True),
    ("require(x > 0); return true;", True),
    ("if (x == 0) { return false; } return true;", False),
    ("emit Paid(x);", None),          # no return says nothing about a bool
    ("return amount;", None),         # a non-boolean return decides nothing
    ("", None),
    # Solidity falls off the end and hands back the default `false`. Reading
    # this as established would manufacture a discharge for exactly the silent
    # failure the contract exists to catch.
    ("if (x > 0) { return true; }", None),
])
def test_establishes_return_true(body: str, expected: bool | None) -> None:
    assert establishes_return_true(body) is expected


def test_discharge_splits_internal_from_external() -> None:
    contracts, interfaces = declared_types(_SOURCE)
    triples = contracts_from_return_value_assumptions(
        _COMPOSABILITY["returnValueAssumptions"], source_by_file=_SOURCES,
        contract_types=contracts, interface_types=interfaces)
    bodies = {
        "Ledger.credit": function_body(contract_body(_SOURCE, "Ledger"), "credit"),
        "SilentFailer.pay": function_body(
            contract_body(_SOURCE, "SilentFailer"), "pay"),
    }
    verdicts = discharge_contracts(triples, callee_bodies=bodies)
    assert [v.status for v in verdicts] == [RESIDUAL, DISCHARGED, VIOLATED]
    # `verified` is set only where a checker established the guarantee.
    assert [v.verified for v in verdicts] == [False, True, False]


def test_an_internal_callee_with_no_body_is_residual_not_discharged() -> None:
    contracts, interfaces = declared_types(_SOURCE)
    triples = contracts_from_return_value_assumptions(
        _COMPOSABILITY["returnValueAssumptions"][1:2], source_by_file=_SOURCES,
        contract_types=contracts, interface_types=interfaces)
    verdicts = discharge_contracts(triples, callee_bodies={})
    assert verdicts[0].status == RESIDUAL
    assert verdicts[0].verified is False


def test_an_uncheckable_guarantee_is_residual() -> None:
    # A ledger row's guarantee is prose. Nothing can decide it, and "could not
    # decide" must never be reported as discharged.
    triples = contracts_from_assumption_ledger([
        {"id": "A-001", "statement": "the relayer stays online",
         "owner": "infrastructure-provider"},
    ])
    verdicts = discharge_contracts(triples)
    assert verdicts[0].status == RESIDUAL
    assert residuals_from(triples, verdicts)[0].assume == "the relayer stays online"


# ── the producer end to end ─────────────────────────────────────────────────


def test_run_interface_contracts_end_to_end(tmp_path) -> None:
    result = run_interface_contracts(
        sources=_SOURCES, composability=_COMPOSABILITY, output_dir=tmp_path)
    assert result.status == "run"
    assert result.internalCallees == 2
    assert result.externalCallees == 1
    assert result.discharged == 1
    assert result.violated == 1
    assert result.residual == 1
    # The internal callee that does not establish the guarantee is a finding;
    # the one that does is silent.
    assert [f["component"] for f in result.findings] == ["SilentFailer.pay"]
    # The external callee's undischargeable guarantee is a residual trust
    # assumption, bound for the report.
    assert [r["component"] for r in result.residualTrustAssumptions] == [
        "IERC20.transfer"]
    written = json.loads((tmp_path / "interface-contracts.json").read_text())
    assert written["violated"] == 1


def test_run_interface_contracts_skips_loudly_on_an_empty_inventory() -> None:
    result = run_interface_contracts(sources=_SOURCES)
    assert result.status == "skipped"
    assert result.skippedReason
    assert result.notes


def test_declared_guarantees_become_the_transition_model() -> None:
    result = run_interface_contracts(
        sources=_SOURCES, composability=_COMPOSABILITY,
        overrides={"calleeGuarantees": [
            {"component": "oracle.latestAnswer", "term": "oracle.latestAnswer()",
             "cell": "oracle.latestAnswer()", "lo": 1, "hi": 4000,
             "assumption": "AG-ORACLE"},
            # Prose with no structure decides nothing, so it is not admitted as
            # a transition abstraction.
            {"component": "token.transfer", "kind": "opaque"},
        ]})
    assert [g["component"] for g in result.calleeGuarantees] == [
        "oracle.latestAnswer"]
    assert result.calleeGuarantees[0]["origin"] == "declared"


def test_callee_guarantees_skips_prose_only_contracts() -> None:
    triples = contracts_from_assumption_ledger([
        {"id": "A-001", "statement": "s", "owner": "oracle-provider"},
    ])
    assert callee_guarantees(triples) == ()


# ── #3365: the guarantee as the cross-call transition model ─────────────────


_INIT = {"reserve": Interval(0, 10), "cap": Interval(100, 100)}


def test_an_opaque_call_decides_nothing() -> None:
    cand = parse_candidate("reserve <= cap", id="c1")
    result = houdini([cand], [opaque_call_transition("deposit")], init=_INIT)
    assert result.verdicts[0].verdict == UNKNOWN
    assert result.fuzz_queue == ("reserve <= cap",)


def test_a_callee_guarantee_decides_it_and_names_the_assumption() -> None:
    cand = parse_candidate("reserve <= cap", id="c1")
    result = houdini(
        [cand],
        [guarantee_transition("deposit", preserves=["reserve", "cap"],
                              assumptions=("AG-001",))],
        init=_INIT)
    verdict = result.verdicts[0]
    assert verdict.verdict == PROVEN_UNDER
    assert verdict.assumptions == ("AG-001",)
    # "proven under assumption X" is not "proven", and it must not be counted
    # as one anywhere a consumer looks.
    assert result.proven == ()
    assert result.proven_under == (verdict,)
    assert result.assumptions == ("AG-001",)
    assert "AG-001" in result.notes
    assert result.to_dict()["provenUnderAssumption"] == 1


def test_a_guaranteed_bound_lands_as_a_real_interval() -> None:
    cand = parse_candidate("price <= cap", id="c2")
    result = houdini(
        [cand],
        [guarantee_transition("poke", bounds={"price": (1, 50)},
                              preserves=["cap"], assumptions=("AG-ORACLE",))],
        init={"price": Interval(2, 3), "cap": Interval(100, 100)})
    assert result.verdicts[0].verdict == PROVEN_UNDER
    assert result.verdicts[0].assumptions == ("AG-ORACLE",)


def test_removing_the_contract_degrades_to_unknown_never_a_false_proven() -> None:
    cand = parse_candidate("reserve <= cap", id="c1")
    with_contract = houdini(
        [cand],
        [guarantee_transition("deposit", preserves=["reserve", "cap"],
                              assumptions=("AG-001",))],
        init=_INIT)
    without = houdini([cand], [opaque_call_transition("deposit")], init=_INIT)
    assert with_contract.verdicts[0].verdict == PROVEN_UNDER
    assert without.verdicts[0].verdict == UNKNOWN


def test_a_proof_that_used_no_guarantee_is_not_labelled_conditional() -> None:
    # Nothing in this transition model is guarantee-backed, so the proof is
    # about the target's own code. Labelling it "proven under assumption X"
    # would be as misleading in its own direction as dropping the caveat.
    cand = parse_candidate("cap <= 100", id="c3")
    result = houdini(
        [cand], [havoc_transition("touch", ["other"])],
        init={"cap": Interval(0, 100)})
    assert result.verdicts[0].verdict == PROVEN
    assert result.verdicts[0].assumptions == ()
    assert result.assumptions == ()


def test_a_guarantee_that_leaves_the_candidate_cell_open_does_not_prove_it() -> None:
    # The callee guarantees only `reserve`. `cap` is still ⊤ after the call, so
    # the candidate is undecided rather than proven under an assumption that
    # says nothing about it.
    cand = parse_candidate("cap <= 100", id="c4")
    result = houdini(
        [cand],
        [guarantee_transition("call", preserves=["reserve"],
                              assumptions=("AG-9",))],
        init={"cap": Interval(0, 100), "reserve": Interval(0, 5)})
    assert result.verdicts[0].verdict == UNKNOWN
    assert result.verdicts[0].assumptions == ()


def test_guarantee_transition_does_not_preserve_a_cell_the_caller_writes() -> None:
    # The callee promising not to move a cell says nothing about the calling
    # function moving it itself.
    cand = parse_candidate("reserve <= cap", id="c1")
    result = houdini(
        [cand],
        [guarantee_transition("deposit", writes=["reserve"],
                              preserves=["reserve", "cap"],
                              assumptions=("AG-001",))],
        init=_INIT)
    assert result.verdicts[0].verdict == UNKNOWN


# ── #3365: the guarantee inside the z3 discharge ────────────────────────────


_Z3_DERIVATION = {"candidateInvariants": [
    {"id": "I-1", "expression": "oracle.latestAnswer() <= 5000",
     "machineCheckable": True, "contract": "Vault"},
]}
_Z3_CONTRACTS = {"calleeGuarantees": [
    {"component": "oracle.latestAnswer", "term": "oracle.latestAnswer()",
     "kind": "bound", "lo": 1, "hi": 4000, "assumption": "AG-010"},
]}


def test_an_undecidable_candidate_is_decided_once_the_callee_has_a_contract() -> None:
    pytest.importorskip("z3")
    from audit_core.phases.p5_dynamic_analysis.invariant_discharge import (
        run_invariant_discharge,
    )

    bare = run_invariant_discharge(_Z3_DERIVATION)
    assert [v.verdict for v in bare.verdicts] == ["contingent"]
    assert bare.interfaceContracts == 0

    guarded = run_invariant_discharge(
        _Z3_DERIVATION, interface_contracts=_Z3_CONTRACTS)
    verdict = guarded.verdicts[0]
    assert verdict.verdict == "assumption-entailed"
    assert verdict.assumptions == ["AG-010 (oracle.latestAnswer)"]
    # Established by a trust assumption is not vacuous. Marking it degenerate
    # would tell the fuzz lane to drop the one candidate whose truth now hangs
    # on an external party.
    assert verdict.degenerate is False
    assert guarded.assumptionEntailed == 1
    assert guarded.interfaceContracts == 1


def test_a_guarantee_that_contradicts_the_candidate_is_a_lead_not_a_tautology() -> None:
    pytest.importorskip("z3")
    from audit_core.phases.p5_dynamic_analysis.invariant_discharge import (
        run_invariant_discharge,
    )

    derivation = {"candidateInvariants": [
        {"id": "I-2", "expression": "oracle.latestAnswer() >= 9000",
         "machineCheckable": True},
    ]}
    guarded = run_invariant_discharge(
        derivation, interface_contracts=_Z3_CONTRACTS)
    assert guarded.verdicts[0].verdict == "assumption-refuted"
    assert guarded.assumptionRefuted == 1


def test_a_settled_verdict_is_not_re_decided_under_a_guarantee() -> None:
    pytest.importorskip("z3")
    from audit_core.phases.p5_dynamic_analysis.invariant_discharge import (
        run_invariant_discharge,
    )

    derivation = {"candidateInvariants": [
        {"id": "I-3", "expression": "oracle.latestAnswer() <= oracle.latestAnswer()",
         "machineCheckable": True},
    ]}
    guarded = run_invariant_discharge(
        derivation, interface_contracts=_Z3_CONTRACTS)
    assert guarded.verdicts[0].verdict == "tautology"
    assert guarded.verdicts[0].assumptions == []


def test_a_preserves_guarantee_never_bounds_a_term() -> None:
    from audit_core.phases.p5_dynamic_analysis.invariant_discharge import (
        guarantees_from_contracts,
    )

    bounds, labels = guarantees_from_contracts({"calleeGuarantees": [
        {"component": "t.balanceOf", "term": "t.balanceOf()",
         "kind": "preserves", "preserves": ["totalAssets"]},
    ]})
    assert bounds == {}
    assert labels == {}


# ── #3366: the bridge interface as an A-G pair ──────────────────────────────

_LIFECYCLE = {
    "channel": {"channelId": "c1", "sourceChain": "L1", "destChain": "L2"},
    "packetFields": [
        {"name": "nonce", "type": "uint64", "validationRule": ""},
        {"name": "amount", "type": "uint256", "validationRule": ""},
        {"name": "recipient", "type": "address",
         "validationRule": "non-zero address"},
    ],
    "transitions": [
        {"fromState": "committed", "toState": "delivered", "action": "deliver",
         "guard": "not already delivered"},
    ],
    "replayClasses": [{"name": "message-replay", "mitigations": ["nonce consumed"]}],
}
_SCAN_SOURCE_IN_TREE = {"messagePatterns": [
    {"pattern": "send", "file": "src/L1Bridge.sol", "line": 10},
    {"pattern": "receive", "file": "src/L2Relay.sol", "line": 20},
    {"pattern": "nonce-check", "file": "src/L2Relay.sol", "line": 22},
]}
_SCAN_SOURCE_OUT_OF_TREE = {"messagePatterns": [
    {"pattern": "receive", "file": "src/L2Relay.sol", "line": 20},
]}


def test_a_destination_recheck_means_the_destination_assumes_nothing() -> None:
    pairs = bridge_pairs(
        _LIFECYCLE["packetFields"],
        transitions=_LIFECYCLE["transitions"],
        replay_classes=_LIFECYCLE["replayClasses"],
        message_patterns=_SCAN_SOURCE_IN_TREE["messagePatterns"])
    by_field = {p.field: p for p in pairs}
    assert by_field["nonce"].covered
    assert by_field["nonce"].destinationAssume == ""
    assert "nonce-check" in by_field["nonce"].evidence


def test_a_field_neither_validated_nor_rechecked_is_the_mismatch() -> None:
    pairs = bridge_pairs(
        _LIFECYCLE["packetFields"],
        transitions=_LIFECYCLE["transitions"],
        replay_classes=_LIFECYCLE["replayClasses"],
        message_patterns=_SCAN_SOURCE_IN_TREE["messagePatterns"])
    by_field = {p.field: p for p in pairs}
    assert by_field["amount"].covered is False
    # Validated on the source side, so the destination's reliance is covered.
    assert by_field["recipient"].covered is True


def test_a_recheck_fragment_does_not_cover_an_unrelated_field() -> None:
    # `guid-check` must not read `srcEid` as re-checked just because "id" is a
    # substring of "eid". A false coverage claim silently deletes the finding
    # this pass exists to raise.
    pairs = bridge_pairs(
        [{"name": "srcEid"}, {"name": "chainId"}, {"name": "messageId"}],
        message_patterns=[{"pattern": "guid-check"}])
    by_field = {p.field: p for p in pairs}
    assert by_field["srcEid"].covered is False
    assert by_field["chainId"].covered is False
    assert by_field["messageId"].covered is True


def test_a_guard_covers_a_field_only_when_it_names_it_as_a_word() -> None:
    pairs = bridge_pairs(
        [{"name": "id"}, {"name": "amount"}],
        transitions=[{"action": "deliver", "guard": "the payload id matches"}])
    by_field = {p.field: p for p in pairs}
    assert by_field["id"].covered is True
    assert by_field["amount"].covered is False


def test_source_side_audited_reads_the_emit_patterns() -> None:
    assert source_side_audited(_SCAN_SOURCE_IN_TREE["messagePatterns"]) is True
    assert source_side_audited(_SCAN_SOURCE_OUT_OF_TREE["messagePatterns"]) is False


def test_disposition_splits_a_finding_from_a_counterparty_residual() -> None:
    pairs = bridge_pairs(
        _LIFECYCLE["packetFields"],
        message_patterns=_SCAN_SOURCE_IN_TREE["messagePatterns"])
    audited = {p.field: p.disposition
               for p in bridge_disposition(pairs, source_audited=True)}
    not_audited = {p.field: p.disposition
                   for p in bridge_disposition(pairs, source_audited=False)}
    assert audited["amount"] == "finding"
    assert not_audited["amount"] == "residual"


def test_run_bridge_contracts_reports_the_mismatch(tmp_path) -> None:
    result = run_bridge_contracts(
        message_lifecycle=_LIFECYCLE,
        cross_chain_code_scan=_SCAN_SOURCE_IN_TREE, output_dir=tmp_path)
    assert result.gaps == 1
    assert [f["component"] for f in result.findings] == ["bridge::amount"]
    assert result.witnessScenarios and "amount" in result.witnessScenarios[0]
    assert json.loads(
        (tmp_path / "bridge-interface-contracts.json").read_text())["gaps"] == 1


def test_run_bridge_contracts_is_silent_when_every_assumption_is_covered() -> None:
    covered = dict(_LIFECYCLE)
    covered["packetFields"] = [
        {"name": "nonce", "validationRule": "monotonic per channel"},
        {"name": "amount", "validationRule": "amount <= cap"},
        {"name": "recipient", "validationRule": "non-zero address"},
    ]
    result = run_bridge_contracts(
        message_lifecycle=covered, cross_chain_code_scan=_SCAN_SOURCE_IN_TREE)
    assert result.gaps == 0
    assert result.findings == []
    assert result.witnessScenarios == []


def test_an_out_of_scope_counterparty_is_surfaced_not_dropped() -> None:
    result = run_bridge_contracts(
        message_lifecycle=_LIFECYCLE,
        cross_chain_code_scan=_SCAN_SOURCE_OUT_OF_TREE)
    assert result.sourceSideAudited is False
    assert result.findings == []
    assert [r["component"] for r in result.residualTrustAssumptions] == [
        "bridge::amount"]
    assert "not in the audited tree" in result.notes


def test_oapp_protocol_assumptions_become_residuals() -> None:
    result = run_bridge_contracts(
        message_lifecycle=_LIFECYCLE,
        cross_chain_code_scan=_SCAN_SOURCE_IN_TREE,
        oapp_integration={"assumptions": [
            {"id": "PA-1", "assumption": "the peer OApp does not revert in lzReceive",
             "surface": "lzReceive"},
        ]})
    assert any(r["component"] == "oapp::lzReceive"
               for r in result.residualTrustAssumptions)


def test_no_cross_chain_surface_is_not_applicable_not_clean() -> None:
    result = run_bridge_contracts()
    assert result.status == "not-applicable"
    assert result.skippedReason


def test_a_mismatch_reaches_the_two_instance_harness(tmp_path) -> None:
    bridge = run_bridge_contracts(
        message_lifecycle=_LIFECYCLE,
        cross_chain_code_scan=_SCAN_SOURCE_IN_TREE).to_dict()
    manifest = run_two_instance_harness(
        tmp_path, bridge_contracts=bridge, skip_tools=True,
        output_dir=tmp_path)
    # A mismatch is cross-instance surface on its own: a target with an empty
    # invariant catalogue can still have an exploitable interface gap.
    assert manifest["status"] != "not-applicable"
    assert manifest["witnessScenarios"] == bridge["witnessScenarios"]


def test_the_scaffold_names_the_witness_scenarios(tmp_path) -> None:
    # The scaffold lands in the target's own test tree, so it is written only
    # when its imports resolve there. This test is about the witness scenarios,
    # so the fixture keeps the environment out of the way. (#3712)
    (tmp_path / "remappings.txt").write_text("forge-std/=lib/forge-std/src/\n")
    bridge = run_bridge_contracts(
        message_lifecycle=_LIFECYCLE,
        cross_chain_code_scan=_SCAN_SOURCE_IN_TREE).to_dict()
    manifest = run_two_instance_harness(
        tmp_path, bridge_contracts=bridge, output_dir=tmp_path)
    scaffold = (tmp_path / manifest["scaffoldPath"]).read_text()
    assert "AG-XC-002" in scaffold
    # Named is not checked, and the manifest has to say so.
    assert any("assume-guarantee mismatch" in t for t in manifest["wiringTodos"])


# ── the p8 hand-off ─────────────────────────────────────────────────────────


def test_residual_trust_assumptions_reach_the_report() -> None:
    contracts = run_interface_contracts(
        sources=_SOURCES, composability=_COMPOSABILITY).to_dict()
    bridge = run_bridge_contracts(
        message_lifecycle=_LIFECYCLE,
        cross_chain_code_scan=_SCAN_SOURCE_OUT_OF_TREE).to_dict()
    carried = build_residual_trust_assumptions(contracts, bridge)
    components = {r["component"] for r in carried}
    assert "IERC20.transfer" in components
    assert "bridge::amount" in components


def test_the_report_deduplicates_an_overlapping_caveat() -> None:
    payload = {"residualTrustAssumptions": [
        {"component": "X", "assume": "a"},
        {"component": "X", "assume": "a"},
    ]}
    assert len(build_residual_trust_assumptions(payload, payload)) == 1


def test_no_contracts_means_no_report_section() -> None:
    assert build_residual_trust_assumptions(None, None) == []


# ── #3661: candidates that can never be discharged ─────────────────────────


def test_liveness_rows_with_no_resolvable_callee_are_not_interface_contracts():
    """Discharge needs a callee body, so a candidate with `calleeKind:
    "unknown"` and a `site` that resolves to no source location is guaranteed
    to become a residual -- an interface contract about no interface. On a
    one-file target that admitted 77 `assumption_liveness` rows whose `site` was
    the assumption id itself (`A-001`), producing 142 contracts, 0 discharged,
    142 residual trust assumptions, every one carried into the client report.
    (#3661; NOT the #3479 scope bypass -- the source read here is scope-clean.)
    """
    from audit_core.phases.p5_dynamic_analysis.interface_contracts import (
        build_contracts,
    )

    al = {"ledger": [{"id": "A-001", "owner": "unspecified",
                      "statement": "the network keeps producing blocks"}]}
    cs = build_contracts(assumption_liveness=al,
                         sources={"C.sol": "contract C {}"})
    assert not [c for c in cs if c.calleeKind == "unknown"]


def test_a_row_naming_a_real_caller_site_stays_admitted():
    """"We could not resolve this callee" is a genuine residual, and it is a
    different statement from "there is no callee here"."""
    from audit_core.logic.assume_guarantee import _TOKEN_GUARANTEES
    from audit_core.phases.p5_dynamic_analysis.interface_contracts import (
        build_contracts,
    )

    dimension = next(iter(_TOKEN_GUARANTEES))
    rows = [{"file": "contracts/DelegatedStaking.sol",
             "function": "_transferToContract",
             dimension: {"status": "unsafe"}}]
    kept = build_contracts(
        token_compatibility={"tokenCompatibilityMatrix": rows},
        sources={"contracts/DelegatedStaking.sol": "contract D {}"})
    assert len(kept) == 1
