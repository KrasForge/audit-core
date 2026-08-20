"""Tests for the cross-chain world model: message catalog + cross-instance
invariants (#1977) and the two-instance harness scaffold."""

from __future__ import annotations

import json

from audit_core.phases.p2_threat_modeling.world_model import (
    run_cross_instance_invariants,
    run_message_catalog,
)
from audit_core.phases.p5_dynamic_analysis.two_instance_harness import (
    run_two_instance_harness,
)

_CODE_SCAN = {
    "messagePatterns": [
        {"pattern": "send", "contract": "OApp", "function": "sendBorrow",
         "file": "src/OApp.sol", "line": 10},
        {"pattern": "encode", "file": "src/OApp.sol", "line": 9,
         "snippet": "abi.encode(borrower, amount)"},
        {"pattern": "receive", "contract": "OApp", "function": "_lzReceive",
         "file": "src/OApp.sol", "line": 50},
        {"pattern": "nonce-check", "file": "src/OApp.sol", "line": 52},
        {"pattern": "verify", "file": "src/OApp.sol", "line": 51},
    ],
    "oappFeatures": [{"feature": "hasOrderedNonce"}],
    "bugCandidates": [],
}

_DSET = {
    "sameAddressMap": [{"address": "0x11", "chains": ["arbitrum", "ethereum"]}],
    "chains": [{"name": "ethereum"}, {"name": "arbitrum"}],
}


class TestMessageCatalog:
    def test_builds_typed_edges(self):
        mc = run_message_catalog("/tmp", code_scan=_CODE_SCAN)
        assert mc["sendSites"] == 1 and mc["receiveSites"] == 1
        e = mc["edges"][0]
        assert e["srcFunction"] == "sendBorrow"
        assert e["dstHandler"] == "_lzReceive"
        assert "encode" in e["payloadShape"] or e["payloadShape"] != "opaque"

    def test_delivery_semantics_from_patterns(self):
        mc = run_message_catalog("/tmp", code_scan=_CODE_SCAN)
        e = mc["edges"][0]
        assert e["ordered"] is True          # hasOrderedNonce feature
        assert e["replayProtected"] is True  # nonce-check present, no bug
        assert e["peerAuthenticated"] is True  # verify present, no missing-peer bug

    def test_missing_replay_protection_reflected(self):
        scan = {
            "messagePatterns": [
                {"pattern": "send", "contract": "O", "function": "s",
                 "file": "a.sol", "line": 1},
                {"pattern": "receive", "contract": "O", "function": "r",
                 "file": "a.sol", "line": 2},
            ],
            "oappFeatures": [],
            "bugCandidates": [{"category": "no-replay-protection"}],
        }
        mc = run_message_catalog("/tmp", code_scan=scan)
        assert mc["edges"][0]["replayProtected"] is False

    def test_send_without_handler_is_cross_instance(self):
        scan = {
            "messagePatterns": [
                {"pattern": "send", "contract": "O", "function": "s",
                 "file": "a.sol", "line": 1},
            ],
            "oappFeatures": [], "bugCandidates": [],
        }
        mc = run_message_catalog("/tmp", code_scan=scan)
        assert mc["crossInstanceSends"] == ["O.s"]
        assert mc["edges"][0]["dstContract"] == "(other instance)"

    def test_no_patterns_empty_catalog(self):
        mc = run_message_catalog(
            "/tmp", code_scan={"messagePatterns": [], "oappFeatures": [],
                               "bugCandidates": []},
        )
        assert mc["edges"] == [] and mc["sendSites"] == 0

    # #2544: the four delivery-semantics flags are load-bearing — get one wrong
    # and a real replay/reorder bug becomes a miss or a false positive — but
    # only the *positive* branch of three of them was asserted, and `failable`
    # was never asserted at all. The negative branches follow.

    def _scan(self, *, patterns, bug_cats=(), features=()):
        return {
            "messagePatterns": [
                {"pattern": "send", "contract": "O", "function": "s",
                 "file": "a.sol", "line": 1},
                {"pattern": "receive", "contract": "O", "function": "r",
                 "file": "a.sol", "line": 2},
                *({"pattern": p, "file": "a.sol", "line": 3} for p in patterns),
            ],
            "oappFeatures": [{"feature": f} for f in features],
            "bugCandidates": [{"category": c} for c in bug_cats],
        }

    def test_missing_peer_check_vetoes_peer_auth(self):
        # A `verify` site is not proof of peer authentication when the scan
        # already flagged `missing-peer-check`: reporting
        # peerAuthenticated=True there tells the auditor a spoofed-sender bug
        # is already handled. (#2544)
        mc = run_message_catalog("/tmp", code_scan=self._scan(
            patterns=("verify",), bug_cats=("missing-peer-check",)))
        assert mc["edges"][0]["peerAuthenticated"] is False

    def test_missing_nonce_check_vetoes_replay_protection(self):
        # Same veto on the replay axis: a `nonce-check` site plus a
        # `missing-nonce-check` finding must read as unprotected. The existing
        # positive test never exercised this branch because it omitted the
        # nonce-check pattern entirely. (#2544)
        mc = run_message_catalog("/tmp", code_scan=self._scan(
            patterns=("nonce-check",), bug_cats=("missing-nonce-check",)))
        assert mc["edges"][0]["replayProtected"] is False

    def test_edges_are_failable_with_and_without_a_retry_path(self):
        # `failable` is never asserted anywhere, so hardcoding it False shipped
        # green — and p5 then never builds a stuck-message harness. Cross-chain
        # messages are failable unless proven atomic, so BOTH the retry and the
        # no-retry target must report True. (#2544)
        with_retry = run_message_catalog("/tmp", code_scan=self._scan(
            patterns=("retry",), features=("hasRetryMechanism",)))
        without_retry = run_message_catalog("/tmp", code_scan=self._scan(
            patterns=()))
        assert with_retry["edges"][0]["failable"] is True
        assert without_retry["edges"][0]["failable"] is True

    def test_cross_instance_send_carries_the_same_semantics(self):
        # The no-local-handler branch builds its own MessageEdge; its delivery
        # flags must not drift from the paired branch's. (#2544)
        mc = run_message_catalog("/tmp", code_scan={
            "messagePatterns": [
                {"pattern": "send", "contract": "O", "function": "s",
                 "file": "a.sol", "line": 1},
                {"pattern": "verify", "file": "a.sol", "line": 2},
            ],
            "oappFeatures": [],
            "bugCandidates": [{"category": "missing-peer-check"}],
        })
        e = mc["edges"][0]
        assert e["dstContract"] == "(other instance)"
        assert e["peerAuthenticated"] is False
        assert e["failable"] is True


class TestMessagePairingRegressions:
    """Send→handler pairing must be decided per send, not repo-wide (#2504)."""

    _MULTI = {
        "messagePatterns": [
            {"pattern": "send", "contract": "OApp", "function": "sendBorrow",
             "file": "src/OApp.sol", "line": 10},
            {"pattern": "send", "contract": "OApp", "function": "sendRepay",
             "file": "src/OApp.sol", "line": 20},
            {"pattern": "send", "contract": "Router", "function": "route",
             "file": "src/Router.sol", "line": 30},
            {"pattern": "receive", "contract": "OApp", "function": "_lzReceive",
             "file": "src/OApp.sol", "line": 50},
            {"pattern": "decode", "contract": "OApp", "function": "_lzReceive",
             "file": "src/OApp.sol", "line": 51},
            {"pattern": "decode", "contract": "Lib", "function": "parse",
             "file": "src/Lib.sol", "line": 5},
            {"pattern": "decode", "contract": "Lib", "function": "parse2",
             "file": "src/Lib.sol", "line": 9},
        ],
        "oappFeatures": [], "bugCandidates": [],
    }

    def test_pairing_is_per_send_not_a_repo_wide_cross_product(self):
        # A single repo-global `if receives:` paired every send with every
        # receive/decode hit in the tree: 3 sends × 4 hits = 12 "typed edges",
        # including `OApp.sendBorrow -> Lib.parse` — a pure payload-parsing
        # helper reported to the auditor as a cross-chain message destination.
        # Each send may only pair with a handler in its own module. (#2504)
        mc = run_message_catalog("/tmp", code_scan=self._MULTI)
        pairs = {(e["srcFunction"], e["dstHandler"]) for e in mc["edges"]}
        assert ("sendBorrow", "parse") not in pairs
        assert ("sendBorrow", "parse2") not in pairs
        assert ("sendBorrow", "_lzReceive") in pairs
        assert ("sendRepay", "_lzReceive") in pairs
        assert all(e["dstContract"] != "Lib" for e in mc["edges"])

    def test_bare_decode_sites_are_not_handlers(self):
        # `decode` hits were folded into the handler set, so any `abi.decode`
        # anywhere in the repo became a message destination — and inflated
        # `receiveSites`. Only a `receive` hit is a handler. (#2504)
        mc = run_message_catalog("/tmp", code_scan=self._MULTI)
        assert mc["receiveSites"] == 1
        assert mc["sendSites"] == 3

    def test_send_without_a_local_handler_stays_cross_instance(self):
        # `Router.route` has no receive handler in Router.sol, but because the
        # branch tested the repo-global receive list it was paired with OApp's
        # handler and `crossInstanceSends` came back unconditionally empty —
        # hiding exactly the cross-instance edge this producer exists to
        # surface. (#2504)
        mc = run_message_catalog("/tmp", code_scan=self._MULTI)
        assert mc["crossInstanceSends"] == ["Router.route"]
        remote = [e for e in mc["edges"] if e["srcFunction"] == "route"]
        assert len(remote) == 1
        assert remote[0]["dstContract"] == "(other instance)"

    def test_repeated_receive_hits_in_one_handler_yield_one_edge(self):
        # Two pattern hits inside the same handler (header line + a keyword in
        # its body) described the identical src→dst pair twice, so the catalog
        # carried duplicate MSG ids for one edge and every downstream count was
        # double. Dedupe on (src site, dst contract+handler). (#2504)
        scan = {
            "messagePatterns": [
                {"pattern": "send", "contract": "O", "function": "s",
                 "file": "a.sol", "line": 1},
                {"pattern": "receive", "contract": "O", "function": "r",
                 "file": "a.sol", "line": 10},
                {"pattern": "receive", "contract": "O", "function": "r",
                 "file": "a.sol", "line": 12},
            ],
            "oappFeatures": [], "bugCandidates": [],
        }
        mc = run_message_catalog("/tmp", code_scan=scan)
        assert len(mc["edges"]) == 1
        assert [e["id"] for e in mc["edges"]] == ["MSG-001"]

    def test_distinct_handlers_in_the_same_contract_still_both_pair(self):
        # The per-send filter must not collapse a contract's genuinely distinct
        # handlers — a fan-out to two local handlers is real. (#2504)
        scan = {
            "messagePatterns": [
                {"pattern": "send", "contract": "O", "function": "s",
                 "file": "a.sol", "line": 1},
                {"pattern": "receive", "contract": "O", "function": "r1",
                 "file": "a.sol", "line": 10},
                {"pattern": "receive", "contract": "O", "function": "r2",
                 "file": "a.sol", "line": 20},
            ],
            "oappFeatures": [], "bugCandidates": [],
        }
        mc = run_message_catalog("/tmp", code_scan=scan)
        assert {e["dstHandler"] for e in mc["edges"]} == {"r1", "r2"}
        assert mc["crossInstanceSends"] == []

    def test_pairing_falls_back_to_the_file_when_contract_is_unknown(self):
        # Rust/Soroban hits can carry an empty `contract`; pairing must then
        # fall back to the file rather than degrade to the old repo-wide cross
        # product. (#2504)
        scan = {
            "messagePatterns": [
                {"pattern": "send", "contract": "", "function": "send_msg",
                 "file": "src/lib.rs", "line": 1},
                {"pattern": "receive", "contract": "", "function": "on_receive",
                 "file": "src/lib.rs", "line": 40},
                {"pattern": "receive", "contract": "", "function": "handle",
                 "file": "src/other.rs", "line": 7},
            ],
            "oappFeatures": [], "bugCandidates": [],
        }
        mc = run_message_catalog("/tmp", code_scan=scan)
        assert {e["dstHandler"] for e in mc["edges"]} == {"on_receive"}

    def test_retry_evidence_survives_on_the_edge(self):
        # `failable` was `… or True`, a constant: the `hasRetryMechanism`
        # feature and the `retry` pattern hit could never affect it, so the
        # retry signal `cross_chain_code_scan` computes was discarded outright.
        # The conservative `failable=True` default is kept (a cross-chain
        # message is failable unless proven atomic) but the retry evidence now
        # reaches a consumer deciding whether to model a stuck-message
        # scenario. (#2556)
        base = {
            "messagePatterns": [
                {"pattern": "send", "contract": "O", "function": "s",
                 "file": "a.sol", "line": 1},
                {"pattern": "receive", "contract": "O", "function": "r",
                 "file": "a.sol", "line": 2},
            ],
            "bugCandidates": [],
        }
        without = run_message_catalog(
            "/tmp", code_scan={**base, "oappFeatures": []})
        with_retry = run_message_catalog(
            "/tmp", code_scan={**base,
                               "oappFeatures": [{"feature": "hasRetryMechanism"}]})
        assert without["edges"][0]["failable"] is True
        assert with_retry["edges"][0]["failable"] is True
        assert "no retry/recovery path" in without["edges"][0]["notes"]
        assert "retry/recovery path detected" in with_retry["edges"][0]["notes"]
        assert without["edges"][0]["notes"] != with_retry["edges"][0]["notes"]

    def test_retry_pattern_hit_alone_counts_as_evidence(self):
        # The `retry`-pattern disjunct was the second piece of dead code under
        # `or True`; a repo with a `retryMessage(...)` call but no
        # `hasRetryMechanism` feature must still read as having a retry path.
        # (#2556)
        mc = run_message_catalog("/tmp", code_scan={
            "messagePatterns": [
                {"pattern": "send", "contract": "O", "function": "s",
                 "file": "a.sol", "line": 1},
                {"pattern": "retry", "contract": "O", "function": "s",
                 "file": "a.sol", "line": 3},
            ],
            "oappFeatures": [], "bugCandidates": [],
        })
        assert "retry/recovery path detected" in mc["edges"][0]["notes"]
        assert mc["edges"][0]["failable"] is True


class TestCrossInstanceInvariants:
    def test_five_families_for_multi_instance(self):
        mc = run_message_catalog("/tmp", code_scan=_CODE_SCAN)
        xi = run_cross_instance_invariants(
            "/tmp", deployment_set=_DSET, message_catalog=mc,
        )
        families = {i["family"] for i in xi["invariants"]}
        assert families == {
            "conservation", "valuation-coherence", "ordering-atomicity",
            "round-trip-mirror", "message-liveness",
        }
        assert xi["instanceCount"] == 2

    def test_conservation_covers_graded_highs(self):
        xi = run_cross_instance_invariants(
            "/tmp", deployment_set=_DSET,
            message_catalog={"edges": [{"id": "MSG-001"}]},
        )
        cons = next(i for i in xi["invariants"] if i["family"] == "conservation")
        assert "H-3" in cons["coversExamples"]
        assert cons["expression"]

    def test_single_instance_gets_none(self):
        xi = run_cross_instance_invariants(
            "/tmp",
            deployment_set={"sameAddressMap": [], "chains": [{"name": "ethereum"}]},
            message_catalog={"edges": []},
        )
        assert xi["invariants"] == []
        assert xi["instanceCount"] < 2

    def test_liveness_only_with_messages(self):
        # multi-instance by same-address map but NO message surface -> no
        # message-liveness / round-trip-mirror families.
        xi = run_cross_instance_invariants(
            "/tmp", deployment_set=_DSET, message_catalog={"edges": []},
        )
        families = {i["family"] for i in xi["invariants"]}
        assert "message-liveness" not in families
        assert "round-trip-mirror" not in families
        assert "conservation" in families

    def test_instance_count_from_same_address_map_alone(self):
        # Every existing case supplies a `chains` list too, so the
        # sameAddressMap arm of `_instance_count` was never the deciding term:
        # deleting it left the suite green while a same-address multi-instance
        # target silently dropped to instanceCount 0 and emitted no
        # cross-instance invariants at all. (#2544)
        xi = run_cross_instance_invariants(
            "/tmp",
            deployment_set={"sameAddressMap": [
                {"address": "0x11", "chains": ["arbitrum", "ethereum"]}]},
            message_catalog={"edges": []},
        )
        assert xi["instanceCount"] == 2
        families = {i["family"] for i in xi["invariants"]}
        assert "conservation" in families
        # …and every invariant is scoped to the chains that map resolved to.
        assert all(i["scope"] == ["arbitrum", "ethereum"]
                   for i in xi["invariants"])


class TestTwoInstanceHarness:
    def test_scaffolds_and_writes_valid_sol(self, tmp_path):
        (tmp_path / "src").mkdir()
        # The scaffold lands in the target's own test tree, so it is written
        # only when its imports resolve there. These tests are about the
        # scaffold's shape, so the fixture keeps the environment out of the
        # way. (#3712)
        (tmp_path / "remappings.txt").write_text("forge-std/=lib/forge-std/src/\n")
        xi = run_cross_instance_invariants(
            "/tmp", deployment_set=_DSET,
            message_catalog={"edges": [{"id": "MSG-001"}]},
        )
        h = run_two_instance_harness(
            tmp_path, cross_instance_invariants=xi, deployment_set=_DSET,
            fingerprint={"primaryContract": "LendVault"},
        )
        assert h["status"] == "scaffolded"
        assert h["scaffoldPath"]
        assert set(h["relayerAdversary"]) == {
            "delay", "reorder", "drop", "duplicate", "replay",
        }
        src = (tmp_path / h["scaffoldPath"]).read_text()
        assert src.count("{") == src.count("}")  # brace-balanced
        assert "MockRelayer" in src and "invariant_conservationAcrossInstances" in src
        assert h["wiringTodos"]  # scaffolded != verified

    def test_skip_tools_writes_no_sol(self, tmp_path):
        xi = run_cross_instance_invariants(
            "/tmp", deployment_set=_DSET,
            message_catalog={"edges": [{"id": "MSG-001"}]},
        )
        h = run_two_instance_harness(
            tmp_path, cross_instance_invariants=xi, skip_tools=True,
        )
        assert h["generatedFiles"] == []
        assert not (tmp_path / "test" / "audit-core").exists()

    def test_not_applicable_for_single_instance(self, tmp_path):
        h = run_two_instance_harness(
            tmp_path, cross_instance_invariants={"invariants": []},
            message_catalog={"edges": []},
        )
        assert h["generatedFiles"] == []
        assert "not applicable" in h["notes"]


def test_producers_write_artifacts(tmp_path):
    out = tmp_path / "out"
    run_message_catalog("/tmp", code_scan=_CODE_SCAN, output_dir=out)
    run_cross_instance_invariants(
        "/tmp", deployment_set=_DSET,
        message_catalog=json.loads((out / "message-catalog.json").read_text()),
        output_dir=out,
    )
    assert json.loads((out / "message-catalog.json").read_text())["edges"]
    assert json.loads(
        (out / "cross-instance-invariants.json").read_text()
    )["invariants"]


# ── Phase 5 review: two-instance scaffold regressions ────────────────────


class TestTwoInstanceScaffoldRegressions:
    def _source(self, tmp_path, invariants=None):
        (tmp_path / "src").mkdir(exist_ok=True)
        # See TestTwoInstanceHarness: forge-std has to resolve or nothing is
        # written at all. (#3712)
        (tmp_path / "remappings.txt").write_text("forge-std/=lib/forge-std/src/\n")
        xi = {"invariants": invariants or [
            {"id": "XI-001", "family": "conservation",
             "expression": "sum(borrows) <= sum(collateral)"},
        ]}
        run_two_instance_harness(
            tmp_path, cross_instance_invariants=xi, deployment_set=_DSET,
            fingerprint={"primaryContract": "LendVault"},
        )
        return (tmp_path / "test" / "audit-core"
                / "TwoInstanceCrossChain.t.sol").read_text()

    def test_reorder_actually_swaps(self, tmp_path):
        # `(queue[i], queue[j]) = (queue[j], queue[i])` performs two copies to
        # storage with no temporary: the first assignment clobbers the source of
        # the second and both entries end up equal, so the reorder attack the
        # harness exists to model could never be exercised. (#2277)
        code = self._source(tmp_path)
        assert "(queue[i], queue[j]) = (queue[j], queue[i]);" not in code
        assert "XMsg memory tmp = queue[i];" in code
        assert "queue[i] = queue[j];" in code
        assert "queue[j] = tmp;" in code

    def test_unwired_invariants_revert_rather_than_pass(self, tmp_path):
        # Comment-only `invariant_*` bodies pass vacuously, and this file lands
        # in `test/audit-core/` — exactly the glob `run_invariants` fuzzes — so
        # the Σ-conservation property was recorded as a passing invariant-fuzz
        # run without ever being encoded. (#2278)
        code = self._source(tmp_path)
        # #3321 wires each invariant from the artifact that carries its answer, so
        # the message now names WHICH input was missing rather than saying "not
        # implemented". The guarantee under test is unchanged: an invariant that
        # could not be bound must revert, never pass vacuously.
        assert "two-instance conservation invariant not bound" in code
        assert "two-instance replay invariant not bound" in code
        body = code.split("function invariant_conservationAcrossInstances")[1]
        assert "revert(" in body.split("}")[0] or "revert(" in body[:600]

    def test_multiline_expression_stays_inside_the_comment(self, tmp_path):
        # An artefact expression containing a line break left its second line as
        # bare source outside any comment, so the scaffold failed to parse — and
        # because it lands in test/audit-core/ that broke the phase's own forge
        # campaign too. (#2344)
        code = self._source(tmp_path, invariants=[{
            "id": "XI-001", "family": "conservation",
            "expression": "sum(borrows) <= sum(collateral)\n&& noReplay",
        }])
        assert "&& noReplay" in code
        for line in code.splitlines():
            if "noReplay" in line and "invariant_noReplayDoubleApply" not in line:
                assert line.lstrip().startswith("//"), line

    def test_not_applicable_is_distinguishable(self, tmp_path):
        # The no-surface and --skip-tools paths both returned "scaffolded" with
        # an empty scaffoldPath and no reason. (#2326)
        res = run_two_instance_harness(
            tmp_path, cross_instance_invariants={"invariants": []},
            message_catalog={})
        assert res["status"] == "not-applicable"
        assert "not applicable" in res["skippedReason"]

    def test_skip_tools_is_distinguishable(self, tmp_path):
        res = run_two_instance_harness(
            tmp_path,
            cross_instance_invariants={"invariants": [
                {"id": "XI-001", "family": "conservation", "expression": "a <= b"}]},
            skip_tools=True)
        assert res["status"] == "not-scaffolded"
        assert "skip-tools" in res["skippedReason"]
        assert res["scaffoldPath"] == ""


def test_conservation_invariant_binds_to_the_targets_own_state(tmp_path):
    """The families must not ship pre-filled with another protocol's members.

    The regression: `conservation` shipped as
    `Σ_i instance[i].totalBorrows <= Σ_i instance[i].totalCollateral` for every
    multi-instance target. On a bridge with neither member the artefact named
    state that does not exist while *looking* instantiated — a reader could not
    tell a derived property from boilerplate. (#3306)
    """
    from audit_core.phases.p2_threat_modeling.world_model import (
        run_cross_instance_invariants,
    )
    (tmp_path / "contracts").mkdir()
    (tmp_path / "contracts" / "Bridge.sol").write_text(
        "contract Bridge {\n"
        "  mapping(address => mapping(address => uint256)) public routerBalances;\n"
        "}\n"
    )
    dep = {"sameAddressMap": [{"chains": ["ethereum", "polygon"]}]}
    out = run_cross_instance_invariants(tmp_path, deployment_set=dep)
    invs = out.get("invariants") or []
    cons = next(i for i in invs if i["family"] == "conservation")
    assert "routerBalances" in cons["expression"]
    assert "totalBorrows" not in cons["expression"]
    assert "bound to target state" in cons["confidence"]


def test_unparameterised_families_are_labelled_schemas_not_bound(tmp_path):
    """A family with no state placeholder must not claim to be bound. (#3306)"""
    from audit_core.phases.p2_threat_modeling.world_model import (
        run_cross_instance_invariants,
    )
    (tmp_path / "contracts").mkdir()
    (tmp_path / "contracts" / "B.sol").write_text(
        "contract B { mapping(address => uint256) public bal; }\n"
    )
    dep = {"sameAddressMap": [{"chains": ["a", "b"]}]}
    out = run_cross_instance_invariants(tmp_path, deployment_set=dep)
    for i in out.get("invariants") or []:
        if "{" not in i["expression"] and i["family"] != "conservation":
            assert "schema" in i["confidence"]


def test_no_value_state_leaves_the_template_explicitly_uninstantiated(tmp_path):
    """With nothing to bind, say so rather than emit a plausible-looking expr."""
    from audit_core.phases.p2_threat_modeling.world_model import (
        run_cross_instance_invariants,
    )
    (tmp_path / "contracts").mkdir()
    (tmp_path / "contracts" / "N.sol").write_text("contract N { uint256 x; }\n")
    dep = {"sameAddressMap": [{"chains": ["a", "b"]}]}
    out = run_cross_instance_invariants(tmp_path, deployment_set=dep)
    cons = next(
        (i for i in (out.get("invariants") or []) if i["family"] == "conservation"),
        None,
    )
    if cons is not None and "{ledger}" in cons["expression"]:
        assert "template" in cons["confidence"]


# ── a bespoke bridge is still a bridge (#3313) ─────────────────────────────

_BESPOKE_BRIDGE = """
pragma solidity ^0.6.6;
contract Gravity {
    uint256 public state_lastEventNonce;
    event SendToCosmosEvent(address _token, address _sender, uint256 _amount,
                            uint256 _eventNonce);
    function sendToCosmos(address t, uint256 a) public {
        state_lastEventNonce = state_lastEventNonce + 1;
        emit SendToCosmosEvent(t, msg.sender, a, state_lastEventNonce);
    }
    function submitBatch(uint256 _batchNonce) public {}
}
"""


class TestVendorNeutralMessageDetection:
    def test_an_event_carrying_a_nonce_is_a_send_site(self, tmp_path):
        """Every send pattern was a vendor's (LayerZero, CCIP, Hyperlane), so a
        bridge with its own message format matched none and the catalogue read
        as "this target sends no cross-chain messages"."""
        from audit_core.phases.p2_threat_modeling.cross_chain_code_scan import (
            scan_cross_chain_code,
        )
        (tmp_path / "contracts").mkdir()
        (tmp_path / "contracts" / "Gravity.sol").write_text(_BESPOKE_BRIDGE)
        hits = scan_cross_chain_code(tmp_path).to_dict()["messagePatterns"]
        kinds = {h["pattern"] for h in hits}
        assert "send" in kinds
        assert "receive" in kinds  # submitBatch

    def test_zero_edges_on_a_bridge_is_flagged_as_a_detector_gap(self, tmp_path):
        from audit_core.phases.p2_threat_modeling.world_model import (
            run_message_catalog,
        )
        (tmp_path / "contracts").mkdir()
        (tmp_path / "contracts" / "Plain.sol").write_text(
            "contract Plain { function f() external {} }")
        r = run_message_catalog(tmp_path, fingerprint={"category": "bridge-messaging"})
        assert r["edges"] == [] or r["edges"] == 0
        assert "detector gap" in r["notes"]
        assert "UNKNOWN, not clean" in r["notes"]

    def test_zero_edges_on_a_non_bridge_stays_quiet(self, tmp_path):
        from audit_core.phases.p2_threat_modeling.world_model import (
            run_message_catalog,
        )
        (tmp_path / "contracts").mkdir()
        (tmp_path / "contracts" / "Plain.sol").write_text(
            "contract Plain { function f() external {} }")
        r = run_message_catalog(tmp_path, fingerprint={"category": "vault-erc4626"})
        assert "detector gap" not in r["notes"]


class TestValueHoldingStateResolvesStructsAcrossFiles:
    """Fifth copy of the per-file struct resolution #3766 fixed. (#3768)

    `_value_holding_state` binds the `{ledger}` placeholder of every
    cross-instance family to the target's own state. It resolved each file's
    struct types against that file alone, so `mapping(address => DepositInfo)
    deposits` was dropped whenever `struct DepositInfo` lived in the imported
    interface — which is where Solidity puts it. On the ERC-4337 EntryPoint the
    survey came back holding gas-offset constants and the nonce mapping, and
    `{ledger}` bound to `PAYMASTER_VALIDATION_GAS_OFFSET`.
    """

    def _repo(self, tmp_path):
        src = tmp_path / "contracts"
        src.mkdir(parents=True)
        (src / "IStakeManager.sol").write_text(
            "pragma solidity ^0.8.28;\n"
            "interface IStakeManager {\n"
            "    struct DepositInfo { uint256 deposit; uint112 stake; }\n"
            "}\n"
        )
        (src / "StakeManager.sol").write_text(
            "pragma solidity ^0.8.28;\n"
            'import "./IStakeManager.sol";\n'
            "abstract contract StakeManager is IStakeManager {\n"
            "    mapping(address => DepositInfo) private deposits;\n"
            "    function depositTo(address a) public payable {\n"
            "        DepositInfo storage info = deposits[a];\n"
            "        info.deposit = info.deposit + msg.value;\n"
            "    }\n"
            "}\n"
        )
        return tmp_path

    def test_struct_ledger_in_another_file_is_surveyed(self, tmp_path):
        from audit_core.phases.p2_threat_modeling.world_model import (
            _value_holding_state,
        )

        assert "deposits" in _value_holding_state(self._repo(tmp_path))
