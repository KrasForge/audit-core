"""Circuit public-input arity vs the deployed verifier's. (#3707)

`vkMatch` proves the deployed key is the audited circuit's. It says nothing
about whether the verifier reads the right NUMBER of public signals, and the two
are independent: a verifier declaring `uint[3] _pubSignals` for a two-signal
circuit embeds exactly the audited key, passes the diff clean, and accepts a
proof over a third input the caller supplies freely.

The verifier signatures here are verbatim from snarkjs's own
`groth16 export solidityverifier`, and the arities were cross-checked against
the `nPublic` of the matching `verification_key.json`.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.phases.p1_fingerprinting.zk_provenance import (
    UNKNOWN,
    circuit_public_inputs_from_source,
    circuit_public_inputs_from_vk,
    compare_public_inputs,
    run_zk_provenance,
    verifier_public_inputs,
)

#: snarkjs 0.7 Groth16 template, verbatim. Two public signals.
_MODERN_VERIFIER = (
    "contract Groth16Verifier {\n"
    "    function verifyProof(uint[2] calldata _pA, uint[2][2] calldata _pB, "
    "uint[2] calldata _pC, uint[2] calldata _pubSignals) public view "
    "returns (bool) {\n    }\n}\n"
)

#: The pre-0.6 template, whose public-signal parameter is called `input`. A
#: verifier deployed years ago is exactly the one nobody re-derives by hand.
_LEGACY_VERIFIER = (
    "contract Verifier {\n"
    "    function verifyProof(uint[2] memory a, uint[2][2] memory b, "
    "uint[2] memory c, uint[1] memory input) public view returns (bool) {\n"
    "    }\n}\n"
)


class TestVerifierSide:
    def test_the_real_snarkjs_signature_parses(self):
        assert verifier_public_inputs(_MODERN_VERIFIER) == 2

    def test_the_legacy_input_parameter_parses(self):
        assert verifier_public_inputs(_LEGACY_VERIFIER) == 1

    def test_a_proof_point_is_not_mistaken_for_the_public_signals(self):
        # `uint[2] calldata _pA` is a G1 point. Only a public-signal NAME counts,
        # or every verifier would report an arity of 2.
        only_points = (
            "function f(uint[2] calldata _pA, uint[2][2] calldata _pB) public {}"
        )
        assert verifier_public_inputs(only_points) is None

    def test_an_unrecognised_verifier_is_unknown_not_zero(self):
        assert verifier_public_inputs("contract C { function f() public {} }") is None
        assert verifier_public_inputs("") is None


class TestCircuitSideFromVk:
    def test_npublic_is_read(self):
        assert circuit_public_inputs_from_vk({"nPublic": 2, "protocol": "groth16"}) == 2

    def test_a_string_npublic_is_read(self):
        # snarkjs writes field elements as strings; nPublic is an int, but a
        # hand-edited or re-serialised key can carry it either way.
        assert circuit_public_inputs_from_vk({"nPublic": "5"}) == 5

    def test_a_missing_or_malformed_npublic_is_unknown(self):
        assert circuit_public_inputs_from_vk({}) is None
        assert circuit_public_inputs_from_vk({"nPublic": "many"}) is None
        assert circuit_public_inputs_from_vk({"nPublic": True}) is None
        assert circuit_public_inputs_from_vk(None) is None


class TestCircuitSideFromSource:
    """The no-toolchain fallback. Cross-checked against real `nPublic`: a
    Groth16 public vector is the entry template's outputs followed by the
    inputs promoted in `component main {public [...]}`."""

    def _tree(self, tmp_path: Path, text: str) -> Path:
        (tmp_path / "circuits").mkdir(parents=True, exist_ok=True)
        (tmp_path / "circuits" / "main.circom").write_text(text)
        return tmp_path

    def test_outputs_plus_public_inputs(self, tmp_path):
        # Real snarkjs nPublic for this circuit is 2.
        self._tree(tmp_path, (
            "template Mul() {\n"
            "    signal input a;\n"
            "    signal input b;\n"
            "    signal output c;\n"
            "    c <== a * b;\n"
            "}\n"
            "component main {public [a]} = Mul();\n"
        ))
        assert circuit_public_inputs_from_source(tmp_path) == 2

    def test_array_signals_are_flattened(self, tmp_path):
        # Real snarkjs nPublic for this circuit is 5 (out[3] + two public ins).
        self._tree(tmp_path, (
            "template Arr() {\n"
            "    signal input x;\n"
            "    signal input y;\n"
            "    signal output o[3];\n"
            "}\n"
            "component main {public [x, y]} = Arr();\n"
        ))
        assert circuit_public_inputs_from_source(tmp_path) == 5

    def test_a_parameterised_dimension_refuses_to_guess(self, tmp_path):
        # `out[n]` depends on the instantiation. A wrong count here would
        # announce a mismatch about a correct verifier.
        self._tree(tmp_path, (
            "template T(n) {\n"
            "    signal input a;\n"
            "    signal output o[n];\n"
            "}\n"
            "component main {public [a]} = T(4);\n"
        ))
        assert circuit_public_inputs_from_source(tmp_path) is None

    def test_two_circuits_in_one_tree_refuse_to_guess(self, tmp_path):
        # Two `component main` means two circuits, and nothing says which one
        # the deployed verifier belongs to. Picking either would compare one
        # circuit's arity against the other's verifier.
        (tmp_path / "circuits").mkdir()
        (tmp_path / "circuits" / "a.circom").write_text(
            "template A() { signal output c; }\ncomponent main = A();\n")
        (tmp_path / "circuits" / "b.circom").write_text(
            "template B() { signal output c; signal input x; }\n"
            "component main {public [x]} = B();\n")
        assert circuit_public_inputs_from_source(tmp_path) is None

    def test_no_entry_point_is_unknown(self, tmp_path):
        self._tree(tmp_path, "template Lib() { signal input a; }\n")
        assert circuit_public_inputs_from_source(tmp_path) is None

    def test_no_circuit_at_all_is_unknown(self, tmp_path):
        assert circuit_public_inputs_from_source(tmp_path) is None


class TestComparison:
    def test_agreement_is_true(self):
        verdict, note = compare_public_inputs(2, 2)
        assert verdict is True
        assert "2 public signal(s)" in note

    def test_disagreement_is_false_and_says_both_counts(self):
        verdict, note = compare_public_inputs(2, 3)
        assert verdict is False
        assert "2" in note and "3" in note
        assert "MISMATCH" in note

    def test_either_side_unknown_is_unknown_never_false(self):
        # The #2944 rule: an infrastructure failure is not a verdict. Announcing
        # a public-input mismatch that was never checked is the same class of
        # false alarm as reporting an unverified ceremony as failed.
        assert compare_public_inputs(None, 3)[0] == UNKNOWN
        assert compare_public_inputs(2, None)[0] == UNKNOWN
        assert compare_public_inputs(None, None)[0] == UNKNOWN


class TestOrchestrator:
    def _tree(self, tmp_path: Path, circuit: str, verifier: str) -> Path:
        (tmp_path / "circuits").mkdir(parents=True, exist_ok=True)
        (tmp_path / "circuits" / "main.circom").write_text(circuit)
        (tmp_path / "contracts").mkdir(parents=True, exist_ok=True)
        (tmp_path / "contracts" / "Groth16Verifier.sol").write_text(verifier)
        return tmp_path

    _CIRCUIT_2 = (
        "template Mul() {\n"
        "    signal input a;\n"
        "    signal input b;\n"
        "    signal output c;\n"
        "    c <== a * b;\n"
        "}\n"
        "component main {public [a]} = Mul();\n"
    )

    def test_a_mismatch_is_reported_with_no_toolchain(self, tmp_path):
        # Both sides are readable from source, so this half of 16.6 is decided
        # even on a machine with neither circom nor snarkjs.
        three = _MODERN_VERIFIER.replace(
            "uint[2] calldata _pubSignals", "uint[3] calldata _pubSignals")
        repo = self._tree(tmp_path, self._CIRCUIT_2, three)
        prov = run_zk_provenance(repo, skip_tools=True)
        assert prov.circuitPublicInputs == 2
        assert prov.verifierPublicInputs == 3
        assert prov.publicInputMatch is False

    def test_a_matching_pair_is_true(self, tmp_path):
        repo = self._tree(tmp_path, self._CIRCUIT_2, _MODERN_VERIFIER)
        prov = run_zk_provenance(repo, skip_tools=True)
        assert prov.publicInputMatch is True

    def test_an_unreadable_circuit_stays_unknown(self, tmp_path):
        repo = self._tree(
            tmp_path, "template T(n) { signal output o[n]; }\n"
                      "component main = T(4);\n",
            _MODERN_VERIFIER)
        prov = run_zk_provenance(repo, skip_tools=True)
        assert prov.publicInputMatch == UNKNOWN
        assert prov.circuitPublicInputs is None

    def test_the_arity_verdict_survives_a_degraded_run(self, tmp_path):
        # A degraded VK reproduction must not take the arity check down with
        # it: only one of the two halves was actually blocked.
        repo = self._tree(tmp_path, self._CIRCUIT_2, _MODERN_VERIFIER)
        prov = run_zk_provenance(repo, skip_tools=True)
        assert prov.degraded is True
        assert prov.vkMatch == UNKNOWN
        assert prov.publicInputMatch is True


class TestMismatchIsAFinding:
    """A mismatch reaches the p4 review queue, not just the artefact notes."""

    def test_a_false_verdict_raises_a_review_lead(self):
        from audit_core.phases.p4_manual_review.lane_briefing import (
            zk_provenance_leads,
        )

        leads = zk_provenance_leads({
            "vkMatch": True, "ceremonyVerified": True,
            "publicInputMatch": False,
            "circuitPublicInputs": 2, "verifierPublicInputs": 3,
            "deployedVkHash": "ab" * 8, "regeneratedVkHash": "ab" * 8,
        })
        ids = [lead["leadId"] for lead in leads]
        assert "L-zk-public-input-arity" in ids
        lead = next(le for le in leads if le["leadId"] == "L-zk-public-input-arity")
        assert lead["factIds"] == ["publicInputMatch"]
        assert "2" in lead["question"] and "3" in lead["question"]

    def test_a_matching_pair_raises_no_lead(self):
        from audit_core.phases.p4_manual_review.lane_briefing import (
            zk_provenance_leads,
        )

        leads = zk_provenance_leads({
            "vkMatch": True, "ceremonyVerified": True,
            "publicInputMatch": True,
            "circuitPublicInputs": 2, "verifierPublicInputs": 2,
            "deployedVkHash": "ab" * 8, "regeneratedVkHash": "ab" * 8,
        })
        assert not [le for le in leads
                    if le["leadId"] == "L-zk-public-input-arity"]

    def test_the_verdict_reaches_the_rendered_table(self):
        from audit_core.render import _render_zk_provenance

        md = _render_zk_provenance({
            "vkMatch": True, "ceremonyVerified": True,
            "publicInputMatch": False,
            "circuitPublicInputs": 2, "verifierPublicInputs": 3,
            "circuitHash": "x", "regeneratedVkHash": "y", "deployedVkHash": "z",
            "degraded": False, "notes": "",
        })
        assert "Public-input match" in md
