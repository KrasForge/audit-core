"""Tests for the Cairo/Starknet p2 threat model (#643)."""

from __future__ import annotations

import json

from audit_core.cairo import artefacts, taxonomy
from audit_core.cairo.threat_model import run_threat_model

# A contract that exercises every Starknet threat surface: an owner-gated
# upgrade (replace_class), an l1_handler, an account-abstraction validator, an
# oracle read, and library_call dispatch.
CONTRACT = '''
#[starknet::contract]
mod bridge {
    use starknet::get_caller_address;

    #[storage]
    struct Storage {
        owner: ContractAddress,
        balance: u256,
    }

    #[abi(embed_v0)]
    impl BridgeImpl of IBridge<ContractState> {
        fn upgrade(ref self: ContractState, new_class: ClassHash) {
            assert_only_owner(@self);
            replace_class_syscall(new_class).unwrap();
        }
        fn set_price(ref self: ContractState) {
            let price = IPragmaDispatcher { contract_address: oracle }.get_data_median(pair);
            self.balance.write(price.into());
        }
        fn proxy(ref self: ContractState, class_hash: ClassHash) {
            library_call_syscall(class_hash, selector, calldata).unwrap();
        }
    }

    #[l1_handler]
    fn handle_deposit(ref self: ContractState, from_address: felt252, amount: u256) {
        self.balance.write(self.balance.read() + amount);
    }

    fn __validate__(ref self: ContractState) -> felt252 { 0 }
    fn __execute__(ref self: ContractState) -> felt252 { 0 }
}
'''

# A minimal contract with none of the special surfaces.
PLAIN = '''
#[starknet::contract]
mod counter {
    #[storage]
    struct Storage { count: u256 }

    #[abi(embed_v0)]
    impl CounterImpl of ICounter<ContractState> {
        fn bump(ref self: ContractState) { self.count.write(self.count.read() + 1); }
    }
}
'''


def _pkg(tmp_path, text):
    pkg = tmp_path / "src"
    pkg.mkdir()
    (pkg / "c.cairo").write_text(text)
    return tmp_path


class TestShape:
    def test_top_level_keys(self, tmp_path):
        tm = run_threat_model(_pkg(tmp_path, CONTRACT))
        assert set(tm) == {
            "protocol", "network", "edition",
            "actors", "trustBoundaries", "invariants", "assumptions",
        }
        assert tm["network"] == "starknet"
        assert tm["edition"] == "cairo1"

    def test_matches_template_shape(self, tmp_path):
        """Output field types must be compatible with the blank template."""
        tmpl = json.loads((artefacts.templates_root() / "threat-model.json").read_text())
        tm = run_threat_model(_pkg(tmp_path, CONTRACT))
        for key, tval in tmpl.items():
            assert type(tm[key]) is type(tval)


class TestActors:
    def test_caller_always_present(self, tmp_path):
        tm = run_threat_model(_pkg(tmp_path, PLAIN))
        names = {a["name"] for a in tm["actors"]}
        assert "caller" in names

    def test_all_actors_seeded(self, tmp_path):
        tm = run_threat_model(_pkg(tmp_path, CONTRACT))
        names = {a["name"] for a in tm["actors"]}
        assert {"caller", "owner/admin", "l1-sender", "aa-validator"} <= names

    def test_owner_powers_are_privileged(self, tmp_path):
        tm = run_threat_model(_pkg(tmp_path, CONTRACT))
        owner = next(a for a in tm["actors"] if a["name"] == "owner/admin")
        assert "upgrade" in owner["powers"]

    def test_l1_sender_absent_without_handler(self, tmp_path):
        tm = run_threat_model(_pkg(tmp_path, PLAIN))
        names = {a["name"] for a in tm["actors"]}
        assert "l1-sender" not in names
        assert "aa-validator" not in names


class TestTrustBoundaries:
    def test_boundaries_seeded_and_tied_to_taxonomy(self, tmp_path):
        tm = run_threat_model(_pkg(tmp_path, CONTRACT))
        cats = {b["category"] for b in tm["trustBoundaries"]}
        assert {
            "library-call-upgrade", "l1l2-message-replay",
            "upgrade-authority", "oracle-validation",
        } <= cats
        for b in tm["trustBoundaries"]:
            assert b["category"] in taxonomy.CATEGORIES
            assert b["severity"] == taxonomy.get(b["category"]).default_severity

    def test_plain_contract_has_no_boundaries(self, tmp_path):
        tm = run_threat_model(_pkg(tmp_path, PLAIN))
        assert tm["trustBoundaries"] == []


class TestInvariants:
    def test_four_core_invariants(self, tmp_path):
        tm = run_threat_model(_pkg(tmp_path, CONTRACT))
        ids = {inv["id"] for inv in tm["invariants"]}
        assert ids == {
            "felt-arith-bounds", "storage-layout-stable",
            "message-nonce-monotonic", "no-unauthorized-replace-class",
        }
        for inv in tm["invariants"]:
            assert inv["category"] in taxonomy.CATEGORIES
            assert inv["severity"] == taxonomy.get(inv["category"]).default_severity

    def test_applies_reflects_surface(self, tmp_path):
        tm = run_threat_model(_pkg(tmp_path, CONTRACT))
        applies = {inv["id"]: inv["applies"] for inv in tm["invariants"]}
        assert applies["felt-arith-bounds"] is True
        assert applies["message-nonce-monotonic"] is True
        assert applies["no-unauthorized-replace-class"] is True

    def test_applies_false_for_plain(self, tmp_path):
        tm = run_threat_model(_pkg(tmp_path, PLAIN))
        applies = {inv["id"]: inv["applies"] for inv in tm["invariants"]}
        assert applies["message-nonce-monotonic"] is False
        assert applies["storage-layout-stable"] is False
        assert applies["felt-arith-bounds"] is True  # always structural


class TestAssumptions:
    def test_assumptions_reference_boundaries(self, tmp_path):
        tm = run_threat_model(_pkg(tmp_path, CONTRACT))
        boundaries = {a["boundary"] for a in tm["assumptions"]}
        assert "l1-handler-auth" in boundaries
        assert "oracle-validation" in boundaries
        assert "upgrade-authority" in boundaries
        # The sequencer assumption is always present.
        assert any(a["boundary"] == "mev-ordering" for a in tm["assumptions"])


def test_cli_writes_artifact(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    pkg = _pkg(tmp_path, CONTRACT)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "cairo-threat-model", str(pkg), "--output-dir", str(out)],
    )
    main()
    data = json.loads((out / "cairo" / "threat-model.json").read_text())
    assert data["network"] == "starknet"
    assert any(b["category"] == "upgrade-authority" for b in data["trustBoundaries"])


def test_init_scaffolds_threat_model(tmp_path):
    out = artefacts.init_cairo_output(tmp_path)
    assert (out / "threat-model.json").is_file()
    assert "threat-model.json" in artefacts.ARTEFACTS
