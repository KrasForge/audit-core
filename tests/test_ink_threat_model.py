"""Tests for the ink! p2 threat model (#646)."""

from __future__ import annotations

import json

from audit_core.ink import artefacts, taxonomy
from audit_core.ink.threat_model import run_threat_model
from audit_core.validate import validate_audit_output

# A contract exercising every ink! trust boundary: an owner-gated upgrade
# (set_code_hash), a payable deposit, a cross-contract call, and a PSP22 call.
LIB = '''
#[ink::contract]
mod vault {
    #[ink(storage)]
    pub struct Vault { owner: AccountId, total: Balance }

    impl Vault {
        #[ink(constructor)]
        pub fn new() -> Self { Self { owner: Self::env().caller(), total: 0 } }

        #[ink(message, payable)]
        pub fn deposit(&mut self) {
            let v = self.env().transferred_value();
            self.total += v;
        }

        #[ink(message)]
        pub fn upgrade(&mut self, hash: Hash) {
            assert!(self.env().caller() == self.owner);
            self.env().set_code_hash(&hash).unwrap();
        }

        #[ink(message)]
        pub fn forward(&mut self, other: TokenRef) {
            let bal = other.balance_of(self.env().caller());
            self.total = bal;
        }

        #[ink(message)]
        pub fn pull(&mut self, token: AccountId, amount: Balance) {
            PSP22::transfer_from(token, self.env().caller(), amount);
        }

        #[ink(message)]
        pub fn get(&self) -> Balance { self.total }
    }
}
'''

# A minimal contract with no upgrade, no value, no cross-contract, no PSP22.
FLIPPER = '''
#[ink::contract]
mod flipper {
    #[ink(storage)]
    pub struct Flipper { value: bool }

    impl Flipper {
        #[ink(constructor)]
        pub fn new() -> Self { Self { value: false } }

        #[ink(message)]
        pub fn flip(&mut self) { self.value = !self.value; }

        #[ink(message)]
        pub fn get(&self) -> bool { self.value }
    }
}
'''


def _pkg(tmp_path, body):
    pkg = tmp_path / "src"
    pkg.mkdir(parents=True)
    (pkg / "lib.rs").write_text(body)
    (tmp_path / "Cargo.toml").write_text('[dependencies]\nink = "4.3"\n')
    return tmp_path


class TestShape:
    def test_required_keys(self, tmp_path):
        tm = run_threat_model(_pkg(tmp_path, LIB))
        for key in ("actors", "trustBoundaries", "invariants", "assumptions"):
            assert isinstance(tm[key], list) and tm[key]
        assert tm["chain"] == "substrate"

    def test_categories_are_taxonomy_ids(self, tmp_path):
        tm = run_threat_model(_pkg(tmp_path, LIB))
        ids = set(taxonomy.ids())
        for coll in (tm["trustBoundaries"], tm["invariants"], tm["assumptions"]):
            for entry in coll:
                assert entry["category"] in ids
                assert entry["severity"] in {"high", "medium", "low", "info"}


class TestActors:
    def test_caller_always_present(self, tmp_path):
        tm = run_threat_model(_pkg(tmp_path, FLIPPER))
        names = {a["name"] for a in tm["actors"]}
        assert "caller" in names
        caller = next(a for a in tm["actors"] if a["name"] == "caller")
        assert caller["source"] == "self.env().caller()"
        assert "flip" in caller["powers"]  # mutating message is a caller power

    def test_owner_and_upgrade_authority_seeded(self, tmp_path):
        tm = run_threat_model(_pkg(tmp_path, LIB))
        actors = {a["name"]: a for a in tm["actors"]}
        assert "owner" in actors
        assert "code-upgrade-authority" in actors
        assert "upgrade" in actors["code-upgrade-authority"]["powers"]

    def test_no_owner_actor_without_privilege(self, tmp_path):
        tm = run_threat_model(_pkg(tmp_path, FLIPPER))
        names = {a["name"] for a in tm["actors"]}
        assert "code-upgrade-authority" not in names
        assert "owner" not in names


class TestTrustBoundaries:
    def test_boundaries_detected(self, tmp_path):
        tm = run_threat_model(_pkg(tmp_path, LIB))
        present = {b["boundary"] for b in tm["trustBoundaries"] if b["present"]}
        assert "cross-contract call" in present
        assert "set_code_hash upgrade" in present
        assert "#[ink(payable)] value transfer" in present
        assert "PSP22 token contract" in present

    def test_upgrade_site_named(self, tmp_path):
        tm = run_threat_model(_pkg(tmp_path, LIB))
        upgrade = next(
            b for b in tm["trustBoundaries"]
            if b["boundary"] == "set_code_hash upgrade"
        )
        assert "upgrade" in upgrade["sites"]

    def test_flipper_boundaries_absent(self, tmp_path):
        tm = run_threat_model(_pkg(tmp_path, FLIPPER))
        for b in tm["trustBoundaries"]:
            assert b["present"] is False and b["sites"] == []


class TestInvariants:
    def test_four_canonical_invariants(self, tmp_path):
        tm = run_threat_model(_pkg(tmp_path, LIB))
        ids = {i["id"] for i in tm["invariants"]}
        assert {
            "balance-conservation",
            "storage-layout-integrity",
            "reentrancy-safe-state-ordering",
            "no-panic-trap",
        } <= ids

    def test_relevance_tracks_features(self, tmp_path):
        tm = run_threat_model(_pkg(tmp_path, LIB))
        inv = {i["id"]: i for i in tm["invariants"]}
        assert inv["balance-conservation"]["relevant"] is True
        assert inv["storage-layout-integrity"]["relevant"] is True
        assert inv["reentrancy-safe-state-ordering"]["relevant"] is True
        assert inv["no-panic-trap"]["relevant"] is True  # always relevant

        tm2 = run_threat_model(_pkg(tmp_path / "b", FLIPPER))
        inv2 = {i["id"]: i for i in tm2["invariants"]}
        assert inv2["storage-layout-integrity"]["relevant"] is False
        assert inv2["balance-conservation"]["relevant"] is False


class TestArtefact:
    def test_registered_and_template_valid(self):
        assert "threat-model.json" in artefacts.ARTEFACTS
        root = artefacts.templates_root()
        data = json.loads((root / "threat-model.json").read_text())
        assert isinstance(data, dict)
        for key in ("actors", "trustBoundaries", "invariants", "assumptions"):
            assert data[key] == []

    def test_init_scaffolds_threat_model(self, tmp_path):
        out = artefacts.init_ink_output(tmp_path)
        assert (out / "threat-model.json").is_file()

    def test_written_artefact_validates(self, tmp_path):
        out = tmp_path / "audit-output"
        artefacts.init_ink_output(out)
        tm = run_threat_model(_pkg(tmp_path / "src_pkg", LIB))
        (out / "ink" / "threat-model.json").write_text(json.dumps(tm, indent=2))
        result = validate_audit_output(out)
        assert result["errorCount"] == 0


class TestCli:
    def test_cli_writes_artifact(self, tmp_path, monkeypatch):
        import sys

        from audit_core.cli import main

        pkg = _pkg(tmp_path, LIB)
        out = tmp_path / "out"
        monkeypatch.setattr(
            sys, "argv",
            ["audit-core", "ink-threat-model", str(pkg), "--output-dir", str(out)],
        )
        main()
        data = json.loads((out / "ink" / "threat-model.json").read_text())
        assert data["chain"] == "substrate"
        assert {a["name"] for a in data["actors"]} >= {"caller", "owner"}
