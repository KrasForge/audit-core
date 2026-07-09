"""Tests for the Move p2 threat-model artefact (#644)."""

from __future__ import annotations

import json

from audit_core.move_lang import artefacts, taxonomy
from audit_core.move_lang.threat_model import run_threat_model

APTOS_MOD = '''
module admin::vault {
    use std::signer;
    use aptos_framework::coin::Coin;

    struct AdminCap has key, store { id: u64 }
    struct Vault has key { balance: Coin<u64>, total: u64 }

    public entry fun deposit(user: &signer, amount: u64) acquires Vault {
        let v = borrow_global_mut<Vault>(signer::address_of(user));
        v.total = v.total + amount;
    }

    public(friend) fun sweep(_cap: &AdminCap) acquires Vault {
        let _v = borrow_global<Vault>(@admin);
    }
}
'''

SUI_MOD = '''
module examples::nft {
    use sui::object::{Self, UID};
    use sui::transfer;
    use sui::tx_context::TxContext;

    struct NFT has drop {}
    struct Nft has key, store { id: UID, name: vector<u8> }
    struct Registry has key { id: UID, count: u64 }

    public entry fun mint(ctx: &mut TxContext) {
        let nft = Nft { id: object::new(ctx), name: b"x" };
        transfer::public_transfer(nft, tx_context::sender(ctx));
    }

    public entry fun publish(reg: Registry) {
        transfer::share_object(reg);
    }
}
'''


def _aptos_pkg(tmp_path):
    pkg = tmp_path / "sources"
    pkg.mkdir()
    (pkg / "vault.move").write_text(APTOS_MOD)
    return tmp_path


def _sui_pkg(tmp_path):
    pkg = tmp_path / "sources"
    pkg.mkdir()
    (pkg / "nft.move").write_text(SUI_MOD)
    return tmp_path


class TestShape:
    def test_top_level_keys(self, tmp_path):
        tm = run_threat_model(_aptos_pkg(tmp_path))
        for key in ("actors", "trustBoundaries", "invariants", "assumptions"):
            assert key in tm and isinstance(tm[key], list)

    def test_template_matches_artefact_keys(self):
        root = artefacts.templates_root()
        blank = json.loads((root / "threat-model.json").read_text())
        assert set(blank) >= {"actors", "trustBoundaries", "invariants", "assumptions"}

    def test_threat_model_is_registered_artefact(self):
        assert "threat-model.json" in artefacts.ARTEFACTS


class TestActors:
    def test_canonical_actors_present(self, tmp_path):
        tm = run_threat_model(_aptos_pkg(tmp_path))
        names = {a["name"] for a in tm["actors"]}
        assert names == {
            "signer",
            "capability holder",
            "module publisher / upgrade authority",
            "Sui object owner",
        }

    def test_signer_powers_seeded_from_fingerprint(self, tmp_path):
        tm = run_threat_model(_aptos_pkg(tmp_path))
        signer = next(a for a in tm["actors"] if a["name"] == "signer")
        assert any("deposit" in p for p in signer["powers"])

    def test_capability_holder_detected(self, tmp_path):
        tm = run_threat_model(_aptos_pkg(tmp_path))
        cap = next(a for a in tm["actors"] if a["kind"] == "capability")
        assert any("AdminCap" in p for p in cap["powers"])


class TestTrustBoundaries:
    def test_boundaries_tied_to_taxonomy(self, tmp_path):
        tm = run_threat_model(_sui_pkg(tmp_path))
        for tb in tm["trustBoundaries"]:
            cid = tb["category"]["id"]
            assert cid in taxonomy.CATEGORIES
            assert tb["category"]["severity"] == taxonomy.get(cid).default_severity

    def test_entry_exposure_lists_entry_functions(self, tmp_path):
        tm = run_threat_model(_sui_pkg(tmp_path))
        entry_tb = next(
            tb for tb in tm["trustBoundaries"]
            if tb["name"] == "public(friend) / entry exposure"
        )
        assert any("mint" in e for e in entry_tb["exposedVia"])

    def test_one_time_witness_detected(self, tmp_path):
        tm = run_threat_model(_sui_pkg(tmp_path))
        wit_tb = next(
            tb for tb in tm["trustBoundaries"] if tb["name"] == "one-time witnesses"
        )
        assert any("NFT" in w for w in wit_tb["exposedVia"])

    def test_sui_ownership_boundary_seeded(self, tmp_path):
        tm = run_threat_model(_sui_pkg(tmp_path))
        own_tb = next(
            tb for tb in tm["trustBoundaries"]
            if tb["name"] == "Sui shared vs owned objects"
        )
        objs = {row["object"].split("::")[-1] for row in own_tb["exposedVia"]}
        assert {"Nft", "Registry"} <= objs


class TestInvariants:
    def test_invariants_cover_expected_ids(self, tmp_path):
        tm = run_threat_model(_aptos_pkg(tmp_path))
        ids = {inv["id"] for inv in tm["invariants"]}
        assert ids == {
            "resource-conservation",
            "acquires-correctness",
            "coin-balance-conservation",
            "capability-non-leak",
            "sui-object-ownership-integrity",
        }

    def test_invariants_reference_valid_categories(self, tmp_path):
        tm = run_threat_model(_aptos_pkg(tmp_path))
        for inv in tm["invariants"]:
            assert inv["category"]["id"] in taxonomy.CATEGORIES

    def test_acquires_invariant_seeded_from_fingerprint(self, tmp_path):
        tm = run_threat_model(_aptos_pkg(tmp_path))
        acq = next(i for i in tm["invariants"] if i["id"] == "acquires-correctness")
        funcs = {row["function"].split("::")[-1] for row in acq["evidence"]["acquires"]}
        assert "deposit" in funcs


class TestChainDetection:
    def test_aptos_chain(self, tmp_path):
        assert run_threat_model(_aptos_pkg(tmp_path))["chain"] == "aptos"

    def test_sui_chain(self, tmp_path):
        assert run_threat_model(_sui_pkg(tmp_path))["chain"] == "sui"

    def test_chain_override(self, tmp_path):
        assert run_threat_model(_aptos_pkg(tmp_path), chain="sui")["chain"] == "sui"


class TestCli:
    def test_cli_writes_artifact(self, tmp_path, monkeypatch):
        import sys

        from audit_core.cli import main

        pkg = _sui_pkg(tmp_path)
        out = tmp_path / "out"
        monkeypatch.setattr(
            sys, "argv",
            ["audit-core", "move-threat-model", str(pkg), "--output-dir", str(out)],
        )
        main()
        data = json.loads((out / "move" / "threat-model.json").read_text())
        assert data["chain"] == "sui"
        assert {a["name"] for a in data["actors"]} >= {"signer"}
