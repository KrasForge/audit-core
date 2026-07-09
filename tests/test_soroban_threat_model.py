"""Tests for the Soroban p2 threat-model step (actors, boundaries, invariants)."""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.soroban.threat_model import run_threat_model

SOROBAN_LIB = '''
#![no_std]
use soroban_sdk::{contract, contractimpl, token, Address, Env, Symbol};

#[contract]
pub struct TokenContract;

#[contractimpl]
impl TokenContract {
    pub fn init(env: Env, admin: Address) {
        env.storage().instance().set(&Symbol::new(&env, "admin"), &admin);
    }

    pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
        from.require_auth();
        let client = token::Client::new(&env, &to);
        let balance: i128 = env.storage().persistent().get(&from).unwrap_or(0);
        env.storage().persistent().set(&from, &(balance - amount));
        client.transfer(&from, &to, &amount);
    }

    pub fn upgrade(env: Env, new_wasm_hash: soroban_sdk::BytesN<32>) {
        env.deployer().update_current_contract_wasm(new_wasm_hash);
    }

    pub fn balance(env: Env, id: Address) -> i128 {
        env.storage().temporary().get(&id).unwrap_or(0)
    }
}
'''


def _write_contract(tmp_path: Path, lib_text: str = SOROBAN_LIB) -> Path:
    prog = tmp_path / "contract"
    src = prog / "src"
    src.mkdir(parents=True)
    (src / "lib.rs").write_text(lib_text)
    (prog / "Cargo.toml").write_text(
        '[package]\nname = "token"\n\n[dependencies]\n'
        'soroban-sdk = "21.5.0"\n'
    )
    return prog


class TestThreatModelArtefact:
    def test_shape_and_provenance(self, tmp_path):
        prog = _write_contract(tmp_path)
        tm = run_threat_model(prog)
        assert set(tm) >= {"actors", "trustBoundaries", "invariants", "assumptions"}
        assert tm["framework"] == "soroban"
        assert tm["contract"] == "TokenContract"

    def test_actors_non_empty_and_privileged(self, tmp_path):
        prog = _write_contract(tmp_path)
        tm = run_threat_model(prog)
        assert tm["actors"]
        kinds = {a["kind"] for a in tm["actors"]}
        assert "require-auth-caller" in kinds
        assert "admin" in kinds           # `admin` symbol present
        assert "upgrade-authority" in kinds  # update_current_contract_wasm

    def test_trust_boundaries_tied_to_taxonomy(self, tmp_path):
        prog = _write_contract(tmp_path)
        tm = run_threat_model(prog)
        from audit_core.soroban.taxonomy import CATEGORIES

        by_id = {b["id"]: b for b in tm["trustBoundaries"]}
        assert by_id["storage-tiers"]["category"] == "storage-ttl-archival"
        assert by_id["upgrade-path"]["category"] == "upgrade-authority"
        assert by_id["cross-contract"]["category"] == "unsafe-cross-contract"
        # every boundary category is a real taxonomy id, severity mirrors it
        for b in tm["trustBoundaries"]:
            assert b["category"] in CATEGORIES
            assert b["severity"] == CATEGORIES[b["category"]].default_severity
        # storage / upgrade / cross-contract boundaries were detected as present
        assert by_id["storage-tiers"]["present"] is True
        assert by_id["upgrade-path"]["present"] is True
        assert by_id["token-contract"]["present"] is True

    def test_invariants_non_empty_and_tied_to_taxonomy(self, tmp_path):
        prog = _write_contract(tmp_path)
        tm = run_threat_model(prog)
        from audit_core.soroban.taxonomy import CATEGORIES

        invs = tm["invariants"]
        assert invs
        for inv in invs:
            assert set(inv) == {"id", "statement", "category", "severity", "applies"}
            assert inv["category"] in CATEGORIES
            assert inv["severity"] == CATEGORIES[inv["category"]].default_severity
        by_id = {inv["id"]: inv for inv in invs}
        # expected invariant id + category (auth on every state mutation)
        assert by_id["inv-auth-on-mutation"]["category"] == "missing-require-auth"
        assert by_id["inv-storage-liveness"]["category"] == "storage-ttl-archival"
        assert by_id["inv-no-unauthorized-upgrade"]["category"] == "upgrade-authority"
        # applies flags reflect the fingerprint
        assert by_id["inv-no-unauthorized-upgrade"]["applies"] is True
        assert by_id["inv-i128-arithmetic-bounds"]["applies"] is True


class TestThreatModelCli:
    def test_cli_writes_artefact(self, tmp_path, monkeypatch):
        import sys

        from audit_core.cli import main

        prog = _write_contract(tmp_path)
        out = tmp_path / "out"
        monkeypatch.setattr(
            sys, "argv",
            ["audit-core", "soroban-threat-model", str(prog), "--output-dir", str(out)],
        )
        main()
        written = out / "soroban" / "threat-model.json"
        assert written.is_file()
        data = json.loads(written.read_text())
        assert data["invariants"]
        assert data["actors"]


class TestThreatModelValidates:
    def test_written_artefact_passes_pack_validation(self, tmp_path):
        from audit_core.soroban.artefacts import (
            ARTEFACTS,
            SOROBAN_DIR,
            templates_root,
        )
        from audit_core.validate import _check_pack

        prog = _write_contract(tmp_path)
        out = tmp_path / "out"
        tm = run_threat_model(prog)
        art_dir = out / SOROBAN_DIR
        art_dir.mkdir(parents=True)
        (art_dir / "threat-model.json").write_text(json.dumps(tm, indent=2))

        issues, _, _ = _check_pack(out, SOROBAN_DIR, ARTEFACTS, templates_root())
        tm_errors = [
            i for i in issues
            if i.severity == "error" and "threat-model.json" in i.artefact
        ]
        assert tm_errors == []
