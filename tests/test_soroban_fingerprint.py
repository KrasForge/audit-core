"""Tests for the Soroban fingerprint step (source scan + crate parsing)."""

from __future__ import annotations

from audit_core.soroban import source
from audit_core.soroban.fingerprint import run_fingerprint

SOROBAN_LIB = '''
#![no_std]
use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

#[contract]
pub struct TokenContract;

#[contractimpl]
impl TokenContract {
    pub fn init(env: Env, admin: Address) {
        env.storage().instance().set(&Symbol::new(&env, "admin"), &admin);
    }

    pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
        from.require_auth();
        let balance: i128 = env.storage().persistent()
            .get(&from).unwrap_or(0);
        env.storage().persistent().set(&from, &(balance - amount));
        env.events().publish((Symbol::new(&env, "transfer"),), amount);
    }

    pub fn upgrade(env: Env, new_wasm_hash: soroban_sdk::BytesN<32>) {
        env.deployer().update_current_contract_wasm(new_wasm_hash);
    }

    pub fn balance(env: Env, id: Address) -> i128 {
        env.storage().temporary().get(&id).unwrap_or(0)
    }
}
'''

NON_SOROBAN_LIB = '''
pub fn add(a: u64, b: u64) -> u64 {
    a + b
}
'''


def _write_contract(tmp_path, lib_text, with_cargo=True):
    prog = tmp_path / "contract"
    src = prog / "src"
    src.mkdir(parents=True)
    (src / "lib.rs").write_text(lib_text)
    if with_cargo:
        (prog / "Cargo.toml").write_text(
            '[package]\nname = "token"\n\n[dependencies]\n'
            'soroban-sdk = "21.5.0"\n'
        )
    return prog


class TestSourceScan:
    def test_detects_soroban_and_contract(self, tmp_path):
        prog = _write_contract(tmp_path, SOROBAN_LIB)
        sources = source.load_contract(prog)
        assert source.is_soroban(sources)
        assert source.contract_names(sources) == ["TokenContract"]

    def test_contract_impls_and_functions(self, tmp_path):
        prog = _write_contract(tmp_path, SOROBAN_LIB)
        sources = source.load_contract(prog)
        impls = source.parse_contract_impls(sources)
        assert len(impls) == 1
        fns = {fn.name: fn for fn in impls[0].fns}
        assert set(fns) == {"init", "transfer", "upgrade", "balance"}
        assert fns["transfer"].has_env is True
        assert fns["transfer"].requires_auth is True
        assert fns["init"].requires_auth is False

    def test_storage_tiers_and_flags(self, tmp_path):
        prog = _write_contract(tmp_path, SOROBAN_LIB)
        sources = source.load_contract(prog)
        assert source.storage_tiers_used(sources) == [
            "instance", "persistent", "temporary",
        ]
        assert source.auth_sites(sources) == 1
        assert source.has_upgrade(sources) is True
        assert source.has_events(sources) is True


class TestFingerprintArtefact:
    def test_soroban_fingerprint_shape(self, tmp_path):
        prog = _write_contract(tmp_path, SOROBAN_LIB)
        fp = run_fingerprint(prog)
        assert fp["isSoroban"] is True
        assert fp["framework"] == "soroban"
        assert fp["contracts"] == ["TokenContract"]
        assert {f["name"] for f in fp["functions"]} == {
            "init", "transfer", "upgrade", "balance",
        }
        assert fp["storageTiers"] == ["instance", "persistent", "temporary"]
        assert fp["auth"]["requireAuthSites"] == 1
        assert fp["auth"]["gatedFunctions"] == 1
        assert fp["upgradeable"] is True
        assert fp["events"] is True
        assert fp["sorobanSdkVersion"] == "21.5.0"
        assert "soroban-sdk" in fp["crates"]

    def test_non_soroban_partial(self, tmp_path):
        prog = _write_contract(tmp_path, NON_SOROBAN_LIB, with_cargo=False)
        fp = run_fingerprint(prog)
        assert fp["isSoroban"] is False
        assert fp["framework"] == "unknown"
        assert fp["contracts"] == []
        assert "partial" in fp["notes"].lower()


class TestFingerprintCli:
    def test_cli_writes_artefact(self, tmp_path, monkeypatch):
        import sys

        from audit_core.cli import main

        prog = _write_contract(tmp_path, SOROBAN_LIB)
        out = tmp_path / "out"
        monkeypatch.setattr(
            sys, "argv",
            ["audit-core", "soroban-fingerprint", str(prog),
             "--output-dir", str(out), "--skip-tools"],
        )
        main()
        assert (out / "soroban" / "fingerprint.json").is_file()
