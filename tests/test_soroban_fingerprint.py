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


# ── Phase 1 → Phase 2 signal extraction (#1268) ─────────────────────────────

# A contract that exercises every signal: two storage tiers, an unwrap and a
# panic in non-test code, a mix of auth-gated and unguarded mutating functions,
# and both a cross-contract client call and a token transfer. The trailing
# #[cfg(test)] module deliberately spams unwrap()/panic! to prove they are
# excluded from the counts.
SIGNAL_LIB = '''
#![no_std]
use soroban_sdk::{contract, contractimpl, token, Address, Env, Symbol};

#[contract]
pub struct Vault;

#[contractimpl]
impl Vault {
    pub fn init(env: Env, admin: Address) {
        env.storage().instance().set(&Symbol::new(&env, "admin"), &admin);
    }

    pub fn deposit(env: Env, from: Address, amount: i128) {
        // No require_auth -> flagged as missing-auth (mutates persistent state).
        let bal: i128 = env.storage().persistent().get(&from).unwrap();
        env.storage().persistent().set(&from, &(bal + amount));
    }

    pub fn withdraw(env: Env, from: Address, to: Address, amount: i128) {
        from.require_auth();
        let client = token::Client::new(&env, &to);
        client.transfer(&from, &to, &amount);
    }

    pub fn boom(env: Env, id: Address) {
        env.storage().temporary().set(&id, &0i128);
        panic!("unrecoverable");
    }

    pub fn balance(env: Env, id: Address) -> i128 {
        // read-only, safe unwrap_or -> NOT missing-auth, NOT an unwrap count
        env.storage().temporary().get(&id).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    fn noise() {
        let _: i128 = None.unwrap();
        panic!("test only");
    }
}
'''

CLEAN_RS = '''
pub fn add(a: u64, b: u64) -> u64 {
    a + b
}
'''


def _sources(text):
    return [source.SourceFile("lib.rs", text)]


class TestSorobanSignalExtraction:
    def test_storage_tier_counts(self):
        s = _sources(SIGNAL_LIB)
        counts = source.storage_tier_counts(s)
        # instance x1 (init), persistent x2 (deposit get+set), temporary x2
        assert counts == {"instance": 1, "persistent": 2, "temporary": 2}

    def test_storage_tier_counts_empty_on_plain_rust(self):
        assert source.storage_tier_counts(_sources(CLEAN_RS)) == {}

    def test_panic_unwrap_counts_exclude_tests(self):
        panics, unwraps = source.panic_unwrap_counts(_sources(SIGNAL_LIB))
        # 1 panic! in boom (test-module panic! stripped); 1 unwrap() in deposit
        # (balance's unwrap_or is safe; test-module unwrap stripped).
        assert panics == 1
        assert unwraps == 1

    def test_panic_unwrap_counts_zero_on_clean(self):
        assert source.panic_unwrap_counts(_sources(CLEAN_RS)) == (0, 0)

    def test_missing_auth_functions(self):
        missing = source.missing_auth_functions(_sources(SIGNAL_LIB))
        # withdraw calls require_auth (excluded); balance is read-only (excluded).
        assert "withdraw" not in missing
        assert "balance" not in missing
        assert "deposit" in missing and "boom" in missing

    def test_missing_auth_empty_when_all_gated(self):
        gated = '''
use soroban_sdk::{contract, contractimpl, Address, Env};
#[contract]
pub struct T;
#[contractimpl]
impl T {
    pub fn set_x(env: Env, who: Address, v: i128) {
        who.require_auth();
        env.storage().persistent().set(&who, &v);
    }
}
'''
        assert source.missing_auth_functions(_sources(gated)) == []

    def test_value_flow_sites(self):
        flows = source.value_flow_sites(_sources(SIGNAL_LIB))
        mechs = {f["mechanism"] for f in flows}
        # token::Client::new -> cross-contract-invoke; client.transfer -> token-transfer
        assert "cross-contract-invoke" in mechs
        assert "token-transfer" in mechs
        # every flow carries a resolvable enclosing function and a mechanism key
        assert all(f["mechanism"] and f["function"] for f in flows)

    def test_value_flow_sites_empty_on_clean(self):
        assert source.value_flow_sites(_sources(CLEAN_RS)) == []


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
