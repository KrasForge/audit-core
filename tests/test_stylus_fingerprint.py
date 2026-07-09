"""Tests for the Stylus fingerprint step (source scan + crate parsing)."""

from __future__ import annotations

from audit_core.stylus import source
from audit_core.stylus.fingerprint import run_fingerprint

STYLUS_LIB = '''
#![no_std]
use stylus_sdk::{prelude::*, msg, alloy_primitives::{Address, U256}};

sol_storage! {
    #[entrypoint]
    pub struct Vault {
        mapping(address => uint256) balances;
        address owner;
    }
}

#[public]
impl Vault {
    pub fn init(&mut self) {
        self.owner.set(msg::sender());
    }

    #[payable]
    pub fn deposit(&mut self) {
        let amount = msg::value();
        let sender = msg::sender();
        let bal = self.balances.get(sender);
        self.balances.setter(sender).set(bal + amount);
    }

    pub fn withdraw(&mut self, to: Address, amount: U256) {
        self.balances.setter(to).set(amount);
    }
}
'''

NON_STYLUS_LIB = '''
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
            '[package]\nname = "vault"\n\n[dependencies]\n'
            'stylus-sdk = "0.6.0"\n'
        )
    return prog


class TestSourceScan:
    def test_detects_stylus_and_entrypoint(self, tmp_path):
        prog = _write_contract(tmp_path, STYLUS_LIB)
        sources = source.load_program(prog)
        assert source.is_stylus(sources)
        assert source.entrypoint_names(sources) == ["Vault"]

    def test_storage_struct_names(self, tmp_path):
        prog = _write_contract(tmp_path, STYLUS_LIB)
        sources = source.load_program(prog)
        assert source.storage_struct_names(sources) == ["Vault"]

    def test_impls_and_functions(self, tmp_path):
        prog = _write_contract(tmp_path, STYLUS_LIB)
        sources = source.load_program(prog)
        impls = source.parse_impls(sources)
        assert len(impls) == 1
        fns = {fn.name: fn for fn in impls[0].fns}
        assert set(fns) == {"init", "deposit", "withdraw"}
        assert fns["deposit"].is_payable is True
        assert fns["init"].is_payable is False
        assert all(fn.is_pub for fn in fns.values())

    def test_no_reentrant_feature_by_default(self, tmp_path):
        prog = _write_contract(tmp_path, STYLUS_LIB)
        sources = source.load_program(prog)
        assert source.has_reentrant_feature(prog, sources) is False


class TestFingerprintArtefact:
    def test_stylus_fingerprint_shape(self, tmp_path):
        prog = _write_contract(tmp_path, STYLUS_LIB)
        fp = run_fingerprint(prog)
        assert fp["isStylus"] is True
        assert fp["framework"] == "stylus"
        assert fp["entrypoints"] == ["Vault"]
        assert fp["storageStructs"] == ["Vault"]
        assert {f["name"] for f in fp["functions"]} == {"init", "deposit", "withdraw"}
        deposit = next(f for f in fp["functions"] if f["name"] == "deposit")
        assert deposit["isPayable"] is True
        withdraw = next(f for f in fp["functions"] if f["name"] == "withdraw")
        # withdraw(address,uint256) is a known ERC-20-shaped selector.
        assert withdraw["selector"] == "f3fef3a3"
        assert fp["reentrantFeatureEnabled"] is False
        assert fp["upgradeable"] is False
        assert fp["stylusSdkVersion"] == "0.6.0"
        assert "stylus-sdk" in fp["crates"]
        assert fp["exportedCount"] == 3

    def test_non_stylus_partial(self, tmp_path):
        prog = _write_contract(tmp_path, NON_STYLUS_LIB, with_cargo=False)
        fp = run_fingerprint(prog)
        assert fp["isStylus"] is False
        assert fp["framework"] == "unknown"
        assert fp["entrypoints"] == []
        assert "partial" in fp["notes"].lower()
