"""Tests for Move signature/ability fingerprinting (#59)."""

from __future__ import annotations

from audit_core.move_lang import source
from audit_core.move_lang.detectors import SourceFile
from audit_core.move_lang.fingerprint import fingerprint_signatures

APTOS_MOD = '''
module 0xCAFE::vault {
    use std::signer;

    struct Vault has key { balance: u64 }
    struct AdminCap has store, drop {}

    public entry fun deposit(account: &signer, amount: u64) acquires Vault {
        let v = borrow_global_mut<Vault>(signer::address_of(account));
    }

    public fun balance_of(addr: address): u64 acquires Vault {
        borrow_global<Vault>(addr).balance
    }

    fun internal_helper() {}
}
'''


def _sources(text: str) -> list[SourceFile]:
    return [SourceFile("vault.move", text)]


class TestScanner:
    def test_modules(self):
        mods = source.parse_modules(_sources(APTOS_MOD))
        assert len(mods) == 1
        assert mods[0].name == "vault"
        assert mods[0].address == "0xCAFE"

    def test_functions_visibility_and_entry(self):
        funcs = {f.name: f for f in source.parse_functions(_sources(APTOS_MOD))}
        assert funcs["deposit"].is_entry is True
        assert funcs["deposit"].visibility == "public"
        assert funcs["balance_of"].is_entry is False
        assert funcs["balance_of"].visibility == "public"
        assert funcs["internal_helper"].visibility == "private"
        assert funcs["deposit"].module == "vault"

    def test_function_acquires_and_return(self):
        funcs = {f.name: f for f in source.parse_functions(_sources(APTOS_MOD))}
        assert funcs["deposit"].acquires == ["Vault"]
        assert funcs["balance_of"].ret == "u64"

    def test_struct_abilities(self):
        structs = {s.name: s for s in source.parse_structs(_sources(APTOS_MOD))}
        assert structs["Vault"].abilities == ["key"]
        assert structs["Vault"].is_resource is True
        assert set(structs["AdminCap"].abilities) == {"store", "drop"}
        assert structs["AdminCap"].is_resource is False


class TestFingerprintSignatures:
    def test_shape(self, tmp_path):
        pkg = tmp_path / "sources"
        pkg.mkdir()
        (pkg / "vault.move").write_text(APTOS_MOD)
        fp = fingerprint_signatures(tmp_path)
        assert {m["name"] for m in fp["modules"]} == {"vault"}
        names = {f["name"] for f in fp["functions"]}
        assert {"deposit", "balance_of", "internal_helper"} <= names
        assert fp["abilities"]["Vault"] == ["key"]


def test_chain_detection():
    assert source.detect_chain(_sources(APTOS_MOD)) == "aptos"
    sui = [SourceFile("m.move", "use sui::object; fun f(ctx: &mut TxContext) {}")]
    assert source.detect_chain(sui) == "sui"
