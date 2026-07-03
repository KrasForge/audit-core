"""Tests for the Cairo fingerprint (source scan + ABI + emit) (#79)."""

from __future__ import annotations

from audit_core.cairo import source
from audit_core.cairo.detectors import SourceFile
from audit_core.cairo.fingerprint import run_fingerprint
from audit_core.cairo.keys import entry_point_selector

CONTRACT = '''
#[starknet::contract]
mod vault {
    #[storage]
    struct Storage {
        balance: u256,
        owner: ContractAddress,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    enum Event {
        Deposited: Deposited,
    }

    #[abi(embed_v0)]
    impl VaultImpl of IVault<ContractState> {
        fn deposit(ref self: ContractState, amount: u256) {
            self.balance.write(self.balance.read() + amount);
        }
        fn balance_of(self: @ContractState) -> u256 {
            self.balance.read()
        }
    }

    #[l1_handler]
    fn handle_deposit(ref self: ContractState, from_address: felt252, amount: u256) {}

    #[constructor]
    fn constructor(ref self: ContractState, owner: ContractAddress) {}

    fn internal_helper(self: @ContractState) -> u256 { 0 }
}
'''


def _sources(text: str) -> list[SourceFile]:
    return [SourceFile("vault.cairo", text)]


class TestScanner:
    def test_contract_and_storage(self):
        contracts = source.parse_contracts(_sources(CONTRACT))
        assert contracts[0].name == "vault"
        assert set(contracts[0].storage_vars) == {"balance", "owner"}

    def test_function_classification(self):
        funcs = {f.name: f for f in source.parse_functions(_sources(CONTRACT))}
        assert funcs["deposit"].kind == "external"
        assert funcs["balance_of"].kind == "view"
        assert funcs["handle_deposit"].kind == "l1_handler"
        assert funcs["constructor"].kind == "constructor"
        assert funcs["internal_helper"].kind == "internal"

    def test_events(self):
        assert source.parse_events(_sources(CONTRACT)) == ["Deposited"]

    def test_edition(self):
        assert source.detect_edition(_sources(CONTRACT)) == "cairo1"


class TestFingerprint:
    def _pkg(self, tmp_path):
        pkg = tmp_path / "src"
        pkg.mkdir()
        (pkg / "vault.cairo").write_text(CONTRACT)
        return tmp_path

    def test_shape_from_source(self, tmp_path):
        fp = run_fingerprint(self._pkg(tmp_path))
        assert fp["network"] == "starknet"
        assert fp["edition"] == "cairo1"
        assert "vault" in fp["contracts"]
        names = {f["name"] for f in fp["functions"]}
        assert {"deposit", "balance_of", "handle_deposit"} <= names
        assert "internal_helper" not in names  # internal excluded
        assert fp["l1Handlers"] == ["handle_deposit"]
        assert set(fp["storageVars"]) == {"balance", "owner"}

    def test_selectors_derived(self, tmp_path):
        fp = run_fingerprint(self._pkg(tmp_path))
        assert fp["selectors"]["deposit"] == entry_point_selector("deposit")

    def test_class_hash_note_when_absent(self, tmp_path):
        fp = run_fingerprint(self._pkg(tmp_path))
        assert fp["classHash"] == ""
        assert "class hash" in fp["notes"]

    def test_abi_takes_precedence(self, tmp_path):
        pkg = self._pkg(tmp_path)
        (pkg / "abi.json").write_text(
            '[{"type":"function","name":"transfer","inputs":[],"outputs":[],'
            '"state_mutability":"external"}]'
        )
        fp = run_fingerprint(pkg, abi_path=pkg / "abi.json")
        assert {f["name"] for f in fp["functions"]} == {"transfer"}


def test_cli_writes_artifact(tmp_path, monkeypatch):
    import json
    import sys

    from audit_core.cli import main

    pkg = tmp_path / "src"
    pkg.mkdir()
    (pkg / "vault.cairo").write_text(CONTRACT)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "cairo-fingerprint", str(tmp_path), "--output-dir", str(out),
         "--skip-tools"],
    )
    main()
    data = json.loads((out / "cairo" / "fingerprint.json").read_text())
    assert data["edition"] == "cairo1"
