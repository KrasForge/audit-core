"""Tests for the rust_wasm fingerprint (pack parity)."""

from __future__ import annotations

import json

from audit_core.rust_wasm.fingerprint import detect_frameworks, run_fingerprint
from audit_core.rust_wasm.source import load_program


def _write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


def test_detects_ink_framework_and_entrypoints(tmp_path):
    _write(tmp_path / "Cargo.toml", '[package]\nname="f"\n[dependencies]\nink="5.0"\n')
    _write(tmp_path / "src" / "lib.rs", """
#[ink::contract]
mod flipper {
    impl Flipper {
        #[ink(message)]
        pub fn flip(&mut self) {}
        #[ink(message, payable)]
        pub fn deposit(&mut self) {}
        fn internal(&self) {}
    }
}
""")
    fp = run_fingerprint(tmp_path)
    assert fp["primaryFramework"] == "ink"
    assert "ink" in fp["frameworks"]
    names = {e["name"] for e in fp["entrypoints"]}
    assert names == {"flip", "deposit"}
    assert "ink" in fp["crates"]


def test_detects_cosmwasm_free_functions(tmp_path):
    _write(tmp_path / "Cargo.toml",
           '[package]\nname="c"\n[dependencies]\ncosmwasm-std="1.5"\n')
    _write(tmp_path / "src" / "contract.rs", """
use cosmwasm_std::DepsMut;
#[entry_point]
pub fn instantiate(deps: DepsMut) {}
pub fn execute(deps: DepsMut) {}
pub fn helper() {}
""")
    fp = run_fingerprint(tmp_path)
    assert "cosmwasm" in fp["frameworks"]
    names = {e["name"] for e in fp["entrypoints"]}
    assert names == {"instantiate", "execute"}


def test_unknown_framework_is_partial(tmp_path):
    _write(tmp_path / "src" / "lib.rs", "pub fn add(a: u32, b: u32) -> u32 { a + b }")
    fp = run_fingerprint(tmp_path)
    assert fp["frameworks"] == []
    assert fp["primaryFramework"] == "unknown"
    assert "partial" in fp["notes"]
    assert fp["exportedCount"] == 1


def test_detect_frameworks_by_crate_name(tmp_path):
    _write(tmp_path / "src" / "lib.rs", "// no markers\npub fn x() {}")
    sources = load_program(tmp_path)
    assert detect_frameworks(sources, {"near-sdk"}) == ["near"]


def test_cli_writes_fingerprint(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    _write(tmp_path / "src" / "lib.rs", "#[ink::contract]\nmod m { pub fn go() {} }")
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "rust-wasm-fingerprint", str(tmp_path),
         "--output-dir", str(out)],
    )
    main()
    artifact = out / "rust_wasm" / "fingerprint.json"
    assert artifact.is_file()
    assert json.loads(artifact.read_text())["primaryFramework"] == "ink"
