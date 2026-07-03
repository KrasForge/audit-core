"""Tests for the ink! fingerprint (source scan + metadata + emit) (#97)."""

from __future__ import annotations

import json

from audit_core.ink import source
from audit_core.ink.detectors import SourceFile
from audit_core.ink.fingerprint import run_fingerprint
from audit_core.ink.keys import ink_selector

LIB = '''
#[ink::contract]
mod flipper {
    #[ink(storage)]
    pub struct Flipper { value: bool }

    #[ink(event)]
    pub struct Flipped { new_value: bool }

    impl Flipper {
        #[ink(constructor)]
        pub fn new(init: bool) -> Self { Self { value: init } }

        #[ink(message)]
        pub fn flip(&mut self) { self.value = !self.value; }

        #[ink(message, payable)]
        pub fn deposit(&mut self) {}

        #[ink(message)]
        pub fn get(&self) -> bool { self.value }
    }
}
'''

CONTRACT = {
    "source": {"hash": "0xdeadbeef", "language": "ink! 4.3.0"},
    "contract": {"name": "flipper", "version": "0.1.0"},
    "spec": {
        "constructors": [{"label": "new", "selector": "0x9bae9d5e", "args": []}],
        "messages": [
            {"label": "flip", "selector": "0x633aa551", "mutates": True, "args": []},
        ],
        "events": [{"label": "Flipped", "args": []}],
    },
}


def _pkg(tmp_path, with_contract=False):
    pkg = tmp_path / "src"
    pkg.mkdir()
    (pkg / "lib.rs").write_text(LIB)
    (tmp_path / "Cargo.toml").write_text('[dependencies]\nink = "4.3"\n')
    if with_contract:
        (tmp_path / "flipper.contract").write_text(json.dumps(CONTRACT))
    return tmp_path


class TestScanner:
    def test_entry_points(self):
        sources = [SourceFile("lib.rs", LIB)]
        entries = {e.name: e for e in source.parse_entry_points(sources)}
        assert entries["new"].kind == "constructor"
        assert entries["flip"].kind == "message" and entries["flip"].mutates is True
        assert entries["deposit"].payable is True
        assert entries["get"].mutates is False

    def test_events_and_contract_name(self):
        sources = [SourceFile("lib.rs", LIB)]
        assert source.parse_events(sources) == ["Flipped"]
        assert source.contract_name(sources) == "flipper"


class TestFingerprint:
    def test_from_source(self, tmp_path):
        fp = run_fingerprint(_pkg(tmp_path))
        assert fp["chain"] == "substrate"
        labels = {m["label"] for m in fp["messages"]}
        assert {"flip", "deposit", "get"} == labels
        assert fp["selectors"]["flip"] == ink_selector("flip")
        assert "ink" in fp["crates"]
        assert fp["codeHash"] == ""
        assert "code hash" in fp["notes"]

    def test_metadata_precedence(self, tmp_path):
        fp = run_fingerprint(_pkg(tmp_path, with_contract=True))
        assert fp["codeHash"] == "0xdeadbeef"
        assert fp["inkVersion"] == "ink! 4.3.0"
        # metadata has only flip as a message
        assert {m["label"] for m in fp["messages"]} == {"flip"}


def test_cli_writes_artifact(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    pkg = _pkg(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "ink-fingerprint", str(pkg), "--output-dir", str(out), "--skip-tools"],
    )
    main()
    data = json.loads((out / "ink" / "fingerprint.json").read_text())
    assert data["chain"] == "substrate"
