"""Tests for the drink! harness generator (#105)."""

from __future__ import annotations

from audit_core.ink.dynamic.drink import generate_harness, write_harness
from audit_core.ink.metadata import parse_contract

CONTRACT = {
    "source": {"hash": "0x1", "language": "ink! 4.3.0"},
    "contract": {"name": "flipper", "version": "0.1.0"},
    "spec": {
        "constructors": [{"label": "new", "args": []}],
        "messages": [
            {"label": "flip", "mutates": True, "args": []},
            {"label": "set", "mutates": True, "args": [{"label": "value"}]},
        ],
        "events": [],
    },
}


def test_generates_file():
    harness = generate_harness(parse_contract(CONTRACT))
    assert "drink_scenarios.rs" in harness


def test_scenario_per_message():
    src = generate_harness(parse_contract(CONTRACT))["drink_scenarios.rs"]
    assert "fn scenario_flip(" in src
    assert "fn scenario_set(" in src
    assert "#[drink::test]" in src
    assert "// args: value" in src


def test_invariant_stub():
    src = generate_harness(parse_contract(CONTRACT))["drink_scenarios.rs"]
    assert "invariant_state_consistent" in src


def test_write_harness(tmp_path):
    written = write_harness(parse_contract(CONTRACT), tmp_path / "tests")
    assert [p.name for p in written] == ["drink_scenarios.rs"]
    assert written[0].is_file()


def test_empty_metadata():
    src = generate_harness(parse_contract({}))["drink_scenarios.rs"]
    assert "no messages" in src


def test_cli_reconstructs_from_source(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    pkg = tmp_path / "src"
    pkg.mkdir()
    (pkg / "lib.rs").write_text(
        "#[ink::contract]\nmod c {\n"
        "    #[ink(message)]\n    pub fn flip(&mut self) {}\n}\n"
    )
    out = tmp_path / "tests"
    monkeypatch.setattr(
        sys, "argv", ["audit-core", "ink-drink-gen", str(tmp_path), "--output-dir", str(out)]
    )
    main()
    assert (out / "drink_scenarios.rs").is_file()
    assert "scenario_flip" in (out / "drink_scenarios.rs").read_text()
