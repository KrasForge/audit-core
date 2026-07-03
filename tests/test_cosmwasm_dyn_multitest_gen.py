"""Tests for the cw-multi-test harness generator (#123)."""

from __future__ import annotations

from audit_core.cosmwasm.dynamic.multitest import generate_harness, write_harness
from audit_core.cosmwasm.schema import parse_msg_schema

EXECUTE = {
    "title": "ExecuteMsg",
    "oneOf": [
        {"type": "object", "required": ["transfer"],
         "properties": {"transfer": {"type": "object", "properties": {"amount": {}, "to": {}}}}},
        {"type": "object", "required": ["update_admin"],
         "properties": {"update_admin": {"type": "object", "properties": {}}}},
    ],
}


def _variants():
    return parse_msg_schema(EXECUTE)


def test_generates_file():
    assert "multitest.rs" in generate_harness(_variants())


def test_scenario_per_variant():
    src = generate_harness(_variants())["multitest.rs"]
    assert "fn scenario_transfer()" in src
    assert "fn scenario_update_admin()" in src
    assert "ExecuteMsg::Transfer" in src
    assert "// fields: amount, to" in src


def test_invariant_stub():
    src = generate_harness(_variants())["multitest.rs"]
    assert "invariant_state_consistent" in src


def test_write_harness(tmp_path):
    written = write_harness(_variants(), tmp_path / "tests")
    assert [p.name for p in written] == ["multitest.rs"]
    assert written[0].is_file()


def test_empty_schema():
    assert "no execute variants" in generate_harness([])["multitest.rs"]


def test_cli(tmp_path, monkeypatch):
    import json
    import sys

    from audit_core.cli import main

    raw = tmp_path / "schema" / "raw"
    raw.mkdir(parents=True)
    (raw / "execute.json").write_text(json.dumps(EXECUTE))
    out = tmp_path / "tests"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "cosmwasm-multitest-gen", str(tmp_path), "--output-dir", str(out)],
    )
    main()
    assert (out / "multitest.rs").is_file()
    assert "scenario_transfer" in (out / "multitest.rs").read_text()
