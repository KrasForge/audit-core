"""Tests for the TON Tact ABI parser + ton-abi CLI."""

from __future__ import annotations

import json
import sys

from audit_core.cli import main
from audit_core.ton import abi as tabi

_TACT_ABI = {
    "name": "Vault",
    "types": [
        {"name": "Deposit", "header": 1234, "fields": []},
        {"name": "Withdraw", "header": 5678, "fields": []},
    ],
    "receivers": [
        {"receiver": "internal", "message": {"kind": "typed", "type": "Deposit"}},
        {"receiver": "internal", "message": {"kind": "text", "text": "withdraw"}},
        {"receiver": "internal", "message": {"kind": "empty"}},
    ],
    "getters": [
        {"name": "balance",
         "arguments": [{"name": "id", "type": {"kind": "simple", "type": "int", "optional": False}}],
         "returnType": {"kind": "simple", "type": "int", "optional": False}},
        {"name": "owner", "arguments": [],
         "returnType": {"kind": "simple", "type": "address", "optional": True}},
    ],
    "errors": {"128": {"message": "insufficient"}, "129": {"message": "unauthorized"}},
}


class TestParseAbi:
    def test_receivers(self):
        abi = tabi.parse_abi(_TACT_ABI)
        kinds = {(r.kind, r.message) for r in abi.receivers}
        assert ("typed", "Deposit") in kinds
        assert ("text", "withdraw") in kinds
        assert any(r.kind == "empty" for r in abi.receivers)

    def test_getters(self):
        abi = tabi.parse_abi(_TACT_ABI)
        balance = next(g for g in abi.getters if g.name == "balance")
        assert balance.arguments[0].name == "id" and balance.arguments[0].type == "int"
        assert balance.return_type == "int"
        owner = next(g for g in abi.getters if g.name == "owner")
        assert owner.return_type == "address?"  # optional rendered

    def test_types_and_errors(self):
        abi = tabi.parse_abi(_TACT_ABI)
        assert abi.name == "Vault"
        assert set(abi.types) == {"Deposit", "Withdraw"}
        assert abi.errors == ["128", "129"]

    def test_malformed_degrades(self):
        assert tabi.parse_abi("nope").getters == []


class TestLoadAndCli:
    def test_load(self, tmp_path):
        (tmp_path / "Vault.abi").write_text(json.dumps(_TACT_ABI))
        assert tabi.load_abi(tmp_path) is not None

    def test_absent(self, tmp_path):
        assert tabi.load_abi(tmp_path) is None

    def test_cli(self, tmp_path, monkeypatch):
        prog = tmp_path / "p"
        prog.mkdir()
        (prog / "Vault.abi").write_text(json.dumps(_TACT_ABI))
        out = tmp_path / "out"
        monkeypatch.setattr(
            sys, "argv", ["audit-core", "ton-abi", str(prog), "--output-dir", str(out)])
        main()
        data = json.loads((out / "ton" / "abi.json").read_text())
        assert data["name"] == "Vault"
        assert {g["name"] for g in data["getters"]} == {"balance", "owner"}
