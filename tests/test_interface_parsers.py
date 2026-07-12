"""Tests for the sway / cardano / stylus interface-artifact parsers.

Deepens p1 interface-parser parity: Fuel ABI JSON, CIP-57 plutus.json blueprint,
and the exported Ethereum ABI, mirroring the existing idl/abi/schema/metadata/
spec parsers.
"""

from __future__ import annotations

import json
import sys

from audit_core.cardano import blueprint as cbp
from audit_core.cli import main
from audit_core.stylus import abi as sabi
from audit_core.sway import abi as wabi

# ── Sway / Fuel ABI (v1 concreteTypes layout) ───────────────────────────────
_SWAY_ABI = {
    "programType": "contract",
    "concreteTypes": [
        {"concreteTypeId": "aaa", "type": "u64"},
        {"concreteTypeId": "bbb", "type": "b256"},
        {"concreteTypeId": "ccc", "type": "()"},
    ],
    "functions": [
        {"name": "deposit",
         "inputs": [{"name": "amount", "concreteTypeId": "aaa"}],
         "output": "ccc",
         "attributes": [{"name": "storage", "arguments": ["write"]}]},
        {"name": "owner", "inputs": [], "output": "bbb"},
    ],
    "loggedTypes": [{"logId": "1", "concreteTypeId": "aaa"}],
    "configurables": [{"name": "THRESHOLD", "concreteTypeId": "aaa"}],
}


class TestSwayAbi:
    def test_parses_functions_and_types(self):
        abi = wabi.parse_abi(_SWAY_ABI)
        assert abi.program_type == "contract"
        deposit = next(f for f in abi.functions if f.name == "deposit")
        assert deposit.inputs[0].name == "amount" and deposit.inputs[0].type == "u64"
        assert deposit.output == "()"
        assert "storage" in deposit.attributes
        assert next(f for f in abi.functions if f.name == "owner").output == "b256"

    def test_counts_logged_and_configurables(self):
        abi = wabi.parse_abi(_SWAY_ABI)
        assert abi.logged_types == 1
        assert abi.configurables == ["THRESHOLD"]

    def test_legacy_types_layout(self):
        legacy = {
            "programType": "contract",
            "types": [{"typeId": 0, "type": "u64"}],
            "functions": [{"name": "f", "inputs": [{"name": "x", "type": 0}], "output": 0}],
        }
        abi = wabi.parse_abi(legacy)
        assert abi.functions[0].inputs[0].type == "u64"

    def test_malformed_degrades(self):
        assert wabi.parse_abi("nope").functions == []

    def test_load_and_cli(self, tmp_path, monkeypatch):
        out_dir = tmp_path / "out" / "debug"
        out_dir.mkdir(parents=True)
        (out_dir / "vault-abi.json").write_text(json.dumps(_SWAY_ABI))
        assert wabi.load_abi(tmp_path) is not None

        aud = tmp_path / "aud"
        monkeypatch.setattr(
            sys, "argv", ["audit-core", "sway-abi", str(tmp_path), "--output-dir", str(aud)])
        main()
        data = json.loads((aud / "sway" / "abi.json").read_text())
        assert {f["name"] for f in data["functions"]} == {"deposit", "owner"}


# ── Cardano / CIP-57 blueprint ──────────────────────────────────────────────
_PLUTUS = {
    "preamble": {"title": "acme/vault", "version": "1.0.0", "plutusVersion": "v2"},
    "validators": [
        {"title": "vault.spend",
         "datum": {"title": "Datum", "schema": {"$ref": "#/definitions/vault~1Datum"}},
         "redeemer": {"title": "Redeemer", "schema": {"$ref": "#/definitions/vault~1Action"}},
         "parameters": [{"title": "owner"}],
         "hash": "abcdef"},
        {"title": "vault.else", "redeemer": {"schema": {"$ref": "#/definitions/Void"}}},
    ],
    "definitions": {"Int": {}, "vault/Datum": {}, "vault/Action": {}},
}


class TestCardanoBlueprint:
    def test_parses_preamble_and_validators(self):
        bp = cbp.parse_blueprint(_PLUTUS)
        assert bp.title == "acme/vault" and bp.plutus_version == "v2"
        spend = next(v for v in bp.validators if v.title == "vault.spend")
        assert spend.has_datum and spend.datum_schema.endswith("Datum")
        assert spend.has_redeemer and spend.parameters == ["owner"]
        assert spend.hash == "abcdef"

    def test_validator_without_datum(self):
        bp = cbp.parse_blueprint(_PLUTUS)
        els = next(v for v in bp.validators if v.title == "vault.else")
        assert els.has_datum is False and els.has_redeemer is True

    def test_definitions_listed(self):
        bp = cbp.parse_blueprint(_PLUTUS)
        assert "Int" in bp.definitions and len(bp.definitions) == 3

    def test_malformed_degrades(self):
        assert cbp.parse_blueprint([]).validators == []

    def test_load_and_cli(self, tmp_path, monkeypatch):
        (tmp_path / "plutus.json").write_text(json.dumps(_PLUTUS))
        assert cbp.load_blueprint(tmp_path) is not None

        aud = tmp_path / "aud"
        monkeypatch.setattr(
            sys, "argv",
            ["audit-core", "cardano-blueprint", str(tmp_path), "--output-dir", str(aud)])
        main()
        data = json.loads((aud / "cardano" / "blueprint.json").read_text())
        assert {v["title"] for v in data["validators"]} == {"vault.spend", "vault.else"}


# ── Stylus / Ethereum ABI ───────────────────────────────────────────────────
_EVM_ABI = [
    {"type": "constructor", "inputs": [], "stateMutability": "nonpayable"},
    {"type": "function", "name": "deposit", "inputs": [{"name": "amt", "type": "uint256"}],
     "outputs": [], "stateMutability": "payable"},
    {"type": "function", "name": "balanceOf", "inputs": [{"name": "who", "type": "address"}],
     "outputs": [{"name": "", "type": "uint256"}], "stateMutability": "view"},
    {"type": "event", "name": "Deposit", "inputs": []},
    {"type": "error", "name": "InsufficientBalance", "inputs": []},
]


class TestStylusAbi:
    def test_parses_functions_events_errors(self):
        abi = sabi.parse_abi(_EVM_ABI)
        assert {f.name for f in abi.functions} == {"deposit", "balanceOf"}
        assert abi.events == ["Deposit"]
        assert abi.errors == ["InsufficientBalance"]
        assert abi.has_constructor is True

    def test_flags_payable_and_mutability(self):
        abi = sabi.parse_abi(_EVM_ABI)
        deposit = next(f for f in abi.functions if f.name == "deposit")
        assert deposit.state_mutability == "payable" and "deposit" in abi.payable
        bal = next(f for f in abi.functions if f.name == "balanceOf")
        assert bal.state_mutability == "view" and bal.outputs == ["uint256"]

    def test_accepts_wrapped_abi(self):
        abi = sabi.parse_abi({"abi": _EVM_ABI})
        assert len(abi.functions) == 2

    def test_malformed_degrades(self):
        assert sabi.parse_abi("nope").functions == []

    def test_load_and_cli(self, tmp_path, monkeypatch):
        (tmp_path / "abi.json").write_text(json.dumps(_EVM_ABI))
        assert sabi.load_abi(tmp_path) is not None

        aud = tmp_path / "aud"
        monkeypatch.setattr(
            sys, "argv", ["audit-core", "stylus-abi", str(tmp_path), "--output-dir", str(aud)])
        main()
        data = json.loads((aud / "stylus" / "abi.json").read_text())
        assert {f["name"] for f in data["functions"]} == {"deposit", "balanceOf"}
