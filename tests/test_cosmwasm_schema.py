"""Tests for the CosmWasm message schema parser (#110)."""

from __future__ import annotations

from audit_core.cosmwasm.schema import parse_msg_schema

EXECUTE_MSG = {
    "title": "ExecuteMsg",
    "oneOf": [
        {
            "type": "object",
            "required": ["transfer"],
            "properties": {
                "transfer": {
                    "type": "object",
                    "required": ["recipient", "amount"],
                    "properties": {"recipient": {}, "amount": {}},
                }
            },
        },
        {
            "type": "object",
            "required": ["update_admin"],
            "properties": {
                "update_admin": {"type": "object", "properties": {"admin": {}}}
            },
        },
        {"type": "string", "enum": ["freeze"]},
    ],
}

INSTANTIATE_MSG = {
    "title": "InstantiateMsg",
    "type": "object",
    "required": ["admin"],
    "properties": {"admin": {}, "initial_supply": {}},
}


class TestParse:
    def test_enum_variants(self):
        variants = {v.name: v for v in parse_msg_schema(EXECUTE_MSG)}
        assert set(variants) == {"transfer", "update_admin", "freeze"}
        assert variants["transfer"].fields == ["amount", "recipient"]

    def test_unit_variant_has_no_fields(self):
        variants = {v.name: v for v in parse_msg_schema(EXECUTE_MSG)}
        assert variants["freeze"].fields == []

    def test_struct_schema(self):
        variants = parse_msg_schema(INSTANTIATE_MSG)
        assert len(variants) == 1
        assert variants[0].name == "InstantiateMsg"
        assert variants[0].fields == ["admin", "initial_supply"]

    def test_bad_input(self):
        assert parse_msg_schema("nope") == []
        assert parse_msg_schema({}) == []
