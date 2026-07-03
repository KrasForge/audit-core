"""Tests for the ink! .contract metadata parser (#96)."""

from __future__ import annotations

from audit_core.ink.keys import ink_selector
from audit_core.ink.metadata import parse_contract

CONTRACT = {
    "source": {"hash": "0xabc123", "language": "ink! 4.3.0", "compiler": "rustc 1.75"},
    "contract": {"name": "flipper", "version": "0.1.0"},
    "spec": {
        "constructors": [
            {"label": "new", "selector": "0x9bae9d5e", "payable": False,
             "args": [{"label": "init_value"}]},
            {"label": "default", "payable": False, "args": []},
        ],
        "messages": [
            {"label": "flip", "selector": "0x633aa551", "mutates": True,
             "payable": False, "args": []},
            {"label": "get", "selector": "0x2f865bd9", "mutates": False,
             "payable": False, "args": []},
        ],
        "events": [{"label": "Flipped", "args": [{"label": "new_value"}]}],
    },
}


class TestParse:
    def test_source_and_contract(self):
        md = parse_contract(CONTRACT)
        assert md.name == "flipper"
        assert md.version == "0.1.0"
        assert md.code_hash == "0xabc123"
        assert md.ink_version == "ink! 4.3.0"

    def test_messages(self):
        md = parse_contract(CONTRACT)
        msgs = {m.label: m for m in md.messages}
        assert msgs["flip"].selector == "0x633aa551"
        assert msgs["flip"].mutates is True
        assert msgs["get"].mutates is False

    def test_constructors_and_selector_fallback(self):
        md = parse_contract(CONTRACT)
        ctors = {c.label: c for c in md.constructors}
        assert ctors["new"].selector == "0x9bae9d5e"
        # "default" has no selector in the bundle -> derived
        assert ctors["default"].selector == ink_selector("default")

    def test_events(self):
        md = parse_contract(CONTRACT)
        assert md.events[0].label == "Flipped"
        assert md.events[0].args == ["new_value"]

    def test_bad_input(self):
        assert parse_contract("nope").messages == []
        assert parse_contract({}).name == ""
