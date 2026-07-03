"""Tests for the Starknet ABI parser (#78)."""

from __future__ import annotations

from audit_core.cairo.abi import parse_abi
from audit_core.cairo.keys import entry_point_selector

ABI = [
    {"type": "impl", "name": "ERC20Impl", "interface_name": "erc20::IERC20"},
    {
        "type": "interface",
        "name": "erc20::IERC20",
        "items": [
            {
                "type": "function",
                "name": "transfer",
                "inputs": [
                    {"name": "recipient", "type": "ContractAddress"},
                    {"name": "amount", "type": "u256"},
                ],
                "outputs": [{"type": "bool"}],
                "state_mutability": "external",
            },
            {
                "type": "function",
                "name": "balance_of",
                "inputs": [{"name": "account", "type": "ContractAddress"}],
                "outputs": [{"type": "u256"}],
                "state_mutability": "view",
            },
        ],
    },
    {"type": "constructor", "name": "constructor",
     "inputs": [{"name": "owner", "type": "ContractAddress"}]},
    {"type": "l1_handler", "name": "handle_deposit",
     "inputs": [{"name": "from_address", "type": "felt252"},
                {"name": "amount", "type": "u256"}]},
    {"type": "event", "name": "Transfer",
     "members": [{"name": "from", "type": "ContractAddress"}]},
    {"type": "struct", "name": "Point",
     "members": [{"name": "x", "type": "felt252"}, {"name": "y", "type": "felt252"}]},
]


class TestParse:
    def test_flattens_interface_functions(self):
        abi = parse_abi(ABI)
        names = {f.name for f in abi.functions}
        assert {"transfer", "balance_of", "constructor", "handle_deposit"} <= names

    def test_function_details(self):
        abi = parse_abi(ABI)
        transfer = next(f for f in abi.functions if f.name == "transfer")
        assert transfer.selector == entry_point_selector("transfer")
        assert transfer.state_mutability == "external"
        assert [p.name for p in transfer.inputs] == ["recipient", "amount"]
        assert transfer.outputs == ["bool"]

    def test_l1_handlers_property(self):
        abi = parse_abi(ABI)
        assert [f.name for f in abi.l1_handlers] == ["handle_deposit"]

    def test_externals_property(self):
        abi = parse_abi(ABI)
        assert "transfer" in {f.name for f in abi.externals}
        assert "balance_of" not in {f.name for f in abi.externals}

    def test_events_and_structs(self):
        abi = parse_abi(ABI)
        assert [e.name for e in abi.events] == ["Transfer"]
        point = next(s for s in abi.structs if s.name == "Point")
        assert [m.name for m in point.members] == ["x", "y"]

    def test_interfaces_recorded(self):
        abi = parse_abi(ABI)
        assert "erc20::IERC20" in abi.interfaces

    def test_wrapped_and_empty(self):
        assert parse_abi({"abi": ABI}).functions
        assert parse_abi({}).functions == []
        assert parse_abi("nonsense").functions == []
