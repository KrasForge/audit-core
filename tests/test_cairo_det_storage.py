"""Detector test: storage-var collisions (#87)."""

from __future__ import annotations

from pathlib import Path

from audit_core.cairo.checks.storage_collision import DETECTOR
from audit_core.cairo.detectors import DetectorContext

BAD_MANUAL = '''
#[starknet::contract]
mod c {
    fn poke(ref self: ContractState) {
        storage_write_syscall(0, addr, value);
    }
}
'''

BAD_DUP = '''
#[starknet::contract]
mod a {
    #[storage]
    struct Storage { owner: ContractAddress, count: u64 }
}
#[starknet::contract]
mod b {
    #[storage]
    struct Storage { owner: ContractAddress, total: u64 }
}
'''

GOOD = '''
#[starknet::contract]
mod c {
    #[storage]
    struct Storage { balance: u256 }
    #[abi(embed_v0)]
    impl I of IC*<ContractState> {
        fn set(ref self: ContractState, v: u256) { self.balance.write(v); }
    }
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("c.cairo", text)], "cairo1")


def test_flags_manual_storage():
    findings = DETECTOR.run(_ctx(BAD_MANUAL))
    assert any("manual low-level storage" in f.message for f in findings)
    assert findings[0].category == "storage-collision"


def test_flags_duplicate_storage_var():
    findings = DETECTOR.run(_ctx(BAD_DUP))
    assert any("declared 2 times" in f.message for f in findings)


def test_quiet_on_clean_storage():
    assert DETECTOR.run(_ctx(GOOD)) == []
