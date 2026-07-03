"""Detector test: unchecked library_call / class-hash upgrade (#89)."""

from __future__ import annotations

from pathlib import Path

from audit_core.cairo.checks.library_call import DETECTOR
from audit_core.cairo.detectors import DetectorContext

BAD = '''
fn upgrade(ref self: ContractState, new_class: ClassHash) {
    replace_class_syscall(new_class).unwrap();
}
'''

GOOD_AUTH = '''
fn upgrade(ref self: ContractState, new_class: ClassHash) {
    assert(get_caller_address() == self.owner.read(), 'not owner');
    replace_class_syscall(new_class).unwrap();
}
'''

GOOD_STORED = '''
fn upgrade(ref self: ContractState) {
    let hash = self.pending_class.read();
    replace_class_syscall(hash).unwrap();
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("c.cairo", text)], "cairo1")


def test_flags_unchecked_upgrade():
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    assert findings[0].category == "library-call-upgrade"


def test_quiet_with_owner_check():
    assert DETECTOR.run(_ctx(GOOD_AUTH)) == []


def test_quiet_when_class_hash_from_storage():
    # No ClassHash parameter, so not caller-supplied.
    assert DETECTOR.run(_ctx(GOOD_STORED)) == []
