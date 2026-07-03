"""Detector test: account-abstraction __validate__/__execute__ gaps (#86)."""

from __future__ import annotations

from pathlib import Path

from audit_core.cairo.checks.account_abstraction import DETECTOR
from audit_core.cairo.detectors import DetectorContext

BAD_NO_SIG = '''
fn __validate__(ref self: ContractState, calls: Array<Call>) -> felt252 {
    starknet::VALIDATED
}
'''

BAD_NO_VALIDATE = '''
fn __execute__(ref self: ContractState, calls: Array<Call>) -> Array<Span<felt252>> {
    execute_calls(calls)
}
'''

GOOD = '''
fn __validate__(ref self: ContractState, calls: Array<Call>) -> felt252 {
    let valid = check_ecdsa_signature(tx_hash, self.public_key.read(), sig_r, sig_s);
    assert(valid, 'invalid sig');
    starknet::VALIDATED
}
fn __execute__(ref self: ContractState, calls: Array<Call>) -> Array<Span<felt252>> {
    execute_calls(calls)
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("acct.cairo", text)], "cairo1")


def test_flags_validate_without_signature():
    findings = DETECTOR.run(_ctx(BAD_NO_SIG))
    assert any("does not verify a signature" in f.message for f in findings)
    assert findings[0].category == "account-abstraction"


def test_flags_execute_without_validate():
    findings = DETECTOR.run(_ctx(BAD_NO_VALIDATE))
    assert any("no corresponding __validate__" in f.message for f in findings)


def test_quiet_on_good_account():
    assert DETECTOR.run(_ctx(GOOD)) == []
