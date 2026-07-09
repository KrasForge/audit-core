"""Detector test: unchecked external-call result (rust_wasm parity)."""

from __future__ import annotations

from pathlib import Path

from audit_core.rust_wasm.checks.unchecked_call import DETECTOR
from audit_core.rust_wasm.detectors import DetectorContext


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_discarded_transfer_result() -> None:
    findings = DETECTOR.run(_ctx(
        "pub fn f(&mut self) { let _ = self.token.transfer(to, amount); }"
    ))
    assert findings
    f = findings[0]
    assert f.category == "unchecked-call-result"
    assert f.severity == "medium"
    assert f.confidence == 0.5


def test_flags_discarded_invoke() -> None:
    assert DETECTOR.run(_ctx(
        "pub fn f(&self) { let _ = env.invoke_contract(&id, &sym, args); }"
    ))


def test_quiet_when_result_is_checked() -> None:
    assert DETECTOR.run(_ctx(
        "pub fn f(&mut self) { self.token.transfer(to, amount).unwrap(); }"
    )) == []


def test_quiet_on_discarded_non_call() -> None:
    # Discarding a plain value, not an external call, is not flagged.
    assert DETECTOR.run(_ctx(
        "pub fn f(&self) { let _ = self.counter + 1; }"
    )) == []
