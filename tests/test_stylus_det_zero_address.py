"""Detector test: zero-address (issue #736 port of rust_wasm #732)."""

from __future__ import annotations

from pathlib import Path

from audit_core.stylus.checks.zero_address import DETECTOR
from audit_core.stylus.detectors import DetectorContext
from tests.stylus_golden import GOLDEN

_PAIR = GOLDEN["zero-address"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def _wrap(body: str) -> str:
    return (
        "use stylus_sdk::{prelude::*, msg, alloy_primitives::Address};\n"
        "#[storage]\n#[entrypoint]\npub struct Vault {\n"
        "    recipient: StorageAddress,\n"
        "    admin: StorageAddress,\n}\n"
        "#[public]\nimpl Vault {\n"
        f"{body}\n"
        "}\n"
    )


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "zero-address"
    assert f.severity == "high"
    assert f.detector == "stylus.zero-address"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_flags_recipient_assignment():
    findings = DETECTOR.run(_ctx(_wrap(
        "    pub fn set_recipient(&mut self, new_recipient: Address) {\n"
        "        if msg::sender() != self.admin.get() {\n"
        "            panic!(\"unauthorized\");\n"
        "        }\n"
        "        self.recipient.set(new_recipient);\n"
        "    }"
    )))
    assert findings
    assert "recipient" in findings[0].message


def test_quiet_on_constructor():
    # `new`/`init`/`default` seed fields with a deploy-time argument; skip.
    assert DETECTOR.run(_ctx(_wrap(
        "    pub fn initialize(&mut self, admin: Address) {\n"
        "        self.admin.set(admin);\n"
        "    }"
    ))) == []


def test_quiet_when_is_zero_guard_present():
    assert DETECTOR.run(_ctx(_wrap(
        "    pub fn set_recipient(&mut self, new_recipient: Address) {\n"
        "        assert!(!new_recipient.is_zero(), \"zero address\");\n"
        "        self.recipient.set(new_recipient);\n"
        "    }"
    ))) == []
