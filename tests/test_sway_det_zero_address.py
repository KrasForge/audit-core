"""Detector test: zero-address (#736)."""

from __future__ import annotations

from pathlib import Path

from audit_core.sway.checks.zero_address import DETECTOR
from audit_core.sway.detectors import DetectorContext
from tests.sway_golden import GOLDEN

_PAIR = GOLDEN["zero-address"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("main.sw", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "zero-address"
    assert f.severity == "high"
    assert f.detector == "sway.zero-address"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_flags_recipient_assignment():
    src = (
        "contract;\n\n"
        "abi Payouts {\n    #[storage(write)]\n    fn set_recipient(new_recipient: Identity);\n}\n\n"
        "storage {\n    recipient: Identity = Identity::Address(Address::from(ZERO_B256)),\n}\n\n"
        "impl Payouts for Contract {\n"
        "    #[storage(write)]\n"
        "    fn set_recipient(new_recipient: Identity) {\n"
        "        require(msg_sender().unwrap() == storage.recipient.read(), \"unauthorized\");\n"
        "        storage.recipient.write(new_recipient);\n"
        "    }\n"
        "}\n"
    )
    findings = DETECTOR.run(_ctx(src))
    assert findings
    assert "recipient" in findings[0].message


def test_quiet_on_constructor():
    # `new`/`init`/`initialize` seed fields with a deploy-time argument; skip.
    src = (
        "contract;\n\n"
        "abi Payouts {\n    #[storage(write)]\n    fn initialize(admin: Identity);\n}\n\n"
        "storage {\n    admin: Identity = Identity::Address(Address::from(ZERO_B256)),\n}\n\n"
        "impl Payouts for Contract {\n"
        "    #[storage(write)]\n"
        "    fn initialize(admin: Identity) {\n"
        "        storage.admin.write(admin);\n"
        "    }\n"
        "}\n"
    )
    assert DETECTOR.run(_ctx(src)) == []


def test_quiet_when_zero_check_present():
    src = (
        "contract;\n\n"
        "abi Payouts {\n    #[storage(write)]\n    fn set_treasury(new_treasury: Identity);\n}\n\n"
        "storage {\n    treasury: Identity = Identity::Address(Address::from(ZERO_B256)),\n}\n\n"
        "impl Payouts for Contract {\n"
        "    #[storage(write)]\n"
        "    fn set_treasury(new_treasury: Identity) {\n"
        "        require(!new_treasury.is_zero(), \"zero treasury\");\n"
        "        storage.treasury.write(new_treasury);\n"
        "    }\n"
        "}\n"
    )
    assert DETECTOR.run(_ctx(src)) == []
