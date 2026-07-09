"""Detector test: storage-growth (issue #736 port of rust_wasm #732).

Distinct from ``dos-griefing``, which targets an unbounded loop inside a
single call; these cases add exactly one element per call with no cap.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.stylus.checks.storage_growth import DETECTOR
from audit_core.stylus.detectors import DetectorContext
from tests.stylus_golden import GOLDEN

_PAIR = GOLDEN["storage-growth"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def _wrap(body: str) -> str:
    return (
        "use stylus_sdk::{prelude::*, alloy_primitives::Address};\n"
        "#[storage]\n#[entrypoint]\npub struct Registry {\n"
        "    entries: StorageVec<StorageAddress>,\n"
        "    other: StorageVec<StorageAddress>,\n}\n"
        "#[public]\nimpl Registry {\n"
        f"{body}\n"
        "}\n"
    )


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "storage-growth"
    assert f.severity == "medium"
    assert f.detector == "stylus.storage-growth"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_quiet_on_private_fn():
    # Non-exported growth is not directly caller-triggerable.
    findings = DETECTOR.run(_ctx(_wrap(
        "    fn register(&mut self, entry: Address) {\n"
        "        self.entries.push(entry);\n"
        "    }"
    )))
    assert findings == []


def test_flags_multiple_pub_pushes():
    findings = DETECTOR.run(_ctx(_wrap(
        "    pub fn add_a(&mut self, x: Address) {\n"
        "        self.entries.push(x);\n"
        "    }\n"
        "    pub fn add_b(&mut self, x: Address) {\n"
        "        self.other.push(x);\n"
        "    }"
    )))
    assert len(findings) == 2


def test_quiet_when_capacity_asserted():
    assert DETECTOR.run(_ctx(_wrap(
        "    pub fn register(&mut self, entry: Address) {\n"
        "        assert!(self.entries.len() < MAX_ENTRIES, \"full\");\n"
        "        self.entries.push(entry);\n"
        "    }"
    ))) == []
