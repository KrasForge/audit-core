"""Detector test: storage-growth (#736)."""

from __future__ import annotations

from pathlib import Path

from audit_core.sway.checks.storage_growth import DETECTOR
from audit_core.sway.detectors import DetectorContext
from tests.sway_golden import GOLDEN

_PAIR = GOLDEN["storage-growth"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("main.sw", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "storage-growth"
    assert f.severity == "medium"
    assert f.detector == "sway.storage-growth"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_flags_multiple_pushing_methods():
    src = (
        "contract;\n\n"
        "abi Registry {\n"
        "    #[storage(write)]\n    fn add_a(x: Identity);\n"
        "    #[storage(write)]\n    fn add_b(x: Identity);\n"
        "}\n\n"
        "storage {\n"
        "    list_a: StorageVec<Identity> = StorageVec {},\n"
        "    list_b: StorageVec<Identity> = StorageVec {},\n"
        "}\n\n"
        "impl Registry for Contract {\n"
        "    #[storage(write)]\n"
        "    fn add_a(x: Identity) {\n"
        "        storage.list_a.push(x);\n"
        "    }\n"
        "    #[storage(write)]\n"
        "    fn add_b(x: Identity) {\n"
        "        storage.list_b.push(x);\n"
        "    }\n"
        "}\n"
    )
    findings = DETECTOR.run(_ctx(src))
    assert len(findings) == 2


def test_quiet_when_capacity_asserted():
    src = (
        "contract;\n\n"
        "abi Registry {\n    #[storage(write)]\n    fn register(entry: Identity);\n}\n\n"
        "storage {\n    entries: StorageVec<Identity> = StorageVec {},\n}\n\n"
        "impl Registry for Contract {\n"
        "    #[storage(write)]\n"
        "    fn register(entry: Identity) {\n"
        "        assert(storage.entries.len() < 100);\n"
        "        storage.entries.push(entry);\n"
        "    }\n"
        "}\n"
    )
    assert DETECTOR.run(_ctx(src)) == []


def test_ignores_predicate_main():
    src = "predicate;\n\nfn main() -> bool {\n    true\n}\n"
    assert DETECTOR.run(_ctx(src)) == []
