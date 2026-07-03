"""Detector test: capability / access-control leak (#65)."""

from __future__ import annotations

from pathlib import Path

from audit_core.move_lang.checks.capability_leak import DETECTOR
from audit_core.move_lang.detectors import DetectorContext

BAD = '''
module 0xA::mint {
    struct MintCap has store {}
    public fun new_cap(): MintCap { MintCap {} }
}
'''

GOOD_PRIVATE = '''
module 0xA::mint {
    struct MintCap has store {}
    fun new_cap(): MintCap { MintCap {} }
}
'''

GOOD_NO_CAP = '''
module 0xA::mint {
    public fun amount(): u64 { 0 }
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("m.move", text)], "aptos")


def test_flags_public_cap_constructor():
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    assert findings[0].category == "capability-leak"
    assert "MintCap" in findings[0].message


def test_quiet_on_private_constructor():
    assert DETECTOR.run(_ctx(GOOD_PRIVATE)) == []


def test_quiet_on_non_cap_return():
    assert DETECTOR.run(_ctx(GOOD_NO_CAP)) == []


def test_detect_command_writes_findings(tmp_path, monkeypatch):
    import json
    import sys

    from audit_core.cli import main

    pkg = tmp_path / "package" / "sources"
    pkg.mkdir(parents=True)
    (pkg / "m.move").write_text(BAD)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "move-detect", str(tmp_path / "package"), "--output-dir", str(out)],
    )
    main()
    data = json.loads((out / "move" / "findings.json").read_text())
    assert data["counts"]["high"] >= 1
    assert "move.capability-leak" in data["detectorsRun"]
