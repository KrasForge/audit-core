"""Detector test: vault share accounting (#598)."""

from __future__ import annotations

from pathlib import Path

from audit_core.move_lang.checks.vault_accounting import DETECTOR
from audit_core.move_lang.detectors import DetectorContext
from tests.move_golden import GOLDEN

_PAIR = GOLDEN["vault-share-accounting"]
BAD = _PAIR["bad"]
GOOD = _PAIR["good"]
_CHAIN = _PAIR["chain"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("m.move", text)], _CHAIN)


def test_flags_bad():
    findings = DETECTOR.run(_ctx(BAD))
    assert findings, "detector did not flag its bad fixture"
    assert findings[0].category == "vault-share-accounting"
    assert findings[0].severity == "high"


def test_quiet_on_good():
    assert DETECTOR.run(_ctx(GOOD)) == []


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
        ["audit-core", "move-detect", str(tmp_path / "package"),
         "--output-dir", str(out), "--chain", _CHAIN],
    )
    main()
    data = json.loads((out / "move" / "findings.json").read_text())
    assert "move.vault-share-accounting" in data["detectorsRun"]
