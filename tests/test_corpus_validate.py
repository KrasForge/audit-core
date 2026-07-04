"""Tests for checklist.json validate coverage (#244)."""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.init import init_output
from audit_core.phases.p2_threat_modeling.findings_corpus import build_checklist
from audit_core.validate import validate_audit_output


def _init(tmp_path: Path) -> Path:
    out = tmp_path / "audit-output"
    init_output(out)
    return out


def _checklist_path(out: Path) -> Path:
    return out / "p2_threat_modeling" / "checklist.json"


def test_fresh_init_includes_checklist_and_passes(tmp_path):
    out = _init(tmp_path)
    assert _checklist_path(out).is_file()
    assert validate_audit_output(out)["errorCount"] == 0


def test_valid_checklist_passes(tmp_path):
    out = _init(tmp_path)
    data = build_checklist(
        {"category": "defi-vault", "ercsDetected": ["ERC4626"]},
        [("src/V.sol", "if (totalSupply == 0) { s = a; }")],
    )
    _checklist_path(out).write_text(json.dumps(data))
    assert validate_audit_output(out)["errorCount"] == 0


def test_item_missing_severity_flagged(tmp_path):
    out = _init(tmp_path)
    _checklist_path(out).write_text(json.dumps(
        {"items": [{"id": "x", "title": "t"}], "counts": {}}))
    result = validate_audit_output(out)
    assert any(i["path"] == "items[0]" for i in result["issues"])


def test_invalid_severity_flagged(tmp_path):
    out = _init(tmp_path)
    _checklist_path(out).write_text(json.dumps(
        {"items": [{"id": "x", "severity": "NOPE"}], "counts": {}}))
    result = validate_audit_output(out)
    assert any(i["path"] == "items[0].severity" for i in result["issues"])


def test_counts_non_object_flagged(tmp_path):
    out = _init(tmp_path)
    _checklist_path(out).write_text(json.dumps({"items": [], "counts": []}))
    result = validate_audit_output(out)
    assert any(i["path"] == "counts" for i in result["issues"])
