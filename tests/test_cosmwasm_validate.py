"""Tests for CosmWasm artefact validation (#127)."""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.cosmwasm.artefacts import init_cosmwasm_output
from audit_core.validate import validate_audit_output


def _init(tmp_path: Path) -> Path:
    out = tmp_path / "audit-output"
    init_cosmwasm_output(out)
    return out


def _write(path: Path, mutate) -> None:
    data = json.loads(path.read_text())
    mutate(data)
    path.write_text(json.dumps(data))


class TestClean:
    def test_fresh_cosmwasm_init_passes(self, tmp_path):
        out = _init(tmp_path)
        result = validate_audit_output(out)
        assert result["errorCount"] == 0
        assert result["artefactsPresent"] >= 3

    def test_no_cosmwasm_dir_untouched(self, tmp_path):
        (tmp_path / "p0_scoping").mkdir()
        assert validate_audit_output(tmp_path)["errorCount"] == 0


class TestShapes:
    def test_container_swap(self, tmp_path):
        out = _init(tmp_path)
        (out / "cosmwasm" / "findings.json").write_text("[]")
        result = validate_audit_output(out)
        assert any("top-level type is array" in i["message"] for i in result["issues"])

    def test_field_drift(self, tmp_path):
        out = _init(tmp_path)
        _write(out / "cosmwasm" / "fingerprint.json",
               lambda d: d.__setitem__("executeMsgs", "oops"))
        result = validate_audit_output(out)
        assert any(i["path"] == "executeMsgs" for i in result["issues"])


class TestInvariants:
    def test_invalid_severity(self, tmp_path):
        out = _init(tmp_path)
        _write(out / "cosmwasm" / "findings.json",
               lambda d: d.__setitem__("findings", [
                   {"detector": "x", "category": "y", "severity": "NOPE"}]))
        result = validate_audit_output(out)
        assert any(i["path"] == "findings[0].severity" for i in result["issues"])

    def test_valid_finding_ok(self, tmp_path):
        out = _init(tmp_path)
        _write(out / "cosmwasm" / "findings.json",
               lambda d: d.__setitem__("findings", [
                   {"detector": "cosmwasm.x", "category": "integer-overflow",
                    "severity": "medium", "message": "m"}]))
        assert validate_audit_output(out)["errorCount"] == 0


def test_five_packs_coexist(tmp_path):
    from audit_core.cairo.artefacts import init_cairo_output
    from audit_core.ink.artefacts import init_ink_output
    from audit_core.move_lang.artefacts import init_move_output
    from audit_core.solana.artefacts import init_solana_output

    out = tmp_path / "audit-output"
    init_solana_output(out)
    init_move_output(out)
    init_cairo_output(out)
    init_ink_output(out)
    init_cosmwasm_output(out)
    result = validate_audit_output(out)
    assert result["errorCount"] == 0
    assert result["artefactsPresent"] >= 15
