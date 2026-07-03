"""Tests for Solana artefact validation (#58)."""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.solana.artefacts import init_solana_output
from audit_core.validate import validate_audit_output


def _init(tmp_path: Path) -> Path:
    out = tmp_path / "audit-output"
    init_solana_output(out)
    return out


def _write(path: Path, mutate) -> None:
    data = json.loads(path.read_text())
    mutate(data)
    path.write_text(json.dumps(data))


class TestCleanSolanaTree:
    def test_fresh_solana_init_passes(self, tmp_path):
        out = _init(tmp_path)
        result = validate_audit_output(out)
        assert result["errorCount"] == 0
        assert result["artefactsPresent"] >= 3  # scope, fingerprint, findings

    def test_no_solana_dir_is_untouched(self, tmp_path):
        # A tree with no solana/ subdir must not add expected artefacts.
        (tmp_path / "p0_scoping").mkdir()
        result = validate_audit_output(tmp_path)
        assert result["errorCount"] == 0


class TestSolanaShapeChecks:
    def test_top_level_container_swap(self, tmp_path):
        out = _init(tmp_path)
        (out / "solana" / "findings.json").write_text("[]")
        result = validate_audit_output(out)
        assert any("top-level type is array" in i["message"] for i in result["issues"])

    def test_field_type_drift(self, tmp_path):
        out = _init(tmp_path)
        _write(out / "solana" / "fingerprint.json",
               lambda d: d.__setitem__("instructions", "oops"))
        result = validate_audit_output(out)
        assert any(i["path"] == "instructions" for i in result["issues"])


class TestSolanaInvariants:
    def test_finding_entry_must_be_object(self, tmp_path):
        out = _init(tmp_path)
        _write(out / "solana" / "findings.json",
               lambda d: d.__setitem__("findings", ["not-an-object"]))
        result = validate_audit_output(out)
        assert any(i["path"] == "findings[0]" for i in result["issues"])

    def test_invalid_severity_flagged(self, tmp_path):
        out = _init(tmp_path)
        _write(out / "solana" / "findings.json",
               lambda d: d.__setitem__("findings", [
                   {"detector": "x", "category": "y", "severity": "SUPER-BAD"}]))
        result = validate_audit_output(out)
        assert any(i["path"] == "findings[0].severity" for i in result["issues"])

    def test_valid_finding_ok(self, tmp_path):
        out = _init(tmp_path)
        _write(out / "solana" / "findings.json",
               lambda d: d.__setitem__("findings", [
                   {"detector": "solana.x", "category": "arbitrary-cpi",
                    "severity": "high", "message": "m"}]))
        result = validate_audit_output(out)
        assert result["errorCount"] == 0

    def test_counts_must_be_object(self, tmp_path):
        out = _init(tmp_path)
        _write(out / "solana" / "findings.json", lambda d: d.__setitem__("counts", 5))
        result = validate_audit_output(out)
        assert any(i["path"] == "counts" for i in result["issues"])
