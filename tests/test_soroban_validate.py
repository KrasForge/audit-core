"""Tests for Soroban artefact validation.

The Soroban pack is seamed like every other pack: its artefacts are validated by
the shared ``_check_pack`` shape engine in :mod:`audit_core.validate`. This
exercises that engine directly on a Soroban output tree (init writes the
templates; corrupted shapes are flagged), mirroring ``test_solana_validate``.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.soroban.artefacts import (
    ARTEFACTS,
    SOROBAN_DIR,
    init_soroban_output,
    templates_root,
)
from audit_core.validate import _check_pack


def _init(tmp_path: Path) -> Path:
    out = tmp_path / "audit-output"
    init_soroban_output(out)
    return out


def _check(out: Path):
    return _check_pack(out, SOROBAN_DIR, ARTEFACTS, templates_root())


def _write(path: Path, mutate) -> None:
    data = json.loads(path.read_text())
    mutate(data)
    path.write_text(json.dumps(data))


class TestCleanSorobanTree:
    def test_fresh_soroban_init_passes(self, tmp_path):
        out = _init(tmp_path)
        issues, present, expected = _check(out)
        assert [i for i in issues if i.severity == "error"] == []
        assert present == expected == len(ARTEFACTS)  # scope, fingerprint, findings

    def test_no_soroban_dir_is_untouched(self, tmp_path):
        # A tree with no soroban/ subdir expects nothing.
        (tmp_path / "p0_scoping").mkdir()
        issues, present, expected = _check(tmp_path)
        assert issues == []
        assert present == 0
        assert expected == 0

    def test_init_writes_every_template(self, tmp_path):
        out = _init(tmp_path)
        for name in ARTEFACTS:
            assert (out / SOROBAN_DIR / name).is_file()


class TestSorobanShapeChecks:
    def test_top_level_container_swap(self, tmp_path):
        out = _init(tmp_path)
        (out / SOROBAN_DIR / "findings.json").write_text("[]")
        issues, _, _ = _check(out)
        assert any("top-level type is array" in i.message for i in issues)

    def test_field_type_drift(self, tmp_path):
        out = _init(tmp_path)
        _write(out / SOROBAN_DIR / "fingerprint.json",
               lambda d: d.__setitem__("functions", "oops"))
        issues, _, _ = _check(out)
        assert any(i.path == "functions" for i in issues)


class TestSorobanInvariants:
    def test_finding_entry_must_be_object(self, tmp_path):
        out = _init(tmp_path)
        _write(out / SOROBAN_DIR / "findings.json",
               lambda d: d.__setitem__("findings", ["not-an-object"]))
        issues, _, _ = _check(out)
        assert any(i.path == "findings[0]" for i in issues)

    def test_invalid_severity_flagged(self, tmp_path):
        out = _init(tmp_path)
        _write(out / SOROBAN_DIR / "findings.json",
               lambda d: d.__setitem__("findings", [
                   {"detector": "x", "category": "y", "severity": "SUPER-BAD"}]))
        issues, _, _ = _check(out)
        assert any(i.path == "findings[0].severity" for i in issues)

    def test_valid_finding_ok(self, tmp_path):
        out = _init(tmp_path)
        _write(out / SOROBAN_DIR / "findings.json",
               lambda d: d.__setitem__("findings", [
                   {"detector": "soroban.x", "category": "missing-require-auth",
                    "severity": "high", "message": "m"}]))
        issues, _, _ = _check(out)
        assert [i for i in issues if i.severity == "error"] == []

    def test_counts_must_be_object(self, tmp_path):
        out = _init(tmp_path)
        _write(out / SOROBAN_DIR / "findings.json", lambda d: d.__setitem__("counts", 5))
        issues, _, _ = _check(out)
        assert any(i.path == "counts" for i in issues)
