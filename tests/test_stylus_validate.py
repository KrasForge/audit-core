"""Tests for Stylus artefact validation.

The Stylus pack is seamed like every other pack: its artefacts are validated by
the shared ``_check_pack`` shape engine in :mod:`audit_core.validate`. This
exercises that engine directly on a Stylus output tree (init writes the
templates; corrupted shapes are flagged), mirroring ``test_soroban_validate``.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.stylus.artefacts import (
    ARTEFACTS,
    STYLUS_DIR,
    init_stylus_output,
    templates_root,
)
from audit_core.validate import _check_pack


def _init(tmp_path: Path) -> Path:
    out = tmp_path / "audit-output"
    init_stylus_output(out)
    return out


def _check(out: Path):
    return _check_pack(out, STYLUS_DIR, ARTEFACTS, templates_root())


def _write(path: Path, mutate) -> None:
    data = json.loads(path.read_text())
    mutate(data)
    path.write_text(json.dumps(data))


class TestCleanStylusTree:
    def test_fresh_stylus_init_passes(self, tmp_path):
        out = _init(tmp_path)
        issues, present, expected = _check(out)
        assert [i for i in issues if i.severity == "error"] == []
        assert present == expected == len(ARTEFACTS)

    def test_no_stylus_dir_is_untouched(self, tmp_path):
        (tmp_path / "p0_scoping").mkdir()
        issues, present, expected = _check(tmp_path)
        assert issues == []
        assert present == 0
        assert expected == 0

    def test_init_writes_every_template(self, tmp_path):
        out = _init(tmp_path)
        for name in ARTEFACTS:
            assert (out / STYLUS_DIR / name).is_file()


class TestStylusShapeChecks:
    def test_top_level_container_swap(self, tmp_path):
        out = _init(tmp_path)
        (out / STYLUS_DIR / "findings.json").write_text("[]")
        issues, _, _ = _check(out)
        assert any("top-level type is array" in i.message for i in issues)


class TestStylusInvariants:
    def test_finding_entry_must_be_object(self, tmp_path):
        out = _init(tmp_path)
        _write(out / STYLUS_DIR / "findings.json",
               lambda d: d.__setitem__("findings", ["not-an-object"]))
        issues, _, _ = _check(out)
        assert any(i.path == "findings[0]" for i in issues)

    def test_invalid_severity_flagged(self, tmp_path):
        out = _init(tmp_path)
        _write(out / STYLUS_DIR / "findings.json",
               lambda d: d.__setitem__("findings", [
                   {"detector": "x", "category": "y", "severity": "SUPER-BAD"}]))
        issues, _, _ = _check(out)
        assert any(i.path == "findings[0].severity" for i in issues)

    def test_valid_finding_ok(self, tmp_path):
        out = _init(tmp_path)
        _write(out / STYLUS_DIR / "findings.json",
               lambda d: d.__setitem__("findings", [
                   {"detector": "stylus.x", "category": "some-category",
                    "severity": "high", "message": "m"}]))
        issues, _, _ = _check(out)
        assert [i for i in issues if i.severity == "error"] == []
