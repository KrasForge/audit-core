"""Tests for Cardano artefact validation.

The Cardano pack is seamed like every other pack: its artefacts are validated by
the shared ``_check_pack`` shape engine in :mod:`audit_core.validate`. This
exercises that engine directly on a Cardano output tree (init writes the
templates; corrupted shapes are flagged), mirroring ``test_soroban_validate``.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.cardano.artefacts import (
    ARTEFACTS,
    CARDANO_DIR,
    init_cardano_output,
    templates_root,
)
from audit_core.validate import _check_pack


def _init(tmp_path: Path) -> Path:
    out = tmp_path / "audit-output"
    init_cardano_output(out)
    return out


def _check(out: Path):
    return _check_pack(out, CARDANO_DIR, ARTEFACTS, templates_root())


def _write(path: Path, mutate) -> None:
    data = json.loads(path.read_text())
    mutate(data)
    path.write_text(json.dumps(data))


class TestCleanCardanoTree:
    def test_fresh_cardano_init_passes(self, tmp_path):
        out = _init(tmp_path)
        issues, present, expected = _check(out)
        assert [i for i in issues if i.severity == "error"] == []
        assert present == expected == len(ARTEFACTS)

    def test_no_cardano_dir_is_untouched(self, tmp_path):
        (tmp_path / "p0_scoping").mkdir()
        issues, present, expected = _check(tmp_path)
        assert issues == []
        assert present == 0
        assert expected == 0

    def test_init_writes_every_template(self, tmp_path):
        out = _init(tmp_path)
        for name in ARTEFACTS:
            assert (out / CARDANO_DIR / name).is_file()


class TestCardanoShapeChecks:
    def test_top_level_container_swap(self, tmp_path):
        out = _init(tmp_path)
        (out / CARDANO_DIR / "findings.json").write_text("[]")
        issues, _, _ = _check(out)
        assert any("top-level type is array" in i.message for i in issues)


class TestCardanoInvariants:
    def test_finding_entry_must_be_object(self, tmp_path):
        out = _init(tmp_path)
        _write(out / CARDANO_DIR / "findings.json",
               lambda d: d.__setitem__("findings", ["not-an-object"]))
        issues, _, _ = _check(out)
        assert any(i.path == "findings[0]" for i in issues)

    def test_invalid_severity_flagged(self, tmp_path):
        out = _init(tmp_path)
        _write(out / CARDANO_DIR / "findings.json",
               lambda d: d.__setitem__("findings", [
                   {"detector": "x", "category": "y", "severity": "SUPER-BAD"}]))
        issues, _, _ = _check(out)
        assert any(i.path == "findings[0].severity" for i in issues)

    def test_valid_finding_ok(self, tmp_path):
        out = _init(tmp_path)
        _write(out / CARDANO_DIR / "findings.json",
               lambda d: d.__setitem__("findings", [
                   {"detector": "cardano.x", "category": "some-category",
                    "severity": "high", "message": "m"}]))
        issues, _, _ = _check(out)
        assert [i for i in issues if i.severity == "error"] == []
