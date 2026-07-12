"""CLI-layer tests for the Sway pack (#1662).

Drive the argparse dispatch in ``sway/cli.py`` (the ``_cmd_sway_*`` handlers
wired up by ``register()``) rather than the underlying modules directly, so the
flag parsing, JSON emission, output-path plumbing, and tool-absent graceful
path are covered (sway/cli.py was ~37% covered).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest

from audit_core.sway.cli import register
from tests.sway_golden import GOLDEN

_BAD_CONTRACT = GOLDEN["input-validation"]["bad"]


def _program(tmp_path: Path) -> Path:
    prog = tmp_path / "contract"
    (prog / "src").mkdir(parents=True)
    (prog / "src" / "main.sw").write_text(_BAD_CONTRACT)
    (prog / "Forc.toml").write_text('[project]\nname = "vault"\n')
    return prog


def _dispatch(argv: list[str]) -> None:
    parser = argparse.ArgumentParser(prog="audit-core")
    sub = parser.add_subparsers(dest="command", required=True)
    register(sub)
    args = parser.parse_args(argv)
    args.func(args)


def test_init(tmp_path: Path) -> None:
    _dispatch(["sway-init", str(tmp_path / "out")])
    assert (tmp_path / "out").is_dir()


def test_fingerprint_writes_json(tmp_path: Path, capsys) -> None:
    prog = _program(tmp_path)
    out = tmp_path / "out"
    _dispatch(["sway-fingerprint", str(prog), "--output-dir", str(out)])
    fp_path = out / "sway" / "fingerprint.json"
    assert fp_path.is_file()
    assert isinstance(json.loads(fp_path.read_text()), dict)
    assert json.loads(capsys.readouterr().out)


def test_fingerprint_errors_on_non_directory(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        _dispatch(["sway-fingerprint", str(tmp_path / "nope")])


def test_doctor_json(capsys) -> None:
    _dispatch(["sway-doctor", "--json"])
    report = json.loads(capsys.readouterr().out)
    assert isinstance(report, list)


def test_doctor_text(capsys) -> None:
    _dispatch(["sway-doctor"])
    assert "[" in capsys.readouterr().out


def test_detect_writes_findings(tmp_path: Path, capsys) -> None:
    prog = _program(tmp_path)
    out = tmp_path / "out"
    _dispatch(["sway-detect", str(prog), "--output-dir", str(out)])
    findings_path = out / "sway" / "findings.json"
    assert findings_path.is_file()
    assert isinstance(json.loads(findings_path.read_text()), (dict, list))


def test_threat_model_writes_json(tmp_path: Path, capsys) -> None:
    prog = _program(tmp_path)
    out = tmp_path / "out"
    _dispatch(["sway-threat-model", str(prog), "--output-dir", str(out)])
    assert (out / "sway" / "threat-model.json").is_file()


def test_build_skip_tools_degrades(tmp_path: Path, capsys) -> None:
    prog = _program(tmp_path)
    out = tmp_path / "out"
    _dispatch(["sway-build", str(prog), "--output-dir", str(out), "--skip-tools"])
    result = json.loads((out / "sway" / "build.json").read_text())
    assert result["ran"] is False
    assert "skip" in result["skippedReason"].lower()


def test_exploit_gen_writes_prep(tmp_path: Path, capsys) -> None:
    prog = _program(tmp_path)
    out = tmp_path / "out"
    _dispatch(["sway-detect", str(prog), "--output-dir", str(out)])
    _dispatch(["sway-exploit-gen", str(prog), "--output-dir", str(out)])
    assert (out / "sway" / "exploit-prep.json").is_file()


def test_taxonomy_json(capsys) -> None:
    _dispatch(["sway-taxonomy", "--json"])
    assert json.loads(capsys.readouterr().out)


def test_run_pipeline_end_to_end(tmp_path: Path, capsys) -> None:
    prog = _program(tmp_path)
    out = tmp_path / "out"
    _dispatch(["sway-run", str(prog), "--output-dir", str(out)])
    pack_out = out / "sway"
    assert (pack_out / "findings.json").is_file()
    assert (pack_out / "threat-model.json").is_file()
