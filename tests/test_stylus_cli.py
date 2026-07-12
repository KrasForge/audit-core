"""CLI-layer tests for the Stylus pack (#1662).

These drive the argparse dispatch in ``stylus/cli.py`` — the ``_cmd_stylus_*``
handlers wired up by ``register()`` — rather than calling the underlying
modules directly. That exercises the flag parsing, JSON emission, output-path
plumbing, and the tool-absent graceful-degradation path, which the module-level
unit tests leave uncovered (stylus/cli.py was ~24% covered).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest

from audit_core.stylus.cli import register
from tests.stylus_golden import GOLDEN

# A golden "bad" contract so `stylus-detect` produces real findings (which in
# turn gives `stylus-exploit-gen` something to scaffold from).
_BAD_CONTRACT = GOLDEN["unchecked-arithmetic"]["bad"]


def _program(tmp_path: Path) -> Path:
    prog = tmp_path / "contract"
    (prog / "src").mkdir(parents=True)
    (prog / "src" / "lib.rs").write_text(_BAD_CONTRACT)
    (prog / "Cargo.toml").write_text(
        '[package]\nname = "vault"\n\n[dependencies]\nstylus-sdk = "0.6.0"\n'
    )
    return prog


def _dispatch(argv: list[str]) -> None:
    """Build the pack parser, parse *argv*, and run the selected handler."""
    parser = argparse.ArgumentParser(prog="audit-core")
    sub = parser.add_subparsers(dest="command", required=True)
    register(sub)
    args = parser.parse_args(argv)
    args.func(args)


def test_init(tmp_path: Path, capsys) -> None:
    _dispatch(["stylus-init", str(tmp_path / "out")])
    # scaffolds the pack output tree
    assert (tmp_path / "out").is_dir()


def test_fingerprint_writes_json(tmp_path: Path, capsys) -> None:
    prog = _program(tmp_path)
    out = tmp_path / "out"
    _dispatch(["stylus-fingerprint", str(prog), "--output-dir", str(out)])
    fp_path = out / "stylus" / "fingerprint.json"
    assert fp_path.is_file()
    data = json.loads(fp_path.read_text())
    assert isinstance(data, dict)
    # and the same JSON is echoed to stdout
    assert json.loads(capsys.readouterr().out)


def test_fingerprint_errors_on_non_directory(tmp_path: Path) -> None:
    missing = tmp_path / "nope"
    with pytest.raises(SystemExit):
        _dispatch(["stylus-fingerprint", str(missing)])


def test_doctor_json(capsys) -> None:
    _dispatch(["stylus-doctor", "--json"])
    report = json.loads(capsys.readouterr().out)
    assert isinstance(report, list)
    assert all("available" in t for t in report)


def test_doctor_text(capsys) -> None:
    _dispatch(["stylus-doctor"])
    out = capsys.readouterr().out
    assert "[" in out  # a status line per tool


def test_detect_writes_findings(tmp_path: Path, capsys) -> None:
    prog = _program(tmp_path)
    out = tmp_path / "out"
    _dispatch(["stylus-detect", str(prog), "--output-dir", str(out)])
    findings_path = out / "stylus" / "findings.json"
    assert findings_path.is_file()
    assert isinstance(json.loads(findings_path.read_text()), (dict, list))


def test_threat_model_writes_json(tmp_path: Path, capsys) -> None:
    prog = _program(tmp_path)
    out = tmp_path / "out"
    _dispatch(["stylus-threat-model", str(prog), "--output-dir", str(out)])
    assert (out / "stylus" / "threat-model.json").is_file()


def test_build_skip_tools_degrades(tmp_path: Path, capsys) -> None:
    prog = _program(tmp_path)
    out = tmp_path / "out"
    _dispatch(["stylus-build", str(prog), "--output-dir", str(out), "--skip-tools"])
    result = json.loads((out / "stylus" / "build.json").read_text())
    assert result["ran"] is False
    assert "skip" in result["skippedReason"].lower()


def test_cargo_audit_skip_tools_degrades(tmp_path: Path, capsys) -> None:
    prog = _program(tmp_path)
    out = tmp_path / "out"
    _dispatch(["stylus-cargo-audit", str(prog), "--output-dir", str(out), "--skip-tools"])
    result = json.loads((out / "stylus" / "cargo-audit.json").read_text())
    assert result["ran"] is False


def test_exploit_gen_writes_prep(tmp_path: Path, capsys) -> None:
    prog = _program(tmp_path)
    out = tmp_path / "out"
    # findings first so there is something to scaffold from
    _dispatch(["stylus-detect", str(prog), "--output-dir", str(out)])
    _dispatch(["stylus-exploit-gen", str(prog), "--output-dir", str(out)])
    assert (out / "stylus" / "exploit-prep.json").is_file()


def test_kani_skip_tools(tmp_path: Path, capsys) -> None:
    prog = _program(tmp_path)
    out = tmp_path / "out"
    _dispatch(["stylus-kani", str(prog), "--output-dir", str(out), "--skip-tools"])
    payload = json.loads(capsys.readouterr().out)
    assert isinstance(payload, dict)


def test_taxonomy_json(capsys) -> None:
    _dispatch(["stylus-taxonomy", "--json"])
    assert json.loads(capsys.readouterr().out)


def test_run_pipeline_end_to_end(tmp_path: Path, capsys) -> None:
    prog = _program(tmp_path)
    out = tmp_path / "out"
    _dispatch(["stylus-run", str(prog), "--output-dir", str(out)])
    pack_out = out / "stylus"
    # the one-command pipeline lands several artefacts under stylus/
    assert (pack_out / "findings.json").is_file()
    assert (pack_out / "threat-model.json").is_file()
