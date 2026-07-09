"""Tests for the ``soroban-run`` one-command pipeline runner (#700).

Drives the whole Soroban pack pipeline (init → fingerprint → threat-model →
detect → exploit-gen → kani prover → findings bridge) end-to-end through
``audit_core.cli.main`` and asserts the core artefacts and summary are written.
The Kani prover step tolerates a missing ``cargo-kani`` binary (monkeypatched
``shutil.which`` and/or the ``--skip-tools`` default).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.rust_wasm import kani
from audit_core.soroban.artefacts import SOROBAN_DIR

# A contract that trips several detectors and fingerprint signals so every
# pipeline step has real material to work on.
_CONTRACT = """
use soroban_sdk::{contract, contractimpl, Address, BytesN, Env};

#[contract]
pub struct Token;

#[contractimpl]
impl Token {
    pub fn withdraw(env: Env, from: Address, amount: i128) {
        let bal: i128 = amount + 1;
        env.storage().persistent().set(&from, &bal);
    }

    pub fn upgrade(env: Env, new_wasm_hash: BytesN<32>) {
        env.deployer().update_current_contract_wasm(new_wasm_hash);
    }
}
"""


def _write_program(root: Path) -> Path:
    prog = root / "program"
    src = prog / "src"
    src.mkdir(parents=True)
    (src / "lib.rs").write_text(_CONTRACT)
    (prog / "Cargo.toml").write_text(
        "[package]\nname = \"token\"\n\n[dependencies]\n"
        "soroban-sdk = \"21.0\"\n"
    )
    return prog


def _run(program: Path, out: Path, monkeypatch, *extra: str) -> None:
    # cargo-kani absent on PATH -> the prover step degrades gracefully.
    monkeypatch.setattr(kani.shutil, "which", lambda name: None)
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "soroban-run", str(program), "--output-dir", str(out), *extra],
    )
    main()


class TestSorobanRun:
    def test_writes_core_artefacts_and_summary(self, tmp_path, monkeypatch, capsys):
        program = _write_program(tmp_path)
        out = tmp_path / "out"
        _run(program, out, monkeypatch)

        soroban_out = out / SOROBAN_DIR
        for name in (
            "fingerprint.json",
            "threat-model.json",
            "findings.json",
            "exploit-prep.json",
        ):
            assert (soroban_out / name).is_file(), f"missing {name}"

        # Prover ran in skip-tools mode: harnesses/kani.json still written.
        assert (soroban_out / "kani.json").is_file()

        # A summary is printed on stdout as JSON.
        summary = json.loads(capsys.readouterr().out)
        assert Path(summary["outputDir"]) == soroban_out.resolve()
        assert "fingerprint.json" in summary["artefacts"]
        assert "findings.json" in summary["artefacts"]
        assert "exploit-prep.json" in summary["artefacts"]
        # findings counts by severity are surfaced.
        assert set(summary["counts"]) >= {"high", "medium", "low", "info"}
        assert isinstance(summary["toolsAvailable"], list)
        # No step aborted the run.
        assert summary["errors"] == []

    def test_findings_bridge_and_severity_counts(self, tmp_path, monkeypatch, capsys):
        program = _write_program(tmp_path)
        out = tmp_path / "out"
        _run(program, out, monkeypatch)
        capsys.readouterr()

        findings = json.loads((out / SOROBAN_DIR / "findings.json").read_text())
        # The planted missing-require-auth / upgrade issues are detected.
        cats = {f["category"] for f in findings["findings"]}
        assert "missing-require-auth" in cats
        # The optional engine bridge produced a validated-findings artefact.
        bridged = json.loads(
            (out / SOROBAN_DIR / "validated-findings.json").read_text()
        )
        assert bridged["findings"]

    def test_skip_tools_flag_is_accepted(self, tmp_path, monkeypatch, capsys):
        # Explicit --skip-tools must not invoke the binary even if present.
        monkeypatch.setattr(kani.shutil, "which", lambda name: "/usr/bin/cargo-kani")
        program = _write_program(tmp_path)
        out = tmp_path / "out"
        monkeypatch.setattr(
            sys, "argv",
            [
                "audit-core", "soroban-run", str(program),
                "--output-dir", str(out), "--skip-tools",
            ],
        )
        main()

        payload = json.loads((out / SOROBAN_DIR / "kani.json").read_text())
        assert payload["ran"] is False

    def test_default_output_dir(self, tmp_path, monkeypatch, capsys):
        program = _write_program(tmp_path)
        monkeypatch.setattr(kani.shutil, "which", lambda name: None)
        monkeypatch.setattr(sys, "argv", ["audit-core", "soroban-run", str(program)])
        main()

        assert (program / "audit-output" / SOROBAN_DIR / "fingerprint.json").is_file()
