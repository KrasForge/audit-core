"""Tests for the Soroban Kani (p5) prover integration (#687).

The Soroban pack reuses the shared Rust-family Kani generator
(:mod:`audit_core.rust_wasm.kani`); this exercises the ``soroban-kani`` CLI
end-to-end (graceful degradation when ``cargo-kani`` is absent, a mocked
success/failure run, and harness generation from the pack's own p2 invariants),
plus ``kani.json`` artefact registration and shape validation. Mirrors the
Solana wiring in ``test_rust_wasm_kani``.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.rust_wasm import kani
from audit_core.soroban.artefacts import (
    ARTEFACTS,
    SOROBAN_DIR,
    init_soroban_output,
    templates_root,
)
from audit_core.validate import _check_pack

# A Soroban contract that trips the fingerprint's i128 / token / require_auth
# signals so run_threat_model derives applicable invariants.
_CONTRACT = """
#[contractimpl]
impl Token {
    pub fn transfer(e: Env, from: Address, to: Address, amount: i128) {
        from.require_auth();
        let bal: i128 = amount + 1;
        e.storage().persistent().set(&to, &bal);
    }
}
"""


def _write_contract(root: Path) -> Path:
    program = root / "prog"
    program.mkdir()
    (program / "lib.rs").write_text(_CONTRACT)
    return program


def _run_cli(program: Path, out: Path, monkeypatch, *extra: str) -> None:
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "soroban-kani", str(program), "--output-dir", str(out), *extra],
    )
    main()


class TestSorobanKaniCli:
    def test_graceful_when_binary_missing(self, tmp_path, monkeypatch):
        # cargo-kani absent on PATH -> available:false, harnesses still written.
        monkeypatch.setattr(kani.shutil, "which", lambda name: None)
        program = _write_contract(tmp_path)
        out = tmp_path / "out"
        _run_cli(program, out, monkeypatch)

        kani_json = out / SOROBAN_DIR / "kani.json"
        assert kani_json.is_file()
        payload = json.loads(kani_json.read_text())
        assert payload["pack"] == "soroban"
        assert payload["available"] is False
        assert payload["ran"] is False
        assert "not found" in payload["skippedReason"]
        # Harnesses generated from the pack's own invariants.
        assert payload["harnesses"]
        assert list((out / SOROBAN_DIR / "kani").glob("*.rs"))

    def test_skip_tools_is_graceful(self, tmp_path, monkeypatch):
        # Even with the binary present, --skip-tools must not invoke it.
        monkeypatch.setattr(kani.shutil, "which", lambda name: "/usr/bin/cargo-kani")
        program = _write_contract(tmp_path)
        out = tmp_path / "out"
        _run_cli(program, out, monkeypatch, "--skip-tools")

        payload = json.loads((out / SOROBAN_DIR / "kani.json").read_text())
        assert payload["available"] is True
        assert payload["ran"] is False
        assert payload["skippedReason"] == "skipped (--skip-tools)"

    def test_mocked_success_folds_proved_result(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 0
            stdout = "Checking harness kani_inv...\nVERIFICATION:- SUCCESSFUL"
            stderr = ""

        monkeypatch.setattr(kani.shutil, "which", lambda name: "/usr/bin/cargo-kani")
        monkeypatch.setattr(kani, "run", lambda *a, **k: _Proc())
        program = _write_contract(tmp_path)
        out = tmp_path / "out"
        _run_cli(program, out, monkeypatch)

        payload = json.loads((out / SOROBAN_DIR / "kani.json").read_text())
        assert payload["ran"] is True
        assert payload["ok"] is True
        assert payload["findings"] == []

    def test_mocked_failure_becomes_finding(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 1
            stdout = (
                "Checking harness kani_inv_i128_arithmetic_bounds...\n"
                "VERIFICATION:- FAILED"
            )
            stderr = ""

        monkeypatch.setattr(kani.shutil, "which", lambda name: "/usr/bin/cargo-kani")
        monkeypatch.setattr(kani, "run", lambda *a, **k: _Proc())
        program = _write_contract(tmp_path)
        out = tmp_path / "out"
        _run_cli(program, out, monkeypatch)

        payload = json.loads((out / SOROBAN_DIR / "kani.json").read_text())
        assert payload["ran"] is True
        assert payload["ok"] is False
        assert payload["findings"]
        assert payload["findings"][0]["detector"] == "soroban.kani"

    def test_regenerates_invariants_when_threat_model_absent(self, tmp_path, monkeypatch):
        # No pre-existing threat-model.json -> the handler regenerates it.
        monkeypatch.setattr(kani.shutil, "which", lambda name: None)
        program = _write_contract(tmp_path)
        out = tmp_path / "out"
        assert not (out / SOROBAN_DIR / "threat-model.json").exists()
        _run_cli(program, out, monkeypatch)

        payload = json.loads((out / SOROBAN_DIR / "kani.json").read_text())
        ids = {h["id"] for h in payload["harnesses"]}
        # i128 + require_auth signals yield the arithmetic / auth invariants.
        assert "inv-i128-arithmetic-bounds" in ids
        assert "inv-auth-on-mutation" in ids

    def test_reads_existing_threat_model_invariants(self, tmp_path, monkeypatch):
        monkeypatch.setattr(kani.shutil, "which", lambda name: None)
        program = _write_contract(tmp_path)
        out = tmp_path / "out"
        tm_dir = out / SOROBAN_DIR
        tm_dir.mkdir(parents=True)
        (tm_dir / "threat-model.json").write_text(json.dumps({
            "invariants": [
                {"id": "inv-custom", "statement": "custom",
                 "category": "unchecked-arithmetic"},
            ]
        }))
        _run_cli(program, out, monkeypatch)

        payload = json.loads((out / SOROBAN_DIR / "kani.json").read_text())
        assert [h["id"] for h in payload["harnesses"]] == ["inv-custom"]


class TestKaniArtefactRegistration:
    def test_kani_json_in_artefacts(self):
        assert "kani.json" in ARTEFACTS

    def test_init_writes_kani_template(self, tmp_path):
        out = tmp_path / "audit-output"
        init_soroban_output(out)
        assert (out / SOROBAN_DIR / "kani.json").is_file()

    def test_kani_template_passes_check_pack(self, tmp_path):
        out = tmp_path / "audit-output"
        init_soroban_output(out)
        issues, present, expected = _check_pack(
            out, SOROBAN_DIR, ARTEFACTS, templates_root()
        )
        assert [i for i in issues if i.severity == "error"] == []
        assert present == expected == len(ARTEFACTS)
