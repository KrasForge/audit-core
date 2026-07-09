"""Tests for the shared Kani (p5) harness generator + pack CLI wiring (#654)."""

from __future__ import annotations

import json

from audit_core.rust_wasm import kani

_INVARIANTS = [
    {
        "id": "inv-arithmetic-bounds",
        "statement": "amount arithmetic must not wrap",
        "category": "arithmetic-overflow",
    },
    {
        "id": "inv-value-conservation",
        "statement": "no path mints or burns value",
        "category": "native-value-accounting",
    },
    {
        "id": "inv-vault-supply-conservation",
        "statement": "vault supply equals sum of shares",
        "category": "vault-share-accounting",
    },
    {
        "id": "inv-bounded-iteration",
        "statement": "recoverable errors do not panic",
        "category": "dos-griefing",
    },
]


class TestGenerate:
    def test_one_harness_per_invariant_keyed_by_id(self):
        out = kani.generate_harnesses(_INVARIANTS, pack="solana")
        assert set(out) == {inv["id"] for inv in _INVARIANTS}

    def test_kani_proof_and_todo_markers(self):
        out = kani.generate_harnesses(_INVARIANTS, pack="cosmwasm")
        for src in out.values():
            assert "#[kani::proof]" in src
            assert "// TODO(cosmwasm)" in src

    def test_classification_covers_all_four_kinds(self):
        kinds = {h.kind for h in kani._build(_INVARIANTS, pack="ink")}
        assert kinds == {
            kani.KIND_ARITHMETIC,
            kani.KIND_BALANCE,
            kani.KIND_SUPPLY,
            kani.KIND_NO_PANIC,
        }

    def test_ink_invariant_field_name(self):
        # ink! names the statement field ``invariant`` and cosmwasm ``description``.
        out = kani.generate_harnesses(
            [{"id": "x", "invariant": "y", "category": "dos-griefing"}], pack="ink"
        )
        assert "y" in out["x"]

    def test_unknown_category_falls_back_to_no_panic(self):
        h = kani._build([{"id": "z", "category": "mystery"}], pack="ink")[0]
        assert h.kind == kani.KIND_NO_PANIC


class TestRunGraceful:
    def test_available_false_when_binary_absent(self, tmp_path, monkeypatch):
        monkeypatch.setattr(kani.shutil, "which", lambda name: None)
        out = tmp_path / "out"
        res = kani.run_kani(
            tmp_path, invariants=_INVARIANTS, output_dir=out, pack="rust_wasm"
        )
        assert res["available"] is False
        assert res["ran"] is False
        assert "not found" in res["skippedReason"]
        # Harnesses and the payload are still written.
        assert (out / "rust_wasm" / "kani.json").is_file()
        assert list((out / "rust_wasm" / "kani").glob("*.rs"))
        payload = json.loads((out / "rust_wasm" / "kani.json").read_text())
        assert len(payload["harnesses"]) == len(_INVARIANTS)

    def test_skip_tools(self, tmp_path, monkeypatch):
        monkeypatch.setattr(kani.shutil, "which", lambda name: "/usr/bin/cargo-kani")
        res = kani.run_kani(
            tmp_path, invariants=_INVARIANTS, output_dir=tmp_path / "o",
            skip_tools=True, pack="rust_wasm",
        )
        assert res["ran"] is False
        assert res["skippedReason"] == "skipped (--skip-tools)"


class TestRunMocked:
    def test_success_path(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 0
            stdout = "Checking harness kani_inv...\nVERIFICATION:- SUCCESSFUL"
            stderr = ""

        monkeypatch.setattr(kani.shutil, "which", lambda name: "/usr/bin/cargo-kani")
        monkeypatch.setattr(kani, "run", lambda *a, **k: _Proc())
        res = kani.run_kani(
            tmp_path, invariants=_INVARIANTS, output_dir=tmp_path / "o", pack="rust_wasm"
        )
        assert res["available"] is True
        assert res["ran"] is True and res["ok"] is True
        assert res["findings"] == []

    def test_failure_becomes_finding(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 1
            stdout = (
                "Checking harness kani_inv_arithmetic_bounds...\n"
                "VERIFICATION:- FAILED"
            )
            stderr = ""

        monkeypatch.setattr(kani.shutil, "which", lambda name: "/usr/bin/cargo-kani")
        monkeypatch.setattr(kani, "run", lambda *a, **k: _Proc())
        res = kani.run_kani(
            tmp_path, invariants=_INVARIANTS, output_dir=tmp_path / "o", pack="ink"
        )
        assert res["ran"] is True and res["ok"] is False
        assert res["findings"]
        f = res["findings"][0]
        assert f["detector"] == "ink.kani"
        assert f["harness"] == "kani_inv_arithmetic_bounds"


class TestCli:
    def test_rust_wasm_kani_cli_end_to_end(self, tmp_path, monkeypatch):
        import sys

        from audit_core.cli import main

        monkeypatch.setattr(kani.shutil, "which", lambda name: None)
        program = tmp_path / "prog"
        program.mkdir()
        (program / "lib.rs").write_text(
            "pub fn deposit(amount: u128) { let x = amount + 1; }"
        )
        out = tmp_path / "out"
        monkeypatch.setattr(
            sys, "argv",
            ["audit-core", "rust-wasm-kani", str(program),
             "--skip-tools", "--output-dir", str(out)],
        )
        main()
        payload = json.loads((out / "rust_wasm" / "kani.json").read_text())
        assert payload["pack"] == "rust_wasm"
        assert payload["ran"] is False

    def test_solana_kani_cli_smoke(self, tmp_path, monkeypatch):
        import sys

        from audit_core.cli import main

        monkeypatch.setattr(kani.shutil, "which", lambda name: None)
        program = tmp_path / "prog"
        program.mkdir()
        (program / "lib.rs").write_text("pub fn f() {}")
        out = tmp_path / "out"
        monkeypatch.setattr(
            sys, "argv",
            ["audit-core", "solana-kani", str(program),
             "--skip-tools", "--output-dir", str(out)],
        )
        main()
        assert (out / "solana" / "kani.json").is_file()

    def test_cosmwasm_kani_cli_smoke(self, tmp_path, monkeypatch):
        import sys

        from audit_core.cli import main

        monkeypatch.setattr(kani.shutil, "which", lambda name: None)
        contract = tmp_path / "c"
        contract.mkdir()
        (contract / "contract.rs").write_text("pub fn execute() {}")
        out = tmp_path / "out"
        monkeypatch.setattr(
            sys, "argv",
            ["audit-core", "cosmwasm-kani", str(contract),
             "--skip-tools", "--output-dir", str(out)],
        )
        main()
        assert (out / "cosmwasm" / "kani.json").is_file()

    def test_ink_kani_cli_smoke(self, tmp_path, monkeypatch):
        import sys

        from audit_core.cli import main

        monkeypatch.setattr(kani.shutil, "which", lambda name: None)
        contract = tmp_path / "c"
        contract.mkdir()
        (contract / "lib.rs").write_text("#[ink::contract] mod m {}")
        out = tmp_path / "out"
        monkeypatch.setattr(
            sys, "argv",
            ["audit-core", "ink-kani", str(contract),
             "--skip-tools", "--output-dir", str(out)],
        )
        main()
        assert (out / "ink" / "kani.json").is_file()
