"""Tests for the cargo-fuzz (Rust packs) + aiken-fuzz (cardano) generators."""

from __future__ import annotations

import sys

from audit_core.cardano.dynamic import fuzz_gen as ak_fuzz
from audit_core.cli import main
from audit_core.fuzz_gen_common import generate_fuzz_targets, write_fuzz_targets


class TestCargoFuzzGen:
    def test_one_target_per_function(self):
        targets = generate_fuzz_targets(["deposit", "withdraw"], contract="vault")
        assert set(targets) == {"fuzz_deposit.rs", "fuzz_withdraw.rs"}
        src = targets["fuzz_deposit.rs"]
        assert "fuzz_target!(|data: &[u8]|" in src
        assert "cargo fuzz run fuzz_deposit" in src

    def test_empty_functions_stub(self):
        targets = generate_fuzz_targets([], contract="vault")
        assert "fuzz_contract.rs" in targets
        assert "no exported functions" in targets["fuzz_contract.rs"]

    def test_dedup_names(self):
        targets = generate_fuzz_targets(["do-thing", "do_thing"])
        assert len(targets) == 2  # sanitised to the same base → deduped suffix

    def test_write(self, tmp_path):
        written = write_fuzz_targets(["deposit"], tmp_path / "ft", contract="vault")
        assert written and written[0].name == "fuzz_deposit.rs" and written[0].is_file()


class TestAikenFuzzGen:
    def test_one_test_per_validator(self):
        src = ak_fuzz.generate_fuzz_tests(["vault.spend", "vault.mint"])["fuzz_test.ak"]
        assert src.count("test fuzz_") == 2
        assert "via fuzz.bytearray()" in src
        assert "use aiken/fuzz" in src

    def test_empty(self):
        src = ak_fuzz.generate_fuzz_tests([])["fuzz_test.ak"]
        assert "no validators found" in src


def test_rust_fuzz_gen_cli(tmp_path, monkeypatch):
    for cmd, pack in [
        ("soroban-fuzz-gen", "soroban"),
        ("stylus-fuzz-gen", "stylus"),
        ("rust-wasm-fuzz-gen", "rust_wasm"),
    ]:
        import importlib
        fp = importlib.import_module(f"audit_core.{pack}.fingerprint")
        monkeypatch.setattr(
            fp, "run_fingerprint",
            lambda p: {"functions": [{"name": "deposit"}, {"name": "withdraw"}]})
        prog = tmp_path / pack
        prog.mkdir()
        out = tmp_path / f"ft-{pack}"
        monkeypatch.setattr(
            sys, "argv", ["audit-core", cmd, str(prog), "--output-dir", str(out)])
        main()
        targets = list(out.glob("fuzz_*.rs"))
        assert {t.name for t in targets} == {"fuzz_deposit.rs", "fuzz_withdraw.rs"}


def test_cardano_fuzz_gen_cli(tmp_path, monkeypatch):
    import audit_core.cardano.fingerprint as fp
    monkeypatch.setattr(
        fp, "run_fingerprint", lambda p: {"validators": [{"name": "vault.spend"}]})
    prog = tmp_path / "p"
    prog.mkdir()
    out = tmp_path / "gen"
    monkeypatch.setattr(
        sys, "argv", ["audit-core", "cardano-fuzz-gen", str(prog), "--output-dir", str(out)])
    main()
    files = list(out.glob("*.ak"))
    assert files and "fuzz_vault_spend" in files[0].read_text()
