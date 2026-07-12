"""Tests for the Move harness generator + move-fuzz-gen CLI (#1694)."""

from __future__ import annotations

import sys

from audit_core.move_lang.dynamic.harness import generate_harness, write_harness


class TestGenerateHarness:
    def test_one_test_per_entry(self):
        src = generate_harness(["deposit", "withdraw"], "vault")["vault_fuzz.move"]
        assert "fun prop_deposit()" in src
        assert "fun prop_withdraw()" in src
        assert "#[test_only]" in src
        assert "invariant_state_consistent" in src

    def test_empty_entries_still_valid_module(self):
        src = generate_harness([], "vault")["vault_fuzz.move"]
        assert "no entry functions found" in src
        assert src.strip().endswith("}")

    def test_sanitizes_names(self):
        files = generate_harness(["do-thing"], "my pkg")
        assert "my_pkg_fuzz.move" in files
        assert "prop_do_thing" in files["my_pkg_fuzz.move"]

    def test_write_harness(self, tmp_path):
        written = write_harness(["deposit"], tmp_path / "tests", module_name="vault")
        assert written and written[0].name == "vault_fuzz.move"
        assert written[0].is_file()


def test_move_fuzz_gen_cli(tmp_path, monkeypatch):
    import audit_core.move_lang.fingerprint as fp_mod
    from audit_core.cli import main

    monkeypatch.setattr(
        fp_mod, "run_fingerprint",
        lambda p: {"functions": [
            {"name": "deposit", "entry": True},
            {"name": "helper", "entry": False},
        ]},
    )
    pkg = tmp_path / "vault"
    pkg.mkdir()
    out = tmp_path / "gen"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "move-fuzz-gen", str(pkg), "--output-dir", str(out)],
    )
    main()
    generated = list(out.glob("*.move"))
    assert generated, "expected a generated .move harness"
    text = generated[0].read_text()
    assert "prop_deposit" in text
    assert "prop_helper" not in text  # non-entry fn excluded
