"""Tests for the shared Rust -> Wasm support module."""

from __future__ import annotations

from audit_core.rust_wasm import cargo
from audit_core.rust_wasm.crates import Crate, fingerprint_crates, parse_manifest
from audit_core.rust_wasm.overflow import (
    release_overflow_checks,
    scan_sources,
    scan_unchecked_arithmetic,
)

CARGO = """
[package]
name = "vault"
version = "0.1.0"

[dependencies]
anchor-lang = "0.30.1"
solana-program = { version = "1.18.0", features = ["no-entrypoint"] }
local-lib = { path = "../local" }
git-dep = { git = "https://example.com/x" }

[dev-dependencies]
proptest = "1.4"

[profile.release]
overflow-checks = true
"""


class TestCrates:
    def test_parse_manifest_variants(self):
        crates = {c.name: c for c in parse_manifest(CARGO)}
        assert crates["anchor-lang"].version == "0.30.1"
        assert crates["solana-program"].version == "1.18.0"
        assert crates["local-lib"].source == "path"
        assert crates["git-dep"].source == "git"
        assert crates["proptest"].kind == "dev-dependencies"

    def test_fingerprint_crates_walks_tree(self, tmp_path):
        (tmp_path / "Cargo.toml").write_text(CARGO)
        target = tmp_path / "target"
        target.mkdir()
        (target / "Cargo.toml").write_text('[dependencies]\nshould-skip = "1.0"\n')
        crates = {c.name for c in fingerprint_crates(tmp_path)}
        assert "anchor-lang" in crates
        assert "should-skip" not in crates  # target/ ignored

    def test_lock_backfills_version(self, tmp_path):
        (tmp_path / "Cargo.toml").write_text('[dependencies]\nfoo = { workspace = true }\n')
        (tmp_path / "Cargo.lock").write_text(
            '[[package]]\nname = "foo"\nversion = "9.9.9"\n'
        )
        crates = {c.name: c for c in fingerprint_crates(tmp_path)}
        assert crates["foo"].version == "9.9.9"


class TestOverflow:
    def test_release_overflow_checks(self):
        assert release_overflow_checks(CARGO) is True
        assert release_overflow_checks("[profile.release]\noverflow-checks = false\n") is False
        assert release_overflow_checks("[package]\nname='x'\n") is None

    def test_flags_unguarded_amount_math(self):
        src = "let new_balance = balance + amount;"
        hits = scan_unchecked_arithmetic("lib.rs", src)
        assert len(hits) == 1
        assert hits[0].operator == "+"

    def test_ignores_checked_and_non_amount(self):
        assert scan_unchecked_arithmetic("lib.rs", "let x = balance.checked_add(amount);") == []
        assert scan_unchecked_arithmetic("lib.rs", "let i = a + b;") == []
        assert scan_unchecked_arithmetic("lib.rs", "// balance + amount") == []

    def test_scan_sources_aggregates(self):
        hits = scan_sources([
            ("a.rs", "total = total * price;"),
            ("b.rs", "let ok = reserve.saturating_sub(debt);"),
        ])
        assert [h.file for h in hits] == ["a.rs"]


class TestCargoGraceful:
    def test_cargo_audit_skips_without_binary(self, tmp_path, monkeypatch):
        monkeypatch.setattr(cargo, "which", lambda name: False)
        res = cargo.cargo_audit(tmp_path)
        assert res.ran is False
        assert "not" in res.skipped_reason.lower()
        assert res.to_dict()["tool"] == "cargo audit"

    def test_cargo_build_skips_without_cargo(self, tmp_path, monkeypatch):
        monkeypatch.setattr(cargo, "which", lambda name: False)
        res = cargo.cargo_build(tmp_path)
        assert res.ran is False

    def test_normalise_advisories(self):
        payload = {
            "vulnerabilities": {
                "list": [
                    {
                        "advisory": {"id": "RUSTSEC-2021-0001", "title": "bad", "url": "u"},
                        "package": {"name": "foo", "version": "1.0.0"},
                    }
                ]
            }
        }
        out = cargo._normalise_advisories(payload)
        assert out[0]["id"] == "RUSTSEC-2021-0001"
        assert out[0]["package"] == "foo"


def test_crate_dataclass_defaults():
    c = Crate("x")
    assert c.version == "" and c.kind == "dependencies" and c.source == "crates.io"
