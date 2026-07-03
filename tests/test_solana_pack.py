"""Tests for the Solana pack scaffold: taxonomy, artefacts, detectors, CLI."""

from __future__ import annotations

import json

from audit_core.solana import artefacts, taxonomy
from audit_core.solana.detectors import (
    DetectorContext,
    all_detectors,
    register,
    run_all,
)
from audit_core.solana.findings import Finding


class TestTaxonomy:
    def test_ids_unique_and_nonempty(self):
        got = taxonomy.ids()
        assert got
        assert len(got) == len(set(got))

    def test_every_category_well_formed(self):
        for cid in taxonomy.ids():
            c = taxonomy.get(cid)
            assert c.id == cid
            assert c.title
            assert c.default_severity in {"high", "medium", "low", "info"}
            assert c.summary

    def test_core_classes_present(self):
        for cid in (
            "missing-signer-check",
            "account-type-confusion",
            "arbitrary-cpi",
            "pda-seed-handling",
        ):
            assert cid in taxonomy.CATEGORIES


class TestArtefacts:
    def test_templates_exist_and_are_valid_json(self):
        root = artefacts.templates_root()
        for name in artefacts.ARTEFACTS:
            data = json.loads((root / name).read_text())
            assert isinstance(data, dict)

    def test_init_scaffolds_tree(self, tmp_path):
        out = artefacts.init_solana_output(tmp_path)
        assert out.name == artefacts.SOLANA_DIR
        for name in artefacts.ARTEFACTS:
            assert (out / name).is_file()

    def test_init_is_idempotent_without_force(self, tmp_path):
        out = artefacts.init_solana_output(tmp_path)
        target = out / "findings.json"
        target.write_text('{"findings": ["touched"]}')
        artefacts.init_solana_output(tmp_path)  # no force: must not clobber
        assert "touched" in target.read_text()
        artefacts.init_solana_output(tmp_path, force=True)  # force: restores blank
        assert json.loads(target.read_text())["findings"] == []


class TestDetectorRegistry:
    def test_register_run_and_dedupe(self, tmp_path):
        class _Fake:
            id = "fake-detector"
            category = "missing-signer-check"

            def run(self, ctx):
                return [Finding(self.id, self.category, "high", 0.5, "hi")]

        det = _Fake()
        register(det)
        register(det)  # idempotent for same object
        ctx = DetectorContext(program_dir=tmp_path)
        out = run_all(ctx)
        assert any(f.detector == "fake-detector" for f in out)
        assert det in all_detectors()

    def test_context_from_sources(self, tmp_path):
        ctx = DetectorContext.from_sources(tmp_path, [("lib.rs", "fn main() {}")])
        assert ctx.sources[0].path == "lib.rs"
        assert ctx.sources[0].lines == ["fn main() {}"]


class TestCli:
    def test_solana_init_via_main(self, tmp_path, capsys, monkeypatch):
        import sys

        from audit_core.cli import main

        out = tmp_path / "audit-output"
        monkeypatch.setattr(sys, "argv", ["audit-core", "solana-init", str(out)])
        main()
        assert (out / "solana" / "fingerprint.json").is_file()
