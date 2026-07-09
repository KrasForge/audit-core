"""Tests for the ink! pack scaffold."""

from __future__ import annotations

import json

from audit_core.ink import artefacts, taxonomy
from audit_core.ink.detectors import (
    DetectorContext,
    all_detectors,
    register,
    run_all,
)
from audit_core.ink.findings import Finding


class TestTaxonomy:
    def test_ids_unique(self):
        got = taxonomy.ids()
        assert got and len(got) == len(set(got))

    def test_every_category_well_formed(self):
        for cid in taxonomy.ids():
            c = taxonomy.get(cid)
            assert c.id == cid and c.title and c.summary
            assert c.default_severity in {"high", "medium", "low", "info"}

    def test_core_classes_present(self):
        for cid in ("cross-contract-reentrancy", "missing-access-control"):
            assert cid in taxonomy.CATEGORIES


class TestArtefacts:
    def test_templates_valid_json(self):
        root = artefacts.templates_root()
        for name in artefacts.ARTEFACTS:
            assert isinstance(json.loads((root / name).read_text()), dict)

    def test_init_scaffolds_tree(self, tmp_path):
        out = artefacts.init_ink_output(tmp_path)
        assert out.name == artefacts.INK_DIR
        for name in artefacts.ARTEFACTS:
            assert (out / name).is_file()


class TestDetectorRegistry:
    def test_register_run(self, tmp_path, monkeypatch):
        # Registering into the module-global registry would otherwise leak
        # this fake detector into every other test in the session (e.g. the
        # cross-pack precision benchmark, which runs the full live
        # registry). Patch in a throwaway copy so registration here is
        # invisible outside this test.
        import audit_core.ink.detectors as detectors_mod

        monkeypatch.setattr(detectors_mod, "_REGISTRY", dict(detectors_mod._REGISTRY))

        class _Fake:
            id = "fake-ink-detector"
            category = "integer-overflow"

            def run(self, ctx):
                return [Finding(self.id, self.category, "medium", 0.5, "hi")]

        det = _Fake()
        register(det)
        ctx = DetectorContext.from_sources(tmp_path, [("lib.rs", "// x")])
        assert any(f.detector == "fake-ink-detector" for f in run_all(ctx))
        assert det in all_detectors()


class TestCli:
    def test_ink_init_via_main(self, tmp_path, monkeypatch):
        import sys

        from audit_core.cli import main

        out = tmp_path / "audit-output"
        monkeypatch.setattr(sys, "argv", ["audit-core", "ink-init", str(out)])
        main()
        assert (out / "ink" / "fingerprint.json").is_file()

    def test_ink_taxonomy_via_main(self, monkeypatch, capsys):
        import sys

        from audit_core.cli import main

        monkeypatch.setattr(sys, "argv", ["audit-core", "ink-taxonomy", "--json"])
        main()
        data = json.loads(capsys.readouterr().out)
        assert any(c["id"] == "cross-contract-reentrancy" for c in data)
