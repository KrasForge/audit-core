"""Tests for the Cairo pack scaffold."""

from __future__ import annotations

import json

from audit_core.cairo import artefacts, taxonomy
from audit_core.cairo import detectors as detectors_module
from audit_core.cairo.detectors import (
    DetectorContext,
    all_detectors,
    register,
    run_all,
)
from audit_core.cairo.findings import Finding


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
        for cid in ("felt-overflow", "l1-handler-auth", "library-call-upgrade"):
            assert cid in taxonomy.CATEGORIES


class TestArtefacts:
    def test_templates_valid_json(self):
        root = artefacts.templates_root()
        for name in artefacts.ARTEFACTS:
            assert isinstance(json.loads((root / name).read_text()), dict)

    def test_init_scaffolds_tree(self, tmp_path):
        out = artefacts.init_cairo_output(tmp_path)
        assert out.name == artefacts.CAIRO_DIR
        for name in artefacts.ARTEFACTS:
            assert (out / name).is_file()


class TestDetectorRegistry:
    def test_register_run(self, tmp_path):
        class _Fake:
            id = "fake-cairo-detector"
            category = "felt-overflow"

            def run(self, ctx):
                return [Finding(self.id, self.category, "medium", 0.5, "hi")]

        det = _Fake()
        register(det)
        try:
            ctx = DetectorContext.from_sources(tmp_path, [("c.cairo", "mod x {}")], "cairo1")
            assert ctx.edition == "cairo1"
            assert any(f.detector == "fake-cairo-detector" for f in run_all(ctx))
            assert det in all_detectors()
        finally:
            # `register()` mutates the module-level registry with no unregister
            # API; without this the fake detector leaks into every other test
            # in the session (it fires unconditionally on any contract).
            detectors_module._REGISTRY.pop(det.id, None)


class TestCli:
    def test_cairo_init_via_main(self, tmp_path, monkeypatch):
        import sys

        from audit_core.cli import main

        out = tmp_path / "audit-output"
        monkeypatch.setattr(sys, "argv", ["audit-core", "cairo-init", str(out)])
        main()
        assert (out / "cairo" / "fingerprint.json").is_file()

    def test_cairo_taxonomy_via_main(self, monkeypatch, capsys):
        import sys

        from audit_core.cli import main

        monkeypatch.setattr(sys, "argv", ["audit-core", "cairo-taxonomy", "--json"])
        main()
        data = json.loads(capsys.readouterr().out)
        assert any(c["id"] == "felt-overflow" for c in data)
