"""Tests for the Move pack scaffold: taxonomy, artefacts, detectors, CLI."""

from __future__ import annotations

import json

from audit_core.move_lang import artefacts, taxonomy
from audit_core.move_lang import detectors as detectors_module
from audit_core.move_lang.detectors import (
    DetectorContext,
    all_detectors,
    register,
    run_all,
)
from audit_core.move_lang.findings import Finding


class TestTaxonomy:
    def test_ids_unique_and_nonempty(self):
        got = taxonomy.ids()
        assert got and len(got) == len(set(got))

    def test_every_category_well_formed(self):
        for cid in taxonomy.ids():
            c = taxonomy.get(cid)
            assert c.id == cid and c.title and c.summary
            assert c.default_severity in {"high", "medium", "low", "info"}
            assert c.chain in {"aptos", "sui", "both"}

    def test_core_classes_present(self):
        for cid in ("capability-leak", "sui-object-ownership", "public-entry-exposure"):
            assert cid in taxonomy.CATEGORIES


class TestArtefacts:
    def test_templates_valid_json(self):
        root = artefacts.templates_root()
        for name in artefacts.ARTEFACTS:
            assert isinstance(json.loads((root / name).read_text()), dict)

    def test_init_scaffolds_tree(self, tmp_path):
        out = artefacts.init_move_output(tmp_path)
        assert out.name == artefacts.MOVE_DIR
        for name in artefacts.ARTEFACTS:
            assert (out / name).is_file()


class TestDetectorRegistry:
    def test_register_run_and_context(self, tmp_path):
        class _Fake:
            id = "fake-move-detector"
            category = "capability-leak"

            def run(self, ctx):
                return [Finding(self.id, self.category, "high", 0.5, "hi")]

        det = _Fake()
        try:
            register(det)
            ctx = DetectorContext.from_sources(tmp_path, [("m.move", "module x {}")], "aptos")
            assert ctx.chain == "aptos"
            assert any(f.detector == "fake-move-detector" for f in run_all(ctx))
            assert det in all_detectors()
        finally:
            # register() has no unregister counterpart; the registry is a
            # module-level singleton shared by the whole test session, so a
            # fake detector left behind here would leak into every later
            # test that calls all_detectors()/run_all() (e.g. the
            # cross-detector precision benchmark in test_pack_precision.py).
            detectors_module._REGISTRY.pop(det.id, None)


class TestCli:
    def test_move_init_via_main(self, tmp_path, monkeypatch):
        import sys

        from audit_core.cli import main

        out = tmp_path / "audit-output"
        monkeypatch.setattr(sys, "argv", ["audit-core", "move-init", str(out)])
        main()
        assert (out / "move" / "fingerprint.json").is_file()

    def test_move_taxonomy_via_main(self, tmp_path, monkeypatch, capsys):
        import sys

        from audit_core.cli import main

        monkeypatch.setattr(sys, "argv", ["audit-core", "move-taxonomy", "--json"])
        main()
        data = json.loads(capsys.readouterr().out)
        assert any(c["id"] == "capability-leak" for c in data)
