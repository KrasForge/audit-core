"""Tests for the CosmWasm pack scaffold."""

from __future__ import annotations

import json

from audit_core.cosmwasm import artefacts, taxonomy
from audit_core.cosmwasm.detectors import (
    _REGISTRY,
    DetectorContext,
    all_detectors,
    register,
    run_all,
)
from audit_core.cosmwasm.findings import Finding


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
        for cid in ("missing-admin-auth", "reply-reentrancy", "ibc-handling"):
            assert cid in taxonomy.CATEGORIES


class TestArtefacts:
    def test_templates_valid_json(self):
        root = artefacts.templates_root()
        for name in artefacts.ARTEFACTS:
            assert isinstance(json.loads((root / name).read_text()), dict)

    def test_init_scaffolds_tree(self, tmp_path):
        out = artefacts.init_cosmwasm_output(tmp_path)
        assert out.name == artefacts.COSMWASM_DIR
        for name in artefacts.ARTEFACTS:
            assert (out / name).is_file()


class TestDetectorRegistry:
    def test_register_run(self, tmp_path):
        class _Fake:
            id = "fake-cw-detector"
            category = "missing-admin-auth"

            def run(self, ctx):
                return [Finding(self.id, self.category, "high", 0.5, "hi")]

        det = _Fake()
        register(det)
        try:
            ctx = DetectorContext.from_sources(tmp_path, [("contract.rs", "// x")])
            assert any(f.detector == "fake-cw-detector" for f in run_all(ctx))
            assert det in all_detectors()
        finally:
            # The registry is process-global; deregister so this test doesn't
            # pollute other tests that run the full detector registry in the
            # same pytest session (e.g. tests/test_pack_precision.py).
            _REGISTRY.pop("fake-cw-detector", None)


class TestCli:
    def test_cw_init_via_main(self, tmp_path, monkeypatch):
        import sys

        from audit_core.cli import main

        out = tmp_path / "audit-output"
        monkeypatch.setattr(sys, "argv", ["audit-core", "cosmwasm-init", str(out)])
        main()
        assert (out / "cosmwasm" / "fingerprint.json").is_file()

    def test_cw_taxonomy_via_main(self, monkeypatch, capsys):
        import sys

        from audit_core.cli import main

        monkeypatch.setattr(sys, "argv", ["audit-core", "cosmwasm-taxonomy", "--json"])
        main()
        data = json.loads(capsys.readouterr().out)
        assert any(c["id"] == "missing-admin-auth" for c in data)
