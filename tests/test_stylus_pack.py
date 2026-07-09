"""Tests for the Stylus pack: taxonomy, artefacts, detector registry."""

from __future__ import annotations

import json

from audit_core.stylus import artefacts, taxonomy
from audit_core.stylus.checks import run_findings
from audit_core.stylus.detectors import (
    DetectorContext,
    all_detectors,
    register,
    run_all,
)
from audit_core.stylus.findings import Finding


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
            "access-control",
            "reentrancy",
            "upgrade-authority",
            "unchecked-arithmetic",
        ):
            assert cid in taxonomy.CATEGORIES

    def test_stylus_specific_classes_present(self):
        for cid in (
            "reentrant-flag",
            "unchecked-interop-call",
            "storage-layout-collision",
            "msg-value-nonpayable",
        ):
            assert cid in taxonomy.CATEGORIES

    def test_every_detector_category_is_a_taxonomy_id(self):
        # Importing the checks package registers the concrete detector suite.
        import audit_core.stylus.checks  # noqa: F401

        cats = {d.category for d in all_detectors()}
        assert cats <= set(taxonomy.ids())


class TestArtefacts:
    def test_templates_exist_and_are_valid_json(self):
        root = artefacts.templates_root()
        for name in artefacts.ARTEFACTS:
            data = json.loads((root / name).read_text())
            assert isinstance(data, dict)

    def test_init_scaffolds_tree(self, tmp_path):
        out = artefacts.init_stylus_output(tmp_path)
        assert out.name == artefacts.STYLUS_DIR
        for name in artefacts.ARTEFACTS:
            assert (out / name).is_file()

    def test_init_is_idempotent_without_force(self, tmp_path):
        out = artefacts.init_stylus_output(tmp_path)
        target = out / "findings.json"
        target.write_text('{"findings": ["touched"]}')
        artefacts.init_stylus_output(tmp_path)  # no force: must not clobber
        assert "touched" in target.read_text()
        artefacts.init_stylus_output(tmp_path, force=True)  # force: restores blank
        assert json.loads(target.read_text())["findings"] == []


class TestDetectorRegistry:
    def test_concrete_detectors_registered(self):
        # Importing the checks package registers the concrete detector suite.
        import audit_core.stylus.checks  # noqa: F401

        ids = {d.id for d in all_detectors()}
        assert {
            "stylus.access-control",
            "stylus.reentrancy",
            "stylus.reentrant-flag",
            "stylus.unchecked-interop-call",
            "stylus.storage-layout-collision",
            "stylus.msg-value-nonpayable",
        } <= ids

    def test_registry_has_twenty_four_detectors(self):
        import audit_core.stylus.checks  # noqa: F401

        assert len(all_detectors()) == 24

    def test_run_findings_shape_on_quiet_source(self, tmp_path):
        # A non-contract source triggers no findings, but every detector still runs.
        ctx = DetectorContext.from_sources(tmp_path, [("lib.rs", "fn main() {}")])
        payload = run_findings(ctx)
        assert payload["findings"] == []
        assert payload["detectorsRun"] == [d.id for d in all_detectors()]
        assert payload["toolsRun"] == []
        assert payload["counts"] == {"high": 0, "medium": 0, "low": 0, "info": 0}

    def test_register_run_and_dedupe(self, tmp_path):
        class _Fake:
            id = "fake-stylus-detector"
            category = "access-control"

            def run(self, ctx):
                return [Finding(self.id, self.category, "high", 0.5, "hi")]

        det = _Fake()
        register(det)
        register(det)  # idempotent for same object
        try:
            ctx = DetectorContext(program_dir=tmp_path)
            out = run_all(ctx)
            assert any(f.detector == "fake-stylus-detector" for f in out)
            assert det in all_detectors()
            # counts reflect the registered detector
            payload = run_findings(ctx)
            assert payload["counts"]["high"] == 1
            assert "fake-stylus-detector" in payload["detectorsRun"]
        finally:
            # keep the module-level registry clean for other tests
            from audit_core.stylus.detectors import _REGISTRY

            _REGISTRY.pop("fake-stylus-detector", None)

    def test_context_from_sources(self, tmp_path):
        ctx = DetectorContext.from_sources(tmp_path, [("lib.rs", "fn main() {}")])
        assert ctx.sources[0].path == "lib.rs"
        assert ctx.sources[0].lines == ["fn main() {}"]


class TestToolspec:
    def test_doctor_reports_starter_tools(self):
        from audit_core.stylus.toolspec import doctor

        report = doctor()
        names = {t["name"] for t in report}
        assert {"cargo", "cargo-stylus", "cargo-kani"} <= names
        for t in report:
            assert isinstance(t["available"], bool)
