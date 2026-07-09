"""Tests for the Soroban pack scaffold: taxonomy, artefacts, registry, CLI."""

from __future__ import annotations

import json

from audit_core.soroban import artefacts, taxonomy
from audit_core.soroban.checks import run_findings
from audit_core.soroban.detectors import (
    DetectorContext,
    all_detectors,
    register,
    run_all,
)
from audit_core.soroban.findings import Finding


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
            "missing-require-auth",
            "storage-ttl-archival",
            "unsafe-cross-contract",
            "upgrade-authority",
        ):
            assert cid in taxonomy.CATEGORIES


class TestArtefacts:
    def test_templates_exist_and_are_valid_json(self):
        root = artefacts.templates_root()
        for name in artefacts.ARTEFACTS:
            data = json.loads((root / name).read_text())
            assert isinstance(data, dict)

    def test_init_scaffolds_tree(self, tmp_path):
        out = artefacts.init_soroban_output(tmp_path)
        assert out.name == artefacts.SOROBAN_DIR
        for name in artefacts.ARTEFACTS:
            assert (out / name).is_file()

    def test_init_is_idempotent_without_force(self, tmp_path):
        out = artefacts.init_soroban_output(tmp_path)
        target = out / "findings.json"
        target.write_text('{"findings": ["touched"]}')
        artefacts.init_soroban_output(tmp_path)  # no force: must not clobber
        assert "touched" in target.read_text()
        artefacts.init_soroban_output(tmp_path, force=True)  # force: restores blank
        assert json.loads(target.read_text())["findings"] == []


class TestDetectorRegistry:
    def test_concrete_detectors_registered(self):
        # Importing the checks package registers the concrete detector suite.
        import audit_core.soroban.checks  # noqa: F401

        ids = {d.id for d in all_detectors()}
        assert {
            "soroban.missing-require-auth",
            "soroban.upgrade-authority",
            "soroban.unsafe-cross-contract",
        } <= ids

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
            id = "fake-soroban-detector"
            category = "missing-require-auth"

            def run(self, ctx):
                return [Finding(self.id, self.category, "high", 0.5, "hi")]

        det = _Fake()
        register(det)
        register(det)  # idempotent for same object
        try:
            ctx = DetectorContext(program_dir=tmp_path)
            out = run_all(ctx)
            assert any(f.detector == "fake-soroban-detector" for f in out)
            assert det in all_detectors()
            # counts reflect the registered detector
            payload = run_findings(ctx)
            assert payload["counts"]["high"] == 1
            assert "fake-soroban-detector" in payload["detectorsRun"]
        finally:
            # keep the module-level registry clean for other tests
            from audit_core.soroban.detectors import _REGISTRY

            _REGISTRY.pop("fake-soroban-detector", None)

    def test_context_from_sources(self, tmp_path):
        ctx = DetectorContext.from_sources(tmp_path, [("lib.rs", "fn main() {}")])
        assert ctx.sources[0].path == "lib.rs"
        assert ctx.sources[0].lines == ["fn main() {}"]


class TestToolspec:
    def test_doctor_reports_starter_tools(self):
        from audit_core.soroban.toolspec import doctor

        report = doctor()
        names = {t["name"] for t in report}
        assert {"stellar-cli", "cargo", "cargo-kani"} <= names
        for t in report:
            assert isinstance(t["available"], bool)


class TestCli:
    def test_soroban_init_via_main(self, tmp_path, monkeypatch):
        import sys

        from audit_core.cli import main

        out = tmp_path / "audit-output"
        monkeypatch.setattr(sys, "argv", ["audit-core", "soroban-init", str(out)])
        main()
        assert (out / "soroban" / "fingerprint.json").is_file()

    def test_soroban_detect_via_main(self, tmp_path, monkeypatch):
        import sys

        from audit_core.cli import main

        prog = tmp_path / "contract"
        (prog / "src").mkdir(parents=True)
        (prog / "src" / "lib.rs").write_text("#[contract]\npub struct C;\n")
        out = tmp_path / "out"
        monkeypatch.setattr(
            sys, "argv",
            ["audit-core", "soroban-detect", str(prog), "--output-dir", str(out)],
        )
        main()
        payload = json.loads((out / "soroban" / "findings.json").read_text())
        assert payload["findings"] == []
        assert payload["counts"] == {"high": 0, "medium": 0, "low": 0, "info": 0}
