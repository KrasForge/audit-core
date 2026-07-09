"""Tests for the TON pack: taxonomy, artefacts, detector registry, CLI.

The CLI tests exercise ``audit_core.ton.cli.register`` directly against a local
``ArgumentParser`` (the pack is wired into ``audit_core.cli.main`` separately).
"""

from __future__ import annotations

import argparse
import json

from audit_core.ton import artefacts, taxonomy
from audit_core.ton.checks import run_findings
from audit_core.ton.detectors import (
    DetectorContext,
    all_detectors,
    register,
    run_all,
)
from audit_core.ton.findings import Finding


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

    def test_core_and_ton_specific_classes_present(self):
        for cid in (
            "access-control", "reentrancy", "upgrade-authority",
            "missing-bounce-handling", "unchecked-sender",
            "improper-message-mode", "replay-seqno",
        ):
            assert cid in taxonomy.CATEGORIES

    def test_every_detector_category_is_a_taxonomy_id(self):
        import audit_core.ton.checks  # noqa: F401

        cats = {d.category for d in all_detectors()}
        assert cats <= set(taxonomy.ids())


class TestArtefacts:
    def test_templates_exist_and_are_valid_json(self):
        root = artefacts.templates_root()
        for name in artefacts.ARTEFACTS:
            data = json.loads((root / name).read_text())
            assert isinstance(data, dict)

    def test_init_scaffolds_tree(self, tmp_path):
        out = artefacts.init_ton_output(tmp_path)
        assert out.name == artefacts.TON_DIR
        for name in artefacts.ARTEFACTS:
            assert (out / name).is_file()

    def test_init_is_idempotent_without_force(self, tmp_path):
        out = artefacts.init_ton_output(tmp_path)
        target = out / "findings.json"
        target.write_text('{"findings": ["touched"]}')
        artefacts.init_ton_output(tmp_path)  # no force: must not clobber
        assert "touched" in target.read_text()
        artefacts.init_ton_output(tmp_path, force=True)  # force: restores blank
        assert json.loads(target.read_text())["findings"] == []


class TestDetectorRegistry:
    def test_concrete_detectors_registered(self):
        import audit_core.ton.checks  # noqa: F401

        ids = {d.id for d in all_detectors()}
        assert {
            "ton.access-control", "ton.reentrancy",
            "ton.missing-bounce-handling", "ton.unchecked-sender",
            "ton.improper-message-mode", "ton.replay-seqno",
        } <= ids

    def test_registry_has_twenty_four_detectors(self):
        import audit_core.ton.checks  # noqa: F401

        assert len(all_detectors()) == 24

    def test_run_findings_shape_on_quiet_source(self, tmp_path):
        ctx = DetectorContext.from_sources(tmp_path, [("main.fc", ";; empty\n")])
        payload = run_findings(ctx)
        assert payload["findings"] == []
        assert payload["detectorsRun"] == [d.id for d in all_detectors()]
        assert payload["toolsRun"] == []
        assert payload["counts"] == {"high": 0, "medium": 0, "low": 0, "info": 0}

    def test_register_run_and_dedupe(self, tmp_path):
        class _Fake:
            id = "fake-ton-detector"
            category = "access-control"

            def run(self, ctx):
                return [Finding(self.id, self.category, "high", 0.5, "hi")]

        det = _Fake()
        register(det)
        register(det)  # idempotent for same object
        try:
            ctx = DetectorContext(program_dir=tmp_path)
            out = run_all(ctx)
            assert any(f.detector == "fake-ton-detector" for f in out)
            assert det in all_detectors()
            payload = run_findings(ctx)
            assert payload["counts"]["high"] == 1
            assert "fake-ton-detector" in payload["detectorsRun"]
        finally:
            from audit_core.ton.detectors import _REGISTRY

            _REGISTRY.pop("fake-ton-detector", None)


class TestToolspec:
    def test_doctor_reports_starter_tools(self):
        import audit_core.ton.integrations.build  # noqa: F401
        import audit_core.ton.integrations.cargo_audit  # noqa: F401
        from audit_core.ton.toolspec import doctor

        report = doctor()
        names = {t["name"] for t in report}
        assert {"func", "fift", "tact", "blueprint"} <= names
        for t in report:
            assert isinstance(t["available"], bool)


class TestCli:
    def _run(self, argv: list[str]) -> None:
        from audit_core.ton.cli import register

        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers()
        register(sub)
        args = parser.parse_args(argv)
        args.func(args)

    def test_ton_init_via_cli(self, tmp_path):
        out = tmp_path / "audit-output"
        self._run(["ton-init", str(out)])
        assert (out / "ton" / "fingerprint.json").is_file()

    def test_ton_detect_via_cli(self, tmp_path):
        prog = tmp_path / "contract"
        prog.mkdir(parents=True)
        (prog / "main.fc").write_text(";; empty\n")
        out = tmp_path / "out"
        self._run(["ton-detect", str(prog), "--output-dir", str(out)])
        payload = json.loads((out / "ton" / "findings.json").read_text())
        assert payload["findings"] == []
        assert payload["counts"] == {"high": 0, "medium": 0, "low": 0, "info": 0}

    def test_ton_taxonomy_via_cli(self, capsys):
        self._run(["ton-taxonomy", "--json"])
        rows = json.loads(capsys.readouterr().out)
        assert {r["id"] for r in rows} == set(taxonomy.ids())

    def test_ton_run_via_cli(self, tmp_path):
        prog = tmp_path / "contract"
        prog.mkdir(parents=True)
        (prog / "main.fc").write_text(
            "() recv_internal(int v, cell f, slice b) impure {\n"
            "    send_raw_message(begin_cell().end_cell(), 0);\n}\n"
        )
        out = tmp_path / "out"
        self._run(["ton-run", str(prog), "--output-dir", str(out), "--skip-tools"])
        assert (out / "ton" / "findings.json").is_file()
        assert (out / "ton" / "run-summary.json").is_file()
