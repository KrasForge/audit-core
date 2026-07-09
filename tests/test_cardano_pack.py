"""Tests for the Cardano pack: taxonomy, artefacts, detector registry, CLI.

The cardano pack is not wired into ``audit_core.cli.main`` by this change
(that wiring is done separately), so the CLI tests below exercise
``audit_core.cardano.cli.register`` directly against a local
``ArgumentParser`` rather than going through ``audit_core.cli.main``.
"""

from __future__ import annotations

import argparse
import json

from audit_core.cardano import artefacts, taxonomy
from audit_core.cardano.checks import run_findings
from audit_core.cardano.detectors import (
    DetectorContext,
    all_detectors,
    register,
    run_all,
)
from audit_core.cardano.findings import Finding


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

    def test_eutxo_classes_present(self):
        for cid in (
            "missing-value-check",
            "double-satisfaction",
            "missing-signer-check",
            "unbounded-datum",
            "unchecked-mint",
        ):
            assert cid in taxonomy.CATEGORIES

    def test_broadly_applicable_classes_present(self):
        for cid in (
            "arithmetic-overflow",
            "input-validation",
            "rounding-direction",
            "oracle-datum-staleness",
            "upgrade-authority",
        ):
            assert cid in taxonomy.CATEGORIES

    def test_every_detector_category_is_a_taxonomy_id(self):
        # Importing the checks package registers the concrete detector suite.
        import audit_core.cardano.checks  # noqa: F401

        cats = {d.category for d in all_detectors()}
        assert cats <= set(taxonomy.ids())


class TestArtefacts:
    def test_templates_exist_and_are_valid_json(self):
        root = artefacts.templates_root()
        for name in artefacts.ARTEFACTS:
            data = json.loads((root / name).read_text())
            assert isinstance(data, dict)

    def test_init_scaffolds_tree(self, tmp_path):
        out = artefacts.init_cardano_output(tmp_path)
        assert out.name == artefacts.CARDANO_DIR
        for name in artefacts.ARTEFACTS:
            assert (out / name).is_file()

    def test_init_is_idempotent_without_force(self, tmp_path):
        out = artefacts.init_cardano_output(tmp_path)
        target = out / "findings.json"
        target.write_text('{"findings": ["touched"]}')
        artefacts.init_cardano_output(tmp_path)  # no force: must not clobber
        assert "touched" in target.read_text()
        artefacts.init_cardano_output(tmp_path, force=True)  # force: restores blank
        assert json.loads(target.read_text())["findings"] == []


class TestDetectorRegistry:
    def test_concrete_detectors_registered(self):
        # Importing the checks package registers the concrete detector suite.
        import audit_core.cardano.checks  # noqa: F401

        ids = {d.id for d in all_detectors()}
        assert {
            "cardano.missing-value-check",
            "cardano.double-satisfaction",
            "cardano.missing-signer-check",
            "cardano.unbounded-datum",
            "cardano.unchecked-mint",
        } <= ids

    def test_registry_has_twenty_three_detectors(self):
        import audit_core.cardano.checks  # noqa: F401

        assert len(all_detectors()) == 23

    def test_run_findings_shape_on_quiet_source(self, tmp_path):
        # A non-program source triggers no findings, but every detector still runs.
        ctx = DetectorContext.from_sources(tmp_path, [("lib.ak", "use aiken/collection/list\n")])
        payload = run_findings(ctx)
        assert payload["findings"] == []
        assert payload["detectorsRun"] == [d.id for d in all_detectors()]
        assert payload["toolsRun"] == []
        assert payload["counts"] == {"high": 0, "medium": 0, "low": 0, "info": 0}

    def test_register_run_and_dedupe(self, tmp_path):
        class _Fake:
            id = "fake-cardano-detector"
            category = "missing-value-check"

            def run(self, ctx):
                return [Finding(self.id, self.category, "high", 0.5, "hi")]

        det = _Fake()
        register(det)
        register(det)  # idempotent for same object
        try:
            ctx = DetectorContext(program_dir=tmp_path)
            out = run_all(ctx)
            assert any(f.detector == "fake-cardano-detector" for f in out)
            assert det in all_detectors()
            # counts reflect the registered detector
            payload = run_findings(ctx)
            assert payload["counts"]["high"] == 1
            assert "fake-cardano-detector" in payload["detectorsRun"]
        finally:
            # keep the module-level registry clean for other tests
            from audit_core.cardano.detectors import _REGISTRY

            _REGISTRY.pop("fake-cardano-detector", None)

    def test_context_from_sources(self, tmp_path):
        ctx = DetectorContext.from_sources(tmp_path, [("lib.ak", "use aiken/collection/list\n")])
        assert ctx.sources[0].path == "lib.ak"
        assert ctx.sources[0].lines == ["use aiken/collection/list"]


class TestToolspec:
    def test_doctor_reports_starter_tools(self):
        from audit_core.cardano.toolspec import doctor

        report = doctor()
        names = {t["name"] for t in report}
        assert {"aiken", "aiken-build", "aiken-check", "aiken-test"} <= names
        for t in report:
            assert isinstance(t["available"], bool)


class TestCli:
    """Exercise ``audit_core.cardano.cli.register`` directly (not via
    ``audit_core.cli.main``, which does not know about the cardano pack yet)."""

    def _run(self, argv: list[str]) -> None:
        from audit_core.cardano.cli import register

        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers()
        register(sub)
        args = parser.parse_args(argv)
        args.func(args)

    def test_cardano_init_via_cli(self, tmp_path):
        out = tmp_path / "audit-output"
        self._run(["cardano-init", str(out)])
        assert (out / "cardano" / "fingerprint.json").is_file()

    def test_cardano_detect_via_cli(self, tmp_path):
        prog = tmp_path / "validators"
        prog.mkdir(parents=True)
        (prog / "main.ak").write_text(
            "use cardano/transaction.{Transaction, OutputReference}\n\n"
            "validator c {\n"
            "  spend(datum: Option<Data>, redeemer: Data, own_ref: OutputReference, "
            "self: Transaction) {\n"
            "    True\n"
            "  }\n"
            "}\n"
        )
        out = tmp_path / "out"
        self._run(["cardano-detect", str(prog), "--output-dir", str(out)])
        payload = json.loads((out / "cardano" / "findings.json").read_text())
        assert payload["counts"] == {"high": 0, "medium": 0, "low": 0, "info": 0}

    def test_cardano_taxonomy_via_cli(self, capsys):
        self._run(["cardano-taxonomy", "--json"])
        out = capsys.readouterr().out
        rows = json.loads(out)
        assert {r["id"] for r in rows} == set(taxonomy.ids())

    def test_cardano_doctor_via_cli(self, capsys):
        self._run(["cardano-doctor", "--json"])
        out = capsys.readouterr().out
        rows = json.loads(out)
        assert {"aiken", "aiken-build", "aiken-check"} <= {r["name"] for r in rows}

    def test_cardano_run_via_cli(self, tmp_path):
        prog = tmp_path / "validators"
        prog.mkdir(parents=True)
        (prog / "main.ak").write_text(
            "use cardano/transaction.{Transaction, OutputReference}\n\n"
            "validator c {\n"
            "  spend(datum: Option<Data>, redeemer: Data, own_ref: OutputReference, "
            "self: Transaction) {\n"
            "    True\n"
            "  }\n"
            "}\n"
        )
        out = tmp_path / "out"
        self._run(["cardano-run", str(prog), "--output-dir", str(out)])
        pack_out = out / "cardano"
        for name in (
            "fingerprint.json", "threat-model.json", "findings.json",
            "build.json", "check.json", "exploit-prep.json",
            "validated-findings.json", "run-summary.json",
        ):
            assert (pack_out / name).is_file(), name
        summary = json.loads((pack_out / "run-summary.json").read_text())
        assert summary["pack"] == "cardano"
        assert summary["errors"] == []
