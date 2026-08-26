"""The Circom ZK-circuit pack. (#3706)

The pack is the route for a target whose audited artifact is the *circuit*
rather than the contract that consumes its proofs. Two things it must get right
above all: it stays silent on a sound circuit, and every degradation records why
rather than reporting a clean zero.

Tests never require the real binaries — circomspect is mocked at the wrapper
seam, and the source-only paths run for real.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from audit_core.circom.checks import run_findings
from audit_core.circom.circuit import parse_sources
from audit_core.circom.detectors import DetectorContext, all_detectors
from audit_core.circom.exploit import run_exploit_gen
from audit_core.circom.fingerprint import run_fingerprint
from audit_core.circom.taxonomy import CATEGORIES, ids
from audit_core.circom.threat_model import run_threat_model

_SOUND = """pragma circom 2.0.0;

// Every signal constrained; the assert is over a PARAMETER, which is an
// instantiation guard and entirely legitimate.
template Multiplier(n) {
    assert(n > 0);
    signal input a;
    signal input b;
    signal output c;
    c <== a * b;
}

component main {public [a, b]} = Multiplier(4);
"""

_ASSERT_AS_CONSTRAINT = """pragma circom 2.0.0;
template RangeProof() {
    signal input value;
    signal output ok;
    assert(value < 256);
    ok <== value;
}
component main {public [value]} = RangeProof();
"""

_UNBOUND_PUBLIC = """pragma circom 2.0.0;
template T() {
    signal input a;
    signal input unused;
    signal output c;
    c <== a;
}
component main {public [a, unused]} = T();
"""


def _write(root: Path, name: str, text: str) -> Path:
    (root / "circuits").mkdir(parents=True, exist_ok=True)
    path = root / "circuits" / name
    path.write_text(text)
    return path


def _detect(root: Path) -> dict:
    from audit_core.circom.source import load_circuits

    sources = load_circuits(root)
    ctx = DetectorContext.from_sources(
        root, [(sf.path, sf.text) for sf in sources])
    return run_findings(ctx)


class TestCircuitParser:
    def test_recovers_the_signal_interface(self):
        circuit = parse_sources([("m.circom", _SOUND)])
        tmpl = circuit.templates[0]
        assert tmpl.name == "Multiplier"
        assert tmpl.params == ["n"]
        assert [s.name for s in tmpl.inputs] == ["a", "b"]
        assert [s.name for s in tmpl.outputs] == ["c"]

    def test_recovers_the_entry_point_and_public_list(self):
        circuit = parse_sources([("m.circom", _SOUND)])
        assert circuit.main is not None
        assert circuit.main.template == "Multiplier"
        assert circuit.main.public_signals == ["a", "b"]

    def test_include_paths_survive_string_blanking(self):
        # `include "path"` carries its path inside a string literal, which the
        # default blanking replaces with spaces.
        src = 'include "circomlib/comparators.circom";\ntemplate T() {}\n'
        assert parse_sources([("m.circom", src)]).includes == [
            "circomlib/comparators.circom"]

    def test_a_commented_include_is_not_counted(self):
        src = '// include "ghost.circom";\ntemplate T() {}\n'
        assert parse_sources([("m.circom", src)]).includes == []

    def test_array_signals_keep_their_dimensions(self):
        src = "template T() { signal input xs[4]; }\n"
        sig = parse_sources([("m.circom", src)]).templates[0].signals[0]
        assert sig.name == "xs"
        assert sig.dims == "[4]"


class TestSoundCircuitIsSilent:
    """#3701's anti-goal: a detector reporting nothing on a sound circuit is
    correct, and loosening one until a finding appears trades a precision tool
    for noise on every future audit."""

    def test_no_findings_on_a_well_formed_circuit(self, tmp_path):
        _write(tmp_path, "main.circom", _SOUND)
        payload = _detect(tmp_path)
        assert payload["findings"] == []
        assert payload["counts"] == {"high": 0, "medium": 0, "low": 0, "info": 0}

    def test_an_assert_over_a_parameter_is_not_flagged(self, tmp_path):
        # `assert(n > 0)` guards instantiation, not the proof. Flagging it would
        # put a finding on nearly every circomlib-style template.
        _write(tmp_path, "main.circom", _SOUND)
        assert not [f for f in _detect(tmp_path)["findings"]
                    if f["category"] == "assert-not-constraint"]


class TestAssertNotConstraint:
    """The one shape circomspect structurally does not cover."""

    def test_an_assert_over_a_signal_is_high(self, tmp_path):
        _write(tmp_path, "main.circom", _ASSERT_AS_CONSTRAINT)
        found = [f for f in _detect(tmp_path)["findings"]
                 if f["category"] == "assert-not-constraint"]
        assert len(found) == 1
        assert found[0]["severity"] == "high"
        assert "value" in found[0]["message"]
        assert found[0]["context"] == "RangeProof"

    def test_it_anchors_to_the_assert_line(self, tmp_path):
        _write(tmp_path, "main.circom", _ASSERT_AS_CONSTRAINT)
        found = next(f for f in _detect(tmp_path)["findings"]
                     if f["category"] == "assert-not-constraint")
        assert _ASSERT_AS_CONSTRAINT.splitlines()[found["line"] - 1].strip().startswith(
            "assert(")


class TestPublicSignalBinding:
    """circomspect never reads `component main {public [...]}`, so it cannot
    tell an unused private intermediate from an unbound public input."""

    def test_an_unconstrained_public_input_is_high(self, tmp_path):
        _write(tmp_path, "main.circom", _UNBOUND_PUBLIC)
        found = [f for f in _detect(tmp_path)["findings"]
                 if f["category"] == "public-signal-binding"]
        assert [f["message"].split("'")[1] for f in found] == ["unused"]
        assert found[0]["severity"] == "high"

    def test_a_constrained_public_input_is_silent(self, tmp_path):
        _write(tmp_path, "main.circom", _SOUND)
        assert not [f for f in _detect(tmp_path)["findings"]
                    if f["category"] == "public-signal-binding"]

    def test_an_entry_template_outside_the_analysed_set_says_nothing(self, tmp_path):
        # The check has not seen the constraints, so it must not claim they are
        # absent.
        _write(tmp_path, "main.circom",
               "component main {public [a]} = Elsewhere();\n")
        assert not [f for f in _detect(tmp_path)["findings"]
                    if f["category"] == "public-signal-binding"]


class TestFingerprint:
    def test_reports_the_public_surface_including_outputs(self, tmp_path):
        # `public [...]` promotes INPUTS; a circuit's outputs are public to the
        # verifier regardless, so listing only the declared list understates it.
        _write(tmp_path, "main.circom", _SOUND)
        fp = run_fingerprint(tmp_path)
        assert set(fp["publicSignals"]) == {"a", "b", "c"}
        assert fp["signalCounts"] == {"input": 2, "output": 1, "intermediate": 0}

    def test_vendored_circuits_are_not_fingerprinted(self, tmp_path):
        _write(tmp_path, "main.circom", _SOUND)
        vendored = tmp_path / "node_modules" / "circomlib"
        vendored.mkdir(parents=True)
        (vendored / "p.circom").write_text("template Vendored() { signal input v; }")
        assert [t["name"] for t in run_fingerprint(tmp_path)["templates"]] == [
            "Multiplier"]

    def test_an_empty_tree_is_unknown_not_circuit_free(self, tmp_path):
        fp = run_fingerprint(tmp_path)
        assert fp["sourceFiles"] == 0
        assert "unknown, not" in fp["notes"]

    def test_ceremony_artefacts_are_inventoried(self, tmp_path):
        _write(tmp_path, "main.circom", _SOUND)
        (tmp_path / "build").mkdir()
        (tmp_path / "build" / "final.zkey").write_bytes(b"\x00")
        assert run_fingerprint(tmp_path)["ceremonyArtefacts"]["zkey"] == [
            "build/final.zkey"]


class TestThreatModel:
    def test_invariants_name_the_targets_own_signals(self, tmp_path):
        _write(tmp_path, "main.circom", _SOUND)
        tm = run_threat_model(tmp_path)
        statements = " ".join(i["statement"] for i in tm["invariants"])
        assert "`c`" in statements       # the output must be determined
        assert "`a`" in statements       # the public input must be bound

    def test_the_prover_is_untrusted_and_the_verifier_is_not(self, tmp_path):
        _write(tmp_path, "main.circom", _SOUND)
        actors = {a["id"]: a["trusted"] for a in run_threat_model(tmp_path)["actors"]}
        assert actors["prover"] is False
        assert actors["verifier"] is True

    def test_an_unresolved_entry_point_says_so(self, tmp_path):
        _write(tmp_path, "lib.circom", "template T() { signal input a; }\n")
        assert "generic" in run_threat_model(tmp_path)["notes"]


class TestCircomspectAdapter:
    """The wrapper reuses the p3 module rather than reimplementing the run."""

    def _fake_run(self, findings, *, limitation="", status="ok", reason=""):
        from audit_core.models import (
            StaticAnalysis,
            StaticAnalysisFinding,
            StaticAnalysisRun,
        )

        row = StaticAnalysisRun(
            tool="circomspect", status=status, skippedReason=reason,
            findings=[StaticAnalysisFinding(**f) for f in findings],
            coverageLimitation=limitation, returnCode=1)
        return StaticAnalysis(runs=[row])

    def test_engine_findings_map_onto_pack_categories(self, tmp_path):
        from audit_core.circom.integrations.circomspect import run_circomspect

        with patch(
            "audit_core.phases.p3_automated_triage.circomspect_analysis"
            ".run_circomspect_analysis",
            return_value=self._fake_run([
                {"detector": "CA01", "severity": "High", "file": "a.circom",
                 "line": 3, "description": "not constrained"},
                {"detector": "CS0015", "severity": "High", "file": "a.circom",
                 "line": 5, "description": "division"},
            ]),
        ):
            envelope, findings = run_circomspect(tmp_path)
        assert envelope["ran"] is True
        assert [f.category for f in findings] == [
            "under-constrained", "unconstrained-division"]
        assert [f.severity for f in findings] == ["high", "high"]

    def test_lost_coverage_becomes_a_finding_not_just_an_envelope_field(
        self, tmp_path,
    ):
        # findings.json is what pack_bridge folds into p7, so a circuit whose
        # includes never resolved would otherwise reach the report as a clean
        # scan.
        from audit_core.circom.integrations.circomspect import run_circomspect

        with patch(
            "audit_core.phases.p3_automated_triage.circomspect_analysis"
            ".run_circomspect_analysis",
            return_value=self._fake_run([], limitation="could not fully analyse"),
        ):
            _envelope, findings = run_circomspect(tmp_path)
        assert [f.category for f in findings] == ["analysis-degraded"]

    def test_an_absent_binary_degrades_with_a_reason(self, tmp_path):
        from audit_core.circom.integrations.circomspect import run_circomspect

        with patch(
            "audit_core.phases.p3_automated_triage.circomspect_analysis"
            ".run_circomspect_analysis",
            return_value=self._fake_run(
                [], status="skipped", reason="circomspect not found on PATH"),
        ):
            envelope, findings = run_circomspect(tmp_path)
        assert envelope["ran"] is False
        assert "not found on PATH" in envelope["skippedReason"]
        assert findings == []


class TestExploitGen:
    def test_scaffolds_only_the_forgeable_categories(self, tmp_path):
        pack_out = tmp_path / "circom"
        pack_out.mkdir()
        (pack_out / "findings.json").write_text(json.dumps({"findings": [
            {"detector": "d", "category": "assert-not-constraint",
             "severity": "high", "file": "a.circom", "line": 1, "context": "T"},
            {"detector": "d", "category": "circuit-hygiene",
             "severity": "info", "file": "a.circom", "line": 2},
        ]}))
        payload = run_exploit_gen(tmp_path, output_dir=tmp_path)
        assert len(payload["scaffolds"]) == 1
        assert payload["scaffolds"][0]["finding"]["category"] == (
            "assert-not-constraint")

    def test_a_scaffold_is_marked_not_runnable(self, tmp_path):
        # Phase 6's rule: a PoC that does not reproduce is an unproven
        # candidate, so a scaffold must not read as a demonstration.
        pack_out = tmp_path / "circom"
        pack_out.mkdir()
        (pack_out / "findings.json").write_text(json.dumps({"findings": [
            {"detector": "d", "category": "under-constrained",
             "severity": "high", "file": "a.circom", "line": 1}]}))
        scaffold = run_exploit_gen(tmp_path, output_dir=tmp_path)["scaffolds"][0]
        assert scaffold["runnable"] is False
        assert scaffold["blockedOn"]

    def test_no_findings_file_says_so_rather_than_inventing_one(self, tmp_path):
        payload = run_exploit_gen(tmp_path, output_dir=tmp_path)
        assert payload["scaffolds"] == []
        assert "circom-detect" in payload["notes"]


class TestProveDegrades:
    def test_skip_tools_records_a_reason_per_step(self, tmp_path):
        from audit_core.circom.dynamic.prover import run_prove

        _write(tmp_path, "main.circom", _SOUND)
        payload = run_prove(tmp_path, skip_tools=True)
        assert payload["ran"] is False
        assert {s["step"] for s in payload["steps"]} == {
            "compile", "ceremony-verify"}
        assert all(s["skippedReason"] for s in payload["steps"])

    def test_no_circuit_is_a_reason_not_a_verdict(self, tmp_path):
        from audit_core.circom.dynamic.prover import run_prove

        payload = run_prove(tmp_path)
        assert payload["ran"] is False
        assert "no ZK circuit source" in payload["skippedReason"]


class TestTaxonomyAndBridge:
    def test_every_detector_category_exists_in_the_taxonomy(self):
        for det in all_detectors():
            assert det.category in CATEGORIES, det.id

    def test_no_defi_categories_leaked_in(self):
        # A constraint system has no calls, no state, no ordering. Carrying the
        # chain packs' vocabulary here would invite checks that cannot apply.
        assert not {"reentrancy", "oracle-validation", "vault-shares",
                    "mev-ordering", "access-control"} & set(ids())

    def test_findings_bridge_into_the_p7_shape(self, tmp_path):
        from audit_core.pack_bridge import bridge_findings

        _write(tmp_path, "main.circom", _ASSERT_AS_CONSTRAINT)
        bridged = bridge_findings(_detect(tmp_path), pack="circom")
        rows = bridged["findings"]
        assert rows, "the bridge dropped every finding"
        row = rows[0]
        assert row["pack"] == "circom"
        assert row["severity"] == "High"          # tier preserved
        assert row["detector"].startswith("circom.")
        assert row["title"] == CATEGORIES[row["category"]].title
