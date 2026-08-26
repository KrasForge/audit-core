"""circomspect (Phase 3.1.74) — the ZK-circuit analyzer wrapper. (#3704)

circomspect is the first pass in the pipeline that reads a circuit's
*constraints*. The wrapper's whole job is to keep three distinctions the tool's
own output blurs:

* exit code 1 means "issues found", which is its ordinary success path;
* a ``P…``/``T…`` diagnostic is a failure to analyse, not a circuit bug; and
* an absent binary is unknown, never a clean circuit.
"""

from __future__ import annotations

import json
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

from audit_core.phases.p3_automated_triage.circomspect_analysis import (
    _MITIGATED_SEVERITY,
    _SEVERITY_BY_RULE,
    _UNMAPPED_SEVERITY,
    _is_finding,
    _rel_path,
    _severity_for,
    parse_sarif,
    run_circomspect,
    run_circomspect_analysis,
)

_MOD = "audit_core.phases.p3_automated_triage.circomspect_analysis"

#: The canonical ladder every folded finding must sit on.
_CANONICAL = {"Critical", "High", "Medium", "Low", "Informational"}


def _result(rule: str, level: str, uri: str, line: int, msg: str, detail: str = "",
            related: tuple[str, ...] = ()) -> dict:
    return {
        "level": level,
        "ruleId": rule,
        "rule": {"id": rule},
        "message": {"text": msg},
        "relatedLocations": [
            {"message": {"text": r},
             "physicalLocation": {
                 "artifactLocation": {"uri": uri},
                 "region": {"startLine": line + 1}}}
            for r in related
        ],
        "locations": [{
            "id": 0,
            "message": {"text": detail},
            "physicalLocation": {
                "artifactLocation": {"uri": uri},
                "region": {"startLine": line, "endLine": line,
                           "startColumn": 5, "endColumn": 16},
            },
        }],
    }


def _sarif(*results: dict) -> str:
    return json.dumps({
        "version": "2.1.0",
        "runs": [{
            "results": list(results),
            "tool": {"driver": {"name": "Circomspect",
                                "organization": "Trail of Bits", "rules": []}},
        }],
    })


#: Verbatim shape of what circomspect 0.9.0 emits for a template that assigns a
#: signal with `<--` and constrains nothing — the canonical under-constrained
#: circuit. Captured from a real run, not hand-written.
_REAL_BAD = _sarif(
    _result("CS0013", "warning", "file:///t/bad.circom", 7,
            "Using the signal assignment operator `<--` is not necessary here.",
            "The expression assigned to `c` is quadratic."),
    _result("CS0006", "warning", "file:///t/bad.circom", 7,
            "The variable `c` is assigned a value, but this value is never read.",
            "The value assigned to `c` here is never read."),
    _result("CA01", "warning", "file:///t/bad.circom", 4,
            "The signal `a` is not constrained by the template.",
            "This signal does not occur in a constraint."),
    _result("CA01", "warning", "file:///t/bad.circom", 5,
            "The signal `b` is not constrained by the template.",
            "This signal does not occur in a constraint."),
)


class TestSeverityMap:
    def test_every_mapped_severity_is_canonical(self):
        bad = {r: s for r, s in _SEVERITY_BY_RULE.items() if s not in _CANONICAL}
        assert not bad, f"non-canonical severities: {bad}"

    def test_soundness_rules_outrank_hygiene_rules(self):
        # The point of keying on the RULE rather than the SARIF level:
        # circomspect reports both of these at level "warning", so a
        # level-based map would file a proof-forgery bug and an unused
        # variable at the same severity.
        assert _severity_for("CA01") == "High"
        assert _severity_for("CS0006") == "Informational"

    def test_the_four_under_constraint_rules_are_high(self):
        # CA01 unconstrained signal, CS0017 under-constrained, CS0014
        # LessThan without a range check, CS0015 division with no non-zero
        # constraint, CS0010 non-strict Num2Bits. Each admits a witness the
        # author did not intend, which is the bug class this tool exists for.
        for rule in ("CA01", "CS0017", "CS0014", "CS0015", "CS0010"):
            assert _severity_for(rule) == "High", rule

    def test_an_unknown_analysis_rule_is_not_dropped(self):
        # circomspect adds rules; an unmapped one must still reach triage.
        assert _severity_for("CS9999") == _UNMAPPED_SEVERITY
        assert _UNMAPPED_SEVERITY in _CANONICAL


class TestSecondaryLabelsDecideSeverity:
    """Three passes attach secondary labels, all meaning "it IS constrained here".

    A flat rule map throws that away, and it is the half of the signal that
    decides whether the finding is a bug: `c <-- a / b;` with `c * b === a;` is
    the documented way to divide in Circom, and it lands on the same rule id as
    an output nothing constrains.
    """

    _CONSTRAINED = "The signal `c` is constrained here."

    def test_the_division_idiom_is_downgraded(self, tmp_path):
        sarif = _sarif(_result(
            "CS0005", "warning", "file:///t/a.circom", 6,
            "Using the signal assignment operator `<--` does not constrain the "
            "assigned signal.",
            "The assigned signal `c` is not constrained here.",
            related=(self._CONSTRAINED,)))
        finding = parse_sarif(sarif, tmp_path)[0][0]
        assert finding.severity == "Low"

    def test_the_same_rule_unmitigated_is_high(self, tmp_path):
        sarif = _sarif(_result(
            "CS0005", "warning", "file:///t/a.circom", 6,
            "Using the signal assignment operator `<--` does not constrain the "
            "assigned signal.",
            "The assigned signal `c` is not constrained here."))
        finding = parse_sarif(sarif, tmp_path)[0][0]
        assert finding.severity == "High"

    def test_the_downgrade_says_why_in_the_finding_text(self, tmp_path):
        # A reader seeing Low on an under-constraint rule has to be able to see
        # the reason without opening the circuit.
        sarif = _sarif(_result(
            "CS0005", "warning", "file:///t/a.circom", 6, "msg", "detail",
            related=(self._CONSTRAINED,)))
        finding = parse_sarif(sarif, tmp_path)[0][0]
        assert self._CONSTRAINED in finding.description

    def test_partially_constrained_rules_drop_to_medium_not_low(self, tmp_path):
        # CS0017 / CS0014 stay in the under-constrained family when mitigated:
        # a bound exists, but whether it is sufficient is what circomspect
        # cannot decide.
        for rule, label in (
            ("CS0017", "The intermediate signal `x` is constrained here."),
            ("CS0014", "`v` is constrained to `32` bits here."),
        ):
            sarif = _sarif(_result(rule, "warning", "file:///t/a.circom", 3,
                                   "m", "d", related=(label,)))
            assert parse_sarif(sarif, tmp_path)[0][0].severity == "Medium", rule
            bare = _sarif(_result(rule, "warning", "file:///t/a.circom", 3, "m", "d"))
            assert parse_sarif(bare, tmp_path)[0][0].severity == "High", rule

    def test_only_the_three_labelled_rules_are_context_sensitive(self):
        # Every other rule must be decided by its id alone, or the map becomes
        # unpredictable for rules whose labels mean something else entirely.
        assert set(_MITIGATED_SEVERITY) == {"CS0005", "CS0017", "CS0014"}
        for rule in _SEVERITY_BY_RULE:
            if rule in _MITIGATED_SEVERITY:
                continue
            assert _severity_for(rule, mitigated=True) == _severity_for(rule), rule

    def test_cs0013_is_not_context_sensitive_because_it_cannot_be(self):
        # Verified against circomspect 0.9.0: CS0013 fires identically for
        # `c <-- a*b; c === a*b;` (correct) and `c <-- a*b;` (forgeable), with
        # no secondary label either time. It carries no soundness information,
        # so it stays a Low style signal rather than being guessed upward.
        assert _severity_for("CS0013") == "Low"
        assert _severity_for("CS0013", mitigated=True) == "Low"


class TestFindingVersusDiagnostic:
    def test_analysis_codes_are_findings(self):
        assert _is_finding("CA01")
        assert _is_finding("CS0017")

    def test_parse_and_type_codes_are_not_findings(self):
        # P1000 is what an unresolved `include` produces, at level "error".
        # Filing it as a finding would report "Failed to open file" as a
        # high-severity circuit vulnerability.
        assert not _is_finding("P1000")
        assert not _is_finding("T2002")
        assert not _is_finding("")


class TestParseSarif:
    def test_a_real_bad_circuit_yields_its_four_findings(self, tmp_path):
        findings, diagnostics = parse_sarif(_REAL_BAD, tmp_path)
        assert len(findings) == 4
        assert not diagnostics
        by_rule = sorted(f.detector for f in findings)
        assert by_rule == ["CA01", "CA01", "CS0006", "CS0013"]

    def test_findings_carry_an_anchor_and_both_message_halves(self, tmp_path):
        findings, _ = parse_sarif(_REAL_BAD, tmp_path)
        ca01 = next(f for f in findings if f.detector == "CA01")
        assert ca01.line in (4, 5)
        assert ca01.file
        assert "not constrained" in ca01.description
        # The location message is the half that says WHICH signal/why.
        assert "does not occur in a constraint" in ca01.description

    def test_the_sarif_level_is_kept_as_raw_severity(self, tmp_path):
        findings, _ = parse_sarif(_REAL_BAD, tmp_path)
        assert {f.rawSeverity for f in findings} == {"warning"}
        # ...but does not decide the canonical one.
        assert {f.severity for f in findings} == {"High", "Low", "Informational"}

    def test_a_clean_circuit_parses_to_a_real_zero(self, tmp_path):
        findings, diagnostics = parse_sarif(_sarif(), tmp_path)
        assert findings == []
        assert diagnostics == []

    def test_a_failed_include_is_a_diagnostic_not_a_finding(self, tmp_path):
        sarif = _sarif(_result(
            "P1000", "error", "file:///t/b.circom", 2,
            "Failed to open file `circomlib/circuits/comparators.circom`.",
            "File included here."))
        findings, diagnostics = parse_sarif(sarif, tmp_path)
        assert findings == []
        assert len(diagnostics) == 1
        assert "P1000" in diagnostics[0]

    def test_unparseable_sarif_yields_nothing_rather_than_raising(self, tmp_path):
        assert parse_sarif("not json", tmp_path) == ([], [])
        assert parse_sarif("", tmp_path) == ([], [])
        assert parse_sarif("[]", tmp_path) == ([], [])


class TestRelPath:
    def test_a_file_uri_becomes_repo_relative(self, tmp_path):
        (tmp_path / "circuits").mkdir()
        target = tmp_path / "circuits" / "main.circom"
        target.write_text("template M() {}")
        assert _rel_path(target.as_uri(), tmp_path) == "circuits/main.circom"

    def test_a_path_outside_the_repo_is_kept_verbatim(self, tmp_path):
        # `validate` rejects a finding with an empty `file`, so an
        # unrelatable path degrades to the raw path, never to "".
        assert _rel_path("file:///elsewhere/x.circom", tmp_path)


class TestExitCodeSemantics:
    """circomspect exits 1 when it finds issues. That is success."""

    def _run(self, tmp_path, rc: int, sarif: str):
        (tmp_path / "a.circom").write_text("template A() {}")

        def fake_run(cmd, cwd, timeout=600, **kw):
            # The wrapper passes --sarif-file <path>; write there.
            out = Path(cmd[cmd.index("--sarif-file") + 1])
            out.write_text(sarif)
            return CompletedProcess(cmd, rc, "", "")

        with patch(f"{_MOD}.run", side_effect=fake_run):
            return run_circomspect(tmp_path, [Path("a.circom")])

    def test_exit_one_with_findings_is_an_ok_run(self, tmp_path):
        row = self._run(tmp_path, 1, _REAL_BAD)
        assert row.status == "ok"
        assert row.returnCode == 1
        assert len(row.findings) == 4
        assert not row.error

    def test_exit_zero_clean_is_an_ok_run_with_a_real_zero(self, tmp_path):
        row = self._run(tmp_path, 0, _sarif())
        assert row.status == "ok"
        assert row.findings == []
        assert not row.skippedReason  # a zero that was measured, not assumed

    def test_a_higher_exit_code_is_an_error(self, tmp_path):
        row = self._run(tmp_path, 2, _sarif())
        assert row.status == "error"

    def test_a_failed_include_limits_coverage_on_an_ok_run(self, tmp_path):
        sarif = _sarif(_result(
            "P1000", "error", "file:///t/b.circom", 2,
            "Failed to open file `circomlib/circuits/comparators.circom`.", ""))
        row = self._run(tmp_path, 1, sarif)
        assert row.status == "ok"
        assert row.findings == []
        # Zero findings over a corpus that did not fully parse must not read
        # as a clean circuit.
        assert "could not fully analyse" in row.coverageLimitation
        assert "NOT covered" in row.coverageLimitation


class TestDegradation:
    """Empty is never clean: each path records why it decided nothing."""

    def _circuit_repo(self, tmp_path):
        (tmp_path / "circuits").mkdir()
        (tmp_path / "circuits" / "m.circom").write_text("template M() {}")
        return tmp_path

    def test_skip_tools_records_a_reason(self, tmp_path):
        row = run_circomspect_analysis(
            self._circuit_repo(tmp_path), skip_tools=True).runs[0]
        assert row.status == "skipped"
        assert row.skippedReason

    def test_an_absent_binary_records_a_reason_and_the_install_hint(self, tmp_path):
        repo = self._circuit_repo(tmp_path)
        with patch(f"{_MOD}.tool_skip_reason",
                   return_value="circomspect not found on PATH (cargo install circomspect)"):
            row = run_circomspect_analysis(repo).runs[0]
        assert row.status == "skipped"
        assert "not found on PATH" in row.skippedReason
        assert "cargo install circomspect" in row.skippedReason

    def test_a_target_with_no_circuit_records_a_reason(self, tmp_path):
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "V.sol").write_text("contract V {}")
        with patch(f"{_MOD}.tool_skip_reason", return_value=""):
            row = run_circomspect_analysis(tmp_path).runs[0]
        assert row.status == "skipped"
        assert "no ZK circuit source" in row.skippedReason

    def test_a_timeout_is_not_a_verdict(self, tmp_path):
        (tmp_path / "a.circom").write_text("template A() {}")
        with patch(f"{_MOD}.run",
                   return_value=CompletedProcess([], 124, "", "")):
            row = run_circomspect(tmp_path, [Path("a.circom")])
        assert row.status == "skipped"
        assert "timed out" in row.skippedReason
        assert row.findings == []

    def test_a_missing_sarif_file_is_unknown_not_clean(self, tmp_path):
        (tmp_path / "a.circom").write_text("template A() {}")
        with patch(f"{_MOD}.run", return_value=CompletedProcess([], 0, "", "")):
            row = run_circomspect(tmp_path, [Path("a.circom")])
        assert row.status == "skipped"
        assert "no SARIF" in row.skippedReason


class TestCorpusSelection:
    def test_vendored_circuits_are_not_analysed(self, tmp_path):
        # A bundled circomlib circuit is not the audited artifact (#2938/#2940),
        # and reporting findings in one wastes the auditor's attention on code
        # the engagement does not cover.
        from audit_core.phases.p1_fingerprinting.fork_delta import iter_circuit_paths

        (tmp_path / "circuits").mkdir()
        (tmp_path / "circuits" / "main.circom").write_text("template M() {}")
        vendored = tmp_path / "node_modules" / "circomlib"
        vendored.mkdir(parents=True)
        (vendored / "poseidon.circom").write_text("template P() {}")
        assert [str(p) for p in iter_circuit_paths(tmp_path)] == ["circuits/main.circom"]

    def test_the_solidity_corpus_is_untouched_by_the_circuit_selector(self, tmp_path):
        # The circuit enumerator is a sibling of iter_source_paths, not a
        # widening of it: no Solidity detector may be handed a .circom file.
        from audit_core.phases.p1_fingerprinting.fork_delta import (
            iter_circuit_paths,
            iter_source_paths,
        )

        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "V.sol").write_text("contract V {}")
        (tmp_path / "src" / "c.circom").write_text("template C() {}")
        assert all(p.suffix == ".sol" for p in iter_source_paths(tmp_path))
        assert all(p.suffix == ".circom" for p in iter_circuit_paths(tmp_path))
