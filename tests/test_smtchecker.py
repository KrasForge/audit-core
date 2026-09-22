"""Tests for the solc SMTChecker (CHC/BMC) integration (#677)."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from pathlib import Path

import pytest

from audit_core.cli import main
from audit_core.phases.p5_dynamic_analysis import smtchecker as smt

# ── Solidity fixtures (good / bad pair) ────────────────────────────────

GOOD = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;
contract Good {
    function safe(uint256 a) public pure returns (uint256) {
        uint256 b = a / 2;
        assert(b <= a);
        return b;
    }
}
"""

BAD = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;
contract Bad {
    function boom(uint256 x) public pure returns (uint256) {
        assert(x > 0);
        return x;
    }
}
"""

# solc Standard-JSON output: one CHC assertion-violation warning, plus positive
# `showProvedSafe` info diagnostics for the targets solc actually discharged.
FAIL_JSON = json.dumps({
    "errors": [
        {
            "component": "general",
            "errorCode": "6328",
            "severity": "warning",
            "type": "Warning",
            "message": "CHC: Assertion violation happens here.\n"
                       "Counterexample:\nx = 0",
            "formattedMessage": (
                "Warning: CHC: Assertion violation happens here.\n"
                "Counterexample:\nx = 0\n\n"
                " --> src/Bad.sol:5:9:\n  |\n5 |         assert(x > 0);\n"
            ),
            "sourceLocation": {"file": "src/Bad.sol", "start": 100, "end": 120},
        },
        {
            "component": "general", "errorCode": "9576", "severity": "info",
            "message": "CHC: Overflow (resulting value larger than type) "
                       "check is safe!",
            "formattedMessage": "Info: CHC: Overflow check is safe!\n"
                                " --> src/Bad.sol:6:16:\n",
        },
        {
            "component": "general", "errorCode": "9576", "severity": "info",
            "message": "CHC: Division by zero check is safe!",
            "formattedMessage": "Info: CHC: Division by zero check is safe!\n"
                                " --> src/Bad.sol:6:16:\n",
        },
    ],
})

# A clean SMT-enabled run: no warnings, and `showProvedSafe` reports the targets
# solc positively discharged (the only sound basis for a "proven" claim).
CLEAN_JSON = json.dumps({
    "errors": [
        {
            "component": "general", "errorCode": "9576", "severity": "info",
            "message": "CHC: Assertion violation check is safe!",
            "formattedMessage": "Info: CHC: Assertion violation check is safe!\n"
                                " --> src/Good.sol:5:9:\n",
        },
        {
            "component": "general", "errorCode": "9576", "severity": "info",
            "message": "CHC: Overflow (resulting value larger than type) "
                       "check is safe!",
            "formattedMessage": "Info: CHC: Overflow check is safe!\n"
                                " --> src/Good.sol:4:17:\n",
        },
        {
            "component": "general", "errorCode": "9576", "severity": "info",
            "message": "CHC: Underflow (resulting value less than 0) "
                       "check is safe!",
            "formattedMessage": "Info: CHC: Underflow check is safe!\n"
                                " --> src/Good.sol:4:17:\n",
        },
        {
            "component": "general", "errorCode": "9576", "severity": "info",
            "message": "CHC: Division by zero check is safe!",
            "formattedMessage": "Info: CHC: Division by zero check is safe!\n"
                                " --> src/Good.sol:4:17:\n",
        },
    ],
})

# solc built without z3.
NO_SMT_TEXT = (
    "Warning: SMTChecker analysis was not possible since no SMT solver "
    "was found and enabled.\n"
)


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Good.sol").write_text(GOOD)
    (repo / "src" / "Bad.sol").write_text(BAD)
    return repo


def _fake_solc(monkeypatch, options=None):
    """Pretend selection found a solc accepting the full model-checker option set.

    ``select_solc`` probes real binaries now (#3313), so patching
    ``shutil.which`` alone no longer reaches the code under test -- and worse,
    on a box that *has* compilers installed it silently succeeds through the
    real host state, which is why six of these passed locally and failed on CI.
    Every test that drives a run through a patched ``_run_solc`` must go through
    this seam.
    """
    monkeypatch.setattr(
        smt, "select_solc",
        lambda repo, sources: (
            Path("/usr/bin/solc"), (0, 8, 30),
            dict(smt._FULL_OPTIONS if options is None else options), "",
        ),
    )


# ── parsing ────────────────────────────────────────────────────────────


class TestParse:
    def test_warning_block_becomes_finding(self):
        parsed = smt.parse_smtchecker_output(FAIL_JSON)
        assert len(parsed["findings"]) == 1
        f = parsed["findings"][0]
        assert f["target"] == "assert"
        assert f["file"] == "src/Bad.sol"
        assert f["line"] == 5
        assert f["engine"] == "chc"
        assert f["code"] == "6328"
        assert "x = 0" in f["counterexample"]

    def test_accepts_dict_input(self):
        parsed = smt.parse_smtchecker_output(json.loads(FAIL_JSON))
        assert parsed["findings"][0]["target"] == "assert"

    def test_overflow_code_classified(self):
        payload = json.dumps({"errors": [{
            "errorCode": "4984", "severity": "warning",
            "message": "CHC: Overflow (resulting value larger than type) "
                       "happens here.",
            "formattedMessage": "Warning: CHC: Overflow happens here.\n"
                                " --> src/Bad.sol:6:16:\n",
        }]})
        f = smt.parse_smtchecker_output(payload)["findings"][0]
        assert f["target"] == "overflow"
        assert f["line"] == 6

    def test_non_smt_warning_ignored(self):
        payload = json.dumps({"errors": [{
            "errorCode": "2072", "severity": "warning",
            "message": "Unused local variable.",
            "formattedMessage": "Warning: Unused local variable.\n",
        }]})
        assert smt.parse_smtchecker_output(payload)["findings"] == []

    def test_error_severity_ignored(self):
        payload = json.dumps({"errors": [{
            "errorCode": "6328", "severity": "error",
            "message": "CHC: Assertion violation happens here.",
            "formattedMessage": "Error: ...\n",
        }]})
        assert smt.parse_smtchecker_output(payload)["findings"] == []

    def test_plain_text_fallback(self):
        text = (
            "Warning: CHC: Assertion violation happens here. (6328)\n"
            "  --> src/Bad.sol:5:9:\n"
        )
        parsed = smt.parse_smtchecker_output(text)
        assert parsed["findings"] and parsed["findings"][0]["target"] == "assert"

    def test_proven_targets(self):
        # A target counts as proven only on solc's positive proved-safe signal;
        # a violated target (assert) drops out even though it was proved-safe
        # nowhere.
        findings = [{"target": "assert"}]
        proven = smt.proven_targets(
            ["assert", "overflow", "underflow"], findings,
            proved_safe=["assert", "overflow", "underflow"],
        )
        assert proven == ["overflow", "underflow"]

    def test_proven_targets_require_positive_signal(self):
        # #1817: without a positive proved-safe signal, absence of a warning is
        # not proof — nothing is reported proven.
        assert smt.proven_targets(["assert", "overflow"], []) == []
        assert smt.proven_targets(["assert", "overflow"], [], proved_safe=None) == []


# ── run integration ────────────────────────────────────────────────────


class TestRun:
    def test_skip_tools(self, tmp_path):
        res = smt.run_smtchecker(_repo(tmp_path), skip_tools=True)
        assert res["available"] is False and res["ran"] is False
        assert res["skippedReason"] == "skipped (--skip-tools)"

    def test_no_sources_degrades(self, tmp_path):
        empty = tmp_path / "empty"
        empty.mkdir()
        res = smt.run_smtchecker(empty)
        assert res["skippedReason"] == "no in-scope Solidity sources found"

    def test_missing_solc_degrades(self, tmp_path, monkeypatch):
        import audit_core.runner as _runner

        monkeypatch.setattr(smt.shutil, "which", lambda name: None)
        monkeypatch.setattr(_runner, "installed_solc_versions", lambda: [])
        res = smt.run_smtchecker(_repo(tmp_path))
        assert res["available"] is False
        assert res["skippedReason"] == "solc not found on PATH"

    def test_solc_without_smt_degrades(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 0
            stdout = NO_SMT_TEXT
            stderr = ""

        _fake_solc(monkeypatch)
        monkeypatch.setattr(smt, "_run_solc", lambda *a, **k: _Proc())
        res = smt.run_smtchecker(_repo(tmp_path))
        assert res["available"] is False
        assert "without an SMT solver" in res["skippedReason"]

    def test_warning_folds_to_violation(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 0
            stdout = FAIL_JSON
            stderr = ""

        _fake_solc(monkeypatch)
        monkeypatch.setattr(smt, "_run_solc", lambda *a, **k: _Proc())
        res = smt.run_smtchecker(_repo(tmp_path))
        assert res["available"] is True and res["ran"] is True
        assert res["ok"] is False
        assert res["violations"][0]["property"] == "assert"
        assert res["violations"][0]["tool"] == "smtchecker"
        assert res["violations"][0]["file"] == "src/Bad.sol"
        assert res["violations"][0]["line"] == 5
        # "assert" was violated, so it is not proven; the other targets are.
        proven = {p["property"] for p in res["provenProperties"]}
        assert "assert" not in proven and "overflow" in proven

    def test_clean_run_yields_proven(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 0
            stdout = CLEAN_JSON
            stderr = ""

        _fake_solc(monkeypatch)
        monkeypatch.setattr(smt, "_run_solc", lambda *a, **k: _Proc())
        res = smt.run_smtchecker(_repo(tmp_path), engine="bmc")
        assert res["ok"] is True and res["violations"] == []
        proven = {p["property"] for p in res["provenProperties"]}
        assert "assert" in proven and "overflow" in proven
        assert all(p["engine"] == "bmc" for p in res["provenProperties"])
        assert res["testRuns"][0]["result"] == "pass"

    def test_compile_error_not_reported_proven(self, tmp_path, monkeypatch):
        # #1118: a solc *compile* error (e.g. unresolved import for lack of
        # remappings) means SMTChecker never ran — it must not be read as
        # "every target proven".
        err_json = json.dumps({"errors": [
            {"severity": "error", "errorCode": "6275",
             "message": 'Source "@openzeppelin/contracts/token/ERC20.sol" not found',
             "formattedMessage": "Error: Source not found."},
        ]})

        class _Proc:
            returncode = 1
            stdout = err_json
            stderr = ""

        _fake_solc(monkeypatch)
        monkeypatch.setattr(smt, "_run_solc", lambda *a, **k: _Proc())
        res = smt.run_smtchecker(_repo(tmp_path))
        assert res["ran"] is False
        assert res["provenProperties"] == []
        assert res["ok"] is False
        assert "compile error" in res["skippedReason"]

    def test_standard_json_carries_all_sources(self, tmp_path):
        sj = smt.build_standard_json(
            [("src/A.sol", "contract A {}"), ("src/B.sol", "contract B {}")],
            "chc", ["assert", "overflow"], 5000,
        )
        assert set(sj["sources"]) == {"src/A.sol", "src/B.sol"}
        mc = sj["settings"]["modelChecker"]
        assert mc["engine"] == "chc"
        assert mc["targets"] == ["assert", "overflow"]
        assert mc["timeout"] == 5000


# ── #1817: proven only on solc's positive proved-safe signal ───────────


class TestProvenSafe:
    def test_standard_json_enables_show_proved_safe(self):
        # The positive signal is opt-in via modelChecker.showProvedSafe.
        sj = smt.build_standard_json(
            [("src/A.sol", "contract A {}")], "chc", ["assert"], 0,
        )
        assert sj["settings"]["modelChecker"]["showProvedSafe"] is True

    def test_vacuous_targets_not_proven(self):
        # #1817: the contract exercises only assert/overflow; the classes it
        # never uses (popEmptyArray, divByZero, ...) must NOT be reported proven
        # just because they produced no warning.
        proven = smt.proven_targets(
            list(smt._DEFAULT_TARGETS), [], proved_safe=["assert", "overflow"],
        )
        assert set(proven) == {"assert", "overflow"}
        for absent in ("popEmptyArray", "divByZero", "balance", "outOfBounds"):
            assert absent not in proven

    def test_violated_target_never_proven(self):
        # A target both proved-safe somewhere and violated elsewhere is not proven.
        proven = smt.proven_targets(
            ["assert", "overflow"], [{"target": "overflow"}],
            proved_safe=["assert", "overflow"],
        )
        assert proven == ["assert"]

    def test_parse_proven_safe_extracts_targets(self):
        payload = json.dumps({"errors": [
            {"severity": "info", "errorCode": "9576",
             "message": "CHC: Overflow (resulting value larger than type) "
                        "check is safe!",
             "formattedMessage": "Info: CHC: Overflow check is safe!\n"},
            {"severity": "info", "errorCode": "9576",
             "message": "CHC: Assertion violation check is safe!",
             "formattedMessage": "Info: CHC: Assertion violation check is safe!\n"},
            # a summary line names no concrete target → must be ignored
            {"severity": "info", "errorCode": "9576",
             "message": "CHC: 4 verification condition(s) proved safe!",
             "formattedMessage": "Info: CHC: 4 verification condition(s) proved "
                                 "safe!\n"},
        ]})
        assert smt.parse_proven_safe(payload) == ["overflow", "assert"]

    def test_parse_proven_safe_text_fallback(self):
        text = (
            "Info: CHC: Overflow (resulting value larger than type) "
            "check is safe!\n"
            "  --> src/Bad.sol:6:16:\n"
            "Info: CHC: Underflow check is safe!\n"
        )
        assert smt.parse_proven_safe(text) == ["overflow", "underflow"]

    def test_proved_safe_not_counted_as_violation(self):
        # An info "is safe!" diagnostic is a proof, never a finding/violation.
        payload = json.dumps({"errors": [
            {"severity": "info", "errorCode": "9576",
             "message": "CHC: Overflow check is safe!",
             "formattedMessage": "Info: CHC: Overflow check is safe!\n"},
        ]})
        assert smt.parse_smtchecker_output(payload)["findings"] == []

    def test_clean_run_without_proved_safe_yields_no_proven(self, tmp_path,
                                                            monkeypatch):
        # #1817 end-to-end: solc compiled and ran clean but emitted no positive
        # proved-safe output — provenProperties must be empty, NOT "everything
        # proven".
        class _Proc:
            returncode = 0
            stdout = json.dumps({"errors": []})
            stderr = ""

        _fake_solc(monkeypatch)
        monkeypatch.setattr(smt, "_run_solc", lambda *a, **k: _Proc())
        res = smt.run_smtchecker(_repo(tmp_path))
        # ...and `ok` is False too: with neither a warning nor a proved-safe
        # diagnostic nothing was discharged, so this is not a clean formal
        # result — the same recognised-verdict guard halmos (#1819) and certora
        # (#1139) already have. (#2321)
        assert res["ran"] is True and res["ok"] is False
        assert "no SMTChecker verdicts" in res["skippedReason"]
        assert res["violations"] == []
        assert res["provenProperties"] == []
        assert res["testRuns"] == []

    def test_graceful_on_bad_input(self):
        # Never crash on malformed / null / non-str / non-dict input.
        for bad in (None, 123, [], "not json at all", {"errors": "oops"}):
            assert smt.parse_proven_safe(bad) == []
        assert smt.proven_targets(["assert"], None, None) == []
        assert smt.proven_targets(None, None, proved_safe=["assert"]) == []
        assert smt.proven_targets(
            ["assert"], [None, {"target": "assert"}], proved_safe=["assert"],
        ) == []


# ── folding ────────────────────────────────────────────────────────────


def test_fold_into_test_results_appends():
    result = {
        "violations": [{"property": "assert", "tool": "smtchecker"}],
        "provenProperties": [{"property": "overflow", "tool": "smtchecker"}],
        "testRuns": [{"tool": "smtchecker", "result": "fail"}],
    }
    folded = smt.fold_into_test_results(None, result)
    assert folded["violations"][0]["property"] == "assert"
    assert folded["provenProperties"][0]["property"] == "overflow"
    assert folded["testRuns"][0]["tool"] == "smtchecker"


# ── CLI / MCP end-to-end ───────────────────────────────────────────────


def test_cli_folds_into_test_results(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"

    class _Proc:
        returncode = 0
        stdout = FAIL_JSON
        stderr = ""

    _fake_solc(monkeypatch)
    monkeypatch.setattr(smt, "_run_solc", lambda *a, **k: _Proc())
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "smtcheck", str(repo),
         "--engine", "chc", "--output-dir", str(out)],
    )
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "smtchecker")
    assert any(f["detector"] == "assert" for f in run["findings"])


def test_cli_skip_tools(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "smtcheck", str(repo),
         "--output-dir", str(out), "--skip-tools"],
    )
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "smtchecker")
    assert run["findings"] == []
    # `skipped`, not `error`, since #3692: the operator asked for no external
    # tools, which is a recorded no-op and not a run that failed. The point the
    # assertion was making holds either way -- the zero is never mute, and the
    # reason reaches disk under the name the rest of the pipeline reads.
    assert run["status"] == "skipped"
    assert "skip" in run["skippedReason"].lower()


def test_mcp_tool_folds_results(tmp_path, monkeypatch):
    from audit_core.mcp_server import smtcheck

    repo = _repo(tmp_path)
    out = tmp_path / "out"

    class _Proc:
        returncode = 0
        stdout = CLEAN_JSON
        stderr = ""

    _fake_solc(monkeypatch)
    monkeypatch.setattr(smt, "_run_solc", lambda *a, **k: _Proc())
    asyncio.run(smtcheck(str(repo), str(out)))
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "smtchecker")
    # A clean SMTChecker pass folds an `ok` row with no findings: the proven
    # properties live in the run's status, not in p5 test-results any more.
    assert run["status"] == "ok"
    assert run["findings"] == []


# ── Phase 5 review: smtchecker regressions ───────────────────────────────


class TestSolcIdInParentheses2322:
    def test_warning_with_a_diagnostic_id_is_parsed(self):
        # solc's formatter prints the id BEFORE the colon —
        # `Warning (6328): CHC: Assertion violation happens here.` — so the
        # `^(Warning|Error):` pattern matched nothing and the whole plain-text
        # path returned no findings even for a real CHC violation. (#2322)
        out = (
            "Warning (6328): CHC: Assertion violation happens here.\n"
            " --> src/Vault.sol:12:9:\n"
            "Counterexample:\n"
            "x = 0\n"
        )
        findings = smt.parse_smtchecker_output(out)["findings"]
        assert len(findings) == 1
        assert findings[0]["code"] == "6328"
        assert findings[0]["line"] == 12

    def test_legacy_shape_still_parses(self):
        out = (
            "Warning: CHC: Assertion violation happens here. (6328)\n"
            " --> src/Vault.sol:12:9:\n"
        )
        findings = smt.parse_smtchecker_output(out)["findings"]
        assert len(findings) == 1 and findings[0]["code"] == "6328"

    def test_error_with_an_id_trips_the_1118_guard(self):
        # `Error (6275): Source "…" not found.` — the id sits between the
        # severity and the colon, so `^Error:` never fired and the guard that
        # stops an empty findings list reading as "everything proven" was
        # bypassed. (#2322)
        assert smt._has_solc_error('Error (6275): Source "a.sol" not found.')
        assert smt._has_solc_error("Error: legacy shape")
        assert not smt._has_solc_error("Warning (6328): something")


class TestProofNoteCitesThePositiveSignal2343:
    def test_note_does_not_claim_absence_of_a_warning(self, tmp_path, monkeypatch):
        # Since #1817 a target is proven only when solc POSITIVELY reported it
        # safe; the note stated the absent-warning rationale #1817 removed,
        # re-legitimising exactly the inference it deleted. (#2343)
        class _Proc:
            returncode = 0
            stdout = (
                "Info: CHC: Overflow (resulting value larger than 2**256 - 1) "
                "check is safe!\n"
            )
            stderr = ""

        _fake_solc(monkeypatch)
        monkeypatch.setattr(smt, "_run_solc", lambda *a, **k: _Proc())
        res = smt.run_smtchecker(_repo(tmp_path))
        notes = {r["notes"] for r in res["testRuns"] if r["result"] == "pass"}
        assert notes
        assert all("no SMTChecker warning" not in n for n in notes)
        assert all("showProvedSafe" in n for n in notes)


# ── #3313: p3 move, compiler selection, option probe ─────────────────────


class TestCompilerSelection3313:
    """`shutil.which("solc")` alone made every run on this box a JSONError."""

    def test_pragma_matcher_covers_the_forms_contracts_use(self):
        assert smt.pragma_allows("0.8.7", (0, 8, 7))
        assert not smt.pragma_allows("0.8.7", (0, 8, 30))
        assert smt.pragma_allows("^0.8.0", (0, 8, 30))
        assert not smt.pragma_allows("^0.8.0", (0, 9, 0))
        assert smt.pragma_allows(">=0.7.0 <0.9.0", (0, 8, 30))
        assert not smt.pragma_allows(">=0.7.0 <0.9.0", (0, 9, 1))
        assert smt.pragma_allows("~0.8.4", (0, 8, 30))
        assert smt.pragma_allows("^0.6.0 || ^0.8.0", (0, 8, 30))
        assert not smt.pragma_allows("^0.6.0 || ^0.8.0", (0, 7, 6))
        # An unmodelled spec must not silently exclude every compiler.
        assert smt.pragma_allows("", (0, 8, 30))

    def test_every_source_pragma_must_admit_the_choice(self, tmp_path):
        # One file pinned to 0.8.7 rules out 0.8.30 for the whole compile unit;
        # reading only the first source picked 0.8.30 and every narrower file
        # then failed with "requires different compiler version".
        specs = ["^0.8.0", ">=0.7.5", "0.8.7"]
        assert smt._allowed_by_all(specs, (0, 8, 7))
        assert not smt._allowed_by_all(specs, (0, 8, 30))

    def test_no_usable_compiler_names_the_pragma_and_a_fix(
        self, tmp_path, monkeypatch,
    ):
        import audit_core.runner as _runner

        repo = _repo(tmp_path)
        for path in repo.rglob("*.sol"):
            path.write_text("pragma solidity 0.8.99;\ncontract A {}\n")
        monkeypatch.setattr(_runner, "installed_solc_versions", lambda: [(0, 8, 7)])
        monkeypatch.setattr(smt.shutil, "which", lambda name: None)
        binary, _ver, options, reason = smt.select_solc(
            repo, [(str(p.relative_to(repo)), p.read_text()) for p in repo.rglob("*.sol")],
        )
        assert binary is None and options == {}
        assert "0.8.99" in reason
        assert "solc-select install 0.8.99" in reason


class TestOptionProbe3313:
    """An unknown modelChecker key is a JSONError that kills the whole input."""

    @staticmethod
    def _proc(payload):
        class _P:
            returncode = 0
            stdout = json.dumps(payload)
            stderr = ""
        return _P()

    def test_probe_drops_only_the_rejected_key(self, monkeypatch):
        seen: list[dict] = []

        def _fake_run(cmd, **kw):
            body = json.loads(kw["input"])
            options = body["settings"]["modelChecker"]
            seen.append(dict(options))
            if "showProvedSafe" in options:
                return self._proc({"errors": [
                    {"type": "JSONError",
                     "message": 'Unknown key "showProvedSafe"'}]})
            return self._proc({"errors": []})

        monkeypatch.setattr(smt.subprocess, "run", _fake_run)
        options, reason = smt.probe_model_checker("/usr/bin/solc")
        assert reason == ""
        assert options == {"showUnproved": True}
        assert len(seen) == 2

    def test_probe_gives_up_when_the_core_interface_is_rejected(self, monkeypatch):
        # A compiler that rejects `targets` predates the interface entirely;
        # dropping audit-core's own optional keys can never rescue it.
        monkeypatch.setattr(
            smt.subprocess, "run",
            lambda cmd, **kw: self._proc({"errors": [
                {"type": "JSONError", "message": 'Unknown key "targets"'}]}),
        )
        options, reason = smt.probe_model_checker("/usr/bin/solc")
        assert options is None
        assert "targets" in reason

    def test_standard_json_carries_only_the_probed_options(self):
        sj = smt.build_standard_json(
            [("A.sol", "contract A {}")], "chc", ["assert"], 0,
            options={"showUnproved": True},
        )
        mc = sj["settings"]["modelChecker"]
        assert mc["showUnproved"] is True
        assert "showProvedSafe" not in mc


class TestP3Fold3313:
    """The run row is what p3 reads; empty must never look like clean."""

    def test_counterexample_earns_the_higher_severity(self):
        run = smt.build_run({
            "engine": "chc", "skippedReason": "",
            "findings": [
                {"target": "underflow", "file": "A.sol", "line": 9,
                 "message": "Underflow happens here", "counterexample": "a = 0",
                 "code": "3944", "engine": "chc"},
                {"target": "overflow", "file": "A.sol", "line": 11,
                 "message": "Overflow may happen", "code": "4984",
                 "engine": "chc"},
            ],
        })
        by_detector = {f.detector: f for f in run.findings}
        assert by_detector["underflow"].severity == "high"
        assert by_detector["overflow"].severity == "medium"
        assert run.status == "ok"

    def test_locationless_rows_are_dropped_and_declared(self):
        run = smt.build_run({
            "engine": "chc", "skippedReason": "",
            "findings": [
                {"target": "assert", "file": "", "line": 0, "message": "x"},
                {"target": "assert", "file": "A.sol", "line": 3, "message": "y"},
            ],
        })
        assert len(run.findings) == 1
        assert "1 SMTChecker diagnostic" in run.coverageLimitation

    def test_a_skipped_reason_becomes_an_error_row(self):
        """A run that HAPPENED and decided nothing is an error row. Unflagged is
        the conservative default: only an explicit `CAPABILITY_ABSENT` demotes
        a reason to `skipped`, so a producer that forgets the flag blocks rather
        than closes."""
        run = smt.build_run({
            "engine": "chc", "findings": [],
            "skippedReason": "solc 0.8.27 reported a compile error",
        })
        assert run.status == "error"
        assert run.error == "solc 0.8.27 reported a compile error"


class TestAnAbsentCapabilityIsSkippedNotErrored:
    """#3692: a `solc` built without z3 was recorded as a crash.

    `build_run` mapped every `skippedReason` to `status: "error"`, so the
    graceful-degradation contract -- the tool no-op'd because a capability is
    absent, and said so -- was filed in the bucket reserved for a run that tried
    and failed. Two things followed: `recompute_degraded_tools` counted it in
    `coverageUnknownTools`, whose docstring says only a crash makes coverage
    unknown; and `phase_closure` held p3 open on a property of the host
    toolchain that no re-run can clear, leaving a false-N/A waiver as the only
    exit.
    """

    def test_no_z3_is_a_skipped_row(self):
        run = smt.build_run({
            "engine": "chc", "findings": [],
            "skippedReason": "solc built without an SMT solver (no z3)",
            smt.CAPABILITY_ABSENT: True,
        })
        assert run.status == "skipped"

    def test_a_skipped_row_states_its_reason_without_faking_an_error(self):
        """The `run_codeql` shape (#3650): the reason lives in `skippedReason`
        alone, so nothing scanning `error` reads a correct no-op as a crash."""
        run = smt.build_run({
            "engine": "chc", "findings": [],
            "skippedReason": "solc built without an SMT solver (no z3)",
            smt.CAPABILITY_ABSENT: True,
        })
        assert run.error == ""
        assert "no z3" in run.skippedReason

    def test_it_stays_out_of_coverage_unknown(self):
        from audit_core.phases.p3_automated_triage._sa_merge import (
            recompute_degraded_tools,
        )

        data = smt.fold_into_static_analysis(None, {
            "engine": "chc", "findings": [],
            "skippedReason": "solc built without an SMT solver (no z3)",
            smt.CAPABILITY_ABSENT: True,
        })
        data = recompute_degraded_tools(data)
        assert data["coverageUnknownTools"] == 0
        # Still listed as degraded: absent is not clean, it is just not a crash.
        assert [t["tool"] for t in data["degradedTools"]] == ["smtchecker"]

    @pytest.mark.parametrize("reason", [
        "solc SMTChecker timed out",
        "solc 0.8.27 reported a compile error, so SMTChecker did not run",
        "solc ran but emitted no SMTChecker verdicts",
    ])
    def test_a_run_that_could_not_decide_still_errors(self, reason):
        """MUST NOT REGRESS. These three all mean the tool was present and
        reached no verdict, which is UNKNOWN coverage and holds the phase."""
        run = smt.build_run({
            "engine": "chc", "findings": [], "skippedReason": reason,
        })
        assert run.status == "error"

    def test_skip_tools_flags_the_absence_end_to_end(self, tmp_path):
        result = smt.run_smtchecker(
            tmp_path, skip_tools=True, respect_primary=False)
        assert result[smt.CAPABILITY_ABSENT] is True
        assert smt.build_run(result).status == "skipped"

    def test_fold_never_sets_the_shared_degraded_flag(self):
        # `merge_into` ORs `degraded` across producers, and
        # `phase_closure.status_after_run` keys four aggregate analyzers off it,
        # so one failed SMTChecker run would mark all four ERRORED.
        out = smt.fold_into_static_analysis(
            None, {"engine": "chc", "findings": [], "skippedReason": "boom"},
        )
        assert out.get("degraded") is not True

    def test_rerun_replaces_its_own_row(self):
        first = smt.fold_into_static_analysis(
            None, {"engine": "chc", "skippedReason": "", "findings": [
                {"target": "assert", "file": "A.sol", "line": 1, "message": "a"}]},
        )
        second = smt.fold_into_static_analysis(
            first, {"engine": "chc", "skippedReason": "", "findings": [
                {"target": "assert", "file": "A.sol", "line": 2, "message": "b"}]},
        )
        rows = [r for r in second["runs"] if r["tool"] == "smtchecker"]
        assert len(rows) == 1


class TestNoSolverAtRuntimeIsNotACleanRun:
    """#3695: solc with no loadable ``libz3`` reported `status: "ok"`, 0 findings.

    The host had the ``z3`` command-line binary but no ``libz3.so``, which solc
    loads dynamically, so its model checker stood down and said so in two
    warnings while exiting 0. Nothing here recognised either one:

    * ``_NO_SMT_RE`` matched BMC's wording ("no SMT solver was found") but not
      CHC's ("no **Horn** solver was found"), and ``chc`` is the default engine;
    * the "Solver z3 was selected for SMTChecker but it is not available"
      notice carries the word ``SMTChecker``, so ``_SMT_PHRASE_RE`` made it a
      *finding* — which satisfied the ``recognised`` guard that exists to catch
      a run emitting no verdict, and was then dropped by ``build_run`` for
      having no file:line. Zero findings, no ``skippedReason``, ``status: ok``.
    """

    #: Verbatim solc 0.8.27 Standard-JSON output on a host with no libz3.
    NO_LIBZ3_JSON = json.dumps({"errors": [
        {
            "component": "general", "errorCode": "8158", "severity": "warning",
            "type": "Warning",
            "message": "Solver z3 was selected for SMTChecker but it is not "
                       "available. libz3.so.4.12 was not found.",
            "formattedMessage": "Warning: Solver z3 was selected for SMTChecker "
                                "but it is not available. libz3.so.4.12 was not "
                                "found.\n",
        },
        {
            "component": "general", "errorCode": "7649", "severity": "warning",
            "type": "Warning",
            "message": "CHC analysis was not possible since no Horn solver was "
                       "found and enabled. The accepted solvers for CHC are "
                       "Eldarica and z3.",
            "formattedMessage": "Warning: CHC analysis was not possible since no "
                                "Horn solver was found and enabled.\n",
        },
    ]})

    def _run(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 0          # solc exits 0; the code proves nothing.
            stdout = TestNoSolverAtRuntimeIsNotACleanRun.NO_LIBZ3_JSON
            stderr = ""

        _fake_solc(monkeypatch)
        monkeypatch.setattr(smt, "_run_solc", lambda *a, **k: _Proc())
        return smt.run_smtchecker(_repo(tmp_path), respect_primary=False)

    def test_the_run_degrades_instead_of_passing(self, tmp_path, monkeypatch):
        res = self._run(tmp_path, monkeypatch)
        assert res["available"] is False and res["ran"] is False
        assert res["ok"] is False
        assert res[smt.CAPABILITY_ABSENT] is True

    def test_the_reason_names_the_missing_shared_library(self, tmp_path, monkeypatch):
        reason = self._run(tmp_path, monkeypatch)["skippedReason"]
        assert "libz3.so.4.12" in reason
        assert "0.8.30" in reason          # the solc that stood down

    def test_the_p3_row_is_skipped_not_ok(self, tmp_path, monkeypatch):
        run = smt.build_run(self._run(tmp_path, monkeypatch))
        assert run.status == "skipped"
        assert run.findings == []
        assert "libz3" in run.skippedReason
        # The old row said this instead, which reads as a parser nit rather
        # than as "the model checker never ran".
        assert "no resolvable file:line" not in (run.coverageLimitation or "")

    def test_a_solver_notice_is_never_a_finding(self):
        """Even where the engine DID run — solc warns per unavailable solver in
        the selected set, so z3-present/cvc5-absent yields the notice from a run
        that decides everything — the notice is not a verdict."""
        parsed = smt.parse_smtchecker_output(self.NO_LIBZ3_JSON)
        assert parsed["findings"] == []
        text = (
            "Warning: Solver z3 was selected for SMTChecker but it is not "
            "available. libz3.so.4.12 was not found.\n"
            "Warning: CHC analysis was not possible since no Horn solver was "
            "found and enabled.\n"
        )
        assert smt.parse_smtchecker_output(text)["findings"] == []

    def test_bmc_wording_is_caught_too(self):
        assert smt.no_solver_reason(
            "Warning: BMC analysis was not possible since no SMT solver was "
            "found and enabled.\n",
        )

    def test_a_real_verdict_is_untouched(self):
        """MUST NOT REGRESS. A working solver must still decide."""
        assert smt.no_solver_reason(FAIL_JSON) == ""
        assert smt.no_solver_reason(CLEAN_JSON) == ""
        assert len(smt.parse_smtchecker_output(FAIL_JSON)["findings"]) == 1


class TestDualPragmaTargetsCompileInGroups:
    """#3476 — one solc for every pragma is not a requirement, it was a bug.

    The reported target pins 31 files at exactly ``0.8.6`` and 4 at exactly
    ``0.7.6``. The intersection of two exact pins is necessarily empty, so
    ``select_solc`` could never resolve and the run reported all 40 files
    unanalysed — while Hardhat built the same tree by invoking both compilers.
    """

    @staticmethod
    def _dual(tmp_path: Path) -> Path:
        repo = tmp_path / "repo"
        (repo / "src").mkdir(parents=True)
        for name in ("A", "B", "C"):
            (repo / "src" / f"{name}.sol").write_text(
                f"pragma solidity 0.8.6;\ncontract {name} {{}}\n",
            )
        (repo / "src" / "Legacy.sol").write_text(
            "pragma solidity 0.7.6;\ncontract Legacy {}\n",
        )
        return repo

    @staticmethod
    def _install(monkeypatch, versions):
        import audit_core.runner as _runner

        monkeypatch.setattr(smt.shutil, "which", lambda name: None)
        monkeypatch.setattr(
            _runner, "installed_solc_versions", lambda: sorted(versions, reverse=True),
        )
        monkeypatch.setattr(
            _runner, "local_solc_binary", lambda v: Path(f"/opt/solc-{v}"),
        )
        monkeypatch.setattr(
            smt, "probe_model_checker",
            lambda binary: (dict(smt._FULL_OPTIONS), ""),
        )

    def test_pragma_groups_partition_by_spec_largest_first(self, tmp_path):
        repo = self._dual(tmp_path)
        sources = sorted(
            (str(p.relative_to(repo)), p.read_text()) for p in repo.rglob("*.sol")
        )
        groups = smt.pragma_groups(repo, sources)
        assert [(spec, len(files)) for spec, files in groups] == [
            ("0.8.6", 3), ("0.7.6", 1),
        ]

    def test_unpinned_sources_join_the_largest_group(self, tmp_path):
        repo = self._dual(tmp_path)
        (repo / "src" / "NoPragma.sol").write_text("contract NoPragma {}\n")
        sources = sorted(
            (str(p.relative_to(repo)), p.read_text()) for p in repo.rglob("*.sol")
        )
        groups = smt.pragma_groups(repo, sources)
        assert [(spec, len(files)) for spec, files in groups] == [
            ("0.8.6", 4), ("0.7.6", 1),
        ]

    def test_diagnostic_does_not_ask_for_an_install_that_exists(
        self, tmp_path, monkeypatch,
    ):
        # Both required compilers ARE installed. The old text — "no installed
        # solc satisfies the target pragmas ... newest installed is 0.8.30" —
        # reads as *install something newer* and sends the operator chasing a
        # non-problem.
        repo = self._dual(tmp_path)
        self._install(monkeypatch, [(0, 8, 6), (0, 7, 6)])
        sources = sorted(
            (str(p.relative_to(repo)), p.read_text()) for p in repo.rglob("*.sol")
        )
        binary, _ver, _options, reason = smt.select_solc(repo, sources)
        assert binary is None
        assert "no SINGLE solc" in reason
        assert "nothing needs installing" in reason
        assert "solc-select install" not in reason

    def test_missing_compiler_still_names_the_install(self, tmp_path, monkeypatch):
        # The other half of the split: 0.7.6 is genuinely absent, so the
        # actionable fix is still an install, and it must survive #3476.
        repo = self._dual(tmp_path)
        self._install(monkeypatch, [(0, 8, 6)])
        sources = sorted(
            (str(p.relative_to(repo)), p.read_text()) for p in repo.rglob("*.sol")
        )
        binary, _ver, _options, reason = smt.select_solc(repo, sources)
        assert binary is None
        assert "solc-select install 0.7.6" in reason

    def test_each_group_is_analysed_with_its_own_compiler(
        self, tmp_path, monkeypatch,
    ):
        repo = self._dual(tmp_path)
        self._install(monkeypatch, [(0, 8, 6), (0, 7, 6)])
        seen: list[tuple[str, list[str]]] = []

        class _Proc:
            returncode = 0
            stdout = FAIL_JSON
            stderr = ""

        def _fake_run(solc, stdin, cwd, timeout):
            body = json.loads(stdin)
            seen.append((solc, sorted(body["sources"])))
            return _Proc()

        monkeypatch.setattr(smt, "_run_solc", _fake_run)
        res = smt.run_smtchecker(repo, respect_primary=False)

        assert res["ran"] is True and res["available"] is True
        assert dict(seen) == {
            "/opt/solc-0.8.6": ["src/A.sol", "src/B.sol", "src/C.sol"],
            "/opt/solc-0.7.6": ["src/Legacy.sol"],
        }
        assert res["pragmaGroups"] == [
            {"pragma": "0.8.6", "files": 3}, {"pragma": "0.7.6", "files": 1},
        ]
        assert res["solc"] == "0.7.6, 0.8.6"
        # Both groups' verdicts survive the merge rather than the last one winning.
        assert len(res["violations"]) == 2
        assert "2 pragma group(s)" in res["coverageLimitation"]

    def test_a_group_with_no_compiler_is_recorded_not_dropped(
        self, tmp_path, monkeypatch,
    ):
        # Partial coverage that does not say what it missed is the exact failure
        # this issue class is about.
        repo = self._dual(tmp_path)
        self._install(monkeypatch, [(0, 8, 6)])

        class _Proc:
            returncode = 0
            stdout = FAIL_JSON
            stderr = ""

        monkeypatch.setattr(smt, "_run_solc", lambda *a, **k: _Proc())
        res = smt.run_smtchecker(repo, respect_primary=False)

        assert res["ran"] is True
        assert res["solc"] == "0.8.6"
        assert "NOT analysed" in res["coverageLimitation"]
        assert "0.7.6" in res["coverageLimitation"]

    def test_no_group_resolves_keeps_the_single_compiler_reason(
        self, tmp_path, monkeypatch,
    ):
        repo = self._dual(tmp_path)
        self._install(monkeypatch, [(0, 5, 17)])
        res = smt.run_smtchecker(repo, respect_primary=False)
        assert res["ran"] is False
        assert "solc-select install" in res["skippedReason"]

    def test_single_pragma_target_never_enters_the_group_path(
        self, tmp_path, monkeypatch,
    ):
        # The fallback must not change behaviour for the ordinary case: a target
        # one compiler covers still resolves through `select_solc`.
        repo = _repo(tmp_path)

        class _Proc:
            returncode = 0
            stdout = CLEAN_JSON
            stderr = ""

        _fake_solc(monkeypatch)
        monkeypatch.setattr(smt, "_run_solc", lambda *a, **k: _Proc())
        res = smt.run_smtchecker(repo, respect_primary=False)
        assert res["ran"] is True
        assert "pragmaGroups" not in res
        assert res["solc"] == "0.8.30"


# ── one compile unit per project root (#3729) ──────────────────────────


def _multi_root_repo(tmp_path: Path) -> Path:
    """Two independent Solidity project roots, with different import roots.

    ``Alpha`` remaps ``@openzeppelin/`` into its own ``lib/``; ``Beta`` carries
    a literal ``@openzeppelin/`` directory of its own. No single remapping set
    and no single base path satisfies both, which is the shape that made the
    whole run report ``Source "@openzeppelin/..." not found ... Searched the
    following locations: ""``.
    """
    repo = tmp_path / "repo"
    alpha = repo / "contracts" / "Alpha"
    (alpha / "src").mkdir(parents=True)
    (alpha / "lib" / "openzeppelin-contracts").mkdir(parents=True)
    (alpha / "lib" / "openzeppelin-contracts" / "ERC20.sol").write_text(GOOD)
    (alpha / "remappings.txt").write_text(
        "@openzeppelin/=lib/openzeppelin-contracts/\n")
    (alpha / "src" / "Alpha.sol").write_text(GOOD)

    beta = repo / "contracts" / "Beta"
    (beta / "contracts").mkdir(parents=True)
    (beta / "@openzeppelin").mkdir(parents=True)
    (beta / "@openzeppelin" / "IERC20.sol").write_text(GOOD)
    (beta / "contracts" / "Bad.sol").write_text(BAD)
    return repo


class TestProjectUnits:
    """A staged multi-project repo has no single compile unit. (#3729)"""

    def test_one_unit_per_root(self, tmp_path):
        repo = _multi_root_repo(tmp_path)
        from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

        units = smt._project_units(repo, gather_sources(repo))
        labels = sorted(smt._root_label(repo, root) for root, _ in units)
        assert labels == ["contracts/Alpha", "contracts/Beta"]

    def test_keys_are_relative_to_their_own_root(self, tmp_path):
        # This is what makes the bare import resolve off the root's own cwd.
        repo = _multi_root_repo(tmp_path)
        from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

        for root, sources in smt._project_units(repo, gather_sources(repo)):
            for rel, _ in sources:
                assert (root / rel).is_file(), f"{root}/{rel} does not exist"

    def test_single_root_repo_keeps_one_unit(self, tmp_path):
        repo = _repo(tmp_path)
        from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

        sources = gather_sources(repo)
        units = smt._project_units(repo, sources)
        assert units == [(repo, sources)]


class TestEveryProjectRootIsModelChecked:
    """One solc run from the repo root resolved nothing on a multi-root repo,
    so the row read ``0 findings, 0 properties proven`` for a compile error —
    UNKNOWN presented as a completed analysis. (#3729)"""

    @staticmethod
    def _run(monkeypatch, repo, per_root):
        seen: list[str] = []

        def fake(root, sources, result, **kwargs):
            seen.append(smt._root_label(repo, root))
            out = dict(result)
            out.update(per_root(smt._root_label(repo, root), sources))
            return out

        monkeypatch.setattr(smt, "_run_one_root", fake)
        result = smt.run_smtchecker(repo, respect_primary=False)
        return seen, result

    def test_every_root_is_model_checked(self, tmp_path, monkeypatch):
        repo = _multi_root_repo(tmp_path)
        seen, result = self._run(
            monkeypatch, repo,
            lambda label, sources: {
                "ran": True, "available": True, "solc": "0.8.30",
                "findings": [], "violations": [],
                "provenProperties": [{"property": "overflow"}], "testRuns": [],
            },
        )
        assert sorted(seen) == ["contracts/Alpha", "contracts/Beta"]
        assert result["ran"] is True
        assert "2 of 2 root(s) analysed" in result["coverageLimitation"]

    def test_findings_are_anchored_back_to_the_repo(self, tmp_path, monkeypatch):
        # `contracts/Bad.sol` exists under more than one root, so an unanchored
        # path names the wrong file for every consumer downstream.
        repo = _multi_root_repo(tmp_path)
        _, result = self._run(
            monkeypatch, repo,
            lambda label, sources: {
                "ran": True, "available": True, "solc": "0.8.30",
                "findings": (
                    [{"target": "assert", "file": "contracts/Bad.sol",
                      "line": 5, "message": "m", "engine": "chc"}]
                    if label == "contracts/Beta" else []
                ),
                "violations": [], "provenProperties": [], "testRuns": [],
            },
        )
        assert [f["file"] for f in result["findings"]] == [
            "contracts/Beta/contracts/Bad.sol"]
        assert result["violations"][0]["file"] == "contracts/Beta/contracts/Bad.sol"

    def test_a_root_that_failed_is_named_not_averaged_away(
            self, tmp_path, monkeypatch):
        repo = _multi_root_repo(tmp_path)
        _, result = self._run(
            monkeypatch, repo,
            lambda label, sources: (
                {"ran": True, "available": True, "solc": "0.8.30",
                 "findings": [], "violations": [],
                 "provenProperties": [{"property": "overflow"}], "testRuns": []}
                if label == "contracts/Alpha"
                else {"ran": False, "skippedReason": "compile error here"}
            ),
        )
        assert "1 of 2 root(s) analysed" in result["coverageLimitation"]
        assert "contracts/Beta" in result["coverageLimitation"]
        assert "compile error here" in result["coverageLimitation"]

    def test_proven_needs_every_root_that_ran(self, tmp_path, monkeypatch):
        # A target discharged over one small tree is not a statement about the
        # tree that never proved it.
        repo = _multi_root_repo(tmp_path)
        _, result = self._run(
            monkeypatch, repo,
            lambda label, sources: {
                "ran": True, "available": True, "solc": "0.8.30",
                "findings": [], "violations": [], "testRuns": [],
                "provenProperties": (
                    [{"property": "overflow"}, {"property": "assert"}]
                    if label == "contracts/Alpha" else [{"property": "overflow"}]
                ),
            },
        )
        assert [p["property"] for p in result["provenProperties"]] == ["overflow"]

    def test_nothing_ran_anywhere_is_not_a_clean_run(self, tmp_path, monkeypatch):
        repo = _multi_root_repo(tmp_path)
        _, result = self._run(
            monkeypatch, repo,
            lambda label, sources: {"ran": False, "skippedReason": "no solc"},
        )
        assert result["ran"] is False
        assert result["ok"] is False
        assert "did not run on any" in result["skippedReason"]
        row = smt.build_run(result)
        assert row.status == "error"

    def test_the_row_carries_the_coverage_note(self, tmp_path, monkeypatch):
        # The note is the only field that tells "proven" from "never compiled",
        # and `build_run` used to drop it on the floor.
        repo = _multi_root_repo(tmp_path)
        _, result = self._run(
            monkeypatch, repo,
            lambda label, sources: (
                {"ran": True, "available": True, "solc": "0.8.30",
                 "findings": [], "violations": [],
                 "provenProperties": [{"property": "overflow"}], "testRuns": []}
                if label == "contracts/Alpha"
                else {"ran": False, "skippedReason": "compile error here"}
            ),
        )
        assert "1 of 2 root(s) analysed" in smt.build_run(result).coverageLimitation


class TestNestedDependencyRemappingsReachSolc:
    """A remapping declared by a DEPENDENCY never reached solc's input.

    ``gather_remappings`` asked ``_dependency_remappings``, which reads only
    what the project itself declares. Arcadia's ``accounts-v2`` resolves
    ``@uniswap/v4-core/`` through ``lib/v4-periphery``'s own
    ``remappings.txt``, composed against the parent path by ``forge
    remappings`` and by nothing else, so solc was handed a short list and
    reported ``Source "@uniswap/v4-core/src/types/PoolKey.sol" not found ...
    Searched the following locations: ""``. The row read 0 findings for a
    compile error on 137 of 155 files. (#3849)
    """

    @staticmethod
    def _repo_with_nested_dep(tmp_path: Path) -> Path:
        repo = tmp_path / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / "lib" / "periphery" / "lib" / "core" / "src").mkdir(parents=True)
        (repo / "foundry.toml").write_text(
            "[profile.default]\nsrc = 'src'\nlibs = ['lib']\n")
        # The mapping lives in the DEPENDENCY's file, not in the project's.
        (repo / "lib" / "periphery" / "remappings.txt").write_text(
            "@dep/=lib/core/src/\n")
        (repo / "lib" / "periphery" / "lib" / "core" / "src" / "Core.sol").write_text(
            GOOD)
        (repo / "src" / "A.sol").write_text(GOOD)
        return repo

    def test_the_mapping_forge_composes_lands_in_the_standard_json(
        self, tmp_path, monkeypatch,
    ):
        repo = self._repo_with_nested_dep(tmp_path)
        from audit_core.phases.p3_automated_triage import (
            standard_static_analyzers as sa,
        )

        def fake_run(cmd, cwd, timeout=600, **kwargs):
            assert cmd == ["forge", "remappings"]
            return subprocess.CompletedProcess(
                cmd, 0, "@dep/=lib/periphery/lib/core/src/\n", "")

        monkeypatch.setattr(
            sa, "which", lambda name: "/usr/bin/forge" if name == "forge" else None)
        monkeypatch.setattr(sa, "run", fake_run)

        entries = smt.gather_remappings(repo)
        assert any(entry.startswith("@dep/=") for entry in entries), entries
        # What matters is that solc receives it, not that a helper returned it.
        payload = smt.build_standard_json(
            [("src/A.sol", GOOD)], "chc", ["overflow"], 0, remappings=entries,
        )
        assert any(
            entry == f"@dep/={repo}/lib/periphery/lib/core/src/"
            for entry in payload["settings"]["remappings"]
        ), payload["settings"]["remappings"]
