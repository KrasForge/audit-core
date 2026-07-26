"""Tests for the solc SMTChecker (CHC/BMC) integration (#677)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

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
        monkeypatch.setattr(smt.shutil, "which", lambda name: None)
        res = smt.run_smtchecker(_repo(tmp_path))
        assert res["available"] is False
        assert res["skippedReason"] == "solc not found on PATH"

    def test_solc_without_smt_degrades(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 0
            stdout = NO_SMT_TEXT
            stderr = ""

        monkeypatch.setattr(smt.shutil, "which", lambda name: "/usr/bin/solc")
        monkeypatch.setattr(smt, "_run_solc", lambda *a, **k: _Proc())
        res = smt.run_smtchecker(_repo(tmp_path))
        assert res["available"] is False
        assert "without an SMT solver" in res["skippedReason"]

    def test_warning_folds_to_violation(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 0
            stdout = FAIL_JSON
            stderr = ""

        monkeypatch.setattr(smt.shutil, "which", lambda name: "/usr/bin/solc")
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

        monkeypatch.setattr(smt.shutil, "which", lambda name: "/usr/bin/solc")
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

        monkeypatch.setattr(smt.shutil, "which", lambda name: "/usr/bin/solc")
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

        monkeypatch.setattr(smt.shutil, "which", lambda name: "/usr/bin/solc")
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

    monkeypatch.setattr(smt.shutil, "which", lambda name: "/usr/bin/solc")
    monkeypatch.setattr(smt, "_run_solc", lambda *a, **k: _Proc())
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "smtcheck", str(repo),
         "--engine", "chc", "--output-dir", str(out)],
    )
    main()
    tr = json.loads((out / "p5_dynamic_analysis" / "test-results.json").read_text())
    assert any(v["property"] == "assert" for v in tr["violations"])
    assert any(p["property"] == "overflow" for p in tr["provenProperties"])


def test_cli_skip_tools(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "smtcheck", str(repo),
         "--output-dir", str(out), "--skip-tools"],
    )
    main()
    tr = json.loads((out / "p5_dynamic_analysis" / "test-results.json").read_text())
    assert tr["violations"] == []


def test_mcp_tool_folds_results(tmp_path, monkeypatch):
    from audit_core.mcp_server import smtcheck

    repo = _repo(tmp_path)
    out = tmp_path / "out"

    class _Proc:
        returncode = 0
        stdout = CLEAN_JSON
        stderr = ""

    monkeypatch.setattr(smt.shutil, "which", lambda name: "/usr/bin/solc")
    monkeypatch.setattr(smt, "_run_solc", lambda *a, **k: _Proc())
    tr = asyncio.run(smtcheck(str(repo), str(out)))
    assert any(p["property"] == "assert" for p in tr["provenProperties"])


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

        monkeypatch.setattr(smt.shutil, "which", lambda name: "/usr/bin/solc")
        monkeypatch.setattr(smt, "_run_solc", lambda *a, **k: _Proc())
        res = smt.run_smtchecker(_repo(tmp_path))
        notes = {r["notes"] for r in res["testRuns"] if r["result"] == "pass"}
        assert notes
        assert all("no SMTChecker warning" not in n for n in notes)
        assert all("showProvedSafe" in n for n in notes)
