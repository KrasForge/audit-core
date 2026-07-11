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

# solc Standard-JSON output with a single CHC assertion-violation warning.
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
    ],
})

# A clean SMT-enabled run: no SMTChecker warnings at all.
CLEAN_JSON = json.dumps({"errors": []})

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
        findings = [{"target": "assert"}]
        proven = smt.proven_targets(["assert", "overflow", "underflow"], findings)
        assert proven == ["overflow", "underflow"]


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
