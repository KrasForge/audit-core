"""Phase 7 findings traced back to producers. (AUDIT-208)"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from audit_core.attribution import (
    BELOW_CHANCE,
    SILENT,
    WEAK,
    YIELDS,
    ZERO_YIELD,
    Engagement,
    Hit,
    Survivor,
    attribute,
    covered_lines,
    run_attribution,
)


def _finding(line: int, severity: str = "high", **kw) -> Survivor:
    return Survivor(id=f"F-{line}", title="t", severity=severity, file="A.sol", line=line,
                    rated=severity != "informational", **kw)


def _eng(findings, name="e", length=1000, **hits) -> Engagement:
    located = {k.replace("_", "-"): tuple(Hit("A.sol", n, 1) for n in v)
               for k, v in hits.items()}
    # Something mentions the last line, so the file has a known length.
    located["ruler"] = (Hit("A.sol", length, 0),)
    return Engagement(name=name, survivors=tuple(findings), hits=located)


def _tools(*engagements) -> dict:
    return {r.tool: r for r in attribute(engagements)[0]}


@pytest.mark.parametrize("lines, last, expected", [
    ([], 100, 0), ([50], 100, 11), ([1], 100, 6), ([50, 52], 100, 13),
    ([50, 50], 100, 11), ([100], 100, 6),
])
def test_covered_lines_counts_each_line_once(lines, last, expected):
    assert covered_lines(lines, 5, last) == expected


def test_a_tool_that_flags_everything_is_near_everything_and_yields_nothing():
    loud = _tools(_eng([_finding(100), _finding(500)], loud=range(1, 1001, 3)))["loud"]
    assert loud.findingsNear == 2
    assert loud.lift == pytest.approx(1.0, abs=0.05)
    assert loud.verdict == WEAK


def test_a_precise_tool_yields():
    rows = _tools(_eng([_finding(100)], sharp=[102], elsewhere=[700]))
    assert (rows["sharp"].verdict, rows["sharp"].findingsOnlyNear) == (YIELDS, 1)
    assert rows["sharp"].noiseRatio == 0
    assert rows["elsewhere"].noiseRatio == 1


def test_silence_is_not_a_zero_yield():
    rows = _tools(*(_eng([_finding(100)], name=str(i), quiet=[]) for i in range(20)))
    assert rows["quiet"].verdict == SILENT


def test_zero_yield_takes_repeated_misses_by_a_wide_margin():
    many = [_eng([_finding(100)], name=str(i), miss=[600, 610, 620, 630]) for i in range(3)]
    assert _tools(*many)["miss"].verdict == ZERO_YIELD
    assert _tools(*many[:2])["miss"].verdict == WEAK, "two engagements are not enough"
    # signature-scan on Gravity.sol: the hit at the head of the function, the
    # finding 20 lines into it.
    near = [*many, _eng([_finding(620)], name="x", miss=[600])]
    assert _tools(*near)["miss"].verdict == WEAK


def test_an_informational_row_is_enough_to_save_a_tool_from_zero_yield():
    engs = [_eng([_finding(605, "informational")], name=str(i), t=[600] * 4) for i in range(3)]
    row = _tools(*engs)["t"]
    assert row.findingsNear == 0
    assert row.verdict != ZERO_YIELD


def test_below_chance():
    findings = [_finding(n) for n in range(500, 1000, 10)]
    row = _tools(_eng(findings, header=range(1, 400, 2)))["header"]
    assert row.expectedNear > 5 and row.lift == 0
    assert row.verdict == BELOW_CHANCE


def test_an_upgrade_is_a_finding_rated_above_what_the_tool_said():
    rows = _tools(_eng([_finding(100, "critical"), _finding(200, "low")], t=[100, 200]))
    assert rows["t"].upgraded == 1


def _audit(root: Path) -> Path:
    def put(rel: str, body: dict) -> None:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(body))

    put("p7_severity_triage/triaged-findings.json", {"findings": [
        {"id": "CAND-1", "title": "a", "severity": "High", "sourcePhase": "4C",
         "sourceId": "F-001"},
        {"id": "CAND-2", "title": "b", "severity": "low", "sourcePhase": "4C",
         "sourceId": "F-002", "duplicateOf": "CAND-1"},
        {"id": "CAND-3", "title": "c", "severity": "medium", "sourcePhase": "4S",
         "sourceId": "src/A.sol:withdraw"},
    ]})
    put("p4_manual_review/findings.json", {"findings": [
        {"id": "F-001", "file": "src/A.sol", "line": "42", "lane": "oracle",
         "foundByLanes": ["oracle", "accounting"]}]})
    put("p3_automated_triage/static-analysis.json", {"runs": [
        {"tool": "x-scan", "status": "ok",
         "findings": [{"file": "src/A.sol", "line": 40, "severity": "low"},
                      {"file": "src/A.sol", "line": 1, "projectLevel": True}]},
        {"tool": "dead", "status": "error", "findings": []}]})
    put("phase-ledger.json", {"runs": {"scan_all": {"seconds": 2.5}},
                              "passSeconds": {"x-scan": 0.25}})
    return root


def test_reads_a_real_audit_directory(tmp_path):
    out = _audit(tmp_path / "deep" / "target-audit-output")
    # Vendored code is not searched, so an audit committed inside it is not ours.
    _audit(tmp_path / "deep" / "node_modules" / "x")
    result = run_attribution([tmp_path])
    assert [e["name"] for e in result["engagements"]] == ["deep/target-audit-output"]
    a, c = result["findings"]
    assert (a["lanes"], a["scannersNear"], a["line"]) == (
        ["accounting", "oracle"], ["x-scan"], 42)
    assert (c["file"], c["line"], c["lanes"]) == ("src/A.sol", 0, [])
    tool, = result["tools"]
    assert (tool["tool"], tool["hits"], tool["seconds"]) == ("x-scan", 1, 0.25)
    assert any("no line" in n for n in result["notes"])
    assert next(s for s in result["surface"] if s["tool"] == "scan_all")["seconds"] == 2.5
    assert run_attribution([out])["engagements"][0]["name"] == "target-audit-output"


def test_nothing_to_measure_is_not_a_clean_result(tmp_path):
    result = run_attribution([tmp_path])
    assert result["degraded"] and not result["zeroYield"]


def test_the_script_and_the_ledger_timing(tmp_path, monkeypatch):
    monkeypatch.setenv("AUDIT_CORE_PHASE_GATE", "on")
    out = _audit(tmp_path / "audit-output")
    script = Path(__file__).resolve().parents[1] / "tools" / "attribution.py"
    subprocess.run([sys.executable, str(script), str(out), "--markdown"],
                   check=True, capture_output=True)
    assert json.loads((out / "attribution.json").read_text())["tools"]
    assert "x-scan" in (out / "attribution.md").read_text()

    from audit_core import phase_closure as pc

    pc.record_run(out, "scan_all", seconds=1.23456)
    pc.record_pass_seconds(out, {"a-scan": 0.5})
    ledger = pc.load_ledger(out)
    assert ledger["runs"]["scan_all"]["seconds"] == 1.235
    assert ledger["passSeconds"]["a-scan"] == 0.5
