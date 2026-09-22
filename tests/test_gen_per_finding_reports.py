"""Regression: `scripts/gen_per_finding_reports.py` folds duplicates. (#3830)

p7 deduplicates High/Medium findings to canonicals and marks each retained
duplicate with a non-empty ``duplicateOf`` naming its canonical's report id. The
script selected every High/Medium record with no ``duplicateOf`` handling at
all, so on the DeltaPrime run 16 duplicate INSTANCES were emitted as 16 separate
standalone "Severity: High/Medium" reports — half with an empty Impact section —
contradicting the report's own dedup and the sibling `bug_reports` producer,
which folds them in. The fix groups by ``duplicateOf``: one standalone file per
canonical, each linking its instances, and no top-level file for a duplicate.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "gen_per_finding_reports.py"


def _run(repo: Path) -> subprocess.CompletedProcess[str]:
    env = {"PYTHONPATH": str(REPO_ROOT / "src"), "AUDIT_CORE_DIAGNOSTIC": "1",
           "PATH": "/usr/bin:/bin"}
    return subprocess.run(
        [sys.executable, str(SCRIPT), str(repo)],
        capture_output=True, text=True, env=env, check=True)


def _fixture(tmp_path: Path) -> Path:
    """A canonical + one duplicate of it + an independent finding."""
    p8 = tmp_path / "audit-output" / "p8_reporting"
    p8.mkdir(parents=True)
    report = {
        "meta": {"protocol": "P"},
        "findings": [
            {"id": "H-01", "title": "canonical primary", "severity": "High",
             "affectedCode": "src/A.sol:10", "rootCause": "primary cause",
             "impact": "loss of funds", "poc": "test/A.t.sol forge test -vv",
             "duplicateOf": ""},
            {"id": "H-02", "title": "second entrypoint same bug",
             "severity": "High", "affectedCode": "src/A.sol:22",
             "rootCause": "same mechanism", "impact": "",
             "poc": "test/A2.t.sol forge test -vv", "duplicateOf": "H-01"},
            {"id": "M-01", "title": "independent medium", "severity": "Medium",
             "affectedCode": "src/B.sol:5", "rootCause": "unrelated",
             "impact": "griefing", "poc": "test/B.t.sol forge test -vv",
             "duplicateOf": ""},
        ],
        "informationals": [],
    }
    (p8 / "report.json").write_text(json.dumps(report))
    return p8


def test_a_duplicate_gets_no_standalone_file(tmp_path):
    p8 = _fixture(tmp_path)
    _run(tmp_path)
    findings = p8 / "findings"
    md = {p.name for p in findings.glob("*.md")} - {"README.md"}
    # Exactly the two canonicals, never the H-02 duplicate.
    assert any(name.startswith("H-01-") for name in md)
    assert any(name.startswith("M-01-") for name in md)
    assert not any(name.startswith("H-02-") for name in md)
    assert len(md) == 2


def test_the_duplicate_is_linked_under_its_canonical(tmp_path):
    p8 = _fixture(tmp_path)
    _run(tmp_path)
    canonical = next((p8 / "findings").glob("H-01-*.md")).read_text()
    assert "## Duplicate instances" in canonical
    assert "H-02" in canonical
    assert "second entrypoint same bug" in canonical
    assert "Instance of:** H-01" in canonical


def test_no_record_is_lost(tmp_path):
    p8 = _fixture(tmp_path)
    _run(tmp_path)
    findings = p8 / "findings"
    corpus = "\n".join(p.read_text() for p in findings.glob("*.md"))
    for fid in ("H-01", "H-02", "M-01"):
        assert fid in corpus


def test_an_orphan_duplicate_falls_back_to_standalone(tmp_path):
    """A duplicate whose canonical is filtered out (a Low) must not vanish."""
    p8 = tmp_path / "audit-output" / "p8_reporting"
    p8.mkdir(parents=True)
    report = {
        "meta": {},
        "findings": [
            {"id": "H-09", "title": "high dup of a low", "severity": "High",
             "duplicateOf": "L-01", "affectedCode": "src/C.sol:1"},
        ],
        "informationals": [],
    }
    (p8 / "report.json").write_text(json.dumps(report))
    _run(tmp_path)
    md = {p.name for p in (p8 / "findings").glob("*.md")} - {"README.md"}
    assert any(name.startswith("H-09-") for name in md)
