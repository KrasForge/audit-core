"""Reproduce seven recorded mechanisms using pure calls and temporary files.

Run with the audit-core development Python environment. No external analyzer
or network call is made; the engagement trees are never written.
"""

import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
os.environ["AUDIT_CORE_DIAGNOSTIC"] = "1"

from audit_core import phase_closure, tool_defects
from audit_core.phases.p3_automated_triage.dos_scan import find_dos_issues
from audit_core.phases.p3_automated_triage.proxy_scan import find_proxy_issues
from audit_core.phases.p4_manual_review.lane_convergence import build_convergence
from audit_core.phases.p5_dynamic_analysis.halmos_harness import run_halmos
from audit_core.phases.p6_exploit_development.economic_modeling import (
    calculate_attack_profitability,
)


def probe():
    out = {}
    for gap in ["__gap", "______gap"]:
        source = (
            "contract X is Initializable {\n uint256 x;\n"
            f" uint256[50] private {gap};\n"
            " constructor() { _disableInitializers(); }\n}"
        )
        out["proxy_" + gap] = [
            row.shape for row in find_proxy_issues([("X.sol", source)])
        ]
    for label, expr, alias in [
        ("direct", "items", ""),
        ("alias", "a", "uint[] storage a = items;"),
    ]:
        source = (
            "contract X {\n uint[] items;\n function f() external { "
            f"{alias} for(uint i=0; i<{expr}.length; i++) "
            "{ items[i]=0; } }\n}"
        )
        out["dos_" + label] = [
            row.shape for row in find_dos_issues([("X.sol", source)])
        ]

    findings = [
        {
            "id": f"F-{i}", "lane": lane, "file": "X.sol", "line": 10,
            "function": "withdraw", "severity": "high",
            "title": "reentrancy before balance update", "briefId": "same-brief",
        }
        for i, lane in enumerate(["accounting", "business-logic"])
    ]
    convergence = build_convergence(findings)
    out["same_brief_convergence"] = {
        "independentLanes": convergence["summary"]["independentLanes"],
        "maxConvergence": convergence["summary"]["maxConvergence"],
        "queue": convergence["queue"],
    }
    for classification in ["", "dos", "spec-drift", "oracle-manipulation", "reentrancy"]:
        prep = {"candidates": [{
            "id": "CAND-1", "title": "test",
            "suggestedClassification": classification, "privilegeFlag": "unknown",
        }]}
        result = calculate_attack_profitability(prep, {}, {}).results[0]
        out["economic_" + (classification or "empty")] = {
            "severity": result.economicSeverity,
            "extractable": result.extractableValueUsd,
            "ratio": result.profitabilityRatio,
        }

    with tempfile.TemporaryDirectory(prefix="audit-defect-probe-") as tmp:
        root = Path(tmp)
        (root / "src").mkdir()
        source = root / "src/X.sol"
        source.write_text(
            "pragma solidity ^0.8.20; contract X { uint public x; "
            "function f() external { x++; } }"
        )
        with patch(
            "audit_core.phases.p5_dynamic_analysis.halmos_harness."
            "_halmos_cheatcodes_available", return_value=False,
        ):
            result = run_halmos(root, skip_tools=True, seed_library=False)
        out["halmos_skip"] = {
            "reason": result["skippedReason"],
            "generatedFiles": result["generatedFiles"],
            "filesCreated": [
                str(path.relative_to(root)) for path in root.rglob("*")
                if path.is_file() and path != source
            ],
        }

        artifact = root / "producer.json"
        artifact.write_text('{"stale": true}')
        os.utime(artifact, (1, 1))
        (root / "tool-defects.json").write_text(json.dumps({"defects": [{
            "tool": "example", "verdict": "framework-defect",
            "filesChanged": ["src/example.py"],
            "regressionTest": "tests/example.py", "rerun": "clean",
            "rerunVia": "cli", "rerunAt": "2026-09-05T00:00:00+00:00",
            "artifactsInvalidated": ["producer.json"],
        }]}))
        out["stale_artifact_validation"] = tool_defects.validation_issues(root)

    with patch.object(
        phase_closure, "expected_tools", return_value=frozenset({"smtcheck"}),
    ):
        closure = phase_closure._phase_closure(
            {"runs": {"smtcheck": {"status": "errored", "reason": "compiler failed"}}},
            "p3",
        )
        out["errored_closure"] = {
            "accounted": closure.accounted, "open": closure.open_tools,
        }
    return out


if __name__ == "__main__":
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        result = probe()
    print(json.dumps(result, indent=2))
