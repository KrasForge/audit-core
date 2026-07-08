"""SARIF 2.1.0 export for audit-core findings.

Emitting findings as SARIF lights them up in GitHub code scanning, VS Code, and
CI annotations. The source of truth is ``static-analysis.json`` (whose findings
carry file + line locations); ``triaged-findings.json`` is used as a
location-less fallback when no static-analysis findings are present.
"""

from __future__ import annotations

import json
from pathlib import Path

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

# SARIF result levels are: error | warning | note | none.
_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "informational": "note",
    "info": "note",
    "gas": "note",
    "optimization": "note",
}

# GitHub code scanning orders/filters by this numeric (0.0–10.0).
_SECURITY_SEVERITY = {
    "critical": "9.5",
    "high": "8.0",
    "medium": "5.0",
    "low": "3.0",
}


def _level_for(severity: str) -> str:
    return _LEVEL.get((severity or "").strip().lower(), "note")


def _result(rule_id: str, rule_index: int, level: str, message: str,
            file: str, line: int) -> dict:
    result: dict = {
        "ruleId": rule_id,
        "ruleIndex": rule_index,
        "level": level,
        "message": {"text": message or rule_id},
    }
    if file:
        region = {"startLine": line} if isinstance(line, int) and line > 0 else {}
        location: dict = {
            "physicalLocation": {"artifactLocation": {"uri": file}}
        }
        if region:
            location["physicalLocation"]["region"] = region
        result["locations"] = [location]
    return result


def findings_to_sarif(static_analysis: dict | None,
                      triaged: dict | None = None) -> dict:
    """Build a SARIF 2.1.0 document from findings artefacts.

    Prefers ``static-analysis.json`` findings (with locations); falls back to
    ``triaged-findings.json`` (location-less) only when the former has none.
    """
    rules: list[dict] = []
    rule_index: dict[str, int] = {}
    results: list[dict] = []

    def _rule(rule_id: str, severity: str) -> int:
        if rule_id not in rule_index:
            rule_index[rule_id] = len(rules)
            rule: dict = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": rule_id},
            }
            sec = _SECURITY_SEVERITY.get((severity or "").lower())
            if sec:
                rule["properties"] = {"security-severity": sec}
            rules.append(rule)
        return rule_index[rule_id]

    sa = static_analysis or {}
    for run in sa.get("runs", []):
        for f in run.get("findings", []):
            detector = f.get("detector") or "finding"
            severity = f.get("severity", "")
            idx = _rule(detector, severity)
            results.append(_result(
                detector, idx, _level_for(severity),
                f.get("description", ""), f.get("file", ""), f.get("line", 0),
            ))

    # Fallback: triaged findings carry no file/line, so only use them when the
    # static-analysis pass produced nothing (avoids double-counting).
    if not results and triaged:
        for f in triaged.get("findings", []):
            rule_id = f.get("impactCategory") or "triaged-finding"
            severity = f.get("severity", "")
            idx = _rule(rule_id, severity)
            msg = f.get("title") or f.get("impact") or rule_id
            results.append(_result(rule_id, idx, _level_for(severity), msg, "", 0))

    return {
        "version": SARIF_VERSION,
        "$schema": SARIF_SCHEMA,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "audit-core",
                        "informationUri": "https://github.com/KrasForge/audit-core",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def _load(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text())
    except (json.JSONDecodeError, OSError):
        return None


def build_sarif(output_dir: Path) -> dict:
    """Read the findings artefacts from *output_dir* and build the SARIF doc."""
    static_analysis = _load(output_dir / "p3_automated_triage" / "static-analysis.json")
    triaged = _load(output_dir / "p7_severity_triage" / "triaged-findings.json")
    return findings_to_sarif(static_analysis, triaged)


def write_sarif(output_dir: Path) -> Path:
    """Build the SARIF doc and write it to ``<output_dir>/findings.sarif``."""
    sarif = build_sarif(output_dir)
    out_path = output_dir / "findings.sarif"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(sarif, indent=2))
    return out_path
