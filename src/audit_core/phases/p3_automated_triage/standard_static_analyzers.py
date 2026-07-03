"""
Phase 3.1.1 — Standard Static Analyzers

Runs Layer 1–4 static analysis tools, parses their output into
structured findings, and writes ``static-analysis.json``.

→ writes ``static-analysis.json``
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.models import (
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)
from audit_core.runner import log, run, save_raw, which

PHASE = "3.1.1"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── path-filter helpers ────────────────────────────────────────────────────

def _build_filter_paths(scope: dict) -> list[str]:
    """Build ``--filter-paths`` list from scope.json ``outOfScope``."""
    out = scope.get("outOfScope", [])
    return [p for p in out if p] if out else []


def _filter_paths_arg(filters: list[str]) -> list[str]:
    """Return slither ``--filter-paths`` args or empty list."""
    if not filters:
        return []
    return ["--filter-paths", "|".join(filters)]


# ── slither ────────────────────────────────────────────────────────────────

def _parse_slither_json(raw: str) -> list[StaticAnalysisFinding]:
    """Parse slither JSON output into findings."""
    findings: list[StaticAnalysisFinding] = []
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return findings

    if isinstance(data, dict):
        detectors = data.get("results", {}).get("detectors", [])
    elif isinstance(data, list):
        detectors = data
    else:
        return findings

    for det in detectors:
        desc = det.get("description", "").strip()
        elements = det.get("elements", [])
        src_file = ""
        src_line = 0
        if elements:
            src_map = elements[0].get("source_mapping", {})
            src_file = src_map.get("filename_relative", "")
            lines = src_map.get("lines", [])
            if lines:
                src_line = lines[0]
        findings.append(StaticAnalysisFinding(
            detector=det.get("check", ""),
            severity=det.get("impact", ""),
            file=src_file,
            line=src_line,
            description=desc[:500],
            confidence=det.get("confidence", ""),
        ))

    return findings


def run_slither(
    repo: Path,
    path_filters: list[str],
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``slither . --json -`` and parse findings."""
    cmd = ["slither", ".", "--json", "-"]
    cmd += _filter_paths_arg(path_filters)
    cmd += ["--no-fail"]

    _log(f"slither {' '.join(cmd[1:])}")
    result = run(cmd, cwd=repo)

    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, "slither-full", combined)

    findings = _parse_slither_json(result.stdout)
    _log(f"slither: {len(findings)} findings")

    return StaticAnalysisRun(
        tool="slither",
        command=" ".join(cmd),
        pathFilters=path_filters,
        findings=findings,
    )


# ── aderyn ─────────────────────────────────────────────────────────────────

def _parse_aderyn_json(raw: str) -> list[StaticAnalysisFinding]:
    """Parse aderyn JSON output into findings."""
    findings: list[StaticAnalysisFinding] = []
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return findings

    for severity_key in ("high_issues", "low_issues"):
        issues = data.get(severity_key, {})
        if isinstance(issues, dict):
            issues = issues.get("issues", [])
        elif not isinstance(issues, list):
            continue
        sev = "High" if "high" in severity_key else "Low"
        for issue in issues:
            instances = issue.get("instances", [{}])
            title = issue.get("title", "")
            detector = issue.get("detector_name", title)
            for inst in instances:
                src = inst.get("src", "")
                parts = src.split(":")
                file_path = parts[0] if parts else ""
                line_no = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
                findings.append(StaticAnalysisFinding(
                    detector=detector,
                    severity=sev,
                    file=file_path,
                    line=line_no,
                    description=title[:500],
                    confidence="",
                ))

    return findings


def run_aderyn(
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``aderyn . --output json`` and parse findings."""
    out_file = repo / "aderyn-report.json"
    cmd = ["aderyn", ".", "--output", str(out_file)]

    _log("aderyn .")
    result = run(cmd, cwd=repo)

    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, "aderyn", combined)

    raw_json = ""
    if out_file.is_file():
        raw_json = out_file.read_text()
        save_raw(output_dir, "aderyn-report", raw_json)

    findings = _parse_aderyn_json(raw_json)
    _log(f"aderyn: {len(findings)} findings")

    return StaticAnalysisRun(
        tool="aderyn",
        command=" ".join(cmd),
        pathFilters=[],
        findings=findings,
    )


# ── wake ───────────────────────────────────────────────────────────────────

_WAKE_LINE_RE = re.compile(
    r"^(?P<severity>Warning|Info|Error):\s*(?P<detector>\S+)\s+"
    r"(?P<file>[^\s:]+):(?P<line>\d+)",
)


def _parse_wake_text(raw: str) -> list[StaticAnalysisFinding]:
    """Parse wake detect text output."""
    findings: list[StaticAnalysisFinding] = []
    for line in raw.splitlines():
        m = _WAKE_LINE_RE.match(line)
        if m:
            findings.append(StaticAnalysisFinding(
                detector=m.group("detector"),
                severity=m.group("severity"),
                file=m.group("file"),
                line=int(m.group("line")),
                description=line.strip()[:500],
                confidence="",
            ))
    return findings


def run_wake(
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``wake detect`` and parse findings."""
    cmd = ["wake", "detect"]

    _log("wake detect")
    result = run(cmd, cwd=repo)

    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, "wake-detect", combined)

    findings = _parse_wake_text(combined)
    _log(f"wake: {len(findings)} findings")

    return StaticAnalysisRun(
        tool="wake",
        command=" ".join(cmd),
        pathFilters=[],
        findings=findings,
    )


# ── solhint ────────────────────────────────────────────────────────────────

_SOLHINT_LINE_RE = re.compile(
    r"^\s*(?P<file>[^\s:]+):(?P<line>\d+):\d+:\s*(?P<severity>\w+)\s+(?P<desc>.+?)"
    r"\s+(?P<detector>\S+)\s*$",
)


def _parse_solhint_text(raw: str) -> list[StaticAnalysisFinding]:
    """Parse solhint text output (legacy fallback)."""
    findings: list[StaticAnalysisFinding] = []
    for line in raw.splitlines():
        m = _SOLHINT_LINE_RE.match(line)
        if m:
            findings.append(StaticAnalysisFinding(
                detector=m.group("detector"),
                severity=m.group("severity"),
                file=m.group("file"),
                line=int(m.group("line")),
                description=m.group("desc").strip()[:500],
                confidence="",
            ))
    return findings


_SOLHINT_SEV_MAP: dict[int, str] = {
    1: "warning",
    2: "error",
}


def _parse_solhint_json(raw: str) -> list[StaticAnalysisFinding]:
    """Parse solhint ``--formatter json`` output."""
    findings: list[StaticAnalysisFinding] = []
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return findings

    if not isinstance(data, list):
        return findings

    for file_entry in data:
        filepath = file_entry.get("filePath", "")
        for msg in file_entry.get("messages", []):
            sev_num = msg.get("severity", 0)
            findings.append(StaticAnalysisFinding(
                detector=msg.get("ruleId", ""),
                severity=_SOLHINT_SEV_MAP.get(sev_num, str(sev_num)),
                file=filepath,
                line=msg.get("line", 0),
                description=msg.get("message", "")[:500],
                confidence="",
            ))

    return findings


def run_solhint(
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``solhint --formatter json 'contracts/**/*.sol'`` and parse findings."""
    cmd = ["solhint", "--formatter", "json", "contracts/**/*.sol"]

    _log("solhint --formatter json contracts/**/*.sol")
    result = run(cmd, cwd=repo)

    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, "solhint", combined)

    # Primary: JSON output
    findings = _parse_solhint_json(result.stdout)
    # Fallback: text output (if --formatter json unsupported)
    if not findings and result.stdout:
        findings = _parse_solhint_text(result.stdout)

    _log(f"solhint: {len(findings)} findings")

    return StaticAnalysisRun(
        tool="solhint",
        command=" ".join(cmd),
        pathFilters=[],
        findings=findings,
    )


# ── mythril ────────────────────────────────────────────────────────────────

def _parse_mythril_json(raw: str) -> list[StaticAnalysisFinding]:
    """Parse mythril --format json output."""
    findings: list[StaticAnalysisFinding] = []
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return findings

    issues = data if isinstance(data, list) else data.get("issues", [])
    for issue in issues:
        findings.append(StaticAnalysisFinding(
            detector=issue.get("title", ""),
            severity=issue.get("severity", ""),
            file=issue.get("filename", ""),
            line=issue.get("lineno", 0),
            description=issue.get("description", "")[:500],
            confidence="",
        ))
    return findings


def run_mythril(
    repo: Path,
    sol_files: list[str],
    *,
    output_dir: Path | None = None,
    max_targets: int = 10,
    timeout_per_target: int = 600,
) -> StaticAnalysisRun:
    """Run ``myth analyze`` on contracts and parse findings."""
    all_findings: list[StaticAnalysisFinding] = []
    targets = sol_files[:max_targets]
    if len(sol_files) > max_targets:
        _log(f"WARNING: mythril capped at {max_targets}/{len(sol_files)} files — {len(sol_files) - max_targets} files will NOT be analysed")

    for sol in targets:
        cmd = ["myth", "analyze", sol, "--execution-timeout", "300",
               "--solver-timeout", "60", "-o", "json"]
        _log(f"myth analyze {sol}")
        result = run(cmd, cwd=repo, timeout=timeout_per_target)

        combined = (result.stdout or "") + "\n" + (result.stderr or "")
        safe_name = Path(sol).stem
        save_raw(output_dir, f"mythril-{safe_name}", combined)

        all_findings.extend(_parse_mythril_json(result.stdout))

    _log(f"mythril: {len(all_findings)} findings across {len(targets)} files")

    return StaticAnalysisRun(
        tool="mythril",
        command="myth analyze <contracts>",
        pathFilters=[],
        findings=all_findings,
    )


# ── semgrep ────────────────────────────────────────────────────────────────

def _parse_semgrep_json(raw: str) -> list[StaticAnalysisFinding]:
    """Parse semgrep --json output."""
    findings: list[StaticAnalysisFinding] = []
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return findings

    for r in data.get("results", []):
        findings.append(StaticAnalysisFinding(
            detector=r.get("check_id", ""),
            severity=r.get("extra", {}).get("severity", ""),
            file=r.get("path", ""),
            line=r.get("start", {}).get("line", 0),
            description=r.get("extra", {}).get("message", "")[:500],
            confidence="",
        ))
    return findings


def run_semgrep(
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``semgrep --config p/smart-contracts --json`` and parse findings."""
    cmd = ["semgrep", "--config", "p/smart-contracts", "--json", "."]

    _log("semgrep --config p/smart-contracts")
    result = run(cmd, cwd=repo)

    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, "semgrep", combined)

    findings = _parse_semgrep_json(result.stdout)
    _log(f"semgrep: {len(findings)} findings")

    return StaticAnalysisRun(
        tool="semgrep",
        command=" ".join(cmd),
        pathFilters=[],
        findings=findings,
    )


# ── 4naly3er ───────────────────────────────────────────────────────────────

_ANALYSER_SEV_RE = re.compile(
    r"^##\s+\[(?P<tag>[A-Z]+)-(?P<num>\d+)\]\s+(?P<title>.+)$",
    re.MULTILINE,
)

_ANALYSER_LOC_RE = re.compile(
    r"-\s+\*?\*?(?:Found in|File)?\*?\*?\s*`?(?P<file>[^\s`:]+\.sol)`?(?::(?P<line>\d+))?",
)

_ANALYSER_SEV_MAP: dict[str, str] = {
    "M": "Medium",
    "L": "Low",
    "NC": "Informational",
    "GAS": "Informational",
}


def _parse_4naly3er_md(raw: str) -> list[StaticAnalysisFinding]:
    """Parse 4naly3er markdown report into findings."""
    findings: list[StaticAnalysisFinding] = []
    sections = _ANALYSER_SEV_RE.split(raw)
    # sections: [pre, tag, num, title, body, tag, num, title, body, ...]
    i = 1
    while i + 3 <= len(sections):
        tag = sections[i]
        title = sections[i + 2]
        body = sections[i + 3] if i + 3 < len(sections) else ""
        severity = _ANALYSER_SEV_MAP.get(tag, "Informational")
        detector = f"4naly3er-{tag}-{sections[i + 1]}"
        for m in _ANALYSER_LOC_RE.finditer(body):
            findings.append(StaticAnalysisFinding(
                detector=detector,
                severity=severity,
                file=m.group("file"),
                line=int(m.group("line")) if m.group("line") else 0,
                description=title.strip()[:500],
                confidence="",
            ))
        if not _ANALYSER_LOC_RE.search(body):
            findings.append(StaticAnalysisFinding(
                detector=detector,
                severity=severity,
                file="",
                line=0,
                description=title.strip()[:500],
                confidence="",
            ))
        i += 4
    return findings


def run_4naly3er(
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``4naly3er`` and parse the markdown report."""
    cmd = ["4naly3er", str(repo)]

    _log("4naly3er")
    result = run(cmd, cwd=repo)

    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, "4naly3er", combined)

    findings = _parse_4naly3er_md(result.stdout or "")
    _log(f"4naly3er: {len(findings)} findings")

    return StaticAnalysisRun(
        tool="4naly3er",
        command=" ".join(cmd),
        pathFilters=[],
        findings=findings,
    )


# ── c4udit ─────────────────────────────────────────────────────────────────

_C4UDIT_LINE_RE = re.compile(
    r"^\s*\[(?P<sev>GAS|NC|LOW)\]\s+(?P<file>[^\s:]+):(?P<line>\d+)\s+(?P<desc>.+)$",
    re.MULTILINE,
)

_C4UDIT_SEV_MAP: dict[str, str] = {
    "LOW": "Low",
    "NC": "Informational",
    "GAS": "Informational",
}


def _parse_c4udit_text(raw: str) -> list[StaticAnalysisFinding]:
    """Parse c4udit text output into findings."""
    findings: list[StaticAnalysisFinding] = []
    for m in _C4UDIT_LINE_RE.finditer(raw):
        findings.append(StaticAnalysisFinding(
            detector=f"c4udit-{m.group('sev').lower()}",
            severity=_C4UDIT_SEV_MAP.get(m.group("sev"), "Informational"),
            file=m.group("file"),
            line=int(m.group("line")),
            description=m.group("desc").strip()[:500],
            confidence="",
        ))
    return findings


def run_c4udit(
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``c4udit`` and parse findings."""
    cmd = ["c4udit", str(repo)]

    _log("c4udit")
    result = run(cmd, cwd=repo)

    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, "c4udit", combined)

    findings = _parse_c4udit_text(combined)
    _log(f"c4udit: {len(findings)} findings")

    return StaticAnalysisRun(
        tool="c4udit",
        command=" ".join(cmd),
        pathFilters=[],
        findings=findings,
    )


# ── pyrometer ──────────────────────────────────────────────────────────────

_PYRO_LINE_RE = re.compile(
    r"(?P<severity>warn|error|info)\s*[:\[]\s*(?P<file>[^\s:]+\.sol):(?P<line>\d+)",
    re.IGNORECASE,
)

_PYRO_SEV_MAP: dict[str, str] = {
    "error": "High",
    "warn": "Medium",
    "info": "Low",
}


def _parse_pyrometer_text(raw: str) -> list[StaticAnalysisFinding]:
    """Parse pyrometer text output into findings."""
    findings: list[StaticAnalysisFinding] = []
    for m in _PYRO_LINE_RE.finditer(raw):
        # Get description from the rest of the line
        start = m.end()
        end = raw.find("\n", start)
        desc = raw[start:end].strip(" :-") if end > start else ""
        findings.append(StaticAnalysisFinding(
            detector="pyrometer",
            severity=_PYRO_SEV_MAP.get(m.group("severity").lower(), "Low"),
            file=m.group("file"),
            line=int(m.group("line")),
            description=desc[:500] if desc else "range analysis finding",
            confidence="",
        ))
    return findings


def run_pyrometer(
    repo: Path,
    sol_files: list[str],
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``pyrometer analyze`` on contracts and parse findings."""
    all_findings: list[StaticAnalysisFinding] = []
    targets = sol_files[:20]

    for sol in targets:
        cmd = ["pyrometer", "analyze", sol]
        _log(f"pyrometer analyze {sol}")
        result = run(cmd, cwd=repo, timeout=120)

        combined = (result.stdout or "") + "\n" + (result.stderr or "")
        safe_name = Path(sol).stem
        save_raw(output_dir, f"pyrometer-{safe_name}", combined)

        all_findings.extend(_parse_pyrometer_text(combined))

    _log(f"pyrometer: {len(all_findings)} findings across {len(targets)} files")

    return StaticAnalysisRun(
        tool="pyrometer",
        command="pyrometer analyze <contracts>",
        pathFilters=[],
        findings=all_findings,
    )


# ── slitherin (extra slither detectors) ────────────────────────────────────

#: Pessimistic Security slitherin detector names
SLITHERIN_DETECTORS = (
    "pess-reentrancy-via-modifier",
    "pess-msg-value-loop",
    "pess-double-entry-token",
    "pess-unprotected-initialize",
    "pess-arbitrary-call",
    "pess-readonly-reentrancy",
)


def run_slitherin(
    repo: Path,
    path_filters: list[str],
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run Slitherin detectors via ``slither --detect``."""
    detect_list = ",".join(SLITHERIN_DETECTORS)
    cmd = ["slither", ".", "--detect", detect_list, "--json", "-"]
    cmd += _filter_paths_arg(path_filters)
    cmd += ["--no-fail"]

    _log(f"slitherin ({len(SLITHERIN_DETECTORS)} detectors)")
    result = run(cmd, cwd=repo)

    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, "slitherin", combined)

    findings = _parse_slither_json(result.stdout)
    _log(f"slitherin: {len(findings)} findings")

    return StaticAnalysisRun(
        tool="slitherin",
        command=" ".join(cmd),
        pathFilters=path_filters,
        findings=findings,
    )


# ── olympix ────────────────────────────────────────────────────────────────


def _parse_olympix_json(raw: str) -> list[StaticAnalysisFinding]:
    """Parse olympix JSON output."""
    findings: list[StaticAnalysisFinding] = []
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return findings

    for item in data.get("findings", []):
        findings.append(StaticAnalysisFinding(
            detector=item.get("detector", ""),
            severity=item.get("severity", ""),
            file=item.get("file", ""),
            line=item.get("line", 0),
            description=item.get("description", "")[:500],
            confidence=item.get("confidence", ""),
        ))
    return findings


def run_olympix(
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``olympix analyze`` and parse JSON output."""
    json_path = (output_dir or repo) / "olympix.json"
    cmd = ["olympix", "analyze", ".", "--format", "json", "--output", str(json_path)]

    _log("olympix")
    result = run(cmd, cwd=repo)

    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, "olympix", combined)

    raw = ""
    if json_path.is_file():
        raw = json_path.read_text(errors="replace")
        save_raw(output_dir, "olympix-json", raw)

    findings = _parse_olympix_json(raw)
    _log(f"olympix: {len(findings)} findings")

    return StaticAnalysisRun(
        tool="olympix",
        command=" ".join(cmd),
        pathFilters=[],
        findings=findings,
    )


# ── orchestrator ───────────────────────────────────────────────────────────

#: Tools that can be skipped via --skip-tools
TOOL_NAMES = (
    "slither", "aderyn", "wake", "solhint",
    "mythril", "semgrep", "4naly3er", "c4udit",
    "pyrometer", "slitherin", "olympix",
)


def _in_scope_sol_files(repo: Path, scope: dict) -> list[str]:
    """Return list of in-scope .sol file paths relative to repo."""
    in_scope: list[str] = scope.get("inScope", [])
    out_scope: list[str] = scope.get("outOfScope", [])

    sol_files: list[str] = []
    for p in repo.rglob("*.sol"):
        rel = str(p.relative_to(repo))
        # skip test/lib/node_modules
        if any(seg in rel for seg in ("test/", "lib/", "node_modules/")):
            continue
        if out_scope and any(o in rel for o in out_scope):
            continue
        if in_scope and not any(s in rel for s in in_scope):
            continue
        sol_files.append(rel)

    return sorted(sol_files)


def _build_notes(threat_model: dict, attack_surface: dict) -> str:
    """Build notes string from threat model and attack surface context."""
    parts: list[str] = []

    risk_clusters = threat_model.get("riskClusters", [])
    if risk_clusters:
        names = [rc.get("name", "") for rc in risk_clusters if rc.get("name")]
        if names:
            parts.append(f"Risk clusters: {', '.join(names)}")

    bug_classes = threat_model.get("topBugClasses", [])
    if bug_classes:
        # Phase 2 serializes BugClass as {"bugClass", "rationale"}; tolerate a
        # plain string form too. Filter empties like the risk-cluster block.
        names = [
            bc.get("bugClass", "") if isinstance(bc, dict) else str(bc)
            for bc in bug_classes
        ]
        names = [n for n in names if n]
        if names:
            parts.append(f"Top bug classes: {', '.join(names)}")

    dep_types = [
        d.get("type", "") for d in attack_surface.get("dependencies", [])
        if d.get("type")
    ]
    if dep_types:
        parts.append(f"Dependency types: {', '.join(sorted(set(dep_types)))}")

    return "; ".join(parts)


# ── LLM-assisted custom Semgrep rule generation ───────────────────────────

_SOURCE_DIRS = ("src", "contracts", "solidity", "protocol")

_SEMGREP_RULES_LLM_SYSTEM = """\
You are a smart-contract security expert generating custom Semgrep rules \
for Solidity audits.

Given the contract source code, threat model, and attack surface, produce \
project-specific Semgrep rules that target the identified threat hypotheses \
and bug classes.  Each rule must be precise enough to avoid excessive false \
positives while catching specific vulnerability patterns in this codebase.

Return a JSON object:
{
  "rules": [
    {
      "id": "rule-id-kebab-case",
      "pattern": "semgrep pattern string",
      "message": "description of what this catches",
      "severity": "ERROR|WARNING|INFO",
      "metadata": {"category": "security", "confidence": "HIGH|MEDIUM|LOW"}
    }
  ]
}

Guidelines:
- Use Semgrep pattern syntax for Solidity (language: solidity).
- Focus on project-specific patterns, not generic ones already covered by \
p/smart-contracts.
- Reference specific function names, state variables, or patterns from the \
source.
- Include metavariables like $X, $FUNC, $ADDR for flexible matching.
- You may use "patterns" (list) or "pattern-either" (list) instead of a \
single "pattern" string when the rule needs multiple clauses.
- Severity: ERROR for high-impact issues, WARNING for medium, INFO for low.
- Generate 5-15 rules targeting the most critical threat hypotheses.
"""


def _find_source_root(repo: Path) -> Path:
    for d in _SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.sol")):
            return candidate
    return repo


def _collect_sources(repo: Path, *, max_chars: int = 120_000) -> str:
    """Concatenate in-scope Solidity source for the LLM prompt."""
    source_root = _find_source_root(repo)
    parts: list[str] = []
    total = 0
    for sol in sorted(source_root.rglob("*.sol")):
        if any(p in sol.parts for p in ("node_modules", "lib", "forge-std", "openzeppelin")):
            continue
        try:
            text = sol.read_text(errors="replace")
        except OSError:
            continue
        header = f"// ── {sol.relative_to(repo)} ──\n"
        if total + len(header) + len(text) > max_chars:
            break
        parts.append(header + text)
        total += len(header) + len(text)
    return "\n\n".join(parts)


def generate_semgrep_rules_llm(
    repo: Path,
    threat_model: dict,
    fingerprint: dict,
    attack_surface: dict,
    *,
    output_dir: Path | None = None,
) -> Path | None:
    """Generate custom Semgrep rules via LLM.

    Returns the path to the saved rules JSON file, or ``None`` on failure.
    """
    from audit_core.llm import available, complete_json

    if not available():
        _log("LLM backend not available, skipping custom rule generation")
        return None

    source_text = _collect_sources(repo)
    if not source_text:
        _log("no Solidity sources found for LLM rule generation")
        return None

    # ── build user prompt ───────────────────────────────────────────────
    user_parts = [f"## Solidity Source\n\n{source_text}"]

    if threat_model:
        hypotheses = threat_model.get("hypotheses", [])
        if hypotheses:
            user_parts.append(
                "## Threat Hypotheses\n\n```json\n"
                + json.dumps(hypotheses[:20], indent=2)[:8000]
                + "\n```"
            )
        bug_classes = threat_model.get("topBugClasses", [])
        if bug_classes:
            user_parts.append(f"## Top Bug Classes\n\n{json.dumps(bug_classes)}")

    if fingerprint:
        fp_summary = {
            k: fingerprint[k]
            for k in ("type", "standards", "patterns", "name")
            if k in fingerprint
        }
        if fp_summary:
            user_parts.append(
                "## Fingerprint\n\n```json\n"
                + json.dumps(fp_summary, indent=2)
                + "\n```"
            )

    if attack_surface:
        entry_points = attack_surface.get("entryPoints", [])
        if entry_points:
            user_parts.append(
                "## Entry Points\n\n```json\n"
                + json.dumps(entry_points[:20], indent=2)[:4000]
                + "\n```"
            )

    user_prompt = "\n\n".join(user_parts)

    try:
        result = complete_json(_SEMGREP_RULES_LLM_SYSTEM, user_prompt)
    except Exception:
        _log("LLM rule generation failed")
        return None

    raw_rules = result.get("rules", [])
    if not raw_rules:
        _log("LLM returned no rules")
        return None

    # ── normalise into valid semgrep rule objects ───────────────────────
    semgrep_rules: list[dict] = []
    for r in raw_rules:
        rule_id = r.get("id", "")
        if not rule_id:
            continue
        rule: dict = {
            "id": rule_id,
            "languages": ["solidity"],
            "severity": r.get("severity", "WARNING"),
            "message": r.get("message", ""),
            "metadata": r.get("metadata", {"category": "security"}),
        }
        if "patterns" in r:
            rule["patterns"] = r["patterns"]
        elif "pattern-either" in r:
            rule["pattern-either"] = r["pattern-either"]
        elif "pattern" in r:
            rule["pattern"] = r["pattern"]
        else:
            continue
        semgrep_rules.append(rule)

    if not semgrep_rules:
        _log("no valid rules after filtering")
        return None

    rules_data = {"rules": semgrep_rules}

    if not output_dir:
        return None

    rules_dir = output_dir / ".semgrep"
    rules_dir.mkdir(parents=True, exist_ok=True)
    rules_path = rules_dir / "custom-rules.json"
    rules_path.write_text(json.dumps(rules_data, indent=2))
    save_raw(output_dir, "llm-semgrep-rules", json.dumps(rules_data, indent=2))
    _log(f"wrote {len(semgrep_rules)} custom Semgrep rules to {rules_path}")
    return rules_path


def run_semgrep_custom(
    repo: Path,
    rules_path: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``semgrep`` with a custom rules file and parse findings."""
    cmd = ["semgrep", "--config", str(rules_path), "--json", "."]

    _log(f"semgrep --config {rules_path.name}")
    result = run(cmd, cwd=repo)

    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, "semgrep-custom", combined)

    findings = _parse_semgrep_json(result.stdout)
    _log(f"semgrep custom: {len(findings)} findings")

    return StaticAnalysisRun(
        tool="semgrep-custom",
        command=" ".join(cmd),
        pathFilters=[],
        findings=findings,
    )


def run_standard_static_analyzers(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    attack_surface: dict,
    threat_model: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    llm: bool = False,
) -> StaticAnalysis:
    """Phase 3.1.1 — run standard static analyzers.

    Executes Layer 1–4 tools, parses output, returns a
    :class:`StaticAnalysis` with all runs and findings.
    """
    _log("starting standard static analysis")

    path_filters = _build_filter_paths(scope)
    sol_files = _in_scope_sol_files(repo, scope)
    _log(f"in-scope .sol files: {len(sol_files)}")

    runs: list[StaticAnalysisRun] = []
    custom_rule_sets: list[str] = []

    # ── notes from threat model context ─────────────────────────────────
    notes = _build_notes(threat_model, attack_surface)

    if skip_tools:
        _log("skip_tools=True — skipping all external tools")
        return StaticAnalysis(runs=runs, customRuleSets=custom_rule_sets, notes=notes)

    # ── Layer 1: general-purpose ────────────────────────────────────────
    if which("slither"):
        runs.append(run_slither(repo, path_filters, output_dir=output_dir))
    else:
        _log("slither not found — skipping")

    if which("aderyn"):
        runs.append(run_aderyn(repo, output_dir=output_dir))
    else:
        _log("aderyn not found — skipping")

    if which("wake"):
        runs.append(run_wake(repo, output_dir=output_dir))
    else:
        _log("wake not found — skipping")

    if which("solhint"):
        runs.append(run_solhint(repo, output_dir=output_dir))
    else:
        _log("solhint not found — skipping")

    # ── Layer 3: research / specialized ─────────────────────────────────
    if which("myth"):
        runs.append(run_mythril(repo, sol_files, output_dir=output_dir))
    else:
        _log("mythril not found — skipping")

    # ── Layer 2: competition / specialised ─────────────────────────────
    if which("4naly3er"):
        runs.append(run_4naly3er(repo, output_dir=output_dir))
    else:
        _log("4naly3er not found — skipping")

    if which("c4udit"):
        runs.append(run_c4udit(repo, output_dir=output_dir))
    else:
        _log("c4udit not found — skipping")

    if which("pyrometer"):
        runs.append(run_pyrometer(repo, sol_files, output_dir=output_dir))
    else:
        _log("pyrometer not found — skipping")

    # Slitherin runs as a slither plugin — need slither present
    if which("slither"):
        runs.append(run_slitherin(repo, path_filters, output_dir=output_dir))

    # ── AI-native analyzers ─────────────────────────────────────────────
    if which("olympix"):
        runs.append(run_olympix(repo, output_dir=output_dir))
    else:
        _log("olympix not found — skipping")

    # ── Layer 4: meta-frameworks ────────────────────────────────────────
    if which("semgrep"):
        runs.append(run_semgrep(repo, output_dir=output_dir))
        custom_rule_sets.append("p/smart-contracts")
    else:
        _log("semgrep not found — skipping")

    # ── LLM-generated custom Semgrep rules ──────────────────────────────
    if llm:
        rules_path = generate_semgrep_rules_llm(
            repo, threat_model, fingerprint, attack_surface,
            output_dir=output_dir,
        )
        if rules_path and which("semgrep"):
            runs.append(run_semgrep_custom(repo, rules_path, output_dir=output_dir))
            custom_rule_sets.append("llm-custom")
        elif rules_path:
            _log("semgrep not found — custom rules saved but not executed")

    total = sum(len(r.findings) for r in runs)
    _log(f"total: {len(runs)} tools, {total} findings")

    result = StaticAnalysis(
        runs=runs,
        customRuleSets=custom_rule_sets,
        notes=notes,
    )

    # ── save summary ────────────────────────────────────────────────────
    summary_lines = [
        "=== Phase 3.1.1 — Standard Static Analyzers ===",
        "",
        f"Tools run: {len(runs)}",
        f"Total findings: {total}",
    ]
    for r in runs:
        summary_lines.append(f"  {r.tool}: {len(r.findings)} findings")
    summary_lines.append("")
    save_raw(output_dir, "phase-3.1.1-summary", "\n".join(summary_lines))

    return result
