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
    CrossContractGap,
    LockVulnerability,
    ReentrancyLockScope,
    SharedStateConflict,
    SorobanAuthFinding,
    SorobanAuthScope,
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)
from audit_core.runner import log, run, save_raw, which

PHASE = "3.1.1"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── canonical severity normalization (#1030) ───────────────────────────────
#
# Each tool speaks its own dialect (semgrep ERROR/WARNING/INFO, slither
# High/…, solhint error/warning, wake Warning/Error/Info, pyrometer High/Med/
# Low, …). Storing those raw strings in ``severity`` meant downstream triage
# could not compare or sort a finding from one tool against another. Every
# runner now routes its native label through the single ``_normalize_severity``
# function below, which maps it onto one canonical Title-case ladder —
# ``Critical`` > ``High`` > ``Medium`` > ``Low`` > ``Informational`` — while the
# original label is preserved on ``rawSeverity``.
#
# Title-case is deliberate: it is the form the p3 correlation code
# (``bytecode_evm_analysis._SEV_ORDER``) and the p8 report prep already speak,
# and the p3 ``triage_workflow`` lowercases before ranking, so one canonical
# form satisfies every consumer.

_CANONICAL_SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational")

# Tool-specific label → canonical. Linter-style tools (semgrep/wake) use a
# three-tier error/warning/info ladder; solhint is a pure style linter and is
# down-weighted a tier. Keys are lowercased before lookup.
_SEVERITY_BY_TOOL: dict[str, dict[str, str]] = {
    "semgrep": {"error": "High", "warning": "Medium", "info": "Low"},
    "wake": {"error": "High", "warning": "Medium", "info": "Low"},
    "solhint": {"error": "Medium", "warning": "Low", "info": "Informational"},
    "slither": {
        "high": "High", "medium": "Medium", "low": "Low",
        "informational": "Informational", "optimization": "Informational",
    },
    "aderyn": {
        "high": "High", "medium": "Medium", "low": "Low",
        "informational": "Informational",
    },
    "mythril": {
        "high": "High", "medium": "Medium", "low": "Low",
        "informational": "Informational",
    },
    "pyrometer": {"high": "High", "medium": "Medium", "low": "Low"},
    "olympix": {
        "critical": "Critical", "high": "High", "medium": "Medium",
        "low": "Low", "informational": "Informational",
    },
    "4naly3er": {
        "medium": "Medium", "low": "Low", "informational": "Informational",
    },
    "c4udit": {"low": "Low", "informational": "Informational"},
    "cargo-clippy": {"high": "High", "medium": "Medium", "low": "Low"},
    "cargo-audit": {
        "critical": "Critical", "high": "High", "medium": "Medium",
        "low": "Low", "informational": "Informational", "none": "Informational",
    },
}

# Fallback for any label not covered by a tool map (or an unknown tool). Covers
# the common spellings/synonyms seen across the ecosystem.
_SEVERITY_FALLBACK: dict[str, str] = {
    "critical": "Critical", "crit": "Critical",
    "high": "High",
    "medium": "Medium", "med": "Medium",
    "low": "Low",
    "informational": "Informational", "info": "Informational",
    "note": "Informational", "nc": "Informational",
    "optimization": "Informational", "gas": "Informational", "none": "Informational",
    "error": "High", "warning": "Medium", "warn": "Medium",
}


def _normalize_severity(tool: str, raw: str) -> str:
    """Map a tool's native severity label onto the canonical ladder.

    Returns one of :data:`_CANONICAL_SEVERITIES`, ``""`` when *raw* is empty
    (the tool emitted no severity), or ``"Medium"`` as a conservative default
    for an unrecognised non-empty label.
    """
    key = (raw or "").strip().lower()
    if not key:
        return ""
    tool_map = _SEVERITY_BY_TOOL.get(tool)
    if tool_map and key in tool_map:
        return tool_map[key]
    return _SEVERITY_FALLBACK.get(key, "Medium")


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


# ── Soroban / Rust path helpers ────────────────────────────────────────────

_RS_SOURCE_DIRS = ("contracts", "crates", "src", "programs")


def _find_rs_source_root(repo: Path) -> Path:
    """Find the first directory containing .rs files."""
    for d in _RS_SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.rs")):
            return candidate
    return repo


def _collect_rs_source_files(root: Path) -> list[Path]:
    """Collect .rs files under *root*, excluding ``target/``."""
    return sorted(
        p for p in root.rglob("*.rs")
        if "target" not in p.parts
    )


def _in_scope_rs_files(repo: Path, scope: dict) -> list[str]:
    """Return list of in-scope .rs file paths relative to repo."""
    in_scope: list[str] = scope.get("inScope", [])
    out_scope: list[str] = scope.get("outOfScope", [])

    rs_files: list[str] = []
    for p in repo.rglob("*.rs"):
        rel = str(p.relative_to(repo))
        if any(seg in rel for seg in ("target/", "test/", "tests/")):
            continue
        if out_scope and any(o in rel for o in out_scope):
            continue
        if in_scope and not any(s in rel for s in in_scope):
            continue
        rs_files.append(rel)

    return sorted(rs_files)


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
        raw_sev = det.get("impact", "")
        findings.append(StaticAnalysisFinding(
            detector=det.get("check", ""),
            severity=_normalize_severity("slither", raw_sev),
            rawSeverity=raw_sev,
            file=src_file,
            line=src_line,
            description=desc[:500],
            confidence=det.get("confidence", ""),
        ))

    return findings


def _run_meta(result: object) -> dict:
    """returnCode / status / error for a :class:`StaticAnalysisRun`, derived from a
    process result. A non-zero exit means the tool errored (e.g. a project that
    will not compile) — Phase 3.2 must not read that as a clean run. (#1027)"""
    rc = getattr(result, "returncode", None)
    failed = rc is not None and rc != 0
    return {
        "returnCode": rc,
        "status": "error" if failed else "ok",
        "error": (getattr(result, "stderr", "") or "").strip()[:200] if failed else "",
    }


def _worst_result(current: object, candidate: object) -> object:
    """Reduce a multi-target loop to the result that should drive run status.

    A failure (non-zero exit) on any target must not be masked by a later
    clean target, so the first errored result wins; otherwise the latest
    result is kept. Call as ``worst = _worst_result(worst, result)`` per
    iteration starting from ``None``. (#1654)"""
    cur_rc = getattr(current, "returncode", None)
    if cur_rc is not None and cur_rc != 0:
        return current
    return candidate


def run_slither(
    repo: Path,
    path_filters: list[str],
    *,
    output_dir: Path | None = None,
    scope: dict | None = None,
) -> StaticAnalysisRun:
    """Run ``slither . --json -`` and parse findings.

    When no ``.sol`` files exist under *repo* but *scope* contains on-chain
    addresses, falls back to ``slither <address> --etherscan-apikey`` so
    that address-only / bug-bounty engagements still get static analysis.
    """
    import os

    # Detect address-only mode: no Solidity sources in repo
    has_sol = any(True for _ in repo.rglob("*.sol"))
    addresses = _scope_addresses(scope or {}) if not has_sol else []

    if addresses:
        api_key = os.environ.get("ETHERSCAN_API_KEY", "")
        all_findings: list[StaticAnalysisFinding] = []
        commands: list[str] = []
        worst = None
        for address in addresses:
            cmd = ["slither", address, "--json", "-", "--no-fail"]
            if api_key:
                cmd += ["--etherscan-apikey", api_key]
            _log(f"slither (etherscan) {address}")
            result = run(cmd, cwd=repo)
            worst = _worst_result(worst, result)
            combined = (result.stdout or "") + "\n" + (result.stderr or "")
            save_raw(output_dir, f"slither-{address[:10]}", combined)
            all_findings.extend(_parse_slither_json(result.stdout))
            commands.append(" ".join(cmd[:3] + ["..."]))
        _log(f"slither (etherscan): {len(all_findings)} findings")
        return StaticAnalysisRun(
            **_run_meta(worst),
            tool="slither",
            command="; ".join(commands) or "slither <address>",
            pathFilters=path_filters,
            findings=all_findings,
        )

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
        **_run_meta(result),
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
    if not isinstance(data, dict):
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
                # aderyn emits contract_path + line_no; `src` is a byte-offset
                # source-map ("1234:20:0"), not "file:line", so splitting it
                # produced garbage file/line locations. (#1011)
                file_path = inst.get("contract_path", "")
                line_raw = inst.get("line_no", 0)
                try:
                    line_no = int(line_raw)
                except (TypeError, ValueError):
                    line_no = 0
                findings.append(StaticAnalysisFinding(
                    detector=detector,
                    severity=_normalize_severity("aderyn", sev),
                    rawSeverity=sev,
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
        **_run_meta(result),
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
            raw_sev = m.group("severity")
            findings.append(StaticAnalysisFinding(
                detector=m.group("detector"),
                severity=_normalize_severity("wake", raw_sev),
                rawSeverity=raw_sev,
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
        **_run_meta(result),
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
            raw_sev = m.group("severity")
            findings.append(StaticAnalysisFinding(
                detector=m.group("detector"),
                severity=_normalize_severity("solhint", raw_sev),
                rawSeverity=raw_sev,
                file=m.group("file"),
                line=int(m.group("line")),
                description=m.group("desc").strip()[:500],
                confidence="",
            ))
    return findings


_SOLHINT_SEV_MAP: dict[int, str] = {
    1: "warning",
    2: "error",
    3: "warning",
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
            raw_sev = _SOLHINT_SEV_MAP.get(sev_num, "warning")
            findings.append(StaticAnalysisFinding(
                detector=msg.get("ruleId", ""),
                severity=_normalize_severity("solhint", raw_sev),
                rawSeverity=raw_sev,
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
        **_run_meta(result),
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
        raw_sev = issue.get("severity", "")
        findings.append(StaticAnalysisFinding(
            detector=issue.get("title", ""),
            severity=_normalize_severity("mythril", raw_sev),
            rawSeverity=raw_sev,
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
    addresses: list[str] | None = None,
) -> StaticAnalysisRun:
    """Run ``myth analyze`` on contracts and parse findings.

    When *sol_files* is empty and *addresses* are provided, analyses each
    address on-chain via ``myth analyze -a <address>``.
    """
    all_findings: list[StaticAnalysisFinding] = []
    worst = None  # no run recorded when there are no targets to analyse

    # ── address-only / on-chain mode ────────────────────────────────────
    if not sol_files and addresses:
        for address in addresses[:max_targets]:
            cmd = ["myth", "analyze", "-a", address,
                   "--execution-timeout", "300",
                   "--solver-timeout", "60", "-o", "json"]
            _log(f"myth analyze -a {address}")
            result = run(cmd, cwd=repo, timeout=timeout_per_target)
            worst = _worst_result(worst, result)
            combined = (result.stdout or "") + "\n" + (result.stderr or "")
            save_raw(output_dir, f"mythril-{address[:10]}", combined)
            all_findings.extend(_parse_mythril_json(result.stdout))
        _log(f"mythril (on-chain): {len(all_findings)} findings")
        return StaticAnalysisRun(
            **_run_meta(worst),
            tool="mythril",
            command="myth analyze -a <address>",
            pathFilters=[],
            findings=all_findings,
        )

    # ── source-file mode ────────────────────────────────────────────────
    targets = sol_files[:max_targets]
    if len(sol_files) > max_targets:
        _log(f"WARNING: mythril capped at {max_targets}/{len(sol_files)} files — {len(sol_files) - max_targets} files will NOT be analysed")

    for sol in targets:
        cmd = ["myth", "analyze", sol, "--execution-timeout", "300",
               "--solver-timeout", "60", "-o", "json"]
        _log(f"myth analyze {sol}")
        result = run(cmd, cwd=repo, timeout=timeout_per_target)
        worst = _worst_result(worst, result)

        combined = (result.stdout or "") + "\n" + (result.stderr or "")
        safe_name = Path(sol).stem
        save_raw(output_dir, f"mythril-{safe_name}", combined)

        all_findings.extend(_parse_mythril_json(result.stdout))

    _log(f"mythril: {len(all_findings)} findings across {len(targets)} files")

    return StaticAnalysisRun(
        **_run_meta(worst),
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
    if not isinstance(data, dict):
        return findings

    for r in data.get("results", []):
        raw_sev = r.get("extra", {}).get("severity", "")
        findings.append(StaticAnalysisFinding(
            detector=r.get("check_id", ""),
            severity=_normalize_severity("semgrep", raw_sev),
            rawSeverity=raw_sev,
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
        **_run_meta(result),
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
        raw_sev = _ANALYSER_SEV_MAP.get(tag, "Informational")
        canon_sev = _normalize_severity("4naly3er", raw_sev)
        detector = f"4naly3er-{tag}-{sections[i + 1]}"
        for m in _ANALYSER_LOC_RE.finditer(body):
            findings.append(StaticAnalysisFinding(
                detector=detector,
                severity=canon_sev,
                rawSeverity=raw_sev,
                file=m.group("file"),
                line=int(m.group("line")) if m.group("line") else 0,
                description=title.strip()[:500],
                confidence="",
            ))
        if not _ANALYSER_LOC_RE.search(body):
            findings.append(StaticAnalysisFinding(
                detector=detector,
                severity=canon_sev,
                rawSeverity=raw_sev,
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
        **_run_meta(result),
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
        raw_sev = _C4UDIT_SEV_MAP.get(m.group("sev"), "Informational")
        findings.append(StaticAnalysisFinding(
            detector=f"c4udit-{m.group('sev').lower()}",
            severity=_normalize_severity("c4udit", raw_sev),
            rawSeverity=raw_sev,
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
        **_run_meta(result),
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
        raw_sev = _PYRO_SEV_MAP.get(m.group("severity").lower(), "Low")
        findings.append(StaticAnalysisFinding(
            detector="pyrometer",
            severity=_normalize_severity("pyrometer", raw_sev),
            rawSeverity=raw_sev,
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
    worst = None  # no run recorded when there are no targets to analyse
    targets = sol_files[:20]

    for sol in targets:
        cmd = ["pyrometer", "analyze", sol]
        _log(f"pyrometer analyze {sol}")
        result = run(cmd, cwd=repo, timeout=120)
        worst = _worst_result(worst, result)

        combined = (result.stdout or "") + "\n" + (result.stderr or "")
        safe_name = Path(sol).stem
        save_raw(output_dir, f"pyrometer-{safe_name}", combined)

        all_findings.extend(_parse_pyrometer_text(combined))

    _log(f"pyrometer: {len(all_findings)} findings across {len(targets)} files")

    return StaticAnalysisRun(
        **_run_meta(worst),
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
        **_run_meta(result),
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
    if not isinstance(data, dict):
        return findings

    for item in data.get("findings", []):
        raw_sev = item.get("severity", "")
        findings.append(StaticAnalysisFinding(
            detector=item.get("detector", ""),
            severity=_normalize_severity("olympix", raw_sev),
            rawSeverity=raw_sev,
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
        **_run_meta(result),
        tool="olympix",
        command=" ".join(cmd),
        pathFilters=[],
        findings=findings,
    )


# ── Soroban / Rust tool runners ───────────────────────────────────────────


def _parse_cargo_clippy_json(raw: str) -> list[StaticAnalysisFinding]:
    """Parse ``cargo clippy --message-format=json`` output (ndjson)."""
    findings: list[StaticAnalysisFinding] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except (json.JSONDecodeError, TypeError):
            continue
        if obj.get("reason") != "compiler-message":
            continue
        msg = obj.get("message", {})
        level = msg.get("level", "")
        if level not in ("warning", "error"):
            continue
        code = msg.get("code")
        detector = code.get("code", "") if isinstance(code, dict) else ""
        spans = msg.get("spans", [])
        src_file = ""
        src_line = 0
        if spans:
            primary = next((s for s in spans if s.get("is_primary")), spans[0])
            src_file = primary.get("file_name", "")
            src_line = primary.get("line_start", 0)
        sev = "High" if level == "error" else "Medium"
        findings.append(StaticAnalysisFinding(
            detector=detector or f"clippy-{level}",
            severity=_normalize_severity("cargo-clippy", sev),
            rawSeverity=sev,
            file=src_file,
            line=src_line,
            description=msg.get("message", "")[:500],
            confidence="",
        ))
    return findings


def run_cargo_clippy(
    repo: Path,
    *,
    output_dir: Path | None = None,
    manifest_path: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``cargo clippy --message-format=json`` and parse findings."""
    cmd = ["cargo", "clippy", "--message-format=json", "--", "-W", "clippy::all"]
    if manifest_path:
        cmd.insert(2, f"--manifest-path={manifest_path}")

    _log("cargo clippy")
    result = run(cmd, cwd=repo, timeout=300)

    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, "cargo-clippy", combined)

    findings = _parse_cargo_clippy_json(result.stdout or "")
    _log(f"cargo clippy: {len(findings)} findings")

    return StaticAnalysisRun(
        **_run_meta(result),
        tool="cargo-clippy",
        command=" ".join(cmd),
        pathFilters=[],
        findings=findings,
    )


def _parse_cargo_audit_json(raw: str) -> list[StaticAnalysisFinding]:
    """Parse ``cargo audit --json`` output."""
    findings: list[StaticAnalysisFinding] = []
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return findings
    if not isinstance(data, dict):
        return findings

    vulns = data.get("vulnerabilities", {})
    for v in vulns.get("list", []):
        advisory = v.get("advisory", {})
        pkg = v.get("package", {})
        raw_sev = advisory.get("severity", "") or ""
        sev = raw_sev.capitalize() or "Medium"
        findings.append(StaticAnalysisFinding(
            detector=advisory.get("id", ""),
            severity=_normalize_severity("cargo-audit", sev),
            rawSeverity=raw_sev,
            file=f"Cargo.lock ({pkg.get('name', '')} {pkg.get('version', '')})",
            line=0,
            description=advisory.get("title", "")[:500],
            confidence="",
        ))

    return findings


def run_cargo_audit(
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``cargo audit --json`` and parse findings."""
    cmd = ["cargo", "audit", "--json"]

    _log("cargo audit")
    result = run(cmd, cwd=repo, timeout=120)

    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, "cargo-audit", combined)

    findings = _parse_cargo_audit_json(result.stdout or "")
    _log(f"cargo audit: {len(findings)} findings")

    return StaticAnalysisRun(
        **_run_meta(result),
        tool="cargo-audit",
        command=" ".join(cmd),
        pathFilters=[],
        findings=findings,
    )


def _find_cargo_workspace_root(repo: Path) -> Path:
    """Return the deepest directory under *repo* that contains a workspace Cargo.toml.

    Walks breadth-first (max depth 4) looking for a Cargo.toml that declares
    ``[workspace]``.  Falls back to *repo* if none is found.
    """
    from collections import deque
    queue: deque[tuple[Path, int]] = deque([(repo, 0)])
    best: Path | None = None
    while queue:
        d, depth = queue.popleft()
        ct = d / "Cargo.toml"
        if ct.exists():
            try:
                text = ct.read_text(errors="replace")
                if "[workspace]" in text:
                    best = d
                    # don't recurse deeper than a found workspace
                    continue
            except OSError:
                pass
        if depth < 4:
            try:
                for child in sorted(d.iterdir()):
                    if child.is_dir() and not child.name.startswith("."):
                        queue.append((child, depth + 1))
            except OSError:
                pass
    return best or repo


def run_semgrep_rust(
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``semgrep`` with Rust rules and parse findings."""
    cmd = ["semgrep", "--config", "p/rust", "--json", "."]

    _log("semgrep --config p/rust")
    result = run(cmd, cwd=repo)

    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, "semgrep-rust", combined)

    findings = _parse_semgrep_json(result.stdout)
    _log(f"semgrep rust: {len(findings)} findings")

    return StaticAnalysisRun(
        **_run_meta(result),
        tool="semgrep-rust",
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
    "cargo-clippy", "cargo-audit", "semgrep-rust",
)


def _scope_addresses(scope: dict) -> list[str]:
    """Extract on-chain addresses from scope.json chains[] structure."""
    addresses: list[str] = []
    for chain in scope.get("chains", []):
        addrs = chain.get("addresses", {})
        if isinstance(addrs, dict):
            addresses.extend(v for v in addrs.values() if isinstance(v, str) and v)
        elif isinstance(addrs, list):
            addresses.extend(a for a in addrs if isinstance(a, str) and a)
    return addresses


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
        def _bc_name(bc: object) -> str:
            if isinstance(bc, dict):
                return bc.get("name") or bc.get("bugClass") or str(bc)
            return str(bc)
        names = [_bc_name(bc) for bc in bug_classes]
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

_SOROBAN_SEMGREP_RULES_LLM_SYSTEM = """\
You are a Soroban/Rust smart-contract security expert generating custom \
Semgrep rules for Soroban audits.

Given the Rust/Soroban source code, threat model, and attack surface, \
produce project-specific Semgrep rules that target the identified threat \
hypotheses and bug classes.  Each rule must be precise enough to avoid \
excessive false positives while catching specific vulnerability patterns \
in this codebase.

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
- Use Semgrep pattern syntax for Rust (language: rust).
- Focus on Soroban-specific patterns: missing require_auth, unsafe storage \
access, cross-contract invocation risks, TTL management, panic paths.
- Reference specific function names, types, or patterns from the source.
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


def _collect_soroban_sources(repo: Path, *, max_chars: int = 120_000) -> str:
    """Concatenate in-scope Rust/Soroban source for the LLM prompt."""
    rs_root = _find_rs_source_root(repo)
    parts: list[str] = []
    total = 0
    for rs in _collect_rs_source_files(rs_root):
        try:
            text = rs.read_text(errors="replace")
        except OSError:
            continue
        text = re.sub(
            r"#\[cfg\(test\)\]\s*mod\s+\w+\s*\{.*", "", text, flags=re.DOTALL,
        )
        header = f"// ── {rs.relative_to(repo)} ──\n"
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
    framework: str = "",
) -> Path | None:
    """Generate custom Semgrep rules via LLM.

    Returns the path to the saved rules JSON file, or ``None`` on failure.
    """
    from audit_core.llm import available, complete_json, model_for_task

    if not available():
        _log("LLM backend not available, skipping custom rule generation")
        return None

    is_soroban = "soroban" in framework.lower()

    if is_soroban:
        source_text = _collect_soroban_sources(repo)
        if not source_text:
            _log("no Rust/Soroban sources found for LLM rule generation")
            return None
        system_prompt = _SOROBAN_SEMGREP_RULES_LLM_SYSTEM
        source_label = "Rust / Soroban Source"
        rule_language = "rust"
    else:
        source_text = _collect_sources(repo)
        if not source_text:
            _log("no Solidity sources found for LLM rule generation")
            return None
        system_prompt = _SEMGREP_RULES_LLM_SYSTEM
        source_label = "Solidity Source"
        rule_language = "solidity"

    # ── build user prompt ───────────────────────────────────────────────
    user_parts = [f"## {source_label}\n\n{source_text}"]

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
        # AttackSurface has no `entryPoints`; the entry-point-bearing entries
        # live in `attackSurface` ({target, priority, rationale}). Keep
        # entryPoints as a defensive fallback for reviewQueue-shaped inputs.
        entry_points = (
            attack_surface.get("attackSurface")
            or attack_surface.get("entryPoints")
            or []
        )
        if entry_points:
            user_parts.append(
                "## Entry Points\n\n```json\n"
                + json.dumps(entry_points[:20], indent=2)[:4000]
                + "\n```"
            )

    user_prompt = "\n\n".join(user_parts)

    try:
        result = complete_json(
            system_prompt, user_prompt,
            model=model_for_task("semgrep_rules"),
        )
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
            "languages": [rule_language],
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
        **_run_meta(result),
        tool="semgrep-custom",
        command=" ".join(cmd),
        pathFilters=[],
        findings=findings,
    )


# ── reentrancy lock scope analysis ────────────────────────────────────────

_RE_COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.DOTALL)

_RE_CONTRACT = re.compile(
    r"\bcontract\s+(\w+)\s+(?:is\s+[^{]+)?\{",
)

_RE_FUNC_SIG = re.compile(
    r"\bfunction\s+(\w+)\s*\(([^)]*)\)\s+"
    r"((?:(?:\w+|returns\s*\([^)]*\))\s*)*)\{",
)

_RE_STATE_WRITE = re.compile(
    r"\b(\w+)\s*(?:\[[^\]]*\])?\s*(?:=|\+=|-=|\*=|/=)",
)

_RE_LOCK_OZ_STORAGE = re.compile(
    r"\b(?:ReentrancyGuard|nonReentrant|_locked|reentrancyGuardEntered)\b",
)

_RE_LOCK_MANUAL = re.compile(
    r"\b_status\s*!=\s*_ENTERED\b",
)

_RE_LOCK_TSTORE = re.compile(
    r"\b(?:tstore|tload)\b", re.IGNORECASE,
)

_RE_NON_REENTRANT_MOD = re.compile(
    r"\bnonReentrant\b",
)

_RE_DELEGATECALL = re.compile(
    r"\.delegatecall\b",
)

# Common non-state identifiers to exclude from write detection
_NON_STATE_VARS = frozenset({
    "memory", "calldata", "storage", "uint256", "uint128", "uint64",
    "uint32", "uint16", "uint8", "int256", "int128", "int64", "int32",
    "int16", "int8", "address", "bool", "bytes32", "bytes", "string",
    "i", "j", "k", "n", "len", "length", "result", "success",
    "data", "ret", "temp", "tmp", "err",
})


def _strip_comments(src: str) -> str:
    return _RE_COMMENT.sub("", src)


def _extract_contract_blocks(src: str) -> list[tuple[str, str]]:
    """Return [(contractName, contractBodyIncludingBraces), ...]."""
    results: list[tuple[str, str]] = []
    for m in _RE_CONTRACT.finditer(src):
        name = m.group(1)
        start = m.end() - 1
        depth = 0
        for i in range(start, len(src)):
            if src[i] == "{":
                depth += 1
            elif src[i] == "}":
                depth -= 1
                if depth == 0:
                    results.append((name, src[start : i + 1]))
                    break
    return results


def _extract_function_body(src: str, func_start_end: int) -> str:
    """Extract function body from the opening { to matching }."""
    depth = 0
    for i in range(func_start_end, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[func_start_end : i + 1]
    return ""


def _parse_functions(contract_body: str) -> list[dict]:
    """Parse functions in a contract body.

    Returns list of dicts with keys:
    name, qualifiers, body, guarded (bool), state_writes (set of var names).
    """
    functions: list[dict] = []
    for m in _RE_FUNC_SIG.finditer(contract_body):
        name = m.group(1)
        qualifiers = m.group(3)
        body = _extract_function_body(contract_body, m.end() - 1)
        if not body:
            continue

        # Determine visibility — skip pure/view since they don't write state
        qual_lower = qualifiers.lower()
        if "view" in qual_lower or "pure" in qual_lower:
            continue

        # Check reentrancy guard
        guarded = bool(_RE_NON_REENTRANT_MOD.search(qualifiers))
        if not guarded:
            guarded = bool(
                _RE_NON_REENTRANT_MOD.search(body)
                or _RE_LOCK_MANUAL.search(body)
                or _RE_LOCK_TSTORE.search(body)
            )

        # Detect state variable writes
        writes: set[str] = set()
        for wm in _RE_STATE_WRITE.finditer(body):
            var = wm.group(1)
            if var not in _NON_STATE_VARS and not var[0].isupper():
                writes.add(var)

        # Only include external/public state-mutating functions
        is_external = "external" in qual_lower or "public" in qual_lower
        is_internal = "internal" in qual_lower or "private" in qual_lower
        if is_internal:
            continue

        functions.append({
            "name": name,
            "qualifiers": qualifiers,
            "body": body,
            "guarded": guarded,
            "state_writes": writes,
            "is_external": is_external,
        })

    return functions


def _detect_lock_type(contract_body: str) -> str:
    """Detect the reentrancy lock type used in a contract."""
    if _RE_LOCK_TSTORE.search(contract_body):
        return "transient-storage-lock (TSTORE/TLOAD)"
    if _RE_LOCK_MANUAL.search(contract_body):
        return "OpenZeppelin ReentrancyGuard (manual _status check)"
    if re.search(r"\bReentrancyGuard\b", contract_body):
        return "OpenZeppelin ReentrancyGuard (storage)"
    if _RE_NON_REENTRANT_MOD.search(contract_body):
        return "nonReentrant modifier"
    if re.search(r"\b_locked\b", contract_body):
        return "bool lock (_locked)"
    return "none"


def _detect_lock_scope(contracts: list[tuple[str, str]]) -> str:
    """Determine if lock is per-contract or shared."""
    if len(contracts) <= 1:
        return "per-contract"
    # Check if multiple contracts share a lock via inheritance or common base
    lock_contracts = [
        name for name, body in contracts
        if _RE_LOCK_OZ_STORAGE.search(body)
        or _RE_LOCK_MANUAL.search(body)
        or _RE_LOCK_TSTORE.search(body)
    ]
    if len(lock_contracts) > 1:
        # Check for delegatecall which implies shared state
        for _, body in contracts:
            if _RE_DELEGATECALL.search(body):
                return "shared-via-delegatecall"
        return "per-contract (separate locks)"
    return "per-contract"


def _find_shared_state_conflicts(
    all_functions: list[dict],
) -> list[SharedStateConflict]:
    """Cross-reference guarded vs unguarded functions writing the same slots."""
    # Key slots by (contract, var): a bare var name would merge same-named but
    # distinct storage (`balances`, `owner`) across unrelated contracts into a
    # false cross-function-reentrancy conflict. Only same-contract writers of the
    # same slot are a real shared-state conflict. (#1031)
    slot_map: dict[tuple[str, str], dict[str, list[str]]] = {}
    for fn in all_functions:
        for var in fn["state_writes"]:
            entry = slot_map.setdefault((fn["contract"], var),
                                        {"guarded": [], "unguarded": []})
            key = "guarded" if fn["guarded"] else "unguarded"
            sig = f"{fn['contract']}.{fn['name']}()"
            if sig not in entry[key]:
                entry[key].append(sig)

    conflicts: list[SharedStateConflict] = []
    for (_contract, slot), writers in sorted(slot_map.items()):
        if writers["guarded"] and writers["unguarded"]:
            ug = writers["unguarded"]
            # A slot written both guarded and unguarded in the same contract is a
            # genuine cross-function reentrancy exposure — always high.
            risk = "high"
            note_parts = [
                f"{fn} modifies {slot} without reentrancy guard"
                for fn in ug
            ]
            conflicts.append(SharedStateConflict(
                slot=slot,
                guardedWriters=writers["guarded"],
                unguardedWriters=writers["unguarded"],
                risk=risk,
                note=" — ".join(note_parts)
                + " — cross-function reentrancy via callback in unguarded path",
            ))

    return conflicts


def _find_cross_contract_gaps(
    contract_functions: dict[str, list[dict]],
) -> list[CrossContractGap]:
    """Check if multiple contracts write the same state without shared locks."""
    # Build slot → {contract → guarded?}
    slot_contracts: dict[str, dict[str, bool]] = {}
    for contract_name, functions in contract_functions.items():
        for fn in functions:
            for var in fn["state_writes"]:
                entry = slot_contracts.setdefault(var, {})
                # If any function in the contract that writes this slot is guarded
                if contract_name not in entry:
                    entry[contract_name] = fn["guarded"]
                elif fn["guarded"]:
                    entry[contract_name] = True

    gaps: list[CrossContractGap] = []
    seen: set[tuple[str, str, str]] = set()
    for slot, contracts in sorted(slot_contracts.items()):
        contract_names = sorted(contracts.keys())
        if len(contract_names) < 2:
            continue
        for i, ca in enumerate(contract_names):
            for cb in contract_names[i + 1 :]:
                key = (ca, cb, slot)
                if key in seen:
                    continue
                seen.add(key)
                both_guarded = contracts[ca] and contracts[cb]
                if not both_guarded:
                    gaps.append(CrossContractGap(
                        contractA=ca,
                        contractB=cb,
                        sharedState=slot,
                        lockShared=False,
                        risk="high",
                        note=f"{ca} and {cb} both write {slot} but "
                        f"{'use separate' if contracts[ca] or contracts[cb] else 'lack'} "
                        f"reentrancy locks",
                    ))

    return gaps


# ── new behavioral checks ────────────────────────────────────────────────

_RE_EXTERNAL_CALL = re.compile(
    r"\.call\s*[\({]|\.delegatecall\s*\(|\.staticcall\s*\(|"
    r"\.transfer\s*\(|\.send\s*\(|"
    # interface-cast external call: IPool(addr).swap( — the ")" before the dot
    # hides it from the plain-receiver patterns, yet it is the most common
    # external-call / reentrancy vector. (#1012)
    r"\b[A-Z]\w*\s*\([^()]*\)\s*\.\s*\w+\s*\(|"
    # SafeERC20 helpers dispatch an external token call (token.safeTransfer…)
    r"\.\s*(?:safeTransfer|safeTransferFrom|safeApprove|"
    r"safeIncreaseAllowance|safeDecreaseAllowance)\s*\(",
)

_RE_TRY_CATCH = re.compile(
    r"\btry\b[^;]*\{",
)

_RE_UPGRADEABLE = re.compile(
    r"\b(?:UUPSUpgradeable|TransparentUpgradeableProxy|Initializable|"
    r"initializer|reinitializer|"
    r"upgradeTo|upgradeToAndCall|_authorizeUpgrade|"
    r"ERC1967Upgrade|StorageSlot\.getAddressSlot|"
    r"_implementation\b)",
)


def _detect_tstore_try_catch(
    contract_name: str,
    contract_body: str,
    functions: list[dict],
) -> list[LockVulnerability]:
    """Detect TSTORE-based lock with try/catch in guarded functions.

    When a TSTORE lock guards a function that uses try/catch around an
    external call, a controlled revert inside the try block can lead to
    lock bypass because the caller continues execution after catch while
    the callee's transient storage changes are reverted.
    """
    if not _RE_LOCK_TSTORE.search(contract_body):
        return []

    vulns: list[LockVulnerability] = []
    for fn in functions:
        if not fn["guarded"]:
            continue
        body = fn["body"]
        # Solidity try/catch always involves an external call, so the
        # try keyword alone is sufficient to detect this pattern.
        if _RE_TRY_CATCH.search(body):
            vulns.append(LockVulnerability(
                pattern="TSTORE-try-catch-bypass",
                contract=contract_name,
                function=f"{fn['name']}()",
                risk="high",
                note=f"{contract_name}.{fn['name']}() uses TSTORE lock with "
                f"try/catch around external call — callback within try block "
                f"may bypass transient storage lock via controlled revert",
            ))
    return vulns


def _detect_upgradeable_lock_risk(
    contracts: list[tuple[str, str]],
    all_sources: str,
) -> list[LockVulnerability]:
    """Detect storage-based reentrancy locks in upgradeable contracts.

    If the contract is upgradeable (proxy pattern) and uses a storage-based
    lock (bool, _status), a new implementation can omit the lock entirely.
    TSTORE locks are safe since transient storage resets each transaction.
    """
    vulns: list[LockVulnerability] = []
    for cname, cbody in contracts:
        # Test upgradeability per-contract: one UUPS/Initializable contract in
        # the repo must not flag every storage-locked contract as at risk. (#1013)
        if not _RE_UPGRADEABLE.search(cbody):
            continue
        lock = _detect_lock_type(cbody)
        if lock == "none":
            continue
        # TSTORE is per-transaction, safe across upgrades
        if "TSTORE" in lock:
            continue
        vulns.append(LockVulnerability(
            pattern="upgradeable-storage-lock",
            contract=cname,
            function="",
            risk="medium",
            note=f"{cname} uses {lock} but contract is upgradeable — "
            f"new implementation may omit or bypass the lock",
        ))
    return vulns


def _detect_unguarded_external_calls(
    all_functions: list[dict],
) -> list[LockVulnerability]:
    """Detect unguarded state-writing functions that also make external calls.

    These are the highest-risk reentrancy vectors: the external call is
    the entry point for reentrancy, and the state write is the exploitable
    effect.
    """
    vulns: list[LockVulnerability] = []
    for fn in all_functions:
        if fn["guarded"]:
            continue
        if not fn["state_writes"]:
            continue
        body = fn["body"]
        if _RE_EXTERNAL_CALL.search(body):
            slots = ", ".join(sorted(fn["state_writes"]))
            vulns.append(LockVulnerability(
                pattern="unguarded-external-call",
                contract=fn["contract"],
                function=f"{fn['name']}()",
                risk="critical",
                note=f"{fn['contract']}.{fn['name']}() makes external call "
                f"without reentrancy guard while writing state ({slots})",
            ))
    return vulns


# ── transient-storage accounting checks (EIP-1153) ────────────────────────

_RE_TSTORE_WRITE = re.compile(
    r"\btstore\s*\(\s*([^,]+?)\s*,\s*([^)]+?)\)", re.IGNORECASE)
_RE_TLOAD = re.compile(r"\btload\s*\(", re.IGNORECASE)
_RE_DECISION = re.compile(r"\brequire\s*\(|\bif\s*\(")
_ZERO_VALUES = frozenset({"0", "0x0", "0x00", "false"})


def _detect_dangling_transient(
    contract_name: str,
    contract_body: str,
) -> list[LockVulnerability]:
    """Detect transient (TSTORE) slots written non-zero but never cleared.

    EIP-1153 transient storage persists for the whole transaction, not just one
    call, so a slot set during one call and not reset leaks into later calls in
    the same transaction. A reentrancy lock that both sets ``tstore(slot, 1)``
    and clears ``tstore(slot, 0)`` is fine; a slot only ever written non-zero is
    dangling.
    """
    if not _RE_TSTORE_WRITE.search(contract_body):
        return []

    nonzero: dict[str, str] = {}
    cleared: set[str] = set()
    for m in _RE_TSTORE_WRITE.finditer(contract_body):
        slot = m.group(1).strip()
        val = m.group(2).strip()
        if val in _ZERO_VALUES:
            cleared.add(slot)
        else:
            nonzero.setdefault(slot, val)

    vulns: list[LockVulnerability] = []
    for slot in sorted(set(nonzero) - cleared):
        vulns.append(LockVulnerability(
            pattern="dangling-transient-state",
            contract=contract_name,
            function="",
            risk="medium",
            note=f"{contract_name} writes transient slot {slot} "
            f"(tstore({slot}, {nonzero[slot]})) but never clears it to zero; "
            "EIP-1153 transient storage survives the whole transaction, so the "
            "value leaks into later calls in the same tx (dangling transient "
            "state)",
        ))
    return vulns


def _detect_transient_accounting(
    contract_name: str,
    functions: list[dict],
) -> list[LockVulnerability]:
    """Detect stale or attacker-mutable transient reads in a function body.

    Two hazards: a ``tload`` performed *after* an external call reads a value a
    re-entrant callback may have overwritten (stale read); a ``tload`` that
    gates a ``require``/``if`` decision in a function that also makes an external
    call lets a nested call mutate the transient value the decision depends on.
    """
    vulns: list[LockVulnerability] = []
    for fn in functions:
        body = fn["body"]
        tloads = list(_RE_TLOAD.finditer(body))
        if not tloads:
            continue
        ext = _RE_EXTERNAL_CALL.search(body)
        if not ext:
            continue
        if any(t.start() > ext.start() for t in tloads):
            vulns.append(LockVulnerability(
                pattern="stale-transient-read",
                contract=contract_name,
                function=f"{fn['name']}()",
                risk="medium",
                note=f"{contract_name}.{fn['name']}() reads a transient value "
                "(tload) after an external call; a re-entrant callback can "
                "overwrite the transient slot earlier in the same tx, so the "
                "read observes stale or attacker-chosen data",
            ))
        elif _RE_DECISION.search(body):
            vulns.append(LockVulnerability(
                pattern="transient-gated-decision",
                contract=contract_name,
                function=f"{fn['name']}()",
                risk="high",
                note=f"{contract_name}.{fn['name']}() gates a require/if "
                "decision on a transient value (tload) while making an external "
                "call; a nested call can mutate the transient slot within the "
                "same tx and flip the accounting/authorization check",
            ))
    return vulns


def scan_reentrancy_lock_scope(
    repo: Path,
    scope: dict,
) -> ReentrancyLockScope:
    """Scan source code for reentrancy lock scope and coverage gaps.

    Identifies lock types, maps guarded vs unguarded functions,
    detects shared-state conflicts, and cross-contract lock gaps.
    """
    _log("starting reentrancy lock scope analysis")

    sol_rels = _in_scope_sol_files(repo, scope)
    if not sol_rels:
        _log("no in-scope .sol files found")
        return ReentrancyLockScope()

    # Parse all contracts and functions
    contract_functions: dict[str, list[dict]] = {}
    all_contracts: list[tuple[str, str]] = []
    lock_types_found: set[str] = set()
    all_sources: list[str] = []

    for rel in sol_rels:
        fpath = repo / rel
        try:
            raw = fpath.read_text(errors="replace")
        except OSError:
            continue

        src = _strip_comments(raw)
        if not src.strip():
            continue

        all_sources.append(src)

        contracts = _extract_contract_blocks(src)
        for cname, cbody in contracts:
            all_contracts.append((cname, cbody))

            lock = _detect_lock_type(cbody)
            if lock != "none":
                lock_types_found.add(lock)

            functions = _parse_functions(cbody)
            for fn in functions:
                fn["contract"] = cname
                fn["file"] = rel

            contract_functions.setdefault(cname, []).extend(functions)

    if not contract_functions:
        _log("no contracts found")
        return ReentrancyLockScope()

    # Flatten all functions
    all_functions: list[dict] = []
    for fns in contract_functions.values():
        all_functions.extend(fns)

    # Build guarded/unguarded lists
    guarded: list[str] = []
    unguarded: list[str] = []
    for fn in all_functions:
        sig = f"{fn['name']}()"
        if fn["guarded"]:
            if sig not in guarded:
                guarded.append(sig)
        else:
            if sig not in unguarded:
                unguarded.append(sig)

    # Find shared state conflicts
    conflicts = _find_shared_state_conflicts(all_functions)

    # Find cross-contract gaps
    cross_gaps = _find_cross_contract_gaps(contract_functions)

    # ── new behavioral checks ──────────────────────────────────────
    lock_vulns: list[LockVulnerability] = []

    # TSTORE + try/catch bypass, then transient-storage accounting hazards
    for cname, cbody in all_contracts:
        fns = contract_functions.get(cname, [])
        lock_vulns.extend(_detect_tstore_try_catch(cname, cbody, fns))
        lock_vulns.extend(_detect_dangling_transient(cname, cbody))
        lock_vulns.extend(_detect_transient_accounting(cname, fns))

    # Upgradeable contract + storage-based lock
    combined_src = "\n".join(all_sources)
    lock_vulns.extend(
        _detect_upgradeable_lock_risk(all_contracts, combined_src)
    )

    # Unguarded external calls with state writes
    lock_vulns.extend(_detect_unguarded_external_calls(all_functions))

    # Determine lock type and scope
    if lock_types_found:
        lock_type = " + ".join(sorted(lock_types_found))
    else:
        lock_type = "none detected"

    lock_scope = _detect_lock_scope(all_contracts)

    _log(
        f"done: lock={lock_type}, guarded={len(guarded)}, "
        f"unguarded={len(unguarded)}, conflicts={len(conflicts)}, "
        f"cross-contract gaps={len(cross_gaps)}, "
        f"lock vulns={len(lock_vulns)}"
    )

    return ReentrancyLockScope(
        lockType=lock_type,
        lockScope=lock_scope,
        guarded=sorted(guarded),
        unguarded=sorted(unguarded),
        sharedStateConflicts=conflicts,
        crossContractGaps=cross_gaps,
        lockVulnerabilities=lock_vulns,
    )


# ── Soroban authorization scope analysis ──────────────────────────────────

_RE_RS_PUB_FN = re.compile(
    r"\bpub\s+fn\s+(\w+)\s*\(([^)]*)\)",
)

_RE_RS_REQUIRE_AUTH = re.compile(
    r"(?:require_auth|require_auth_for_args)\b",
)

_RE_RS_STORAGE_WRITE = re.compile(
    r"\b(?:env\.storage\(\)|storage)\s*\.\s*(?:persistent|temporary|instance)\s*\(\)\s*\.\s*set\b",
)

_RE_RS_CROSS_CONTRACT = re.compile(
    r"\bclient\.\w+\(|env\.invoke_contract\b",
)

_RE_RS_ADMIN_SET = re.compile(
    r"\bfn\s+(?:set_admin|transfer_admin|initialize)\b",
)


def _parse_soroban_functions(
    file_path: str,
    src: str,
) -> list[dict]:
    """Parse pub fn signatures in Soroban Rust source.

    Returns list of dicts with keys: name, file, has_auth, has_storage_write,
    has_cross_contract, has_env.
    """
    # Strip test modules
    cleaned = re.sub(
        r"#\[cfg\(test\)\]\s*mod\s+\w+\s*\{.*", "", src, flags=re.DOTALL,
    )
    functions: list[dict] = []
    for m in _RE_RS_PUB_FN.finditer(cleaned):
        name = m.group(1)
        params = m.group(2)
        # Find the function body — scan for balanced braces
        start = src.find("{", m.end())
        if start == -1:
            continue
        depth = 0
        end = start
        for i in range(start, len(src)):
            if src[i] == "{":
                depth += 1
            elif src[i] == "}":
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
        body = src[start:end]

        has_env = "env" in params.lower() or "Env" in params
        has_auth = bool(_RE_RS_REQUIRE_AUTH.search(body))
        has_storage_write = bool(_RE_RS_STORAGE_WRITE.search(body))
        has_cross_contract = bool(_RE_RS_CROSS_CONTRACT.search(body))

        functions.append({
            "name": name,
            "file": file_path,
            "has_env": has_env,
            "has_auth": has_auth,
            "has_storage_write": has_storage_write,
            "has_cross_contract": has_cross_contract,
        })

    return functions


def scan_soroban_auth_scope(
    repo: Path,
    scope: dict,
) -> SorobanAuthScope:
    """Scan Soroban Rust source for authorization coverage gaps.

    Identifies public functions with and without require_auth,
    storage-writing functions lacking auth, and cross-contract call risks.
    """
    _log("starting Soroban auth scope analysis")

    rs_files = _in_scope_rs_files(repo, scope)
    if not rs_files:
        _log("no in-scope .rs files found")
        return SorobanAuthScope()

    all_functions: list[dict] = []
    for rel in rs_files:
        fpath = repo / rel
        try:
            raw = fpath.read_text(errors="replace")
        except OSError:
            continue
        functions = _parse_soroban_functions(rel, raw)
        all_functions.extend(functions)

    if not all_functions:
        _log("no public functions found")
        return SorobanAuthScope()

    guarded: list[str] = []
    unguarded: list[str] = []
    findings: list[SorobanAuthFinding] = []

    for fn in all_functions:
        sig = f"{fn['name']}()"
        if fn["has_auth"]:
            if sig not in guarded:
                guarded.append(sig)
        else:
            if sig not in unguarded:
                unguarded.append(sig)

        # Storage write without auth
        if fn["has_storage_write"] and not fn["has_auth"] and fn["has_env"]:
            findings.append(SorobanAuthFinding(
                pattern="storage-write-no-auth",
                contract=fn["file"],
                function=sig,
                risk="high",
                note=f"{fn['name']}() writes to storage without require_auth",
            ))

        # Cross-contract call without auth
        if fn["has_cross_contract"] and not fn["has_auth"] and fn["has_env"]:
            findings.append(SorobanAuthFinding(
                pattern="cross-contract-no-auth",
                contract=fn["file"],
                function=sig,
                risk="medium",
                note=f"{fn['name']}() makes cross-contract call without require_auth",
            ))

    _log(
        f"done: guarded={len(guarded)}, unguarded={len(unguarded)}, "
        f"findings={len(findings)}"
    )

    return SorobanAuthScope(
        guarded=sorted(guarded),
        unguarded=sorted(unguarded),
        authFindings=findings,
    )


def run_standard_static_analyzers(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    attack_surface: dict,
    threat_model: dict,
    *,
    environment: dict | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    llm: bool = False,
) -> StaticAnalysis:
    """Phase 3.1.1 — run standard static analyzers.

    Executes Layer 1–4 tools, parses output, returns a
    :class:`StaticAnalysis` with all runs and findings.
    """
    _log("starting standard static analysis")

    # Framework lives on Environment (detect_framework → environment.json), not
    # the Fingerprint — reading it off the fingerprint always came back empty,
    # so is_soroban was always False and the Rust/Soroban analyzers never ran.
    # Read environment first, then fingerprint, then scope.target.framework;
    # substring match, consistent with the P1 dispatchers. (#1010)
    framework = (
        (environment or {}).get("framework")
        or fingerprint.get("framework")
        or scope.get("target", {}).get("framework")
        or ""
    ).lower()
    is_soroban = "soroban" in framework

    path_filters = _build_filter_paths(scope)
    sol_files = _in_scope_sol_files(repo, scope)
    rs_files = _in_scope_rs_files(repo, scope) if is_soroban else []
    _log(f"in-scope .sol files: {len(sol_files)}, .rs files: {len(rs_files)}")

    runs: list[StaticAnalysisRun] = []
    custom_rule_sets: list[str] = []

    # ── notes from threat model context ─────────────────────────────────
    notes = _build_notes(threat_model, attack_surface)

    # ── Source-only scope analysis (no external tool) ───────────────────
    reentrancy_lock_scope = ReentrancyLockScope()
    soroban_auth_scope = SorobanAuthScope()

    if is_soroban:
        soroban_auth_scope = scan_soroban_auth_scope(repo, scope)
    else:
        reentrancy_lock_scope = scan_reentrancy_lock_scope(repo, scope)

    if skip_tools:
        _log("skip_tools=True — skipping all external tools")
        return StaticAnalysis(
            runs=runs,
            customRuleSets=custom_rule_sets,
            reentrancyLockScope=reentrancy_lock_scope,
            sorobanAuthScope=soroban_auth_scope,
            notes=notes,
            # No scanner ran → an empty finding set is "unknown", not clean. (#1279)
            degraded=True,
        )

    if is_soroban:
        # ── Soroban / Rust tools ────────────────────────────────────────
        cargo_root = _find_cargo_workspace_root(repo)
        if cargo_root != repo:
            _log(f"detected Cargo workspace root: {cargo_root}")
        if which("cargo"):
            runs.append(run_cargo_clippy(cargo_root, output_dir=output_dir))
        else:
            _log("cargo not found — skipping clippy")

        if which("cargo") or which("cargo-audit"):
            runs.append(run_cargo_audit(cargo_root, output_dir=output_dir))
        else:
            _log("cargo / cargo-audit not found — skipping audit")

        if which("semgrep"):
            runs.append(run_semgrep_rust(cargo_root, output_dir=output_dir))
            custom_rule_sets.append("p/rust")
        else:
            _log("semgrep not found — skipping")

    else:
        # ── Solidity tools ──────────────────────────────────────────────
        # Layer 1: general-purpose
        if which("slither"):
            runs.append(run_slither(repo, path_filters, output_dir=output_dir, scope=scope))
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

        # Layer 3: research / specialized
        if which("myth"):
            addr_targets = _scope_addresses(scope) if not sol_files else []
            runs.append(run_mythril(repo, sol_files, addresses=addr_targets, output_dir=output_dir))
        else:
            _log("mythril not found — skipping")

        # Layer 2: competition / specialised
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

        # AI-native analyzers
        if which("olympix"):
            runs.append(run_olympix(repo, output_dir=output_dir))
        else:
            _log("olympix not found — skipping")

        # Layer 4: meta-frameworks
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
            framework=framework,
        )
        if rules_path and which("semgrep"):
            runs.append(run_semgrep_custom(repo, rules_path, output_dir=output_dir))
            custom_rule_sets.append("llm-custom")
        elif rules_path:
            _log("semgrep not found — custom rules saved but not executed")

    # ── normalize wrapped-tool lints into the code-hygiene class (#1592) ──
    # Route the already-produced Slither / Solhint / SMTChecker hygiene lints
    # (dead-code, unused-*, events-*, deprecated-standards, assert targets, style
    # / naming) into one LOW-severity code-hygiene view (taxonomy class 34),
    # deduped against the raw tool output. Never re-runs a detector.
    from audit_core.phases.p3_automated_triage.code_hygiene_scan import (
        normalize_run as normalize_code_hygiene_run,
    )
    hygiene_run = normalize_code_hygiene_run(runs)
    if hygiene_run.findings:
        runs.append(hygiene_run)

    total = sum(len(r.findings) for r in runs)
    _log(f"total: {len(runs)} tools, {total} findings")

    result = StaticAnalysis(
        runs=runs,
        customRuleSets=custom_rule_sets,
        reentrancyLockScope=reentrancy_lock_scope,
        sorobanAuthScope=soroban_auth_scope,
        notes=notes,
        # Degraded when not a single scanner executed successfully — no runs at
        # all, or every run errored out (#1027 status). A clean run (a scanner
        # ran and simply found nothing) keeps degraded=False. (#1279)
        degraded=not any(r.status != "error" for r in runs),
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
