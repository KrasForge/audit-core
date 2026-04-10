"""
Phase 3.1.3 — Bytecode / EVM Analysis

Runs bytecode-level tools (Heimdall, Mythril, Panoramix) on deployed
or compiled bytecodes, parses output into structured findings,
and appends ``runs[]`` entries to ``static-analysis.json``.

→ appends to ``static-analysis.json``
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

PHASE = "3.1.3"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── bytecode target helpers ────────────────────────────────────────────────

def _collect_bytecodes(
    repo: Path, scope: dict, fingerprint: dict,
) -> list[dict]:
    """Collect bytecode targets from scope and local artifacts.

    Returns a list of dicts with keys:
        - ``label``: human-friendly label (address or filename)
        - ``bytecode``: hex bytecode string
        - ``source``:   "scope" | "artifact"
    """
    targets: list[dict] = []

    # From scope.json chains[].addresses
    for chain in scope.get("chains", []):
        for addr in chain.get("addresses", []):
            if isinstance(addr, dict):
                adr = addr.get("address", "")
                label = addr.get("name", adr)
                bc = addr.get("bytecode", "")
            else:
                adr = addr
                label = str(addr)
                bc = ""
            if bc:
                targets.append({"label": label, "bytecode": bc, "source": "scope"})

    # From local build artifacts (Foundry out/ or Hardhat artifacts/)
    for artifacts_dir in (repo / "out", repo / "artifacts"):
        if not artifacts_dir.is_dir():
            continue
        for jf in artifacts_dir.rglob("*.json"):
            try:
                data = json.loads(jf.read_text())
            except (json.JSONDecodeError, OSError):
                continue
            bc = ""
            if isinstance(data, dict):
                # Foundry: .deployedBytecode.object or .bytecode.object
                dbc = data.get("deployedBytecode")
                if isinstance(dbc, dict):
                    bc = dbc.get("object", "")
                elif isinstance(dbc, str):
                    bc = dbc
                if not bc:
                    bco = data.get("bytecode")
                    if isinstance(bco, dict):
                        bc = bco.get("object", "")
                    elif isinstance(bco, str):
                        bc = bco
            if bc and len(bc) > 4:
                label = jf.stem
                targets.append({
                    "label": label, "bytecode": bc, "source": "artifact",
                })

    return targets


def _clean_hex(raw: str) -> str:
    """Strip 0x prefix and whitespace from a hex string."""
    cleaned = raw.strip()
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    return cleaned


# ── heimdall-rs ────────────────────────────────────────────────────────────

_HEIMDALL_ISSUE_RE = re.compile(
    r"(?P<severity>Warning|Error|Info):\s*(?P<desc>.+?)$",
    re.MULTILINE,
)


def _parse_heimdall_output(raw: str, label: str) -> list[StaticAnalysisFinding]:
    """Parse heimdall decompiled output for potential issues.

    Heimdall is primarily a decompiler, not a vulnerability scanner.
    We extract any Warning/Error lines and flag interesting patterns
    like delegatecall, selfdestruct, and unchecked calls.
    """
    findings: list[StaticAnalysisFinding] = []

    # Extract warning/error lines
    for m in _HEIMDALL_ISSUE_RE.finditer(raw):
        findings.append(StaticAnalysisFinding(
            detector="heimdall-decompile",
            severity=m.group("severity"),
            file=label,
            line=0,
            description=m.group("desc").strip()[:500],
            confidence="Low",
        ))

    # Flag dangerous opcodes in decompiled output
    dangerous_patterns = {
        "delegatecall": ("delegatecall-detected", "Medium",
                         "delegatecall found in decompiled bytecode"),
        "selfdestruct": ("selfdestruct-detected", "High",
                         "selfdestruct found in decompiled bytecode"),
        "suicide(": ("selfdestruct-detected", "High",
                     "suicide (deprecated selfdestruct) found in decompiled bytecode"),
        "callcode": ("callcode-detected", "Medium",
                     "callcode found in decompiled bytecode"),
    }
    lower = raw.lower()
    for pattern, (detector, severity, desc) in dangerous_patterns.items():
        if pattern in lower:
            findings.append(StaticAnalysisFinding(
                detector=detector,
                severity=severity,
                file=label,
                line=0,
                description=desc,
                confidence="Medium",
            ))

    return findings


def run_heimdall(
    bytecodes: list[dict],
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``heimdall decompile`` on each bytecode target."""
    all_findings: list[StaticAnalysisFinding] = []

    for target in bytecodes:
        label = target["label"]
        bc = _clean_hex(target["bytecode"])
        if not bc:
            continue

        cmd = ["heimdall", "decompile", bc]
        _log(f"heimdall decompile {label}")
        result = run(cmd, cwd=repo, timeout=120)

        combined = (result.stdout or "") + "\n" + (result.stderr or "")
        safe_label = re.sub(r"[^a-zA-Z0-9_-]", "_", label)
        save_raw(output_dir, f"heimdall-decompile-{safe_label}", combined)

        all_findings.extend(_parse_heimdall_output(combined, label))

    _log(f"heimdall: {len(all_findings)} findings across {len(bytecodes)} targets")

    return StaticAnalysisRun(
        tool="heimdall",
        command="heimdall decompile <bytecode>",
        pathFilters=[],
        findings=all_findings,
    )


# ── mythril bytecode mode ─────────────────────────────────────────────────

def _parse_mythril_json(raw: str) -> list[StaticAnalysisFinding]:
    """Parse mythril JSON output into findings."""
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


def run_mythril_bytecode(
    bytecodes: list[dict],
    repo: Path,
    *,
    output_dir: Path | None = None,
    max_targets: int = 5,
    timeout_per_target: int = 600,
) -> StaticAnalysisRun:
    """Run ``myth analyze --bin-runtime`` on bytecode targets."""
    all_findings: list[StaticAnalysisFinding] = []
    targets = bytecodes[:max_targets]
    if len(bytecodes) > max_targets:
        _log(f"WARNING: mythril-bytecode capped at {max_targets}/{len(bytecodes)} targets — {len(bytecodes) - max_targets} bytecodes will NOT be analysed")

    for target in targets:
        label = target["label"]
        bc = _clean_hex(target["bytecode"])
        if not bc:
            continue

        cmd = [
            "myth", "analyze", "--bin-runtime", bc,
            "--execution-timeout", "300",
            "--solver-timeout", "60",
            "-o", "json",
        ]
        _log(f"myth analyze --bin-runtime {label}")
        result = run(cmd, cwd=repo, timeout=timeout_per_target)

        combined = (result.stdout or "") + "\n" + (result.stderr or "")
        safe_label = re.sub(r"[^a-zA-Z0-9_-]", "_", label)
        save_raw(output_dir, f"mythril-bytecode-{safe_label}", combined)

        parsed = _parse_mythril_json(result.stdout)
        # Tag each finding with the bytecode label
        for f in parsed:
            if not f.file:
                f.file = label
        all_findings.extend(parsed)

    _log(f"mythril-bytecode: {len(all_findings)} findings across {len(targets)} targets")

    return StaticAnalysisRun(
        tool="mythril-bytecode",
        command="myth analyze --bin-runtime <bytecode>",
        pathFilters=[],
        findings=all_findings,
    )


# ── panoramix / dedaub ────────────────────────────────────────────────────

_PANORAMIX_ISSUE_PATTERNS: dict[str, tuple[str, str, str]] = {
    "delegatecall": ("delegatecall-detected", "Medium",
                     "delegatecall found in Panoramix decompilation"),
    "selfdestruct": ("selfdestruct-detected", "High",
                     "selfdestruct found in Panoramix decompilation"),
    "suicide": ("selfdestruct-detected", "High",
                "suicide opcode found in Panoramix decompilation"),
    "callcode": ("callcode-detected", "Medium",
                 "callcode found in Panoramix decompilation"),
    "tx.origin": ("tx-origin-usage", "Low",
                  "tx.origin usage found in Panoramix decompilation"),
}


def _parse_panoramix_output(raw: str, label: str) -> list[StaticAnalysisFinding]:
    """Parse panoramix pseudocode output for dangerous patterns."""
    findings: list[StaticAnalysisFinding] = []
    lower = raw.lower()

    for pattern, (detector, severity, desc) in _PANORAMIX_ISSUE_PATTERNS.items():
        if pattern in lower:
            findings.append(StaticAnalysisFinding(
                detector=detector,
                severity=severity,
                file=label,
                line=0,
                description=desc,
                confidence="Medium",
            ))

    return findings


def run_panoramix(
    bytecodes: list[dict],
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``panoramix`` decompiler on bytecodes and flag patterns."""
    all_findings: list[StaticAnalysisFinding] = []

    for target in bytecodes:
        label = target["label"]
        bc = _clean_hex(target["bytecode"])
        if not bc:
            continue

        cmd = ["panoramix", bc]
        _log(f"panoramix {label}")
        result = run(cmd, cwd=repo, timeout=120)

        combined = (result.stdout or "") + "\n" + (result.stderr or "")
        safe_label = re.sub(r"[^a-zA-Z0-9_-]", "_", label)
        save_raw(output_dir, f"panoramix-{safe_label}", combined)

        all_findings.extend(_parse_panoramix_output(combined, label))

    _log(f"panoramix: {len(all_findings)} findings across {len(bytecodes)} targets")

    return StaticAnalysisRun(
        tool="panoramix",
        command="panoramix <bytecode>",
        pathFilters=[],
        findings=all_findings,
    )


# ── orchestrator ───────────────────────────────────────────────────────────

#: Tools that can be skipped via --skip-tools
TOOL_NAMES = ("heimdall", "mythril", "panoramix", "evm-cfg-builder", "ethersolve")


# ── evm-cfg-builder ──────────────────────────────────────────────────────

_CFG_UNREACHABLE_RE = re.compile(
    r"unreachable\s+(?:block|code|basic[- ]block)",
    re.IGNORECASE,
)


def _parse_evm_cfg_output(raw: str, label: str) -> list[StaticAnalysisFinding]:
    """Parse evm-cfg-builder text output for unreachable code blocks."""
    findings: list[StaticAnalysisFinding] = []

    for m in _CFG_UNREACHABLE_RE.finditer(raw):
        start = max(0, m.start() - 80)
        end = min(len(raw), m.end() + 80)
        context = raw[start:end].replace("\n", " ").strip()
        findings.append(StaticAnalysisFinding(
            detector="unreachable-code",
            severity="Low",
            file=label,
            line=0,
            description=f"Unreachable code block in bytecode: {context[:300]}",
            confidence="Medium",
        ))

    return findings


def run_evm_cfg_builder(
    bytecodes: list[dict],
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``evm-cfg-builder`` on bytecode targets."""
    all_findings: list[StaticAnalysisFinding] = []

    for target in bytecodes:
        label = target["label"]
        bc = _clean_hex(target["bytecode"])
        if not bc:
            continue

        cmd = ["evm-cfg-builder", bc]
        _log(f"evm-cfg-builder {label}")
        result = run(cmd, cwd=repo, timeout=120)

        combined = (result.stdout or "") + "\n" + (result.stderr or "")
        safe_label = re.sub(r"[^a-zA-Z0-9_-]", "_", label)
        save_raw(output_dir, f"evm-cfg-builder-{safe_label}", combined)

        all_findings.extend(_parse_evm_cfg_output(combined, label))

    _log(f"evm-cfg-builder: {len(all_findings)} findings across {len(bytecodes)} targets")

    return StaticAnalysisRun(
        tool="evm-cfg-builder",
        command="evm-cfg-builder <bytecode>",
        pathFilters=[],
        findings=all_findings,
    )


# ── ethersolve ──────────────────────────────────────────────────────────────

_ETHERSOLVE_UNRESOLVED_RE = re.compile(
    r"unresolved\s+jump",
    re.IGNORECASE,
)


def _parse_ethersolve_output(raw: str, label: str) -> list[StaticAnalysisFinding]:
    """Parse ethersolve output for unresolved jumps."""
    findings: list[StaticAnalysisFinding] = []

    for m in _ETHERSOLVE_UNRESOLVED_RE.finditer(raw):
        start = max(0, m.start() - 80)
        end = min(len(raw), m.end() + 80)
        context = raw[start:end].replace("\n", " ").strip()
        findings.append(StaticAnalysisFinding(
            detector="unresolved-jump",
            severity="Medium",
            file=label,
            line=0,
            description=f"Unresolved jump target in bytecode: {context[:300]}",
            confidence="Low",
        ))

    return findings


def run_ethersolve(
    bytecodes: list[dict],
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``ethersolve`` on bytecode targets."""
    all_findings: list[StaticAnalysisFinding] = []

    for target in bytecodes:
        label = target["label"]
        bc = _clean_hex(target["bytecode"])
        if not bc:
            continue

        cmd = ["ethersolve", "-r", bc, "-o", "dot"]
        _log(f"ethersolve {label}")
        result = run(cmd, cwd=repo, timeout=120)

        combined = (result.stdout or "") + "\n" + (result.stderr or "")
        safe_label = re.sub(r"[^a-zA-Z0-9_-]", "_", label)
        save_raw(output_dir, f"ethersolve-{safe_label}", combined)

        all_findings.extend(_parse_ethersolve_output(combined, label))

    _log(f"ethersolve: {len(all_findings)} findings across {len(bytecodes)} targets")

    return StaticAnalysisRun(
        tool="ethersolve",
        command="ethersolve -r <bytecode> -o dot",
        pathFilters=[],
        findings=all_findings,
    )


def _build_notes(
    fingerprint: dict, attack_surface: dict,
) -> str:
    """Build notes from bytecode-analysis context."""
    parts: list[str] = []

    ercs = fingerprint.get("ercsDetected", [])
    if ercs:
        parts.append(f"ERCs detected: {', '.join(str(e) for e in ercs)}")

    deps = attack_surface.get("dependencies", [])
    proxy_deps = [
        d.get("name", d.get("type", ""))
        for d in deps
        if "proxy" in str(d.get("type", "")).lower()
        or "delegate" in str(d.get("type", "")).lower()
    ]
    if proxy_deps:
        parts.append(f"Proxy/delegate deps: {', '.join(proxy_deps)}")

    return "; ".join(parts)


def run_bytecode_evm_analysis(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    attack_surface: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> StaticAnalysis:
    """Phase 3.1.3 — run bytecode / EVM analysis tools.

    Executes Heimdall, Mythril (bytecode mode), and Panoramix
    on collected bytecodes. Returns a :class:`StaticAnalysis` with
    runs and findings.
    """
    _log("starting bytecode / EVM analysis")

    bytecodes = _collect_bytecodes(repo, scope, fingerprint)
    _log(f"bytecode targets: {len(bytecodes)}")

    notes = _build_notes(fingerprint, attack_surface)
    runs: list[StaticAnalysisRun] = []

    if skip_tools:
        _log("skip_tools=True — skipping all external tools")
        return StaticAnalysis(runs=runs, notes=notes)

    if not bytecodes:
        _log("no bytecode targets found — nothing to analyze")
        return StaticAnalysis(runs=runs, notes=notes)

    # ── Heimdall-rs ─────────────────────────────────────────────────────
    if which("heimdall"):
        runs.append(run_heimdall(bytecodes, repo, output_dir=output_dir))
    else:
        _log("heimdall not found — skipping")

    # ── Mythril bytecode mode ───────────────────────────────────────────
    if which("myth"):
        runs.append(run_mythril_bytecode(bytecodes, repo, output_dir=output_dir))
    else:
        _log("mythril not found — skipping")

    # ── Panoramix ───────────────────────────────────────────────────────
    if which("panoramix"):
        runs.append(run_panoramix(bytecodes, repo, output_dir=output_dir))
    else:
        _log("panoramix not found — skipping")

    # ── EVM CFG Builder ─────────────────────────────────────────────────
    if which("evm-cfg-builder"):
        runs.append(run_evm_cfg_builder(bytecodes, repo, output_dir=output_dir))
    else:
        _log("evm-cfg-builder not found — skipping")

    # ── EtherSolve ──────────────────────────────────────────────────────
    if which("ethersolve"):
        runs.append(run_ethersolve(bytecodes, repo, output_dir=output_dir))
    else:
        _log("ethersolve not found — skipping")

    total = sum(len(r.findings) for r in runs)
    _log(f"total: {len(runs)} tools, {total} findings")

    result = StaticAnalysis(runs=runs, notes=notes)

    # ── save summary ────────────────────────────────────────────────────
    summary_lines = [
        "=== Phase 3.1.3 — Bytecode / EVM Analysis ===",
        "",
        f"Bytecode targets: {len(bytecodes)}",
        f"Tools run: {len(runs)}",
        f"Total findings: {total}",
    ]
    for r in runs:
        summary_lines.append(f"  {r.tool}: {len(r.findings)} findings")
    summary_lines.append("")
    save_raw(output_dir, "phase-3.1.3-summary", "\n".join(summary_lines))

    return result
