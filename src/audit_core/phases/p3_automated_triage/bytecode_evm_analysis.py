"""
Phase 3.1.3 — Bytecode / EVM Analysis

Runs bytecode-level tools (Heimdall, Mythril, Panoramix) on deployed
or compiled bytecodes, parses output into structured findings,
and appends ``runs[]`` entries to ``static-analysis.json``.

→ appends to ``static-analysis.json``
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from math import log2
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
TOOL_NAMES = ("heimdall", "mythril", "panoramix", "evm-cfg-builder", "ethersolve",
              "whatsabi", "evmole", "ethpector", "opcode-frequency",
              "bytecode-similarity", "create2-metamorphic")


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


# ── whatsabi ────────────────────────────────────────────────────────────────

_WHATSABI_PROXY_RE = re.compile(
    r'"(?:isProxy|proxied)":\s*true',
    re.IGNORECASE,
)


def _parse_whatsabi_output(raw: str, label: str) -> list[StaticAnalysisFinding]:
    """Parse whatsabi JSON output for proxy patterns and selector mismatches."""
    findings: list[StaticAnalysisFinding] = []

    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        # Fall back to regex scanning if JSON parse fails
        if _WHATSABI_PROXY_RE.search(raw):
            findings.append(StaticAnalysisFinding(
                detector="whatsabi-proxy",
                severity="Informational",
                file=label,
                line=0,
                description=f"Proxy pattern detected in bytecode for {label}",
                confidence="High",
            ))
        return findings

    # Proxy detection
    if data.get("isProxy") or data.get("proxied"):
        findings.append(StaticAnalysisFinding(
            detector="whatsabi-proxy",
            severity="Informational",
            file=label,
            line=0,
            description=f"Proxy contract detected: {label}",
            confidence="High",
        ))

    # Selectors with no resolved name indicate unverified/custom functions
    selectors = data.get("selectors", data.get("abi", []))
    unresolved = 0
    if isinstance(selectors, list):
        for entry in selectors:
            if isinstance(entry, str) and len(entry) == 10:
                # Raw selector without resolved name
                unresolved += 1
            elif isinstance(entry, dict) and not entry.get("name"):
                unresolved += 1
    if unresolved > 0:
        findings.append(StaticAnalysisFinding(
            detector="whatsabi-unresolved-selectors",
            severity="Informational",
            file=label,
            line=0,
            description=(
                f"{unresolved} unresolved function selector(s) in {label} — "
                "may indicate custom or obfuscated functions"
            ),
            confidence="Medium",
        ))

    return findings


def run_whatsabi(
    bytecodes: list[dict],
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``whatsabi`` via npx to extract ABIs from unverified bytecode."""
    all_findings: list[StaticAnalysisFinding] = []

    for target in bytecodes:
        label = target["label"]
        bc = _clean_hex(target["bytecode"])
        if not bc:
            continue

        hex_bc = bc if bc.startswith("0x") else f"0x{bc}"
        cmd = ["npx", "--yes", "@shazow/whatsabi", hex_bc]
        _log(f"whatsabi {label}")
        result = run(cmd, cwd=repo, timeout=60)

        combined = (result.stdout or "") + "\n" + (result.stderr or "")
        safe_label = re.sub(r"[^a-zA-Z0-9_-]", "_", label)
        save_raw(output_dir, f"whatsabi-{safe_label}", combined)

        all_findings.extend(_parse_whatsabi_output(result.stdout or "", label))

    _log(f"whatsabi: {len(all_findings)} findings across {len(bytecodes)} targets")

    return StaticAnalysisRun(
        tool="whatsabi",
        command="npx @shazow/whatsabi <bytecode>",
        pathFilters=[],
        findings=all_findings,
    )


# ── evmole ──────────────────────────────────────────────────────────────────


def _parse_evmole_output(raw: str, label: str) -> list[StaticAnalysisFinding]:
    """Parse evmole output for function selectors and mutability."""
    findings: list[StaticAnalysisFinding] = []

    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        data = None

    payable_count = 0
    total_selectors = 0

    if isinstance(data, dict):
        selectors = data.get("selectors", [])
        mutability = data.get("mutability", {})
        total_selectors = len(selectors)
        for sel in selectors:
            sel_hex = sel if isinstance(sel, str) else sel.get("selector", "")
            mut = mutability.get(sel_hex, "")
            if mut == "payable":
                payable_count += 1
    elif isinstance(data, list):
        total_selectors = len(data)
        for entry in data:
            if isinstance(entry, dict) and entry.get("mutability") == "payable":
                payable_count += 1
    else:
        lines = [ln.strip() for ln in raw.strip().splitlines() if ln.strip()]
        total_selectors = len(lines)
        for line in lines:
            if "payable" in line.lower():
                payable_count += 1

    if total_selectors > 0:
        findings.append(StaticAnalysisFinding(
            detector="evmole-selectors",
            severity="Informational",
            file=label,
            line=0,
            description=f"{total_selectors} function selector(s) extracted from bytecode",
            confidence="High",
        ))

    if payable_count > 0:
        findings.append(StaticAnalysisFinding(
            detector="evmole-payable",
            severity="Low",
            file=label,
            line=0,
            description=(
                f"{payable_count} payable function(s) detected — "
                "review ETH handling logic"
            ),
            confidence="High",
        ))

    return findings


def run_evmole(
    bytecodes: list[dict],
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``evmole`` to extract selectors, arg types and mutability."""
    all_findings: list[StaticAnalysisFinding] = []

    for target in bytecodes:
        label = target["label"]
        bc = _clean_hex(target["bytecode"])
        if not bc:
            continue

        hex_bc = bc if bc.startswith("0x") else f"0x{bc}"
        cmd = ["evmole", "-c", hex_bc, "--format", "json"]
        _log(f"evmole {label}")
        result = run(cmd, cwd=repo, timeout=60)

        combined = (result.stdout or "") + "\n" + (result.stderr or "")
        safe_label = re.sub(r"[^a-zA-Z0-9_-]", "_", label)
        save_raw(output_dir, f"evmole-{safe_label}", combined)

        all_findings.extend(_parse_evmole_output(result.stdout or "", label))

    _log(f"evmole: {len(all_findings)} findings across {len(bytecodes)} targets")

    return StaticAnalysisRun(
        tool="evmole",
        command="evmole -c <bytecode> --format json",
        pathFilters=[],
        findings=all_findings,
    )


# ── ethpector ───────────────────────────────────────────────────────────────


def _parse_ethpector_output(raw: str, label: str) -> list[StaticAnalysisFinding]:
    """Parse ethpector JSON output for classification and proxy patterns."""
    findings: list[StaticAnalysisFinding] = []

    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return findings

    # Contract classification
    classification = data.get("classification", data.get("type", ""))
    if classification:
        findings.append(StaticAnalysisFinding(
            detector="ethpector-classification",
            severity="Informational",
            file=label,
            line=0,
            description=f"Contract classified as: {classification}",
            confidence="High",
        ))

    # Proxy detection
    proxy_info = data.get("proxy", data.get("isProxy", False))
    if proxy_info:
        impl = ""
        if isinstance(proxy_info, dict):
            impl = proxy_info.get("implementation", "")
        desc = f"Proxy contract detected in {label}"
        if impl:
            desc += f" — implementation: {impl}"
        findings.append(StaticAnalysisFinding(
            detector="ethpector-proxy",
            severity="Medium",
            file=label,
            line=0,
            description=desc,
            confidence="High",
        ))

    # Sender constraints (access control)
    constraints = data.get("senderConstraints", data.get("access_control", []))
    if constraints:
        count = len(constraints) if isinstance(constraints, list) else 1
        findings.append(StaticAnalysisFinding(
            detector="ethpector-access-control",
            severity="Informational",
            file=label,
            line=0,
            description=(
                f"{count} sender constraint(s) / access control check(s) detected"
            ),
            confidence="Medium",
        ))

    # Storage slots
    storage = data.get("storage", data.get("storageLayout", []))
    if storage:
        count = len(storage) if isinstance(storage, list) else 1
        findings.append(StaticAnalysisFinding(
            detector="ethpector-storage",
            severity="Informational",
            file=label,
            line=0,
            description=f"{count} storage slot(s) inferred from bytecode",
            confidence="Medium",
        ))

    return findings


def run_ethpector(
    bytecodes: list[dict],
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``ethpector`` for contract classification from bytecode."""
    all_findings: list[StaticAnalysisFinding] = []

    for target in bytecodes:
        label = target["label"]
        bc = _clean_hex(target["bytecode"])
        if not bc:
            continue

        hex_bc = bc if bc.startswith("0x") else f"0x{bc}"
        cmd = ["ethpector", "--bytecode", hex_bc, "-o", "json"]
        _log(f"ethpector {label}")
        result = run(cmd, cwd=repo, timeout=120)

        combined = (result.stdout or "") + "\n" + (result.stderr or "")
        safe_label = re.sub(r"[^a-zA-Z0-9_-]", "_", label)
        save_raw(output_dir, f"ethpector-{safe_label}", combined)

        all_findings.extend(_parse_ethpector_output(result.stdout or "", label))

    _log(f"ethpector: {len(all_findings)} findings across {len(bytecodes)} targets")

    return StaticAnalysisRun(
        tool="ethpector",
        command="ethpector --bytecode <bytecode> -o json",
        pathFilters=[],
        findings=all_findings,
    )


# ── opcode frequency analysis (pure Python) ────────────────────────────────

_OPCODE_NAMES: dict[int, str] = {
    0x00: "STOP", 0x01: "ADD", 0x02: "MUL", 0x03: "SUB", 0x04: "DIV",
    0x05: "SDIV", 0x06: "MOD", 0x07: "SMOD", 0x08: "ADDMOD", 0x09: "MULMOD",
    0x0a: "EXP", 0x0b: "SIGNEXTEND",
    0x10: "LT", 0x11: "GT", 0x12: "SLT", 0x13: "SGT", 0x14: "EQ",
    0x15: "ISZERO", 0x16: "AND", 0x17: "OR", 0x18: "XOR", 0x19: "NOT",
    0x1a: "BYTE", 0x1b: "SHL", 0x1c: "SHR", 0x1d: "SAR",
    0x20: "SHA3",
    0x30: "ADDRESS", 0x31: "BALANCE", 0x32: "ORIGIN", 0x33: "CALLER",
    0x34: "CALLVALUE", 0x35: "CALLDATALOAD", 0x36: "CALLDATASIZE",
    0x37: "CALLDATACOPY", 0x38: "CODESIZE", 0x39: "CODECOPY",
    0x3a: "GASPRICE", 0x3b: "EXTCODESIZE", 0x3c: "EXTCODECOPY",
    0x3d: "RETURNDATASIZE", 0x3e: "RETURNDATACOPY", 0x3f: "EXTCODEHASH",
    0x40: "BLOCKHASH", 0x41: "COINBASE", 0x42: "TIMESTAMP", 0x43: "NUMBER",
    0x44: "PREVRANDAO", 0x45: "GASLIMIT", 0x46: "CHAINID",
    0x47: "SELFBALANCE", 0x48: "BASEFEE",
    0x50: "POP", 0x51: "MLOAD", 0x52: "MSTORE", 0x53: "MSTORE8",
    0x54: "SLOAD", 0x55: "SSTORE", 0x56: "JUMP", 0x57: "JUMPI",
    0x58: "PC", 0x59: "MSIZE", 0x5a: "GAS", 0x5b: "JUMPDEST",
    0x5c: "TLOAD", 0x5d: "TSTORE", 0x5f: "PUSH0",
    0xf0: "CREATE", 0xf1: "CALL", 0xf2: "CALLCODE", 0xf3: "RETURN",
    0xf4: "DELEGATECALL", 0xf5: "CREATE2",
    0xfa: "STATICCALL", 0xfd: "REVERT", 0xfe: "INVALID", 0xff: "SELFDESTRUCT",
}
for _i in range(32):
    _OPCODE_NAMES[0x60 + _i] = f"PUSH{_i + 1}"
for _i in range(16):
    _OPCODE_NAMES[0x80 + _i] = f"DUP{_i + 1}"
for _i in range(16):
    _OPCODE_NAMES[0x90 + _i] = f"SWAP{_i + 1}"
for _i in range(5):
    _OPCODE_NAMES[0xa0 + _i] = f"LOG{_i}"


def _disassemble_opcodes(hex_bc: str) -> list[int]:
    """Disassemble hex bytecode into opcode bytes, skipping PUSH immediates."""
    try:
        bc = bytes.fromhex(_clean_hex(hex_bc))
    except ValueError:
        return []
    opcodes: list[int] = []
    i = 0
    while i < len(bc):
        op = bc[i]
        opcodes.append(op)
        if 0x60 <= op <= 0x7f:
            i += op - 0x5f  # skip PUSH immediate bytes
        i += 1
    return opcodes


def _opcode_name(op: int) -> str:
    """Return EVM opcode mnemonic for a given byte."""
    return _OPCODE_NAMES.get(op, f"UNKNOWN(0x{op:02x})")


#: Thresholds for opcode frequency flags
_SSTORE_DENSITY_THRESHOLD = 0.03  # 3% of opcodes
_EXTERNAL_CALL_THRESHOLD = 8
_GAS_HEAVY_OPS = frozenset({
    0x54, 0x55,  # SLOAD, SSTORE
    0x3b, 0x3c, 0x3f,  # EXTCODESIZE, EXTCODECOPY, EXTCODEHASH
    0x31,  # BALANCE
})


def run_opcode_frequency_analysis(
    bytecodes: list[dict],
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Disassemble bytecodes and analyse opcode frequency distribution."""
    all_findings: list[StaticAnalysisFinding] = []

    for target in bytecodes:
        label = target["label"]
        bc = target["bytecode"]
        if not bc:
            continue

        opcodes = _disassemble_opcodes(bc)
        if not opcodes:
            continue

        counts = Counter(opcodes)
        total = len(opcodes)
        unique = len(counts)

        # Shannon entropy
        entropy = 0.0
        for c in counts.values():
            if c > 0:
                p = c / total
                entropy -= p * log2(p)

        # Summary
        top5 = counts.most_common(5)
        top5_str = ", ".join(f"{_opcode_name(op)}={n}" for op, n in top5)

        safe_label = re.sub(r"[^a-zA-Z0-9_-]", "_", label)
        save_raw(output_dir, f"opcode-freq-{safe_label}", "\n".join([
            f"total_opcodes={total}",
            f"unique_opcodes={unique}",
            f"entropy={entropy:.2f}",
            f"top5=[{top5_str}]",
            "",
            "Full distribution:",
        ] + [f"  {_opcode_name(op)}: {n}" for op, n in counts.most_common()]))

        all_findings.append(StaticAnalysisFinding(
            detector="opcode-frequency",
            severity="Informational",
            file=label,
            line=0,
            description=(
                f"Opcode profile: {total} opcodes, {unique} unique, "
                f"entropy={entropy:.2f}, top: {top5_str}"
            ),
            confidence="High",
        ))

        # High SSTORE density → gas bomb risk
        sstore_count = counts.get(0x55, 0)
        if total > 0 and sstore_count / total > _SSTORE_DENSITY_THRESHOLD:
            all_findings.append(StaticAnalysisFinding(
                detector="opcode-high-sstore-density",
                severity="Medium",
                file=label,
                line=0,
                description=(
                    f"High SSTORE density: {sstore_count}/{total} "
                    f"({sstore_count / total:.1%}) — potential gas bomb or DoS vector"
                ),
                confidence="Medium",
            ))

        # Heavy gas-consuming opcode ratio
        gas_heavy = sum(counts.get(op, 0) for op in _GAS_HEAVY_OPS)
        if total > 0 and gas_heavy / total > 0.08:
            all_findings.append(StaticAnalysisFinding(
                detector="opcode-gas-heavy",
                severity="Low",
                file=label,
                line=0,
                description=(
                    f"High gas-heavy opcode ratio: {gas_heavy}/{total} "
                    f"({gas_heavy / total:.1%}) — review for gas optimisation"
                ),
                confidence="Medium",
            ))

        # Many external calls → large interaction surface
        ext_calls = (
            counts.get(0xf1, 0)   # CALL
            + counts.get(0xfa, 0)  # STATICCALL
            + counts.get(0xf4, 0)  # DELEGATECALL
            + counts.get(0xf2, 0)  # CALLCODE
        )
        if ext_calls > _EXTERNAL_CALL_THRESHOLD:
            all_findings.append(StaticAnalysisFinding(
                detector="opcode-many-external-calls",
                severity="Low",
                file=label,
                line=0,
                description=(
                    f"{ext_calls} external call opcodes — "
                    "large interaction surface, review for reentrancy "
                    "and callback safety"
                ),
                confidence="Medium",
            ))

        # Low entropy → minimal proxy / packed contract
        if total > 20 and entropy < 2.5:
            all_findings.append(StaticAnalysisFinding(
                detector="opcode-low-entropy",
                severity="Informational",
                file=label,
                line=0,
                description=(
                    f"Low opcode entropy ({entropy:.2f}) — "
                    "may indicate minimal proxy, packed contract, or stub"
                ),
                confidence="Medium",
            ))

    _log(
        f"opcode-frequency: {len(all_findings)} findings "
        f"across {len(bytecodes)} targets"
    )

    return StaticAnalysisRun(
        tool="opcode-frequency",
        command="(built-in opcode frequency analysis)",
        pathFilters=[],
        findings=all_findings,
    )


# ── bytecode similarity / library detection (pure Python) ──────────────────


def _strip_metadata(hex_bc: str) -> str:
    """Strip Solidity CBOR metadata suffix from hex bytecode."""
    bc = _clean_hex(hex_bc)
    if len(bc) < 4:
        return bc
    # Last 2 bytes encode CBOR metadata length
    try:
        meta_len = int(bc[-4:], 16) * 2  # byte count → hex char count
    except ValueError:
        return bc
    if 0 < meta_len < len(bc) - 4:
        return bc[:-(meta_len + 4)]
    return bc


def run_bytecode_similarity(
    bytecodes: list[dict],
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Compute bytecode hashes and detect clones / minimal proxies."""
    all_findings: list[StaticAnalysisFinding] = []

    hashes: dict[str, list[str]] = {}  # code_hash → [labels]
    for target in bytecodes:
        label = target["label"]
        bc = _clean_hex(target["bytecode"])
        if not bc:
            continue

        full_hash = hashlib.sha256(bc.encode()).hexdigest()[:16]
        stripped = _strip_metadata(bc)
        code_hash = hashlib.sha256(stripped.encode()).hexdigest()[:16]

        hashes.setdefault(code_hash, []).append(label)

        size = len(bc) // 2  # bytes
        all_findings.append(StaticAnalysisFinding(
            detector="bytecode-hash",
            severity="Informational",
            file=label,
            line=0,
            description=(
                f"Bytecode hash: full={full_hash}, code-only={code_hash}, "
                f"size={size}B"
            ),
            confidence="High",
        ))

        # EIP-1167 minimal proxy clone detection
        if stripped.startswith("363d3d373d3d3d363d73"):
            all_findings.append(StaticAnalysisFinding(
                detector="bytecode-minimal-proxy",
                severity="Informational",
                file=label,
                line=0,
                description=f"EIP-1167 minimal proxy clone detected: {label}",
                confidence="High",
            ))

        # Very small bytecode (< 100 bytes) → likely proxy or stub
        if size < 100:
            all_findings.append(StaticAnalysisFinding(
                detector="bytecode-small",
                severity="Informational",
                file=label,
                line=0,
                description=(
                    f"Very small bytecode ({size}B) — "
                    "likely proxy, stub, or library"
                ),
                confidence="Medium",
            ))

    # Detect clones (identical code-only hash across targets)
    for code_hash, labels in hashes.items():
        if len(labels) > 1:
            all_findings.append(StaticAnalysisFinding(
                detector="bytecode-clone",
                severity="Low",
                file=labels[0],
                line=0,
                description=(
                    f"Identical code in {len(labels)} contracts "
                    f"(hash={code_hash}): {', '.join(labels[:10])}"
                ),
                confidence="High",
            ))

    summary_lines = [
        f"{t['label']}: {hashlib.sha256(_clean_hex(t['bytecode']).encode()).hexdigest()[:16]}"
        for t in bytecodes if t.get("bytecode")
    ]
    save_raw(
        output_dir, "bytecode-similarity",
        "\n".join(summary_lines) if summary_lines else "(no targets)",
    )

    _log(
        f"bytecode-similarity: {len(all_findings)} findings "
        f"across {len(bytecodes)} targets"
    )

    return StaticAnalysisRun(
        tool="bytecode-similarity",
        command="(built-in bytecode similarity analysis)",
        pathFilters=[],
        findings=all_findings,
    )


# ── CREATE2 / metamorphic detection (pure Python) ──────────────────────────


def run_create2_metamorphic_scan(
    bytecodes: list[dict],
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Scan bytecodes for CREATE2 + SELFDESTRUCT metamorphic patterns."""
    all_findings: list[StaticAnalysisFinding] = []

    for target in bytecodes:
        label = target["label"]
        bc = target["bytecode"]
        if not bc:
            continue

        opcodes = _disassemble_opcodes(bc)
        if not opcodes:
            continue

        opset = set(opcodes)
        has_create2 = 0xf5 in opset
        has_create = 0xf0 in opset
        has_selfdestruct = 0xff in opset
        has_delegatecall = 0xf4 in opset
        has_callcode = 0xf2 in opset

        # CREATE2 + SELFDESTRUCT → metamorphic contract
        if has_create2 and has_selfdestruct:
            all_findings.append(StaticAnalysisFinding(
                detector="metamorphic-create2-selfdestruct",
                severity="High",
                file=label,
                line=0,
                description=(
                    "CREATE2 + SELFDESTRUCT in same contract — "
                    "metamorphic pattern: contract can be destroyed and "
                    "redeployed with different code at the same address"
                ),
                confidence="High",
            ))

        # DELEGATECALL + SELFDESTRUCT → destructible proxy
        elif has_delegatecall and has_selfdestruct:
            all_findings.append(StaticAnalysisFinding(
                detector="metamorphic-delegatecall-selfdestruct",
                severity="High",
                file=label,
                line=0,
                description=(
                    "DELEGATECALL + SELFDESTRUCT — destructible proxy pattern: "
                    "implementation can trigger selfdestruct on the proxy"
                ),
                confidence="Medium",
            ))

        # CREATE + SELFDESTRUCT → factory with self-destructing children
        elif has_create and has_selfdestruct:
            all_findings.append(StaticAnalysisFinding(
                detector="metamorphic-create-selfdestruct",
                severity="Medium",
                file=label,
                line=0,
                description=(
                    "CREATE + SELFDESTRUCT — factory may deploy "
                    "self-destructing contracts, review for griefing "
                    "or fund-locking risks"
                ),
                confidence="Medium",
            ))

        # CREATE2 alone → factory (informational)
        elif has_create2:
            all_findings.append(StaticAnalysisFinding(
                detector="create2-factory",
                severity="Informational",
                file=label,
                line=0,
                description=(
                    "CREATE2 usage detected — deterministic deployment; "
                    "verify salt is not user-controllable for address "
                    "prediction attacks"
                ),
                confidence="High",
            ))

        # SELFDESTRUCT alone (no CREATE/CREATE2)
        if has_selfdestruct and not has_create2 and not has_create:
            all_findings.append(StaticAnalysisFinding(
                detector="selfdestruct-present",
                severity="Medium",
                file=label,
                line=0,
                description=(
                    "SELFDESTRUCT opcode present — contract can be "
                    "permanently destroyed; verify access control on "
                    "destruction path"
                ),
                confidence="High",
            ))

        # CALLCODE (deprecated, dangerous)
        if has_callcode:
            all_findings.append(StaticAnalysisFinding(
                detector="callcode-deprecated",
                severity="Medium",
                file=label,
                line=0,
                description=(
                    "CALLCODE opcode present (deprecated) — "
                    "should use DELEGATECALL instead; callcode retains "
                    "msg.sender of the caller which may cause "
                    "authorisation confusion"
                ),
                confidence="High",
            ))

    _log(
        f"create2-metamorphic: {len(all_findings)} findings "
        f"across {len(bytecodes)} targets"
    )

    return StaticAnalysisRun(
        tool="create2-metamorphic",
        command="(built-in CREATE2/metamorphic scan)",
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

    # ── WhatsABI (via npx) ──────────────────────────────────────────────
    if which("npx"):
        runs.append(run_whatsabi(bytecodes, repo, output_dir=output_dir))
    else:
        _log("npx not found — skipping whatsabi")

    # ── EVMole ──────────────────────────────────────────────────────────
    if which("evmole"):
        runs.append(run_evmole(bytecodes, repo, output_dir=output_dir))
    else:
        _log("evmole not found — skipping")

    # ── Ethpector ───────────────────────────────────────────────────────
    if which("ethpector"):
        runs.append(run_ethpector(bytecodes, repo, output_dir=output_dir))
    else:
        _log("ethpector not found — skipping")

    # ── Opcode Frequency (built-in) ────────────────────────────────────
    runs.append(run_opcode_frequency_analysis(
        bytecodes, repo, output_dir=output_dir,
    ))

    # ── Bytecode Similarity (built-in) ─────────────────────────────────
    runs.append(run_bytecode_similarity(
        bytecodes, repo, output_dir=output_dir,
    ))

    # ── CREATE2 / Metamorphic Scan (built-in) ──────────────────────────
    runs.append(run_create2_metamorphic_scan(
        bytecodes, repo, output_dir=output_dir,
    ))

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
