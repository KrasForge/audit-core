"""
Phase 3.1.3 — Bytecode / EVM Analysis

Runs bytecode-level tools (Heimdall, Mythril) on deployed
or compiled bytecodes, parses output into structured findings,
and appends ``runs[]`` entries to ``static-analysis.json``.

→ appends to ``static-analysis.json``
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
import time
from collections import Counter, defaultdict
from math import log2
from pathlib import Path

from audit_core.models import (
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)
from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
    _normalize_severity,
)
from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
    mythril_execution_timeout as _mythril_execution_timeout,
)
from audit_core.runner import log, run, save_raw, which

PHASE = "3.1.3"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── bytecode target helpers ────────────────────────────────────────────────

#: Ceiling on a single build-artifact read. A contract artifact is a few hundred
#: KB at most; anything larger is a compiler dump, not a source of bytecode. (#2792)
_MAX_ARTIFACT_BYTES = 8 * 1024 * 1024


def _collect_bytecodes(
    repo: Path, scope: dict, fingerprint: dict,
    *, output_dir: Path | None = None, skip_tools: bool = False,
) -> list[dict]:
    """Collect bytecode targets from scope and local artifacts.

    Returns a list of dicts with keys:
        - ``label``: human-friendly label (address or filename)
        - ``bytecode``: hex bytecode string
        - ``source``:   "scope" | "artifact"
        - ``path``:     the Solidity source the artifact was compiled from, or
          ``""`` for an on-chain address that has none
    """
    targets: list[dict] = []

    # From scope.json's deployed addresses.
    #
    # This used to iterate `chain["addresses"]` as a LIST of dicts carrying an
    # inline `bytecode` key, and nothing in the pipeline writes that shape: the
    # canonical template ships `addresses: {}` and every other reader in the
    # tree treats it as `{name: address}`. So on a deployed-target engagement
    # with no local build, p3 collected zero targets and every bytecode tool
    # no-opped — on exactly the engagement they exist for. `scope_addresses`
    # accepts all three shapes and `resolve_bytecode` fetches what is not
    # already inline, through a shared on-disk cache. (#3644)
    from audit_core import bytecode_source

    deployed = bytecode_source.scope_addresses(scope)
    wanted = fetched = 0
    for row in deployed:
        bc = row["bytecode"]
        if not bc:
            wanted += 1
            bc = bytecode_source.resolve_bytecode(
                row["address"], row["chainId"],
                output_dir=output_dir, skip_tools=skip_tools)
            fetched += 1 if bc else 0
        if bc:
            targets.append({
                "label": row["name"] or row["address"],
                "bytecode": bc, "source": "scope", "path": "",
                "address": row["address"], "chainId": row["chainId"],
            })
    note = bytecode_source.acquisition_note(
        wanted, fetched, skip_tools=skip_tools)
    if note:
        _log(note)

    # From local build artifacts (Foundry out/ or Hardhat artifacts/), under
    # EVERY build root. `<repo>/out` + `<repo>/artifacts` is right only when the
    # Solidity project IS the repo root; a workspace of sibling projects has
    # neither, so this loop opened nothing and every bytecode-tier p3 tool
    # no-opped on a source-available target with three populated `out/` trees
    # one level down. (#3744)
    from audit_core.build_roots import (
        anchor_source_path,
        artifact_contract_name,
        build_output_dirs,
    )

    for artifacts_dir in build_output_dirs(repo):
        # The build root this artefact tree belongs to (`<root>/out`,
        # `<root>/artifacts`). Its artefacts name their sources against IT, not
        # against the repo, and this is the last point where that is still
        # known — `_anchor_findings_at_source` sees only a label→path map and
        # `_sa_merge` does not reliably hold the repo root at all. (#3778)
        build_root = artifacts_dir.parent
        for jf in artifacts_dir.rglob("*.json"):
            # `build-info/*.json` is the compiler's full standard-JSON dump —
            # every source file plus every AST, routinely hundreds of MB on a
            # real target — and it carries no contract bytecode at this level.
            # Fully `json.loads`-ing it was an unbounded-memory read on an
            # ordinary repo. Skipped by directory, plus a size ceiling for any
            # other oversized artifact. (#2792)
            if "build-info" in jf.parts:
                continue
            try:
                if jf.stat().st_size > _MAX_ARTIFACT_BYTES:
                    continue
                data = json.loads(jf.read_text())
            except (json.JSONDecodeError, OSError, ValueError, UnicodeDecodeError):
                # ValueError/UnicodeDecodeError: a non-UTF-8 ``.json`` file makes
                # ``read_text()`` raise before ``json.loads`` — skip the one bad
                # file rather than aborting the whole collection.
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
                # The artefact stem is the contract name only under a single
                # compiler profile; a multi-profile build stems as
                # `Bridge.0.8.30.via-ir`, and the label is what every downstream
                # p3 finding is attributed to. (#3744)
                label = artifact_contract_name(jf)
                targets.append({
                    "label": label, "bytecode": bc, "source": "artifact",
                    "path": anchor_source_path(
                        _artifact_source_path(jf, data), repo, build_root,
                    ),
                })

    return targets


def _artifact_source_path(artifact: Path, data: dict) -> str:
    """The Solidity path a build artifact was compiled from, or ``""``.

    Every bytecode finding was anchored at a bare contract NAME with `line: 0`,
    and `sol_scope.out_of_scope_finding` returns early on anything without a
    source suffix — so those rows were never filtered at all. 6 of 16 on the
    reported run were about `AddressUpgradeable` / `SafeERC20Upgradeable`,
    out-of-scope OpenZeppelin dependencies that survived precisely because they
    carried no path. A name is also unroutable for the p8 per-finding renderer
    and for cross-tier dedup. (#3652, and #3348 for the same class in
    `effect_scan`)
    """
    # Hardhat states it outright.
    source_name = data.get("sourceName")
    if isinstance(source_name, str) and source_name:
        return source_name
    # Foundry embeds the compilation target in the solc metadata.
    meta = data.get("metadata")
    if isinstance(meta, dict):
        targets = meta.get("settings", {})
        if isinstance(targets, dict):
            compilation = targets.get("compilationTarget")
            if isinstance(compilation, dict) and compilation:
                return str(next(iter(compilation)))
    # Foundry's layout is `out/<Source>.sol/<Contract>.json`. That is a file
    # name rather than a repo-relative path, which is enough for the suffix
    # test the scope filter runs.
    parent = artifact.parent.name
    return parent if Path(parent).suffix.lower() in (".sol", ".vy", ".yul") else ""


def _clean_hex(raw: str) -> str:
    """Strip the 0x prefix and whitespace from a hex string, and lower-case it.

    Case normalisation is the single chokepoint for every downstream comparison.
    Without it an upper-case bytecode — which a hand-written `scope.json`
    `addresses[].bytecode` may well be — silently defeated the EIP-1167
    minimal-proxy detector (whose pattern is lower-case) and made the
    `bytecode-clone` hash comparison miss two identical contracts recorded in
    different cases. Hex is case-insensitive, so this loses nothing. (#2790)
    """
    cleaned = raw.strip() if isinstance(raw, str) else ""
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    return cleaned.lower()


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
        raw_sev = m.group("severity")
        findings.append(StaticAnalysisFinding(
            detector="heimdall-decompile",
            severity=_normalize_severity("heimdall", raw_sev),
            rawSeverity=raw_sev,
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
    except (json.JSONDecodeError, ValueError, TypeError):
        return findings

    # A valid-but-non-container JSON (``null`` → ``None``, a bare number/string)
    # has no ``issues`` and cannot be iterated as findings — degrade gracefully.
    if isinstance(data, list):
        issues = data
    elif isinstance(data, dict):
        issues = data.get("issues", [])
    else:
        return findings
    for issue in issues:
        if not isinstance(issue, dict):
            continue
        raw_sev = issue.get("severity", "")
        findings.append(StaticAnalysisFinding(
            detector=issue.get("title", ""),
            severity=_normalize_severity("mythril", raw_sev),
            rawSeverity=raw_sev,
            file=issue.get("filename", ""),
            line=issue.get("lineno", 0),
            description=str(issue.get("description") or "")[:500],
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
        _log(f"WARNING: mythril-bytecode capped at {max_targets}/{len(bytecodes)} targets. {len(bytecodes) - max_targets} bytecodes will NOT be analysed")

    for target in targets:
        label = target["label"]
        bc = _clean_hex(target["bytecode"])
        if not bc:
            continue

        cmd = [
            "myth", "analyze", "--bin-runtime", bc,
            # Always inside the subprocess kill timer, so mythril self-
            # terminates and serialises a partial report rather than being
            # SIGTERMed with nothing to show. (#3584)
            "--execution-timeout", str(_mythril_execution_timeout(timeout_per_target)),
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


# ── orchestrator ───────────────────────────────────────────────────────────

#: Tools that can be skipped via --skip-tools
TOOL_NAMES = ("heimdall", "mythril", "evm-cfg-builder", "ethersolve",
              "whatsabi", "evmole", "opcode-frequency",
              "bytecode-similarity", "create2-metamorphic",
              "dispatcher-topology", "transient-storage", "jumpdest-dead-code",
              "bytecode-upgrade-diff", "function-gas")


# ── DOT control-flow-graph parsing (evm-cfg-builder + EtherSolve) ────────────
#
# Both tools emit the CFG as a Graphviz DOT graph, *not* English prose — so
# unreachable blocks and unresolved jumps must be read from the graph's nodes
# and edges. The old parsers grepped phrases like "unreachable block" /
# "unresolved jump" that these tools never print, so they always found 0. (#1038)

#: Graphviz statement keywords that are not real CFG blocks.
_DOT_KEYWORDS = frozenset({
    "node", "edge", "graph", "digraph", "subgraph", "strict", "rankdir",
})
#: A node statement:  <id> [ <attrs> ]   (id bare or quoted; offsets like 12/0x1a)
_DOT_NODE_RE = re.compile(r'"?(?P<id>[\w.$:-]+)"?\s*\[(?P<attrs>[^\]]*)\]')
#: An edge statement:  <from> -> <to>
_DOT_EDGE_RE = re.compile(r'"?(?P<from>[\w.$:-]+)"?\s*->\s*"?(?P<to>[\w.$:-]+)"?')
#: label="…"  — the opcode dump of a basic block (\l-separated inside the label)
_DOT_LABEL_RE = re.compile(r'label\s*=\s*"(?P<label>(?:[^"\\]|\\.)*)"')
#: JUMP / JUMPI as whole tokens — never JUMPDEST (no word boundary after "JUMP").
_DOT_JUMP_RE = re.compile(r"\bJUMPI?\b")


def _parse_dot_cfg(raw: str) -> tuple[dict[str, str], list[tuple[str, str]]]:
    """Parse a DOT control-flow graph into ``(node_labels, edges)``.

    ``node_labels`` maps each basic-block id to its ``label`` text (the block's
    opcode dump); ``edges`` is the list of directed ``(from, to)`` block ids.
    Only DOT node/edge syntax is interpreted — surrounding prose is ignored, and
    Graphviz keyword statements (``node [...]`` defaults, ``digraph`` headers,
    …) are skipped so they are never mistaken for real blocks.
    """
    node_labels: dict[str, str] = {}
    edges: list[tuple[str, str]] = []

    for stmt in re.split(r"[;\n]", raw):
        if "->" in stmt:
            m = _DOT_EDGE_RE.search(stmt)
            if m:
                src, dst = m.group("from"), m.group("to")
                edges.append((src, dst))
                node_labels.setdefault(src, "")
                node_labels.setdefault(dst, "")
            continue
        nm = _DOT_NODE_RE.search(stmt)
        if not nm:
            continue
        nid = nm.group("id")
        if nid.lower() in _DOT_KEYWORDS:
            continue
        lm = _DOT_LABEL_RE.search(nm.group("attrs"))
        label = lm.group("label") if lm else ""
        # A re-declared node keeps its richest (non-empty) label.
        if label or nid not in node_labels:
            node_labels[nid] = label
    return node_labels, edges


def _block_offset(node_id: str) -> int:
    """Best-effort integer offset for a block id (for entry pick / stable order)."""
    try:
        return int(node_id.strip('"'), 0)
    except ValueError:
        return -1


def _unreachable_blocks(
    node_labels: dict[str, str], edges: list[tuple[str, str]],
) -> list[str]:
    """Block ids the CFG entry cannot reach — i.e. dead code.

    The entry is the block at the lowest offset (PC 0); any block not reachable
    from it through directed edges is unreachable. When no block id is numeric
    the entry cannot be identified, so we report nothing rather than risk
    flagging the real entry.
    """
    if not node_labels:
        return []
    numeric = [n for n in node_labels if _block_offset(n) >= 0]
    if not numeric:
        return []
    entry = min(numeric, key=_block_offset)
    adj: dict[str, list[str]] = defaultdict(list)
    for src, dst in edges:
        adj[src].append(dst)
    reached: set[str] = set()
    stack = [entry]
    while stack:
        cur = stack.pop()
        if cur in reached:
            continue
        reached.add(cur)
        stack.extend(adj.get(cur, ()))
    return sorted((n for n in node_labels if n not in reached), key=_block_offset)


def _unresolved_jump_blocks(
    node_labels: dict[str, str], edges: list[tuple[str, str]],
) -> list[str]:
    """Block ids that terminate in JUMP/JUMPI but have no resolved successor.

    EtherSolve leaves a block disconnected (out-degree 0) when it cannot resolve
    the jump destination, so a JUMP/JUMPI block with no out-edge is exactly an
    unresolved jump. A JUMPDEST-only terminal block carries no JUMP token and is
    never flagged.
    """
    has_outgoing = {src for src, _ in edges}
    return sorted(
        (
            nid for nid, label in node_labels.items()
            if nid not in has_outgoing and _DOT_JUMP_RE.search(label or "")
        ),
        key=_block_offset,
    )


def _block_snippet(label: str) -> str:
    """Collapse a block's ``\\l``-separated opcode label into a short one-liner."""
    return " ".join((label or "").replace("\\l", " ").split())[:120]


# ── evm-cfg-builder ──────────────────────────────────────────────────────


def _parse_evm_cfg_output(raw: str, label: str) -> list[StaticAnalysisFinding]:
    """Flag unreachable basic blocks from the evm-cfg-builder DOT graph."""
    node_labels, edges = _parse_dot_cfg(raw)
    findings: list[StaticAnalysisFinding] = []

    for block in _unreachable_blocks(node_labels, edges):
        snippet = _block_snippet(node_labels.get(block, ""))
        detail = f" [{snippet}]" if snippet else ""
        findings.append(StaticAnalysisFinding(
            detector="unreachable-code",
            severity="Low",
            file=label,
            line=0,
            description=(
                f"Unreachable basic block at CFG offset {block}: "
                f"dead code in bytecode{detail}"
            ),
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


def _parse_ethersolve_output(raw: str, label: str) -> list[StaticAnalysisFinding]:
    """Flag unresolved jumps from the EtherSolve DOT graph."""
    node_labels, edges = _parse_dot_cfg(raw)
    findings: list[StaticAnalysisFinding] = []

    for block in _unresolved_jump_blocks(node_labels, edges):
        snippet = _block_snippet(node_labels.get(block, ""))
        detail = f" [{snippet}]" if snippet else ""
        findings.append(StaticAnalysisFinding(
            detector="unresolved-jump",
            severity="Medium",
            file=label,
            line=0,
            description=(
                f"Unresolved jump at CFG block offset {block}: target could "
                f"not be resolved (no successor edge){detail}"
            ),
            confidence="Low",
        ))

    return findings


#: Conventional locations to find the EtherSolve JAR when $ETHERSOLVE_JAR is unset.
_ETHERSOLVE_JAR_CANDIDATES = (
    "ethersolve.jar",
    "/opt/ethersolve/ethersolve.jar",
    "/usr/local/lib/ethersolve.jar",
    "/usr/local/lib/ethersolve/ethersolve.jar",
)


def _resolve_ethersolve_jar() -> str | None:
    """Resolve a runnable EtherSolve JAR path, or ``None`` when unavailable.

    EtherSolve ships as a Java JAR (``java -jar ethersolve.jar``), not a binary
    on PATH — so the old ``which("ethersolve")`` gate was always false and the
    tool never ran (#1038). We honour ``$ETHERSOLVE_JAR`` first, then a few
    conventional install locations, returning a path only when the file exists so
    the orchestrator can gate the tool on ``java`` + a real JAR.
    """
    candidates: list[str] = []
    env = os.environ.get("ETHERSOLVE_JAR", "").strip()
    if env:
        candidates.append(env)
    candidates.extend(_ETHERSOLVE_JAR_CANDIDATES)
    for cand in candidates:
        if cand and Path(cand).is_file():
            return cand
    return None


def run_ethersolve(
    bytecodes: list[dict],
    repo: Path,
    jar_path: str,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run EtherSolve (``java -jar ethersolve.jar``) on each bytecode target.

    EtherSolve is a Java JAR, not a PATH binary, so it is driven through
    ``java -jar`` — the old bare ``ethersolve`` invocation could never be found
    by ``which`` and the tool never ran (#1038). A non-zero ``java`` exit marks
    the run ``status="error"`` (a degraded run, distinct from a clean scan that
    simply found nothing — the #1027/#1036 status/error distinction), so Phase
    3.2 does not read a failed run as "analysed, nothing found".
    """
    all_findings: list[StaticAnalysisFinding] = []
    command = "java -jar <ethersolve.jar> -r <bytecode> -o dot"
    status = "ok"
    error = ""
    return_code: int | None = 0

    def _mark_error(detail: str, rc: int | None) -> None:
        nonlocal status, error, return_code
        if status != "error":  # first failure wins
            status, error, return_code = "error", detail[:200], rc

    for target in bytecodes:
        label = target["label"]
        bc = _clean_hex(target["bytecode"])
        if not bc:
            continue

        cmd = ["java", "-jar", jar_path, "-r", bc, "-o", "dot"]
        _log(f"ethersolve (java -jar) {label}")
        result = run(cmd, cwd=repo, timeout=120)

        combined = (result.stdout or "") + "\n" + (result.stderr or "")
        safe_label = re.sub(r"[^a-zA-Z0-9_-]", "_", label)
        save_raw(output_dir, f"ethersolve-{safe_label}", combined)

        if result.returncode not in (0, None):
            # `java -jar` could not run EtherSolve for this target — a tool
            # error, NOT a clean empty result.
            _mark_error(
                (result.stderr or "").strip()
                or f"ethersolve (java -jar) exited {result.returncode}",
                result.returncode,
            )
            continue

        all_findings.extend(_parse_ethersolve_output(result.stdout or "", label))

    _log(
        f"ethersolve: {len(all_findings)} findings across {len(bytecodes)} "
        f"targets (status={status})"
    )

    return StaticAnalysisRun(
        tool="ethersolve",
        command=command,
        pathFilters=[],
        findings=all_findings,
        returnCode=return_code,
        status=status,
        error=error,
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

    # Valid JSON that is not an object — a bare list, string or number — still
    # decodes cleanly, so it slipped past the except clause and then hit
    # `data.get(...)`. The AttributeError escaped `run_whatsabi` and aborted the
    # whole Phase 3.1.3 orchestrator, losing every other target's analysis.
    # Degrade to the same regex fallback a parse failure uses. (#2788)
    if not isinstance(data, dict):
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
                f"{unresolved} unresolved function selector(s) in {label}. "
                "May indicate custom or obfuscated functions"
            ),
            confidence="Medium",
        ))

    return findings


_WHATSABI_PACKAGE = "@shazow/whatsabi"

# WhatsABI ships no CLI bin, so it must be driven as a library. ``abiFromBytecode``
# recovers an ABI from *runtime bytecode alone* — no RPC / provider needed
# (doc 3.1.3.1). The shim emits ``{"abi":[...]}`` on stdout; any failure to load
# or execute WhatsABI throws, so Node exits non-zero and ``run_whatsabi`` records
# a tool error distinct from a clean, empty result. Node resolves ``require`` from
# the script's own directory, so installing the package beside the shim is enough
# to make it importable. (#1036)
_WHATSABI_SHIM = """\
'use strict';
const whatsabi = require('@shazow/whatsabi');
const bytecode = process.argv[2] || '0x';
const abi = whatsabi.abiFromBytecode(bytecode);
process.stdout.write(JSON.stringify({ abi: abi }));
"""


def run_whatsabi(
    bytecodes: list[dict],
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``whatsabi`` via a Node shim to extract ABIs from unverified bytecode.

    WhatsABI is a JS *library* with no CLI bin, so the old
    ``npx @shazow/whatsabi <bytecode>`` invocation always exited non-zero with
    empty stdout — silently recorded as a clean, 0-finding run and thus
    indistinguishable from "analysed, nothing found". Instead we install the
    package into a temp dir and drive its ``abiFromBytecode`` (bytecode-only, no
    RPC) from a Node shim. When the toolchain cannot run — npm install fails, or
    Node cannot load/execute WhatsABI — the run is marked ``status="error"`` so
    Phase 3.2 does not mistake a degraded run for a clean one. (#1036)
    """
    all_findings: list[StaticAnalysisFinding] = []
    command = f"npm install {_WHATSABI_PACKAGE} && node <shim> <bytecode>"
    status = "ok"
    error = ""
    return_code: int | None = 0

    def _mark_error(detail: str, rc: int | None) -> None:
        nonlocal status, error, return_code
        if status != "error":  # first failure wins
            status, error, return_code = "error", detail[:200], rc

    targets = [t for t in bytecodes if _clean_hex(t["bytecode"])]
    if not targets:
        # Nothing to analyse — a genuine no-op, neither an error nor a clean scan.
        return StaticAnalysisRun(
            tool="whatsabi", command=command, pathFilters=[], findings=[],
        )

    workdir = Path(tempfile.mkdtemp(prefix="whatsabi-"))
    try:
        install = run(
            ["npm", "install", "--prefix", str(workdir), _WHATSABI_PACKAGE,
             "--no-audit", "--no-fund", "--loglevel=error"],
            cwd=repo, timeout=180,
        )
        save_raw(
            output_dir, "whatsabi-npm-install",
            (install.stdout or "") + "\n" + (install.stderr or ""),
        )
        if install.returncode not in (0, None):
            _mark_error(
                f"npm install {_WHATSABI_PACKAGE} failed "
                f"(exit {install.returncode}): {(install.stderr or '').strip()}",
                install.returncode,
            )
        else:
            shim = workdir / "whatsabi_shim.js"
            shim.write_text(_WHATSABI_SHIM)
            for target in targets:
                label = target["label"]
                bc = _clean_hex(target["bytecode"])
                hex_bc = bc if bc.startswith("0x") else f"0x{bc}"
                _log(f"whatsabi {label}")
                result = run(["node", str(shim), hex_bc], cwd=repo, timeout=60)

                combined = (result.stdout or "") + "\n" + (result.stderr or "")
                safe_label = re.sub(r"[^a-zA-Z0-9_-]", "_", label)
                save_raw(output_dir, f"whatsabi-{safe_label}", combined)

                if result.returncode not in (0, None):
                    # Shim could not load/run WhatsABI for this target — a tool
                    # error, NOT a clean empty result.
                    _mark_error(
                        (result.stderr or "").strip()
                        or f"whatsabi shim exited {result.returncode}",
                        result.returncode,
                    )
                    continue

                all_findings.extend(
                    _parse_whatsabi_output(result.stdout or "", label)
                )
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    _log(
        f"whatsabi: {len(all_findings)} findings across {len(targets)} targets "
        f"(status={status})"
    )

    return StaticAnalysisRun(
        tool="whatsabi",
        command=command,
        pathFilters=[],
        findings=all_findings,
        returnCode=return_code,
        status=status,
        error=error,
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
                f"{payable_count} payable function(s) detected. "
                "Review ETH handling logic"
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
    0x49: "BLOBHASH", 0x4a: "BLOBBASEFEE",           # Cancun (EIP-4844/7516)
    0x50: "POP", 0x51: "MLOAD", 0x52: "MSTORE", 0x53: "MSTORE8",
    0x54: "SLOAD", 0x55: "SSTORE", 0x56: "JUMP", 0x57: "JUMPI",
    0x58: "PC", 0x59: "MSIZE", 0x5a: "GAS", 0x5b: "JUMPDEST",
    0x5c: "TLOAD", 0x5d: "TSTORE", 0x5e: "MCOPY", 0x5f: "PUSH0",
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
        bc = _code_hex(target["bytecode"])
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
                    f"({sstore_count / total:.1%}). Potential gas bomb or DoS vector"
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
                    f"({gas_heavy / total:.1%}). Review for gas optimisation"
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
                    f"{ext_calls} external call opcodes. "
                    "Large interaction surface, review for reentrancy "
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
                    f"Low opcode entropy ({entropy:.2f}). "
                    "May indicate minimal proxy, packed contract, or stub"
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


#: Hex-encoded ASCII of the CBOR text-string keys Solidity uses in its metadata
#: footer (``ipfs``/``bzzr0``/``bzzr1``/``solc``). A CBOR length prefix precedes
#: each key, so we match these as substrings of the candidate region.
_CBOR_KEY_MARKERS: tuple[str, ...] = (
    "69706673",    # "ipfs"
    "627a7a7230",  # "bzzr0"
    "627a7a7231",  # "bzzr1"
    "736f6c63",    # "solc"
)


def _looks_like_cbor_metadata(meta_region: str) -> bool:
    """Whether *meta_region* (hex) plausibly is a Solidity CBOR metadata footer.

    The genuine footer is a CBOR map, so its first byte is a map header
    (``0xa1``..``0xa3`` for a 1–3 pair map); as a fallback we also accept a region
    that carries one of the known text-string keys (``ipfs``/``bzzr0``/``solc``).
    """
    if len(meta_region) < 2:
        return False
    if meta_region[:2].lower() in ("a1", "a2", "a3"):
        return True
    low = meta_region.lower()
    return any(marker in low for marker in _CBOR_KEY_MARKERS)


def _strip_metadata(hex_bc: str) -> str:
    """Strip the Solidity CBOR metadata suffix from hex bytecode.

    The trailing 2 bytes are only a metadata length when a CBOR footer actually
    exists. Bytecode without one — Vyper, ``solc --no-cbor-metadata``, Huff /
    hand-written, or init/creation bytecode — carries genuine code in those last
    bytes, and a small nonzero value there would otherwise strip real opcodes
    (dropping a trailing SELFDESTRUCT/DELEGATECALL/JUMPDEST from every downstream
    code walker). So we validate the pointed-at region as CBOR before stripping
    and otherwise return the bytecode unchanged. (#1848)
    """
    bc = _clean_hex(hex_bc)
    if len(bc) < 4:
        return bc
    # Last 2 bytes encode CBOR metadata length
    try:
        meta_len = int(bc[-4:], 16) * 2  # byte count → hex char count
    except ValueError:
        return bc
    if 0 < meta_len < len(bc) - 4:
        meta_region = bc[-(meta_len + 4):-4]
        if _looks_like_cbor_metadata(meta_region):
            return bc[:-(meta_len + 4)]
    return bc


#: Opcodes that end a code path, so nothing falls through past them. solc puts
#: its data section immediately after one of these (in practice ``INVALID``).
_CODE_TERMINATORS = frozenset({
    0x00,  # STOP
    0x56,  # JUMP
    0xf3,  # RETURN
    0xfd,  # REVERT
    0xfe,  # INVALID
    0xff,  # SELFDESTRUCT
})

#: How many instructions back from a CODECOPY to walk while resolving its
#: code-offset operand. solc emits the offset two or three instructions earlier;
#: anything further is a computed value we decline to guess at.
_DATA_SECTION_LOOKBACK = 8


def _codecopy_source_offset(
    stream: list[tuple[int, int, int | None]], idx: int,
) -> int | None:
    """The literal ``offset`` operand of the CODECOPY at *stream[idx]*, if literal.

    ``CODECOPY`` pops ``destOffset, offset, length``, so the code offset is the
    second stack item down. Taking "any PUSH in the preceding few instructions"
    instead is not good enough: ``length`` is pushed right next to ``offset``,
    and a length that happens to sit just after a terminating byte reads as a
    perfectly plausible data-section start. On a factory whose runtime carries a
    ``new Pool()`` creation-code object, the length is a five-digit number, and
    picking it truncates the contract. (#3702)

    So the operand is resolved exactly, by walking backwards and tracking which
    stack slot we still need across the PUSH/DUP/SWAP/POP shuffles solc emits.
    Any other opcode means the value was computed rather than pushed, and we
    return ``None`` rather than guess.
    """
    need = 1  # second from the top of the stack
    for pos in range(idx - 1, max(-1, idx - 1 - _DATA_SECTION_LOOKBACK), -1):
        op = stream[pos][1]
        if 0x60 <= op <= 0x7f:  # PUSH1..PUSH32
            if need == 0:
                return stream[pos][2]
            need -= 1
        elif 0x80 <= op <= 0x8f:  # DUP1..DUP16
            depth = op - 0x7f
            need = depth - 1 if need == 0 else need - 1
        elif 0x90 <= op <= 0x9f:  # SWAP1..SWAP16
            depth = op - 0x8f
            if need == 0:
                need = depth
            elif need == depth:
                need = 0
        elif op == 0x50:  # POP
            need += 1
        elif op == 0x5b:  # JUMPDEST — no stack effect
            continue
        else:
            return None
    return None


def _data_section_offset(bc: bytes) -> int | None:
    """Offset of solc's trailing *data section*, or ``None`` if there is none.

    Runtime bytecode is not code all the way to the end. solc appends the
    assembly's ``.data`` sub-objects — 32-byte ``keccak`` constants, long string
    literals, and the whole creation code of any contract the target ``new``s —
    after the last instruction and before the CBOR footer. Those bytes are only
    ever reached by ``CODECOPY``, never executed.

    Walking them as code is what made ``create2-metamorphic`` report
    CREATE2+SELFDESTRUCT and ``transient-storage`` report ``TLOAD`` on a solc
    0.8.17 target that cannot even emit ``TLOAD``: a keccak constant is
    uniformly random bytes, so a 128-byte data section produces a handful of
    phantom ``0xf5``/``0xff``/``0x5c`` "opcodes" every time. The PUSH-aware walk
    in ``_disassemble_opcodes`` does not help, because there is no instruction
    stream there to stay in sync with. (#3702)

    The boundary is recovered from the code itself rather than guessed: the
    code-offset operand of a ``CODECOPY`` *is* the data section's address, and
    solc pushes it as a literal. A candidate is accepted only when

    - it resolves as that CODECOPY's ``offset`` operand (`_codecopy_source_offset`);
    - it lies *after* the CODECOPY that names it, since the data section always
      follows the code that reads it. This is also what keeps a nested object
      out of the answer: an embedded creation-code blob has CODECOPYs of its
      own, and their offsets are relative to the blob, so they are small numbers
      that would otherwise win the ``min`` and truncate the contract to nothing;
    - the byte before it is a terminating opcode at a real instruction offset,
      because a data section never begins mid-block; and
    - it is not itself a JUMPDEST, which every entry point into real code is.

    Failing all of those returns ``None`` and the bytecode is walked whole. That
    direction is the safe one: an unstripped data section costs a few phantom
    opcodes, while truncating real code silently deletes findings.

    Note there is deliberately no "nothing jumps into the tail" check. It looks
    like the strongest signal available and is not: a data section is high
    entropy, so some byte in it lands on ``0x5b`` and some unrelated literal —
    a *length* operand, in the case that prompted this — equals that offset, and
    the check vetoes a correct answer. Data bytes cannot be used as evidence
    about data bytes.
    """
    stream = _instruction_stream(bc)
    offsets = {off for off, _op, _imm in stream}
    jumpdests = {off for off, op, _imm in stream if op == 0x5b}

    candidates: set[int] = set()
    for idx, (off, op, _imm) in enumerate(stream):
        if op != 0x39:  # CODECOPY
            continue
        value = _codecopy_source_offset(stream, idx)
        if value is None or not off < value < len(bc):
            continue
        if value in jumpdests:
            continue
        if value - 1 in offsets and bc[value - 1] in _CODE_TERMINATORS:
            candidates.add(value)

    return min(candidates) if candidates else None


def _strip_trailing_data(hex_bc: str) -> str:
    """Drop solc's trailing data section from *hex_bc*. See `_data_section_offset`."""
    try:
        bc = bytes.fromhex(hex_bc)
    except ValueError:
        return hex_bc
    offset = _data_section_offset(bc)
    if offset is None:
        return hex_bc
    return hex_bc[:offset * 2]


def _code_hex(raw: str) -> str:
    """Clean hex and cut it down to the executable code for the code walkers.

    The opcode-frequency, dispatcher, jumpdest-reachability, transient-storage,
    CREATE2 and gas walkers (plus upgrade-diff) all disassemble this hex and
    correlate PCs.  Leaving the CBOR metadata footer attached made those bytes
    disassemble as code — inflating opcode entropy and turning a stray ``0x5b``
    in the footer into a phantom "unreachable JUMPDEST".  Stripping once here
    keeps every derived view (the opcode list and the raw ``bytes``) consistent.
    Bytecode-similarity hashing deliberately keeps the raw form and does not use
    this. (#1039)

    The CBOR footer is not the only non-code tail: solc's ``.data`` sub-objects
    sit between the last instruction and that footer, and they disassembled as
    code for exactly the same reason. Both are cut here, in that order — the
    data-section walk needs the footer already gone or the footer's own bytes
    join the instruction stream it reasons over. (#3702)
    """
    return _strip_trailing_data(_strip_metadata(raw))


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
                    f"Very small bytecode ({size}B), "
                    "likely a proxy, stub, or library"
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
        bc = _code_hex(target["bytecode"])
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
                    "CREATE2 + SELFDESTRUCT in same contract. "
                    "Metamorphic pattern: contract can be destroyed and "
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
                    "DELEGATECALL + SELFDESTRUCT. Destructible proxy pattern: "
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
                    "CREATE + SELFDESTRUCT. Factory may deploy "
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
                    "CREATE2 usage detected. Deterministic deployment; "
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
                    "SELFDESTRUCT opcode present. Contract can be "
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
                    "CALLCODE opcode present (deprecated). "
                    "Should use DELEGATECALL instead; callcode retains "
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


# ── dispatcher topology analysis (pure Python) ─────────────────────────────

#: Minimum bytecode size to attempt dispatcher analysis
_DISPATCHER_MIN_SIZE = 20

#: Max dispatcher scan depth (opcodes) before giving up
_DISPATCHER_SCAN_LIMIT = 512


def _has_callvalue_guard(bc: bytes, target: int, window: int = 48) -> bool:
    """Whether a non-payable ``CALLVALUE; ISZERO; …; REVERT`` guard sits at a
    dispatched function's JUMPDEST target.

    Solidity's non-payable check lives in the function body *after* the dispatch
    JUMPI (at the branch target), not in the dispatcher, so payability must be
    read there rather than from a stale in-dispatcher CALLVALUE. (#1037)
    """
    if target < 0 or target >= len(bc):
        return False
    # Stop at the block terminator. A fixed raw window ran straight past the
    # end of a short dispatch block and absorbed the CALLVALUE guard belonging
    # to the NEXT function, so a genuinely payable function was classified
    # non-payable. Walking opcode-by-opcode also means a PUSH's immediate data
    # can no longer be mistaken for a CALLVALUE (0x34) byte. (#2621)
    seg = _block_opcodes(bc, target, window)
    for i, (op, _pc) in enumerate(seg):
        if op != 0x34:                      # CALLVALUE
            continue
        # An ISZERO shortly after CALLVALUE is the `msg.value == 0` check.
        if any(o == 0x15 for o, _ in seg[i:i + 6]):
            return True
    return False


#: Opcodes that end a basic block — nothing after them belongs to it.
_BLOCK_TERMINATORS = frozenset({
    0x56,  # JUMP
    0x00,  # STOP
    0xF3,  # RETURN
    0xFD,  # REVERT
    0xFE,  # INVALID
    0xFF,  # SELFDESTRUCT
})


def _block_opcodes(bc: bytes, start: int, limit: int) -> list[tuple[int, int]]:
    """``[(opcode, pc)]`` from *start* to the end of its basic block. (#2621)

    Decodes properly, so PUSH immediates are skipped rather than read as
    opcodes, and stops at the first terminator or at a JUMPDEST that begins the
    next block.
    """
    out: list[tuple[int, int]] = []
    pc = start
    end = min(len(bc), start + limit)
    while pc < end:
        op = bc[pc]
        if op == 0x5B and pc != start:      # JUMPDEST — next block starts here
            break
        out.append((op, pc))
        if op in _BLOCK_TERMINATORS:
            break
        pc += 1 + (op - 0x5F if 0x60 <= op <= 0x7F else 0)
    return out


# ── per-selector authorization (the inbound composition surface, #3640) ────
#
# `run_dispatcher_topology_analysis` reported ONE global signal: "CALLER check
# before the first JUMPDEST". That is all-or-nothing, and a contract with three
# admin functions and twelve open ones — the normal shape — got no per-selector
# answer at all. The ungated set is the surface any external contract can
# compose against, which is the input to most composition attacks, and it is the
# correct attacker entry set for a reachability analysis: running one from EVERY
# selector overstates blast radius.

#: How far the guard walk follows a dispatched function before giving up.
_GUARD_WALK_LIMIT = 96

#: Guard kinds, most specific first, keyed by the opcode evidence that names
#: them. `role-mapping` is OpenZeppelin AccessControl: the role slot is
#: `keccak256(role, account)`, so the CALLER reaches a SHA3 before the SLOAD.
_GUARD_UNKNOWN = "unknown"


def _caller_guard(bc: bytes, target: int) -> tuple[object, str]:
    """``(gated, guardKind)`` for one dispatched function's entry block.

    ``gated`` is ``True`` / ``False`` / ``"unknown"``, and the third state is
    load-bearing rather than tidy. A guard behind an internal helper this local
    walk cannot follow is not the same as no guard, and collapsing the two turns
    a safe contract into a false High. So a block that leaves via JUMP without
    having checked CALLER is ``"unknown"``; only a block that terminates on its
    own terms with no CALLER is ``False``.

    The walk is `_has_callvalue_guard`'s shape (#1037, #2621): stop at the block
    terminator rather than running a fixed window into the next function's
    prologue.
    """
    if target < 0 or target >= len(bc):
        return _GUARD_UNKNOWN, ""
    seg = _block_opcodes(bc, target, _GUARD_WALK_LIMIT)
    if not seg:
        return _GUARD_UNKNOWN, ""
    ops = [op for op, _pc in seg]
    for i, op in enumerate(ops):
        if op != 0x33:                       # CALLER
            continue
        tail = ops[i:i + 24]
        # The comparison. `EQ` is the ordinary `msg.sender == x`; `SUB` is what
        # solc emits for the same test at some optimiser settings.
        if not any(o in (0x14, 0x03) for o in tail):
            continue
        if 0x20 in tail and 0x54 in tail:    # SHA3 then SLOAD
            return True, "role-mapping"
        if 0x54 in tail:                     # SLOAD
            return True, "caller-eq-sload"
        if any(0x60 <= o <= 0x7F for o in tail):
            return True, "caller-eq-const"
        return True, ""
    # No CALLER in this block. If control left it by JUMP, the guard may be in
    # the callee.
    if ops and ops[-1] == 0x56:              # JUMP
        return _GUARD_UNKNOWN, ""
    if ops and ops[-1] not in _BLOCK_TERMINATORS:
        # The walk hit its limit rather than a terminator.
        return _GUARD_UNKNOWN, ""
    return False, ""


def selector_auth_surface(hex_bc: str) -> list[dict]:
    """``[{selector, jumpdest, gated, guardKind}]`` for every dispatched
    selector. Pure. (#3640)"""
    try:
        raw = _code_hex(hex_bc)
        bc = bytes.fromhex(raw)
    except ValueError:
        return []
    if not bc:
        return []
    opcodes = _disassemble_opcodes(raw)
    if not opcodes:
        return []
    out: list[dict] = []
    for entry in _extract_dispatcher_selectors(opcodes, bc):
        gated, kind = _caller_guard(bc, int(entry.get("jumpdest", -1)))
        out.append({
            "selector": entry.get("selector", ""),
            "jumpdest": entry.get("jumpdest", -1),
            "gated": gated,
            "guardKind": kind,
        })
    return out


def run_inbound_composition_surface(
    bytecodes: list[dict],
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """The set of selectors anyone can call, recovered per dispatch branch.

    The inverse edge of the outbound work (#3633). Reported as an inventory
    rather than as a per-selector alarm: an ungated selector is the normal case
    for most of a contract's surface, and filing 12 Informational rows for the
    12 open functions of a 15-function contract is noise. What an auditor needs
    is the SET, and the honest size of the residue the walk could not decide.
    """
    all_findings: list[StaticAnalysisFinding] = []
    analysed = 0

    for target in bytecodes:
        label = target["label"]
        rows = selector_auth_surface(target.get("bytecode") or "")
        safe_label = re.sub(r"[^a-zA-Z0-9_-]", "_", label)
        save_raw(
            output_dir,
            f"inbound-composition-{safe_label}",
            "\n".join(
                f"  {r['selector']} gated={r['gated']} kind={r['guardKind'] or '-'}"
                for r in rows) or "(no dispatched selectors found)",
        )
        if not rows:
            continue
        analysed += 1
        ungated = [r["selector"] for r in rows if r["gated"] is False]
        gated = [r for r in rows if r["gated"] is True]
        unknown = [r["selector"] for r in rows if r["gated"] == _GUARD_UNKNOWN]

        if ungated:
            all_findings.append(StaticAnalysisFinding(
                detector="inbound-composition-surface",
                severity="Informational",
                file=label,
                line=0,
                description=(
                    f"{len(ungated)} of {len(rows)} dispatched selector(s) reach "
                    f"their body with no msg.sender check: "
                    + ", ".join(f"0x{s}" for s in ungated[:12])
                    + (" ..." if len(ungated) > 12 else "")
                    + ". This is the surface any external contract can compose "
                    "against, and the correct attacker entry set for a "
                    "reachability analysis"
                ),
                confidence="Medium",
            ))
        if gated:
            kinds = sorted({r["guardKind"] for r in gated if r["guardKind"]})
            all_findings.append(StaticAnalysisFinding(
                detector="inbound-gated-selector",
                severity="Informational",
                file=label,
                line=0,
                description=(
                    f"{len(gated)} of {len(rows)} dispatched selector(s) are "
                    f"msg.sender-gated"
                    + (f" ({', '.join(kinds)})" if kinds else "")
                    + ": " + ", ".join(f"0x{r['selector']}" for r in gated[:12])
                    + (" ..." if len(gated) > 12 else "")
                ),
                confidence="Medium",
            ))
        if unknown:
            all_findings.append(StaticAnalysisFinding(
                detector="inbound-composition-undecided",
                severity="Informational",
                file=label,
                line=0,
                description=(
                    f"{len(unknown)} of {len(rows)} dispatched selector(s) could "
                    f"not be decided: the entry block leaves by JUMP, so any "
                    f"guard is in a helper this local walk does not follow. "
                    f"These are UNKNOWN, not ungated: "
                    + ", ".join(f"0x{s}" for s in unknown[:12])
                    + (" ..." if len(unknown) > 12 else "")
                ),
                confidence="Medium",
            ))

    _log(f"inbound-composition: {len(all_findings)} findings across "
         f"{len(bytecodes)} targets")
    row = StaticAnalysisRun(
        tool="inbound-composition",
        command="(built-in inbound composition surface)",
        pathFilters=[],
        findings=all_findings,
        analysedTargets=analysed,
        totalTargets=len(bytecodes),
    )
    if bytecodes and not analysed:
        row.status = "skipped"
        row.skippedReason = (
            "no target exposed a recoverable ABI dispatcher, so which selectors "
            "are callable by anyone is UNKNOWN rather than empty"
        )
    return row


def _has_hoisted_callvalue_guard(bc: bytes) -> bool:
    """Whether the contract-wide non-payable guard sits in the global prologue.

    When NO function is payable, solc emits one ``CALLVALUE; ISZERO; PUSH; JUMPI;
    …REVERT`` in the prologue instead of repeating it at each dispatch target.
    Reading payability only at the targets therefore found no guard anywhere and
    reported every function payable — 100% payable on a contract with none.
    The prologue is everything before the first PUSH4 selector comparison. (#2620)
    """
    end = len(bc)
    pc = 0
    while pc < min(len(bc), _DISPATCHER_SCAN_LIMIT * 4):
        op = bc[pc]
        if op == 0x63:                       # PUSH4 — the selector table starts
            end = pc
            break
        pc += 1 + (op - 0x5F if 0x60 <= op <= 0x7F else 0)
    if end <= 0:
        return False
    return _has_callvalue_guard(bc, 0, window=end)


def _extract_dispatcher_selectors(opcodes: list[int], raw_bc: bytes) -> list[dict]:
    """Walk the ABI dispatcher and extract selectors with their JUMPDEST targets.

    Returns a list of dicts:
        - ``selector``: 8-char hex string (e.g. "a9059cbb")
        - ``jumpdest``:  PC of the JUMPDEST target, or -1 if indeterminate
        - ``payable``:  True if the branch does not have a CALLVALUE check before jump
    """
    entries: list[dict] = []
    seen_selectors: set[str] = set()

    last_selector: str | None = None
    # A PUSH4 is only a dispatcher selector once an EQ compares it — otherwise
    # ERC-165 interface IDs / magic constants are mis-read as selectors. (#1040)
    selector_has_eq = False
    # Value of the most recent PUSH immediate, tracked during the forward scan.
    # The dispatch jump target is the PUSHn right before the JUMPI; reading it
    # forward (where opcode boundaries are already known) avoids the old backward
    # byte-scan, which mistook a data byte in the 0x60–0x7f range for a PUSH
    # opcode and left the target unresolved (a payable false-negative). (#1848)
    last_push_val = -1

    # Build an approx PC → opcode index map for PUSH-skipped bytes
    # We need the *actual* byte positions to correlate PUSH4 immediates
    try:
        bc = raw_bc
    except Exception:  # noqa: BLE001
        return entries

    hoisted_guard = _has_hoisted_callvalue_guard(bc)

    # Rebuild selector scan directly from bytes (more reliable than opcode list)
    byte_pos = 0
    while byte_pos < len(bc) and byte_pos < _DISPATCHER_SCAN_LIMIT * 4:
        op = bc[byte_pos]

        if op == 0x63 and byte_pos + 4 < len(bc):  # PUSH4
            sel_bytes = bc[byte_pos + 1: byte_pos + 5]
            sel_hex = sel_bytes.hex()
            last_selector = sel_hex
            selector_has_eq = False

        if op == 0x14 and last_selector:  # EQ — confirms a selector comparison
            selector_has_eq = True

        if op == 0x57 and last_selector and selector_has_eq \
                and last_selector not in seen_selectors:
            # JUMPI — the PUSHn immediately before holds the target JUMPDEST,
            # captured forward as ``last_push_val`` (-1 when indeterminate).
            target = last_push_val

            # Payability: follow the branch target and look for the non-payable
            # CALLVALUE/ISZERO/REVERT guard there. When the target can't be
            # resolved, default to non-payable rather than over-reporting. (#1037)
            # …unless the guard was HOISTED into the global prologue, which solc
            # does whenever no function is payable: there is then no per-target
            # guard to find, so every function read as payable and the detector
            # reported 100% payable on a contract with none. (#2620)
            payable = (
                not hoisted_guard
                and target >= 0
                and not _has_callvalue_guard(bc, target)
            )

            seen_selectors.add(last_selector)
            entries.append({
                "selector": last_selector,
                "jumpdest": target,
                "payable": payable,
            })
            last_selector = None
            selector_has_eq = False
            last_push_val = -1

        # Advance ptr, recording the PUSH immediate and skipping it
        if 0x60 <= op <= 0x7f:
            push_size = op - 0x5f
            imm = bc[byte_pos + 1: byte_pos + 1 + push_size]
            if len(imm) == push_size:
                last_push_val = int.from_bytes(imm, "big")
            byte_pos += push_size  # skip immediates
        byte_pos += 1

    return entries


def run_dispatcher_topology_analysis(
    bytecodes: list[dict],
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Analyse ABI dispatcher structure from bytecode.

    Extracts function selectors with their JUMPDEST targets, identifies:
    - Hidden selectors (not in the ABI fingerprint)
    - Global auth gate before dispatch (single CALLER/EQ check before all JUMPs)
    - Payable branch presence
    - Selector collision risk (4-byte collision between selectors)
    """
    all_findings: list[StaticAnalysisFinding] = []

    for target in bytecodes:
        label = target["label"]
        raw_hex = _code_hex(target["bytecode"])
        if not raw_hex or len(raw_hex) < _DISPATCHER_MIN_SIZE * 2:
            continue

        try:
            bc = bytes.fromhex(raw_hex)
        except ValueError:
            continue

        opcodes = _disassemble_opcodes(raw_hex)
        if not opcodes:
            continue

        selectors = _extract_dispatcher_selectors(opcodes, bc)

        safe_label = re.sub(r"[^a-zA-Z0-9_-]", "_", label)
        save_raw(
            output_dir,
            f"dispatcher-topology-{safe_label}",
            "\n".join(
                f"  {e['selector']} -> jumpdest={e['jumpdest']} payable={e['payable']}"
                for e in selectors
            ) or "(no selectors found)",
        )

        if not selectors:
            continue

        sel_hex_list = [e["selector"] for e in selectors]

        # Summary informational finding
        all_findings.append(StaticAnalysisFinding(
            detector="dispatcher-topology",
            severity="Informational",
            file=label,
            line=0,
            description=(
                f"Dispatcher exposes {len(selectors)} selector(s): "
                + ", ".join(sel_hex_list[:10])
                + (" …" if len(selectors) > 10 else "")
            ),
            confidence="Medium",
        ))

        # Payable selectors — review ETH handling
        payable_sels = [e["selector"] for e in selectors if e["payable"]]
        if payable_sels:
            all_findings.append(StaticAnalysisFinding(
                detector="dispatcher-payable-branch",
                severity="Low",
                file=label,
                line=0,
                description=(
                    f"{len(payable_sels)} payable branch(es) detected in dispatcher: "
                    + ", ".join(payable_sels[:10])
                ),
                confidence="Medium",
            ))

        # (A dispatcher selector-collision detector used to sit here, but
        # `_extract_dispatcher_selectors` dedups selectors, so its equality check
        # could never fire — and distinct 4-byte selectors cannot collide in
        # compiled bytecode. Removed as dead. (#1035))

        # Global auth gate heuristic: CALLER opcode appears before any JUMPDEST
        caller_idx = next(
            (j for j, op in enumerate(opcodes) if op == 0x33), -1
        )  # CALLER
        first_jumpdest_idx = next(
            (j for j, op in enumerate(opcodes) if op == 0x5b), len(opcodes)
        )
        if 0 <= caller_idx < first_jumpdest_idx:
            all_findings.append(StaticAnalysisFinding(
                detector="dispatcher-global-auth-gate",
                severity="Informational",
                file=label,
                line=0,
                description=(
                    "CALLER check appears before first JUMPDEST. "
                    "Possible global auth gate applied to all dispatched calls; "
                    "verify it is intentional and not bypassable via fallback"
                ),
                confidence="Low",
            ))

    _log(
        f"dispatcher-topology: {len(all_findings)} findings "
        f"across {len(bytecodes)} targets"
    )

    return StaticAnalysisRun(
        tool="dispatcher-topology",
        command="(built-in dispatcher topology analysis)",
        pathFilters=[],
        findings=all_findings,
    )


# ── inbound callback signature (pure Python) ───────────────────────────────
#
# The dispatcher pass already recovers the full exposed selector set from
# deployed bytecode. Crossing it against the table of selectors OTHER protocols
# invoke on you is a set intersection, and it answers a question no source pass
# can on a bytecode-only target: is this contract a callee in somebody else's
# control flow?
#
# `integration_version_packs` holds the version-specific hazard knowledge — that
# a v3 callback must verify the caller is the canonical pool — but it is regex
# over `.sol`, so none of it reaches a target with no source. The table lives
# beside those packs so the two cannot drift; this is the bytecode reader for
# it. (#3635)


def run_callback_signature_analysis(
    bytecodes: list[dict],
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Which well-known callbacks this bytecode exposes, and what they oblige.

    The presence of one of these in deployed bytecode is a hard, source-free
    signal: the caller is untrusted by default, and every one of them needs
    caller verification.
    """
    from audit_core.phases.p1_fingerprinting.integration_version_packs import (
        CALLBACK_ENTRIES,
        match_callback_selectors,
    )

    all_findings: list[StaticAnalysisFinding] = []
    analysed = 0
    lanes: set[str] = set()

    for target in bytecodes:
        label = target["label"]
        raw_hex = _code_hex(target.get("bytecode") or "")
        if not raw_hex:
            continue
        try:
            bc = bytes.fromhex(raw_hex)
        except ValueError:
            continue
        opcodes = _disassemble_opcodes(raw_hex)
        if not opcodes:
            continue
        analysed += 1
        selectors = [e["selector"] for e in _extract_dispatcher_selectors(opcodes, bc)]
        matches = match_callback_selectors(selectors)

        safe_label = re.sub(r"[^a-zA-Z0-9_-]", "_", label)
        save_raw(
            output_dir,
            f"callback-signature-{safe_label}",
            "\n".join(
                f"  {e.integration}: {e.signature} (risk={e.risk}) -> "
                f"{e.requiredGuard}" for e in matches
            ) or "(no known inbound callback in the dispatched selector set)",
        )
        if not matches:
            continue

        for entry in matches:
            lanes.update(entry.lanes)
            all_findings.append(StaticAnalysisFinding(
                detector="inbound-callback-surface",
                severity=entry.risk.capitalize(),
                file=label,
                line=0,
                description=(
                    f"[composability] exposes `{entry.signature.split('(')[0]}` "
                    f"({entry.integration}), so this contract is a callee in "
                    f"that protocol's control flow and the caller is untrusted "
                    f"by default. Required guard: {entry.requiredGuard}. "
                    f"Recovered from deployed bytecode, so it holds with no "
                    f"source in scope"
                ),
                confidence="High",
            ))

    unverified = [e for e in CALLBACK_ENTRIES if not e.verified]
    note = ""
    if unverified:
        # A table entry whose signature is subtly wrong matches nothing, which
        # reads exactly like "this contract exposes no such callback".
        note = (
            f"{len(unverified)} of {len(CALLBACK_ENTRIES)} table entries carry "
            f"a selector derived from an UNVERIFIED signature "
            + ", ".join(sorted({e.integration for e in unverified}))
            + "; a wrong signature matches nothing, so absence of those is not "
              "evidence of absence"
        )
    if lanes:
        note = (note + ". " if note else "") + (
            "review lanes implied by the recovered callbacks: "
            + ", ".join(sorted(lanes))
        )

    return StaticAnalysisRun(
        tool="callback-signature",
        command="audit-core bytecode-evm-analysis (inbound callback surface)",
        returnCode=0,
        status="ok" if analysed else "skipped",
        error=(note if analysed else
               "no bytecode target was disassembled, so whether this contract "
               "is composed into another protocol is UNKNOWN, not no"),
        pathFilters=[],
        findings=all_findings,
    )


# ── outbound call surface (pure Python) ────────────────────────────────────
#
# The dispatcher pass recovers the CALL-IN surface in real depth — every
# dispatched selector, its JUMPDEST and its payability. For the CALL-OUT
# surface the whole capability was counting opcodes: a ">8 external calls"
# threshold, a call-site delta for the upgrade diff, and `has_delegatecall` as
# a boolean. Nothing recovered WHO is called, WHAT is called on them, or
# whether the result is checked, and there was no PUSH20 extraction anywhere in
# the repo.
#
# That is exactly where composability lives. The source-level composability
# detectors are regex over in-scope `.sol`, and composability is by definition
# the part where the counterparty's source is not in scope — bytecode is the
# only view that covers both sides. (#3633)

#: The four call opcodes, and how many stack items sit between the top of stack
#: and the callee address. `CALL`/`CALLCODE` take (gas, addr, value, argsOff,
#: argsLen, retOff, retLen); `DELEGATECALL`/`STATICCALL` have no `value`.
_CALL_OPS: dict[int, str] = {
    0xf1: "CALL", 0xf2: "CALLCODE", 0xf4: "DELEGATECALL", 0xfa: "STATICCALL",
}

#: How the callee address got onto the stack. This ladder IS the trust model of
#: the integration: a hardcoded router and a caller-supplied target are
#: different protocols, and today both read as "an external call".
_CALLEE_CONST = "const"
_CALLEE_IMMUTABLE = "immutable"
_CALLEE_STORAGE = "storage"
_CALLEE_CALLDATA = "calldata"
_CALLEE_SELF = "self"
_CALLEE_UNKNOWN = "unknown"

#: How far back to walk from a call site looking for its operands. A basic
#: block in solc output puts the address push within a few dozen instructions;
#: past that the answer is `unknown`, which is the honest result.
_OUTBOUND_WALK_LIMIT = 64

#: An address mask solc emits before an untrusted address reaches a call.
_ADDRESS_MASK = (1 << 160) - 1


def _instruction_stream(bc: bytes) -> list[tuple[int, int, int | None]]:
    """``(pc, opcode, push_value)`` for every instruction. Pure.

    `push_value` is the immediate for a PUSH1..PUSH32 and ``None`` otherwise.
    One linear pass, so a PUSH's data bytes can never be decoded as opcodes.
    """
    out: list[tuple[int, int, int | None]] = []
    pos = 0
    while pos < len(bc):
        op = bc[pos]
        if 0x60 <= op <= 0x7f:
            size = op - 0x5f
            end = pos + 1 + size
            val = int.from_bytes(bc[pos + 1:end], "big") if end <= len(bc) else None
            out.append((pos, op, val))
            pos = end
        else:
            out.append((pos, op, None))
            pos += 1
    return out


def _classify_callee(
    stream: list[tuple[int, int, int | None]], idx: int,
) -> tuple[str, str]:
    """``(mode, value)`` for the callee of the call at *stream[idx]*. Pure.

    Best-effort and deliberately local: this walks backwards over the preceding
    instructions looking for the shape that produced the address, and answers
    `unknown` the moment it cannot tell. A WRONG callee is worse than an absent
    one — it would name a specific counterparty the contract never calls — so
    every branch here requires a positive signal.
    """
    start = max(0, idx - _OUTBOUND_WALK_LIMIT)
    for j in range(idx - 1, start - 1, -1):
        _pc, op, val = stream[j]
        # PUSH20 of a plausible address: the hardcoded-counterparty case.
        if op == 0x73 and val:
            return _CALLEE_CONST, f"0x{val:040x}"
        # A PUSH32 immediate masked to 160 bits is how solc materialises an
        # `immutable` address — the value is patched into the code at deploy.
        if op == 0x7f and val and 0 < (val & _ADDRESS_MASK) == val:
            return _CALLEE_IMMUTABLE, f"0x{val:040x}"
        if op == 0x54:  # SLOAD — the slot is whatever was pushed just before
            slot = next(
                (v for k in range(j - 1, max(-1, j - 4), -1)
                 if (v := stream[k][2]) is not None), None)
            return _CALLEE_STORAGE, (
                f"slot 0x{slot:x}" if slot is not None else "slot unknown")
        if op in (0x35, 0x37):  # CALLDATALOAD / CALLDATACOPY
            return _CALLEE_CALLDATA, "caller-supplied"
        if op == 0x30:  # ADDRESS
            return _CALLEE_SELF, "address(this)"
        if op in _CALL_OPS:
            break   # a previous call site: we walked out of this block
    return _CALLEE_UNKNOWN, ""


def _outbound_selector(
    stream: list[tuple[int, int, int | None]], idx: int,
) -> str:
    """The 4-byte selector this call site writes into its argument buffer.

    solc materialises it as `PUSH4 <sel>; PUSH1 0xe0; SHL` (or a PUSH32 of the
    left-aligned word) before the MSTORE. Empty when not statically known —
    a router forwarding caller-supplied calldata genuinely has no static
    selector, and inventing one would misdescribe the integration.
    """
    start = max(0, idx - _OUTBOUND_WALK_LIMIT * 2)
    for j in range(idx - 1, start - 1, -1):
        _pc, op, val = stream[j]
        if op == 0x63 and val:              # PUSH4
            return f"0x{val:08x}"
        if op == 0x7f and val and val >> 224 and not (val & ((1 << 224) - 1)):
            return f"0x{val >> 224:08x}"    # left-aligned in a PUSH32 word
        if op in _CALL_OPS:
            break
    return ""


def _return_is_checked(
    stream: list[tuple[int, int, int | None]], idx: int, window: int = 24,
) -> bool:
    """Whether the call's success flag reaches a branch rather than a POP.

    This is the ground truth `run_return_value_assumptions` needs: that pass is
    a source regex, so it cannot see through a router or multicall abstraction,
    and it cannot see a callee whose source is not in scope at all.
    """
    for j in range(idx + 1, min(len(stream), idx + 1 + window)):
        _pc, op, _val = stream[j]
        if op in (0x15, 0x57, 0xfd):   # ISZERO / JUMPI / REVERT
            return True
        if op == 0x50:                  # POP — the flag is discarded
            return False
        if op in _CALL_OPS:
            break
    return False


def _gas_is_capped(
    stream: list[tuple[int, int, int | None]], idx: int,
) -> bool:
    """Whether a fixed gas stipend is pushed instead of forwarding via GAS.

    Gas is the TOP stack item at a call, so it is produced by the instruction
    immediately before it: `GAS` for the 63/64 forward, or a literal push for a
    stipend. Only that adjacent slot is read — scanning a window would call the
    `PUSH1 0x00` that sets up an unrelated operand a gas cap.
    """
    if idx == 0:
        return False
    _pc, op, val = stream[idx - 1]
    return bool(0x60 <= op <= 0x7f and val is not None)


def outbound_calls(hex_bc: str) -> list[dict]:
    """Every outbound call site in *hex_bc*, with what could be recovered. Pure.

    Returns one record per CALL / CALLCODE / DELEGATECALL / STATICCALL:
    ``{pc, kind, callee: {mode, value}, selector, retChecked, gasCapped,
    returndataCopied}``. An operand this cannot resolve is reported
    ``mode: "unknown"`` and an empty selector, never a guess. (#3633)
    """
    try:
        bc = bytes.fromhex(_code_hex(hex_bc))
    except ValueError:
        return []
    if not bc:
        return []
    stream = _instruction_stream(bc)
    out: list[dict] = []
    for idx, (pc, op, _val) in enumerate(stream):
        kind = _CALL_OPS.get(op)
        if not kind:
            continue
        mode, value = _classify_callee(stream, idx)
        out.append({
            "pc": pc,
            "kind": kind,
            "callee": {"mode": mode, "value": value},
            "selector": _outbound_selector(stream, idx),
            "retChecked": _return_is_checked(stream, idx),
            "gasCapped": _gas_is_capped(stream, idx),
            "returndataCopied": any(
                stream[j][1] == 0x3e            # RETURNDATACOPY
                for j in range(idx + 1, min(len(stream), idx + 25))),
        })
    return out


def run_outbound_call_surface(
    bytecodes: list[dict],
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Recover each target's call-OUT surface from its bytecode. (#3633)

    The enabler for the rest of the composability series: who this contract
    calls, what it calls on them, and whether it checks the answer.
    """
    all_findings: list[StaticAnalysisFinding] = []
    analysed = 0

    for target in bytecodes:
        label = target["label"]
        calls = outbound_calls(target.get("bytecode") or "")
        safe_label = re.sub(r"[^a-zA-Z0-9_-]", "_", label)
        save_raw(
            output_dir,
            f"outbound-calls-{safe_label}",
            "\n".join(
                f"  pc={c['pc']:<6} {c['kind']:<12} callee={c['callee']['mode']}"
                f"({c['callee']['value'] or '-'}) selector={c['selector'] or '-'} "
                f"retChecked={c['retChecked']} gasCapped={c['gasCapped']}"
                for c in calls
            ) or "(no outbound call sites)",
        )
        if not calls:
            continue
        analysed += 1

        # A caller-supplied callee is the arbitrary-call shape. Reported as a
        # lead, not a verdict: a router legitimately takes its target from
        # calldata, and whether that is a defect depends on the auth on the
        # path — which is [compos 2]'s job.
        attacker_chosen = [c for c in calls
                           if c["callee"]["mode"] == _CALLEE_CALLDATA]
        if attacker_chosen:
            all_findings.append(StaticAnalysisFinding(
                detector="outbound-callee-caller-supplied",
                severity="Medium",
                file=label,
                line=0,
                description=(
                    f"[composability] {len(attacker_chosen)} call site(s) take "
                    f"the callee from calldata (pc "
                    + ", ".join(str(c["pc"]) for c in attacker_chosen[:6])
                    + "). A caller-chosen callee is the arbitrary-call "
                    "primitive when no authorization gates the path; confirm "
                    "the guard"
                ),
                confidence="Medium",
            ))

        unchecked = [c for c in calls
                     if c["kind"] in ("CALL", "STATICCALL")
                     and not c["retChecked"]]
        if unchecked:
            all_findings.append(StaticAnalysisFinding(
                detector="outbound-return-unchecked",
                severity="Low",
                file=label,
                line=0,
                description=(
                    f"[composability] {len(unchecked)} call site(s) discard the "
                    f"success flag (pc "
                    + ", ".join(str(c["pc"]) for c in unchecked[:6])
                    + "). Recovered from bytecode, so this sees through router "
                    "and multicall abstractions a source regex cannot"
                ),
                confidence="Medium",
            ))

        delegates = [c for c in calls if c["kind"] in ("DELEGATECALL", "CALLCODE")]
        untrusted_delegate = [
            c for c in delegates
            if c["callee"]["mode"] in (_CALLEE_CALLDATA, _CALLEE_UNKNOWN)
        ]
        if untrusted_delegate:
            all_findings.append(StaticAnalysisFinding(
                detector="outbound-delegatecall-unresolved-callee",
                severity="High",
                file=label,
                line=0,
                description=(
                    f"[composability] {len(untrusted_delegate)} DELEGATECALL "
                    f"site(s) whose callee is caller-supplied or unresolvable "
                    f"(pc "
                    + ", ".join(str(c["pc"]) for c in untrusted_delegate[:6])
                    + "). A delegatecall runs in THIS contract's storage and "
                    "with its balance, so the callee is part of the trusted "
                    "computing base"
                ),
                confidence="Medium",
            ))

        # The inventory itself, so a reader gets the integration surface even
        # when nothing above fires.
        modes: dict[str, int] = {}
        for c in calls:
            modes[c["callee"]["mode"]] = modes.get(c["callee"]["mode"], 0) + 1
        all_findings.append(StaticAnalysisFinding(
            detector="outbound-call-surface",
            severity="Informational",
            file=label,
            line=0,
            description=(
                f"[composability] {len(calls)} outbound call site(s); callee "
                f"provenance: "
                + ", ".join(f"{k}={v}" for k, v in sorted(modes.items()))
                + f"; {sum(1 for c in calls if c['selector'])} with a "
                f"statically-known selector"
            ),
            confidence="High",
        ))

    return StaticAnalysisRun(
        tool="outbound-call-surface",
        command="audit-core bytecode-evm-analysis (outbound call surface)",
        returnCode=0,
        status="ok" if analysed else "skipped",
        error=("" if analysed else
               "no bytecode target yielded an outbound call site, so the "
               "call-out surface is UNKNOWN rather than empty. p3 collects "
               "bytecode from local Foundry/Hardhat artifacts; with none "
               "built, nothing reached this pass"),
        pathFilters=[],
        findings=all_findings,
    )


# ── the arbitrary-call primitive (#3634) ───────────────────────────────────
#
# A CALL whose CALLEE and CALLDATA both trace back to the caller, with no
# authorization on the path. That is the approval-drain primitive: anyone can
# make the contract call anything with any arguments, so every allowance ever
# granted to it and every token it holds is reachable.
#
# It has to be read from bytecode. Source detectors lose it behind indirection —
# multicall dispatchers, executor/relayer patterns, `Address.functionCall`
# wrappers, assembly blocks — and the closest source-level neighbours
# (`tba_scan`, the executor patterns in `standard_static_analyzers`) are regex
# over Solidity scoped to specific ERC surfaces rather than the general shape.
# In bytecode the dataflow is short and local: the callee operand and the memory
# region handed to the call either trace to calldata or they do not.

#: How far back from a call site to look for the CALLDATACOPY that filled its
#: argument region, and for a CALLER-based guard.
_ARBITRARY_LOOKBACK = 96

#: `PUSH1 0x01` + a call op: the ECRECOVER precompile. An ERC-4337 account or a
#: Safe gates execution on a SIGNATURE rather than on `msg.sender`, so it is
#: gated — just not by a CALLER compare. Getting this right is what separates a
#: usable detector from one that fires on every account-abstraction target.
_ECRECOVER_ADDRESS = 0x01


def _args_from_calldata(stream: list[tuple[int, int, int | None]], idx: int) -> bool:
    """Whether the call at *idx* was handed a calldata-derived argument region.

    CALLDATACOPY (0x37) writes calldata into memory; a call that hands over a
    region written that way is passing the caller's own bytes through. A
    CALLDATALOAD (0x35) feeding the same window is the single-word form.
    """
    lo = max(0, idx - _ARBITRARY_LOOKBACK)
    return any(stream[j][1] in (0x37, 0x35) for j in range(lo, idx))


def _caller_compare_before(
    stream: list[tuple[int, int, int | None]], idx: int,
) -> bool:
    """Whether a CALLER reaches a comparison anywhere before the call site."""
    for j in range(idx):
        if stream[j][1] != 0x33:                     # CALLER
            continue
        if any(stream[k][1] in (0x14, 0x03)          # EQ / SUB
               for k in range(j, min(idx, j + 24))):
            return True
    return False


def _signature_gated(stream: list[tuple[int, int, int | None]]) -> bool:
    """Whether the contract calls the ECRECOVER precompile at all.

    A push of the literal 1 immediately followed (within a short window) by a
    call op is the precompile invocation. Deliberately whole-contract rather
    than per-site: the check is on the validation path and the execution is
    elsewhere, so demanding local dominance would miss every real account.
    """
    for j, (_pc, op, val) in enumerate(stream):
        if op < 0x60 or op > 0x7F or val != _ECRECOVER_ADDRESS:
            continue
        if any(stream[k][1] in _CALL_OPS for k in range(j, min(len(stream), j + 10))):
            return True
    return False


def arbitrary_call_sites(hex_bc: str) -> list[dict]:
    """Call sites where the callee AND the calldata are caller-controlled.

    Returns ``[{pc, kind, argsFromCalldata, selectorKnown, callerGuard,
    signatureGated}]``. Pure. (#3634)
    """
    try:
        bc = bytes.fromhex(_code_hex(hex_bc))
    except ValueError:
        return []
    if not bc:
        return []
    stream = _instruction_stream(bc)
    sig_gated = _signature_gated(stream)
    out: list[dict] = []
    for idx, (pc, op, _val) in enumerate(stream):
        kind = _CALL_OPS.get(op)
        if not kind:
            continue
        mode, _value = _classify_callee(stream, idx)
        if mode != _CALLEE_CALLDATA:
            # A multicall onto `address(this)` resolves to `self`, not
            # `calldata`, and is excluded here by construction.
            continue
        selector = _outbound_selector(stream, idx)
        if not _args_from_calldata(stream, idx) and selector:
            # A fixed selector with a fixed argument region is a specific call
            # to a caller-chosen target, not the general primitive.
            continue
        out.append({
            "pc": pc,
            "kind": kind,
            "argsFromCalldata": _args_from_calldata(stream, idx),
            "selectorKnown": bool(selector),
            "callerGuard": _caller_compare_before(stream, idx),
            "signatureGated": sig_gated,
        })
    return out


def run_arbitrary_call_primitive(
    bytecodes: list[dict],
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Flag the approval-drain shape, with the guard evidence that grades it."""
    all_findings: list[StaticAnalysisFinding] = []
    analysed = 0

    for target in bytecodes:
        label = target["label"]
        sites = arbitrary_call_sites(target.get("bytecode") or "")
        safe_label = re.sub(r"[^a-zA-Z0-9_-]", "_", label)
        save_raw(
            output_dir,
            f"arbitrary-call-{safe_label}",
            "\n".join(
                f"  pc={s['pc']:<6} {s['kind']:<12} args={s['argsFromCalldata']} "
                f"callerGuard={s['callerGuard']} sigGated={s['signatureGated']}"
                for s in sites) or "(no caller-controlled call site)",
        )
        if not sites:
            continue
        analysed += 1

        signature_gated = [s for s in sites if s["signatureGated"]]
        unguarded = [s for s in sites
                     if not s["signatureGated"] and not s["callerGuard"]]
        inconclusive = [s for s in sites
                        if not s["signatureGated"] and s["callerGuard"]]

        if unguarded:
            all_findings.append(StaticAnalysisFinding(
                detector="arbitrary-call-primitive",
                severity="High",
                file=label,
                line=0,
                description=(
                    f"[composability] {len(unguarded)} call site(s) take BOTH "
                    f"the callee and the calldata from the caller, with no "
                    f"msg.sender compare and no ECRECOVER anywhere in the "
                    f"contract (pc "
                    + ", ".join(str(s["pc"]) for s in unguarded[:6])
                    + "). This is the approval-drain primitive: every allowance "
                    "granted to this contract, and every token it holds, is "
                    "reachable by anyone"
                ),
                confidence="High",
            ))
        if inconclusive:
            all_findings.append(StaticAnalysisFinding(
                detector="arbitrary-call-guard-unresolved",
                severity="Medium",
                file=label,
                line=0,
                description=(
                    f"[composability] {len(inconclusive)} call site(s) take both "
                    f"the callee and the calldata from the caller (pc "
                    + ", ".join(str(s["pc"]) for s in inconclusive[:6])
                    + "). A msg.sender compare exists in this contract, but "
                    "this pass cannot show it dominates the call site. That is "
                    "UNRESOLVED, not safe: confirm the guard covers this path"
                ),
                confidence="Medium",
            ))
        if signature_gated:
            all_findings.append(StaticAnalysisFinding(
                detector="arbitrary-call-signature-gated",
                severity="Informational",
                file=label,
                line=0,
                description=(
                    f"[composability] {len(signature_gated)} caller-controlled "
                    f"call site(s), in a contract that invokes the ECRECOVER "
                    f"precompile. This is the ERC-4337 / Safe execution shape: "
                    "gated by a signature rather than by msg.sender. Review the "
                    "signature scheme (replay, chainid, nonce) rather than the "
                    "call itself"
                ),
                confidence="Medium",
            ))

    _log(f"arbitrary-call: {len(all_findings)} findings across "
         f"{len(bytecodes)} targets")
    return StaticAnalysisRun(
        tool="arbitrary-call-primitive",
        command="audit-core bytecode-evm-analysis (arbitrary-call primitive)",
        returnCode=0,
        status="ok" if bytecodes else "skipped",
        error=("" if bytecodes else
               "no bytecode target reached this pass, so whether an "
               "arbitrary-call primitive exists is UNKNOWN rather than absent"),
        pathFilters=[],
        findings=all_findings,
        analysedTargets=analysed,
        totalTargets=len(bytecodes),
    )


# ── delegatecall composition depth (#3638) ─────────────────────────────────
#
# DELEGATECALL is the sharpest composability edge there is: the callee's code
# runs against YOUR storage and with YOUR balance. The bytecode pass treated it
# as a boolean — `has_delegatecall` fed two combination rules and nothing else,
# so a hardcoded linked library and a caller-supplied delegate produced the same
# output. With [compos 1]'s callee resolution the provenance ladder IS the risk
# story.

#: Delegate provenance to (severity, what it means).
_DELEGATE_LADDER: dict[str, tuple[str, str]] = {
    _CALLEE_CONST: ("Informational", "a linked library, fixed in the code"),
    _CALLEE_IMMUTABLE: ("Informational", "fixed at deploy time"),
    _CALLEE_STORAGE: (
        "Medium",
        "read from storage, so it is upgradeable or a settable module. The risk "
        "is whoever can write that slot"),
    _CALLEE_CALLDATA: (
        "High",
        "taken from calldata, so the CALLER picks the code that runs in this "
        "contract's storage"),
    _CALLEE_SELF: ("Informational", "this contract"),
    _CALLEE_UNKNOWN: (
        "High",
        "unresolvable, so the code that runs in this contract's storage cannot "
        "be named. That is UNKNOWN, not benign"),
}

#: Slots whose whole purpose is to sit outside the sequential layout, so both
#: sides writing one is by design rather than a collision. EIP-1967's are
#: `keccak256(...) - 1`; ERC-7201's are `keccak256(...) & ~0xff`, which always
#: ends in two zero nibbles.
_EIP1967_SLOTS = frozenset({
    # implementation, admin, beacon
    "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
    "b53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103",
    "a3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50",
})


def _is_namespaced_slot(slot: str) -> bool:
    """Whether *slot* is a deliberate out-of-layout namespace rather than a
    sequential storage variable."""
    key = slot.lstrip("0").lower() or "0"
    if key in _EIP1967_SLOTS:
        return True
    # ERC-7201: `keccak256(id) & ~bytes32(uint256(0xff))`, so the low byte is 0
    # and the value is otherwise large. A short sequential slot (0x00..0xff) is
    # not one of these.
    return len(key) > 32 and slot.endswith("00")


def delegate_sites(hex_bc: str) -> list[dict]:
    """Every DELEGATECALL / CALLCODE with its target's provenance. Pure. (#3638)"""
    return [
        {"pc": c["pc"], "kind": c["kind"], "mode": c["callee"]["mode"],
         "value": c["callee"]["value"]}
        for c in outbound_calls(hex_bc)
        if c["kind"] in ("DELEGATECALL", "CALLCODE")
    ]


def constant_write_slots(hex_bc: str) -> tuple[set[str], int]:
    """``(constant slots written, count of writes whose slot did not resolve)``.

    The unresolved count is what stops a low overlap from reading as "no
    collision": a mapping base and a dynamic-array slot never reduce to a
    constant, so the intersection is a lower bound by construction. (#3638)
    """
    try:
        bc = bytes.fromhex(_code_hex(hex_bc))
    except ValueError:
        return set(), 0
    if not bc:
        return set(), 0
    slots = _sstore_slots_from_bytecode(bc)
    total = sum(1 for _pc, op, _v in _instruction_stream(bc) if op == 0x55)
    return slots, max(0, total - len(slots))


def run_delegatecall_composition(
    bytecodes: list[dict],
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Delegate provenance, and the layout collision across the boundary.

    Part B needs no source on EITHER side, which is the point:
    `slot_alias_scan` covers the same bug class at source level, so it cannot
    check a target against a third-party module or a delegate whose source is
    out of scope — which is exactly the case composability creates.
    """
    all_findings: list[StaticAnalysisFinding] = []
    analysed = 0

    #: address (lowercase, no 0x) -> (label, bytecode), for resolving a
    #: constant delegate against another collected target.
    by_address: dict[str, tuple[str, str]] = {}
    for target in bytecodes:
        label = str(target.get("label") or "")
        key = label.lower().removeprefix("0x")
        if len(key) == 40:
            by_address[key] = (label, target.get("bytecode") or "")

    for target in bytecodes:
        label = target["label"]
        sites = delegate_sites(target.get("bytecode") or "")
        if not sites:
            continue
        analysed += 1
        safe_label = re.sub(r"[^a-zA-Z0-9_-]", "_", label)
        save_raw(
            output_dir,
            f"delegatecall-composition-{safe_label}",
            "\n".join(f"  pc={s['pc']:<6} {s['kind']:<12} {s['mode']}"
                      f"({s['value'] or '-'})" for s in sites),
        )

        by_mode: dict[str, list[dict]] = {}
        for site in sites:
            by_mode.setdefault(site["mode"], []).append(site)
        for mode, group in sorted(by_mode.items()):
            severity, meaning = _DELEGATE_LADDER.get(
                mode, ("Medium", "provenance not classified"))
            all_findings.append(StaticAnalysisFinding(
                detector=f"delegate-provenance-{mode}",
                severity=severity,
                file=label,
                line=0,
                description=(
                    f"[composability] {len(group)} {group[0]['kind']} site(s) "
                    f"whose target is {meaning} (pc "
                    + ", ".join(str(s["pc"]) for s in group[:6]) + ")"
                ),
                confidence="High",
            ))

        # Part B: the collision, where the delegate can actually be resolved.
        own_slots, own_unresolved = constant_write_slots(
            target.get("bytecode") or "")
        resolved = 0
        for site in sites:
            if site["mode"] not in (_CALLEE_CONST, _CALLEE_IMMUTABLE):
                continue
            key = str(site["value"] or "").lower().removeprefix("0x")
            pair = by_address.get(key)
            if pair is None:
                continue
            resolved += 1
            other_label, other_bc = pair
            other_slots, other_unresolved = constant_write_slots(other_bc)
            shared = {s for s in own_slots & other_slots
                      if not _is_namespaced_slot(s)}
            if shared:
                all_findings.append(StaticAnalysisFinding(
                    detector="delegate-storage-collision",
                    severity="High",
                    file=label,
                    line=0,
                    description=(
                        f"[composability] {label} and its delegate "
                        f"{other_label} both write constant slot(s) "
                        + ", ".join(f"0x{s.lstrip('0') or '0'}"
                                    for s in sorted(shared)[:6])
                        + ". A delegatecall runs the callee's code against THIS "
                        "contract's storage, so a slot written by both sides "
                        "that is not an EIP-1967 / ERC-7201 namespace is a "
                        "layout collision across the boundary. Recovered "
                        f"without source on either side; {own_unresolved + other_unresolved} "
                        "write(s) had no constant slot and are not in this "
                        "comparison"
                    ),
                    confidence="Medium",
                ))

        unresolved_delegates = len(sites) - resolved
        if unresolved_delegates:
            all_findings.append(StaticAnalysisFinding(
                detector="delegate-target-unresolved",
                severity="Informational",
                file=label,
                line=0,
                description=(
                    f"[composability] {unresolved_delegates} of {len(sites)} "
                    f"delegate target(s) could not be matched to a collected "
                    f"bytecode, so no cross-boundary layout comparison was run "
                    f"for them. Absence of a collision finding here is UNKNOWN, "
                    f"not clean: p3 resolves a delegate by address against the "
                    f"targets it collected, and a locally-built artifact has no "
                    f"deploy address"
                ),
                confidence="High",
            ))

    _log(f"delegatecall-composition: {len(all_findings)} findings across "
         f"{len(bytecodes)} targets")
    return StaticAnalysisRun(
        tool="delegatecall-composition",
        command="audit-core bytecode-evm-analysis (delegatecall composition)",
        returnCode=0,
        status="ok" if bytecodes else "skipped",
        error=("" if bytecodes else
               "no bytecode target reached this pass, so the delegate surface "
               "is UNKNOWN rather than absent"),
        pathFilters=[],
        findings=all_findings,
        analysedTargets=analysed,
        totalTargets=len(bytecodes),
    )


# ── the deployed composability graph, and interface drift (#3636, #3637) ───
#
# `graph_analysis` has a genuinely good graph toolkit — `bfs_reachable`,
# `tarjan_scc`, `compute_centrality_scores` — and all of it runs over a call
# graph parsed from surya / slither output. So its nodes are source-level
# contract and function names, and the graph stops at the in-scope boundary,
# which is exactly where composability starts. Reachability analysis over it
# silently treats "no source" as "no edge".
#
# This builds a second graph whose nodes are ADDRESSES and whose edges come from
# [compos 1]'s recovered call sites, then runs those same algorithms over it
# unchanged. They are input-agnostic; this is mostly wiring.

#: How far to expand beyond the in-scope set. Each hop is an RPC fetch, and a
#: hub like a router reaches most of DeFi in three.
_GRAPH_EXPAND_DEPTH = 2

#: Cap on nodes discovered by expansion, so one router cannot turn a phase into
#: a crawl of the whole chain.
_GRAPH_MAX_NODES = 64


def _graph_edges(hex_bc: str) -> list[tuple[str, str, str]]:
    """``[(callee, selector, kind)]`` for the resolvable outbound calls."""
    out: list[tuple[str, str, str]] = []
    for call in outbound_calls(hex_bc):
        if call["callee"]["mode"] not in (_CALLEE_CONST, _CALLEE_IMMUTABLE):
            continue
        callee = str(call["callee"]["value"] or "").lower()
        if not callee.startswith("0x") or int(callee, 16) == 0:
            continue
        # `_outbound_selector` returns `0x`-prefixed and
        # `_extract_dispatcher_selectors` returns bare. The drift check compares
        # the two, so they are normalised to the bare form here rather than at
        # the comparison, where a future caller would have to remember.
        selector = str(call["selector"] or "").lower().removeprefix("0x")
        out.append((callee, selector, call["kind"]))
    return out


def build_composability_graph(
    bytecodes: list[dict],
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    depth: int = _GRAPH_EXPAND_DEPTH,
) -> dict:
    """The address-level call graph, expanded past the in-scope boundary.

    Returns ``{adj, edges, code, seeds, unresolved}``. ``unresolved`` is the
    honest half: a neighbour whose bytecode could not be fetched is a node with
    no outgoing edges, and without the count that is indistinguishable from a
    leaf that calls nothing. (#3636)
    """
    code: dict[str, str] = {}
    labels: dict[str, str] = {}
    seeds: list[str] = []
    for target in bytecodes:
        addr = str(target.get("address") or "").lower()
        if not addr:
            continue
        code[addr] = target.get("bytecode") or ""
        labels[addr] = str(target.get("label") or addr)
        seeds.append(addr)

    adj: dict[str, list[str]] = {}
    edges: list[dict] = []
    unresolved: set[str] = set()
    frontier = list(seeds)
    for _hop in range(max(0, depth) + 1):
        nxt: list[str] = []
        for node in frontier:
            if node in adj:
                continue
            adj[node] = []
            for callee, selector, kind in _graph_edges(code.get(node, "")):
                if callee not in adj[node]:
                    adj[node].append(callee)
                edges.append({"from": node, "to": callee,
                              "selector": selector, "kind": kind})
                if callee in code or callee in unresolved:
                    continue
                if len(code) >= _GRAPH_MAX_NODES:
                    continue
                fetched = bytecode_source_resolve(
                    callee, output_dir=output_dir, skip_tools=skip_tools)
                if fetched:
                    code[callee] = fetched
                    nxt.append(callee)
                else:
                    unresolved.add(callee)
        frontier = nxt
        if not frontier:
            break
    for edge in edges:
        adj.setdefault(edge["to"], [])
    return {"adj": adj, "edges": edges, "code": code, "seeds": seeds,
            "labels": labels, "unresolved": sorted(unresolved)}


def bytecode_source_resolve(
    address: str, *, output_dir: Path | None = None, skip_tools: bool = False,
) -> str:
    """Thin seam over the shared resolver, so tests can patch one name."""
    from audit_core import bytecode_source

    return bytecode_source.resolve_bytecode(
        address, 0, output_dir=output_dir, skip_tools=skip_tools)


def run_composability_graph(
    bytecodes: list[dict],
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Blast radius, chokepoints and cross-contract cycles over addresses."""
    from audit_core.phases.p1_fingerprinting.graph_analysis import (
        bfs_reachable,
        compute_centrality_scores,
        tarjan_scc,
    )

    graph = build_composability_graph(bytecodes, output_dir=output_dir)
    adj, seeds = graph["adj"], graph["seeds"]
    all_findings: list[StaticAnalysisFinding] = []

    if not seeds:
        return StaticAnalysisRun(
            tool="composability-graph",
            command="audit-core bytecode-evm-analysis (composability graph)",
            returnCode=None, status="skipped",
            skippedReason=(
                "no collected bytecode carried a deployed address, so there is "
                "no node to build an address-level graph from. A local build "
                "artifact has no address; this pass needs `scope.chains[]."
                "addresses` populated"),
            pathFilters=[], findings=[])

    save_raw(
        output_dir, "composability-graph",
        "\n".join(f"  {e['from']} -> {e['to']} "
                  f"selector={e['selector'] or '-'} {e['kind']}"
                  for e in graph["edges"]) or "(no resolvable outbound edges)")

    for seed in seeds:
        reachable, max_depth = bfs_reachable(adj, seed)
        beyond = [n for n in reachable if n not in seeds]
        if beyond:
            all_findings.append(StaticAnalysisFinding(
                detector="composability-blast-radius",
                severity="Informational",
                file=graph["labels"].get(seed, seed),
                line=0,
                description=(
                    f"[composability] reaches {len(beyond)} contract(s) outside "
                    f"the audited set at depth {max_depth}: "
                    + ", ".join(sorted(beyond)[:6])
                    + (" ..." if len(beyond) > 6 else "")
                    + ". A source-level reachability analysis stops at the "
                    "in-scope boundary and reads that as 'no edge'"
                ),
                confidence="High",
            ))

    for cycle in tarjan_scc(adj):
        if len(cycle) < 2:
            continue
        all_findings.append(StaticAnalysisFinding(
            detector="composability-cycle",
            severity="Medium",
            file=graph["labels"].get(cycle[0], cycle[0]),
            line=0,
            description=(
                "[composability] call cycle across " + str(len(cycle))
                + " deployed contract(s): " + " -> ".join(cycle[:6])
                + ". A loop that leaves and re-enters the audited set is what "
                "makes cross-contract reentrancy possible"
            ),
            confidence="Medium",
        ))

    scores = compute_centrality_scores(adj)
    hubs = [s for s in scores
            if getattr(s, "node", "") not in seeds
            and getattr(s, "degree", 0) > 1]
    if hubs:
        all_findings.append(StaticAnalysisFinding(
            detector="composability-chokepoint",
            severity="Informational",
            file=graph["labels"].get(seeds[0], seeds[0]),
            line=0,
            description=(
                "[composability] the topology's chokepoints are out-of-scope "
                "contracts: "
                + ", ".join(f"{getattr(s, 'node', '')} (degree "
                            f"{getattr(s, 'degree', 0)})" for s in hubs[:5])
                + ". A shared router or oracle that was never in scope is "
                "frequently the real single point of failure"
            ),
            confidence="Medium",
        ))

    row = StaticAnalysisRun(
        tool="composability-graph",
        command="audit-core bytecode-evm-analysis (composability graph)",
        returnCode=0, status="ok", pathFilters=[], findings=all_findings,
        analysedTargets=len(graph["code"]),
        totalTargets=len(graph["code"]) + len(graph["unresolved"]),
    )
    if graph["unresolved"]:
        row.coverageLimitation = (
            f"{len(graph['unresolved'])} neighbour(s) could not be fetched, so "
            f"they are leaves in this graph with no outgoing edges. That is "
            f"UNKNOWN, not 'calls nothing': "
            + ", ".join(graph["unresolved"][:6])
        )
    return row


def run_interface_drift(
    bytecodes: list[dict],
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Does the deployed callee actually expose the selector the target calls?

    Mechanical and unambiguous: either the selector is in the callee's dispatch
    table or it is not. It needs BOTH sides' bytecode, which is why neither
    existing analysis can produce it — the source-level pass sees only the
    interface the target DECLARES, and that declaration is the assumption under
    test. (#3637)
    """
    graph = build_composability_graph(bytecodes, output_dir=output_dir, depth=1)
    all_findings: list[StaticAnalysisFinding] = []
    checked = 0
    unchecked: list[str] = []

    #: address -> the selectors its dispatcher exposes.
    exposed: dict[str, set[str]] = {}
    for addr, hex_bc in graph["code"].items():
        exposed[addr] = {r["selector"] for r in selector_auth_surface(hex_bc)}

    for edge in graph["edges"]:
        selector, callee = edge["selector"], edge["to"]
        if not selector or edge["kind"] in ("DELEGATECALL", "CALLCODE"):
            # A delegatecall dispatches in THIS contract's context, so the
            # callee's own dispatch table is not the question.
            continue
        table = exposed.get(callee)
        if table is None:
            unchecked.append(f"{callee}:0x{selector}")
            continue
        if not table:
            # A callee with no recoverable dispatcher (an EOA, a Vyper layout
            # this walk does not read) proves nothing about the selector.
            unchecked.append(f"{callee}:0x{selector}")
            continue
        checked += 1
        if selector.lower() in {s.lower() for s in table}:
            continue
        all_findings.append(StaticAnalysisFinding(
            detector="interface-drift-selector-absent",
            severity="Medium",
            file=graph["labels"].get(edge["from"], edge["from"]),
            line=0,
            description=(
                f"[composability] calls 0x{selector} on {callee}, whose "
                f"deployed dispatcher does not expose it: the call hits the "
                f"fallback or reverts. The callee exposes "
                + ", ".join(f"0x{s}" for s in sorted(table)[:8])
                + (" ..." if len(table) > 8 else "")
                + ". This is integration drift: an interface written against a "
                "different version, or a proxy whose implementation changed"
            ),
            confidence="High",
        ))

    row = StaticAnalysisRun(
        tool="interface-drift",
        command="audit-core bytecode-evm-analysis (interface drift)",
        returnCode=0,
        status="ok" if checked else "skipped",
        pathFilters=[], findings=all_findings,
        analysedTargets=checked, totalTargets=checked + len(unchecked),
    )
    if not checked:
        row.skippedReason = (
            "no outbound edge had both a resolvable callee bytecode and a "
            "statically-known selector, so no interface was checked. That is "
            "UNKNOWN, not conformant")
    if unchecked:
        # A silently unchecked edge presented as a clean result is the failure
        # mode to avoid here.
        row.coverageLimitation = (
            f"{len(unchecked)} edge(s) were not checked because the callee's "
            f"bytecode could not be fetched or exposed no recoverable "
            f"dispatcher: " + ", ".join(unchecked[:6])
            + ". These are UNCHECKED, not conformant")
    return row


# ── TLOAD / TSTORE (EIP-1153) security pass (pure Python) ──────────────────

def run_transient_storage_analysis(
    bytecodes: list[dict],
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Detect security risks from EIP-1153 transient storage (TLOAD/TSTORE).

    Flags:
    - TSTORE inside ``receive()`` / ``fallback()`` (cross-call state leak)
    - TSTORE + CALL in same function scope (transient-state reentrancy guard bypass)
    - TSTORE without a subsequent TLOAD in the same bytecode (write-only, wasted gas)
    - TLOAD without a prior TSTORE in the same bytecode (reads uninitialised slot)
    """
    all_findings: list[StaticAnalysisFinding] = []

    for target in bytecodes:
        label = target["label"]
        raw_hex = _code_hex(target["bytecode"])
        if not raw_hex:
            continue

        opcodes = _disassemble_opcodes(raw_hex)
        if not opcodes:
            continue

        has_tstore = 0x5d in set(opcodes)
        has_tload = 0x5c in set(opcodes)

        if not has_tstore and not has_tload:
            continue  # no transient storage usage, nothing to flag

        tstore_count = opcodes.count(0x5d)
        tload_count = opcodes.count(0x5c)
        call_count = (
            opcodes.count(0xf1)   # CALL
            + opcodes.count(0xfa)  # STATICCALL
            + opcodes.count(0xf4)  # DELEGATECALL
        )
        has_callvalue = 0x34 in set(opcodes)

        safe_label = re.sub(r"[^a-zA-Z0-9_-]", "_", label)
        save_raw(
            output_dir,
            f"transient-storage-{safe_label}",
            f"TSTORE×{tstore_count}  TLOAD×{tload_count}  "
            f"CALL×{call_count}  CALLVALUE={has_callvalue}",
        )

        # Summary
        all_findings.append(StaticAnalysisFinding(
            detector="transient-storage-usage",
            severity="Informational",
            file=label,
            line=0,
            description=(
                f"EIP-1153 transient storage in use: "
                f"TSTORE×{tstore_count}, TLOAD×{tload_count}"
            ),
            confidence="High",
        ))

        # TSTORE + external CALL(s) in same bytecode → potential reentrancy-guard bypass
        if has_tstore and call_count > 0:
            all_findings.append(StaticAnalysisFinding(
                detector="transient-storage-reentrancy-risk",
                severity="Medium",
                file=label,
                line=0,
                description=(
                    f"TSTORE ({tstore_count}) and external CALL ({call_count}) "
                    "coexist. If TSTORE is used as a reentrancy guard, "
                    "a callback during the external call window can read the "
                    "transient slot before it is cleared, bypassing the guard"
                ),
                confidence="Medium",
            ))

        # TSTORE present but no TLOAD → possible write-only slot (dead write)
        if has_tstore and not has_tload:
            all_findings.append(StaticAnalysisFinding(
                detector="transient-storage-write-only",
                severity="Low",
                file=label,
                line=0,
                description=(
                    f"TSTORE ({tstore_count}) without any TLOAD. "
                    "Transient slot written but never read in this bytecode; "
                    "check whether a downstream contract or callback reads it "
                    "or if this is dead code"
                ),
                confidence="Medium",
            ))

        # TLOAD present but no TSTORE → reads uninitialised transient slot
        if has_tload and not has_tstore:
            all_findings.append(StaticAnalysisFinding(
                detector="transient-storage-uninitialised-read",
                severity="Medium",
                file=label,
                line=0,
                description=(
                    f"TLOAD ({tload_count}) without any TSTORE in same bytecode. "
                    "Relying on another contract or prior call to initialise "
                    "the transient slot; incorrect ordering can yield "
                    "stale or zero values"
                ),
                confidence="Medium",
            ))

        # TSTORE with CALLVALUE (payable context) → transient write in receive/fallback
        if has_tstore and has_callvalue:
            all_findings.append(StaticAnalysisFinding(
                detector="transient-storage-in-payable-context",
                severity="Low",
                file=label,
                line=0,
                description=(
                    "TSTORE and CALLVALUE both present. "
                    "Transient write may occur in a payable function or "
                    "receive(); state set here persists across the tx and "
                    "may be observable by a subsequent callback"
                ),
                confidence="Low",
            ))

    _log(
        f"transient-storage: {len(all_findings)} findings "
        f"across {len(bytecodes)} targets"
    )

    return StaticAnalysisRun(
        tool="transient-storage",
        command="(built-in EIP-1153 transient storage analysis)",
        pathFilters=[],
        findings=all_findings,
    )


# ── JUMPDEST reachability / dead-code detection (pure Python) ──────────────

def _build_jumpdest_reachability(bc: bytes) -> tuple[set[int], set[int], int]:
    """Static JUMPDEST reachability analysis via worklist.

    Returns ``(reachable_pcs, all_jumpdest_pcs)``.

    Uses a simple forward worklist from PC=0.  Handles:
    - Unconditional JUMP via static PUSH target
    - Conditional JUMPI via static PUSH target (both branches enqueued)
    - Falls through all non-terminating opcodes

    Dynamic JUMPs (computed targets) are treated as opaque — no target is
    added for them, which may under-approximate reachability.  This is
    intentional: unreported JUMPDESTs are *candidates*, not confirmed dead.
    """
    _TERM_OPS = frozenset({0x00, 0xf3, 0xfd, 0xfe, 0xff})  # STOP RETURN REVERT INVALID SELFDESTRUCT

    # First pass: find all JUMPDEST positions and build a PC→prev_push map
    all_jd: set[int] = set()

    # Build pc→opcode map (honouring PUSH skips) and prev_push_target[pc]
    # so we can resolve JUMP/JUMPI targets from the preceding PUSH
    pc_op: dict[int, int] = {}  # pc → opcode byte
    prev_push_val: dict[int, int | None] = {}  # pc → immediate from the PUSH just before this pc

    pos = 0
    last_push_val: int | None = None
    while pos < len(bc):
        op = bc[pos]
        pc_op[pos] = op
        prev_push_val[pos] = last_push_val
        if op == 0x5b:  # JUMPDEST
            all_jd.add(pos)
        if 0x60 <= op <= 0x7f:
            push_size = op - 0x5f
            end = pos + 1 + push_size
            if end <= len(bc):
                last_push_val = int.from_bytes(bc[pos + 1:end], "big")
            else:
                last_push_val = None
            pos += push_size
        else:
            last_push_val = None
        pos += 1

    reachable: set[int] = set()
    visited: set[int] = set()
    worklist: list[int] = [0]
    # JUMP/JUMPI whose target is not a statically-known JUMPDEST from the
    # immediately-preceding PUSH — Solidity's internal-function returns push the
    # target far from the consuming JUMP (stack-passed), so these are unresolved
    # and the reachability set is incomplete. (#1033)
    unresolved_jumps = 0

    while worklist:
        pc = worklist.pop()
        if pc in visited or pc >= len(bc) or pc not in pc_op:
            continue
        visited.add(pc)
        reachable.add(pc)

        op = pc_op[pc]

        # Determine next PC(s)
        if op in _TERM_OPS:
            continue  # no fall-through

        push_size = 0
        immediate_val: int | None = None
        if 0x60 <= op <= 0x7f:
            push_size = op - 0x5f
            end = pc + 1 + push_size
            if end <= len(bc):
                immediate_val = int.from_bytes(bc[pc + 1:end], "big")

        next_pc = pc + 1 + push_size

        if op == 0x56:  # JUMP — unconditional; target is the preceding PUSH value
            target = prev_push_val.get(pc)
            if target is not None and target in all_jd:
                worklist.append(target)
            else:
                unresolved_jumps += 1  # stack-passed / computed target
            # No fall-through for JUMP
            continue

        if op == 0x57:  # JUMPI — conditional; target is the preceding PUSH value
            target = prev_push_val.get(pc)
            if target is not None and target in all_jd:
                worklist.append(target)
            else:
                unresolved_jumps += 1  # stack-passed / computed target
            worklist.append(next_pc)  # fall-through (condition false)
            continue

        # PUSH: the immediate bytes are part of this instruction; skip them
        if immediate_val is not None:
            # These are data bytes, not opcodes — skip them in the worklist
            # (they are not executable PCs)
            pass

        # All other ops: fall through
        worklist.append(next_pc)

    return reachable, all_jd, unresolved_jumps


def run_jumpdest_dead_code_analysis(
    bytecodes: list[dict],
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Detect unreachable JUMPDEST blocks via pure-Python static analysis.

    Builds the JUMPDEST reachability set from PC=0 and flags any JUMPDEST
    that is never reached by a statically-known JUMP/JUMPI target.

    Unreachable JUMPDESTs may indicate:
    - Dead code left by the compiler
    - Inline assembly backdoors
    - Obfuscated entry points
    """
    all_findings: list[StaticAnalysisFinding] = []

    for target in bytecodes:
        label = target["label"]
        raw_hex = _code_hex(target["bytecode"])
        if not raw_hex or len(raw_hex) < 2:
            continue

        try:
            bc = bytes.fromhex(raw_hex)
        except ValueError:
            continue

        reachable, all_jd, unresolved = _build_jumpdest_reachability(bc)

        unreachable_jds = sorted(all_jd - reachable)

        safe_label = re.sub(r"[^a-zA-Z0-9_-]", "_", label)
        save_raw(
            output_dir,
            f"jumpdest-reachability-{safe_label}",
            (
                f"total_jumpdests={len(all_jd)}\n"
                f"reachable={len(all_jd) - len(unreachable_jds)}\n"
                f"unreachable={len(unreachable_jds)}\n"
                "unreachable_pcs=" + ",".join(hex(p) for p in unreachable_jds)
            ),
        )

        if not all_jd:
            continue

        # Summary informational
        all_findings.append(StaticAnalysisFinding(
            detector="jumpdest-reachability",
            severity="Informational",
            file=label,
            line=0,
            description=(
                f"{len(all_jd)} JUMPDEST(s): {len(all_jd) - len(unreachable_jds)} reachable, "
                f"{len(unreachable_jds)} potentially unreachable"
            ),
            confidence="Medium",
        ))

        if unreachable_jds and unresolved > 0:
            # Reachability is incomplete: stack-passed return PCs (internal
            # function calls) leave some jumps unresolved, so an "unreachable"
            # JUMPDEST is not necessarily dead. Report the incompleteness rather
            # than a fabricated dead-code / backdoor finding. (#1033)
            all_findings.append(StaticAnalysisFinding(
                detector="jumpdest-reachability-incomplete",
                severity="Informational",
                file=label,
                line=0,
                description=(
                    f"reachability incomplete: {unresolved} dynamic jump(s) "
                    "unresolved (stack-passed targets), so "
                    f"{len(unreachable_jds)} JUMPDEST(s) could not be proven "
                    "reachable, which is not necessarily dead code"
                ),
                confidence="Low",
            ))
        elif unreachable_jds:
            pcs_str = ", ".join(hex(p) for p in unreachable_jds[:20])
            severity = "Medium" if len(unreachable_jds) > 3 else "Low"
            all_findings.append(StaticAnalysisFinding(
                detector="jumpdest-dead-code",
                severity=severity,
                file=label,
                line=0,
                description=(
                    f"{len(unreachable_jds)} unreachable JUMPDEST(s) detected "
                    "(reachability complete, no unresolved jumps). May indicate "
                    "dead code, inline assembly backdoor, or obfuscated entry "
                    f"point. PCs: {pcs_str}"
                    + (" …" if len(unreachable_jds) > 20 else "")
                ),
                confidence="Medium",
            ))

    _log(
        f"jumpdest-dead-code: {len(all_findings)} findings "
        f"across {len(bytecodes)} targets"
    )

    return StaticAnalysisRun(
        tool="jumpdest-dead-code",
        command="(built-in JUMPDEST reachability analysis)",
        pathFilters=[],
        findings=all_findings,
    )


# ── bytecode upgrade diff (pure Python) ──────────────────────────────────────

def _selectors_from_bytecode(bc: bytes) -> set[str]:
    """Extract 4-byte selectors from bytecode dispatcher (PUSH4 followed by EQ)."""
    selectors: set[str] = set()
    pos = 0
    while pos < len(bc) - 5:
        op = bc[pos]
        if op == 0x63:  # PUSH4
            sel = bc[pos + 1: pos + 5].hex()
            # Look ahead up to 3 opcodes for EQ (0x14)
            lookahead_end = min(len(bc), pos + 10)
            for k in range(pos + 5, lookahead_end):
                if bc[k] == 0x14:
                    selectors.add(sel)
                    break
        if 0x60 <= op <= 0x7f:
            pos += op - 0x5f
        pos += 1
    return selectors


def _sstore_slots_from_bytecode(bc: bytes) -> set[str]:
    """Extract statically-known storage slot keys written by SSTORE.

    Only finds PUSH32/PUSH1..PUSH4 immediately before SSTORE.
    """
    slots: set[str] = set()
    pos = 0
    while pos < len(bc) - 1:
        op = bc[pos]
        if 0x60 <= op <= 0x7f:
            push_size = op - 0x5f
            end = pos + 1 + push_size
            if end < len(bc) and bc[end] == 0x55:  # next op is SSTORE
                slot_val = bc[pos + 1: end].hex().zfill(64)
                slots.add(slot_val)
            pos += push_size
        pos += 1
    return slots


def _new_call_sites(old_bc: bytes, new_bc: bytes) -> tuple[int, int]:
    """Count CALL/DELEGATECALL/STATICCALL opcodes in old and new bytecode."""
    _call_ops = frozenset({0xf1, 0xf4, 0xfa})

    def _count(bc: bytes) -> int:
        n = 0
        pos = 0
        while pos < len(bc):
            op = bc[pos]
            if op in _call_ops:
                n += 1
            if 0x60 <= op <= 0x7f:
                pos += op - 0x5f
            pos += 1
        return n

    return _count(old_bc), _count(new_bc)


def run_bytecode_upgrade_diff(
    bytecodes: list[dict],
    repo: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Compare pairs of bytecodes to surface security-relevant upgrade changes.

    Scans for pairs in *bytecodes* where two entries share the same label
    suffixed with ``_v1`` / ``_v2`` (or ``_old`` / ``_new``), or accepts
    bytecodes from ``scope.json`` chains where ``previous_bytecode`` is set.

    For each pair, reports:
    - Added / removed ABI selectors
    - New SSTORE slot targets
    - New external CALL sites
    - New SELFDESTRUCT / CREATE2 presence
    - New CALLCODE / DELEGATECALL presence
    """
    all_findings: list[StaticAnalysisFinding] = []

    # Build pairs
    by_label: dict[str, dict] = {t["label"]: t for t in bytecodes}

    pairs: list[tuple[str, dict, dict]] = []

    _SUFFIXES = [
        ("_v1", "_v2"),
        ("_old", "_new"),
        ("_impl_v1", "_impl_v2"),
    ]

    for label_a, target_a in list(by_label.items()):
        for suf_old, suf_new in _SUFFIXES:
            if label_a.endswith(suf_old):
                base = label_a[: -len(suf_old)]
                label_b = base + suf_new
                if label_b in by_label:
                    pairs.append((base, target_a, by_label[label_b]))
                    break

    # Also check for ``previous_bytecode`` field on a target
    for target in bytecodes:
        prev_hex = target.get("previous_bytecode", "")
        if prev_hex:
            pairs.append((
                target["label"],
                {"label": target["label"] + "_prev", "bytecode": prev_hex},
                target,
            ))

    if not pairs:
        _log("bytecode-upgrade-diff: no upgrade pairs found")
        return StaticAnalysisRun(
            tool="bytecode-upgrade-diff",
            command="(built-in bytecode upgrade diff)",
            pathFilters=[],
            findings=[],
        )

    for pair_label, old_t, new_t in pairs:
        old_hex = _code_hex(old_t.get("bytecode", ""))
        new_hex = _code_hex(new_t.get("bytecode", ""))
        if not old_hex or not new_hex:
            continue

        try:
            old_bc = bytes.fromhex(old_hex)
            new_bc = bytes.fromhex(new_hex)
        except ValueError:
            continue

        old_sels = _selectors_from_bytecode(old_bc)
        new_sels = _selectors_from_bytecode(new_bc)
        added_sels = new_sels - old_sels
        removed_sels = old_sels - new_sels

        old_slots = _sstore_slots_from_bytecode(old_bc)
        new_slots = _sstore_slots_from_bytecode(new_bc)
        new_storage_slots = new_slots - old_slots

        old_calls, new_calls = _new_call_sites(old_bc, new_bc)
        net_new_calls = new_calls - old_calls

        old_opset = set(_disassemble_opcodes(old_hex))
        new_opset = set(_disassemble_opcodes(new_hex))

        gained_ops = {
            0xff: ("SELFDESTRUCT", "High"),
            0xf5: ("CREATE2", "Medium"),
            0xf2: ("CALLCODE", "Medium"),
            0xf4: ("DELEGATECALL", "Low"),
        }

        safe_name = re.sub(r"[^a-zA-Z0-9_-]", "_", pair_label)
        summary_lines = [
            f"upgrade diff: {old_t['label']} to {new_t['label']}",
            f"  added selectors:   {sorted(added_sels)}",
            f"  removed selectors: {sorted(removed_sels)}",
            f"  new storage slots: {sorted(new_storage_slots)}",
            f"  call site delta:   {net_new_calls:+d}",
        ]
        save_raw(output_dir, f"bytecode-upgrade-diff-{safe_name}", "\n".join(summary_lines))

        # Summary finding
        all_findings.append(StaticAnalysisFinding(
            detector="bytecode-upgrade-diff",
            severity="Informational",
            file=pair_label,
            line=0,
            description=(
                f"Upgrade diff {old_t['label']} to {new_t['label']}: "
                f"+{len(added_sels)}/−{len(removed_sels)} selectors, "
                f"{len(new_storage_slots)} new storage slots, "
                f"{net_new_calls:+d} call sites"
            ),
            confidence="High",
        ))

        if added_sels:
            all_findings.append(StaticAnalysisFinding(
                detector="bytecode-upgrade-new-selectors",
                severity="Low",
                file=pair_label,
                line=0,
                description=(
                    f"{len(added_sels)} new ABI selector(s) after upgrade: "
                    + ", ".join(sorted(added_sels)[:10])
                ),
                confidence="High",
            ))

        if removed_sels:
            all_findings.append(StaticAnalysisFinding(
                detector="bytecode-upgrade-removed-selectors",
                severity="Low",
                file=pair_label,
                line=0,
                description=(
                    f"{len(removed_sels)} removed ABI selector(s) after upgrade: "
                    + ", ".join(sorted(removed_sels)[:10])
                ),
                confidence="High",
            ))

        if new_storage_slots:
            all_findings.append(StaticAnalysisFinding(
                detector="bytecode-upgrade-new-storage-slots",
                severity="Medium",
                file=pair_label,
                line=0,
                description=(
                    f"{len(new_storage_slots)} new SSTORE target slot(s) in upgrade. "
                    "Verify no collision with proxy or existing layout: "
                    + ", ".join(sorted(new_storage_slots)[:5])
                ),
                confidence="Medium",
            ))

        if net_new_calls > 0:
            all_findings.append(StaticAnalysisFinding(
                detector="bytecode-upgrade-new-call-sites",
                severity="Medium",
                file=pair_label,
                line=0,
                description=(
                    f"{net_new_calls} new external CALL/DELEGATECALL/STATICCALL "
                    "site(s) introduced in upgrade. Review for new trust assumptions"
                ),
                confidence="Medium",
            ))

        for opcode, (name, severity) in gained_ops.items():
            if opcode not in old_opset and opcode in new_opset:
                all_findings.append(StaticAnalysisFinding(
                    detector=f"bytecode-upgrade-gained-{name.lower()}",
                    severity=severity,
                    file=pair_label,
                    line=0,
                    description=(
                        f"Upgrade introduced {name} opcode. "
                        "It was not present in previous implementation"
                    ),
                    confidence="High",
                ))

    _log(
        f"bytecode-upgrade-diff: {len(all_findings)} findings "
        f"across {len(pairs)} upgrade pair(s)"
    )

    return StaticAnalysisRun(
        tool="bytecode-upgrade-diff",
        command="(built-in bytecode upgrade diff)",
        pathFilters=[],
        findings=all_findings,
    )


# ── per-function worst-case gas path estimate (pure Python) ────────────────

#: EVM Berlin/Shanghai gas costs for relevant opcodes
_OPCODE_GAS: dict[int, int] = {
    0x00: 0,    # STOP
    0x01: 3, 0x02: 5, 0x03: 3, 0x04: 5, 0x05: 5,  # ADD MUL SUB DIV SDIV
    0x06: 5, 0x07: 5, 0x08: 8, 0x09: 8,            # MOD SMOD ADDMOD MULMOD
    0x0a: 10,   # EXP (base; actual cost scales with exponent bytes)
    0x10: 3, 0x11: 3, 0x12: 3, 0x13: 3, 0x14: 3,  # LT GT SLT SGT EQ
    0x15: 3, 0x16: 3, 0x17: 3, 0x18: 3, 0x19: 3,  # ISZERO AND OR XOR NOT
    0x1a: 3, 0x1b: 3, 0x1c: 3, 0x1d: 3,           # BYTE SHL SHR SAR
    0x20: 30,   # SHA3 (base; actual scales with size)
    0x30: 2, 0x31: 100, 0x32: 2, 0x33: 2,          # ADDRESS BALANCE ORIGIN CALLER
    0x34: 2, 0x35: 3, 0x36: 2, 0x37: 3,            # CALLVALUE CALLDATALOAD CALLDATASIZE CALLDATACOPY
    0x38: 2, 0x39: 3, 0x3a: 2,                     # CODESIZE CODECOPY GASPRICE
    0x3b: 100, 0x3c: 100, 0x3f: 100,               # EXTCODESIZE EXTCODECOPY EXTCODEHASH
    0x40: 20, 0x41: 2, 0x42: 2, 0x43: 2,           # BLOCKHASH COINBASE TIMESTAMP NUMBER
    0x44: 2, 0x45: 2, 0x46: 2, 0x47: 5, 0x48: 2,  # PREVRANDAO GASLIMIT CHAINID SELFBALANCE BASEFEE
    0x49: 3, 0x4a: 2,                              # BLOBHASH BLOBBASEFEE (Cancun)
    0x50: 2, 0x51: 3, 0x52: 3, 0x53: 3,            # POP MLOAD MSTORE MSTORE8
    0x54: 100, 0x55: 20000,                         # SLOAD SSTORE (cold; worst-case)
    0x56: 8, 0x57: 10, 0x58: 2, 0x59: 2, 0x5a: 2, # JUMP JUMPI PC MSIZE GAS
    0x5b: 1,    # JUMPDEST
    0x5c: 100, 0x5d: 100, 0x5e: 3,                  # TLOAD TSTORE MCOPY (base)
    0x5f: 2,    # PUSH0
    0xf0: 32000, 0xf1: 100, 0xf2: 100,             # CREATE CALL CALLCODE (base)
    0xf3: 0, 0xf4: 100, 0xf5: 32000,               # RETURN DELEGATECALL CREATE2
    0xfa: 100, 0xfd: 0, 0xfe: 0, 0xff: 5000,       # STATICCALL REVERT INVALID SELFDESTRUCT
}
for _gi in range(32):
    _OPCODE_GAS[0x60 + _gi] = 3   # PUSH1..PUSH32
for _gi in range(16):
    _OPCODE_GAS[0x80 + _gi] = 3   # DUP1..DUP16
for _gi in range(16):
    _OPCODE_GAS[0x90 + _gi] = 3   # SWAP1..SWAP16
for _gi in range(5):
    _OPCODE_GAS[0xa0 + _gi] = 375  # LOG0..LOG4 (base)

#: Threshold to flag as high-gas function
_GAS_HIGH_THRESHOLD = 50_000
#: Max CFG path length to prevent combinatorial explosion
_MAX_PATH_DEPTH = 200


def _build_prev_push_map(bc: bytes) -> dict[int, int | None]:
    """Build a map of pc → the PUSH immediate value from the instruction just before pc.

    Used to resolve JUMP/JUMPI targets from preceding PUSH instructions.
    """
    result: dict[int, int | None] = {}
    pos = 0
    last_push_val: int | None = None
    while pos < len(bc):
        op = bc[pos]
        result[pos] = last_push_val
        if 0x60 <= op <= 0x7f:
            push_size = op - 0x5f
            end = pos + 1 + push_size
            last_push_val = int.from_bytes(bc[pos + 1:end], "big") if end <= len(bc) else None
            pos += push_size
        else:
            last_push_val = None
        pos += 1
    return result


def _worst_case_gas_path(
    bc: bytes,
    start_pc: int,
    jumpdest_pcs: set[int],
    prev_push_map: dict[int, int | None] | None = None,
) -> tuple[int, bool]:
    """Estimate worst-case gas for a linear basic-block walk from *start_pc*.

    Uses a simple DFS that always takes the more expensive branch at JUMPI.
    Stops at STOP/RETURN/REVERT/INVALID/SELFDESTRUCT or exceeds depth limit.
    Returns ``(gas, complete)`` — *complete* is False when any JUMP target could
    not be resolved, so the number is a LOWER BOUND, not the worst case.

    The target used to come only from the immediately-preceding PUSH, so the
    walk aborted at Solidity's first stack-passed return jump and the body of
    any argument-taking function was never reached — its worst-case gas was
    reported as a few hundred, and an expensive function read as cheap. A
    bounded symbolic stack now resolves the common `PUSH …; DUP/SWAP…; JUMP`
    shapes, and whatever still cannot be resolved is reported as incomplete
    rather than silently truncating the estimate. (#2784)
    """
    _TERM_OPS = frozenset({0x00, 0xf3, 0xfd, 0xfe, 0xff})

    if prev_push_map is None:
        prev_push_map = _build_prev_push_map(bc)

    best_gas: dict[int, int] = {}  # pc → max gas seen
    result = [0]
    complete = [True]

    def _dfs(pc: int, depth: int, accumulated: int, path: frozenset[int]) -> None:
        if depth > _MAX_PATH_DEPTH or pc >= len(bc) or pc < 0:
            result[0] = max(result[0], accumulated)
            return
        if pc in path:
            # Back-edge: this PC is already on the current path, i.e. a loop.
            # Re-traversing re-enters with ever-rising `accumulated` and blows up
            # exponentially, turning worst-case gas into a depth artifact. Count
            # the loop body once and stop. (#1041)
            result[0] = max(result[0], accumulated)
            return
        if accumulated <= best_gas.get(pc, -1):
            return  # prune dominated paths
        best_gas[pc] = accumulated

        op = bc[pc]
        op_gas = _OPCODE_GAS.get(op, 3)
        new_acc = accumulated + op_gas

        if op in _TERM_OPS:
            result[0] = max(result[0], new_acc)
            return

        push_size = 0
        if 0x60 <= op <= 0x7f:
            push_size = op - 0x5f

        next_pc = pc + 1 + push_size
        new_path = path | {pc}

        if op == 0x56:  # JUMP
            target = _jump_target(bc, pc, prev_push_map)
            if target is not None and target in jumpdest_pcs:
                _dfs(target, depth + 1, new_acc, new_path)
            else:
                # Unresolved (typically a stack-passed return address): the walk
                # stops here, so what we have is a floor, not the worst case.
                complete[0] = False
                result[0] = max(result[0], new_acc)
            return

        if op == 0x57:  # JUMPI — take both branches, keep max
            fall_through = next_pc
            _dfs(fall_through, depth + 1, new_acc, new_path)
            target = _jump_target(bc, pc, prev_push_map)
            if target is not None and target in jumpdest_pcs:
                _dfs(target, depth + 1, new_acc, new_path)
            else:
                complete[0] = False
            return

        _dfs(next_pc, depth + 1, new_acc, new_path)

    _dfs(start_pc, 0, 0, frozenset())
    return result[0], complete[0]


#: How far back a symbolic stack walk looks for the value a JUMP consumes.
_JUMP_RESOLVE_WINDOW = 256


def _jump_target(
    bc: bytes, jump_pc: int, prev_push_map: dict[int, int | None],
) -> int | None:
    """The JUMPDEST a ``JUMP``/``JUMPI`` at *jump_pc* transfers to, or None.

    Tries the immediately-preceding PUSH first (the overwhelmingly common
    shape), then replays a bounded symbolic stack over the preceding bytes so
    the `PUSH addr; …; DUPn; JUMP` and `PUSH addr; SWAPn; JUMP` forms Solidity
    emits for internal calls resolve too. Returns None rather than a guess when
    the value cannot be established. (#2784)
    """
    direct = prev_push_map.get(jump_pc)
    if direct is not None:
        return direct

    start = max(0, jump_pc - _JUMP_RESOLVE_WINDOW)
    # Re-align to a real instruction boundary by decoding forward from `start`.
    pc = start
    # ``None`` marks a slot whose value the replay could not establish — it must
    # stay distinguishable from a real address so an unknown target is reported
    # as unresolved rather than guessed at. (#2784)
    stack: list[int | None] = []
    while pc < jump_pc:
        op = bc[pc]
        if 0x60 <= op <= 0x7F:                       # PUSHn
            n = op - 0x5F
            stack.append(int.from_bytes(bc[pc + 1:pc + 1 + n], "big"))
            pc += 1 + n
            continue
        if 0x80 <= op <= 0x8F:                       # DUPn
            n = op - 0x7F
            stack.append(stack[-n] if len(stack) >= n else None)
        elif 0x90 <= op <= 0x9F:                     # SWAPn
            n = op - 0x8F
            if len(stack) >= n + 1:
                stack[-1], stack[-n - 1] = stack[-n - 1], stack[-1]
            else:
                stack = []
        elif op == 0x50:                             # POP
            if stack:
                stack.pop()
        elif op == 0x5B:                             # JUMPDEST — a join point;
            stack = []                               # incoming stack is unknown
        else:
            # Unknown net stack effect: anything below is no longer trustworthy.
            stack = []
        pc += 1
    top = stack[-1] if stack else None
    return top if isinstance(top, int) else None


def run_function_gas_analysis(
    bytecodes: list[dict],
    repo: Path,
    *,
    output_dir: Path | None = None,
    gas_threshold: int = _GAS_HIGH_THRESHOLD,
) -> StaticAnalysisRun:
    """Estimate per-function worst-case gas paths from bytecode.

    Uses dispatcher selector analysis to find function entry points, then
    walks the CFG from each JUMPDEST target accumulating opcode gas costs.

    Flags:
    - Functions exceeding ``gas_threshold`` (default 50 000 gas)
    - Functions with SLOAD inside a loop (SLOAD between two JUMPDESTs on same path)
    - Functions with unbounded MSTORE growth (many MSTORE without MSIZE check)
    """
    all_findings: list[StaticAnalysisFinding] = []

    for target in bytecodes:
        label = target["label"]
        raw_hex = _code_hex(target["bytecode"])
        if not raw_hex or len(raw_hex) < 2:
            continue

        try:
            bc = bytes.fromhex(raw_hex)
        except ValueError:
            continue

        opcodes_list = _disassemble_opcodes(raw_hex)
        if not opcodes_list:
            continue

        # Get JUMPDEST set
        _, all_jd, _ = _build_jumpdest_reachability(bc)

        # Pre-build prev_push_map once per bytecode for gas path DFS
        prev_push_map = _build_prev_push_map(bc)

        # Get dispatcher selectors and their JUMPDEST targets
        selectors = _extract_dispatcher_selectors(opcodes_list, bc)

        # Build (selector, start_pc) pairs; fall back to all JUMPDESTs if no selectors
        entry_points: list[tuple[str, int]] = []
        for entry in selectors:
            jd = entry.get("jumpdest", -1)
            if jd >= 0 and jd in all_jd:
                entry_points.append((entry["selector"], jd))

        if not entry_points:
            # No dispatcher found — analyse from PC=0 only
            entry_points = [("(root)", 0)]

        results_per_fn: list[tuple[str, int]] = []
        incomplete: list[str] = []
        for sel_label, start_pc in entry_points:
            gas, walk_complete = _worst_case_gas_path(
                bc, start_pc, all_jd, prev_push_map)
            results_per_fn.append((sel_label, gas))
            if not walk_complete:
                incomplete.append(sel_label)

        safe_label = re.sub(r"[^a-zA-Z0-9_-]", "_", label)
        save_raw(
            output_dir,
            f"function-gas-{safe_label}",
            "\n".join(
                f"  {sel}: {gas:,} gas"
                f"{' (LOWER BOUND, walk incomplete)' if sel in incomplete else ' (worst-case)'}"
                for sel, gas in sorted(results_per_fn, key=lambda x: -x[1])
            ) or "(no entry points)",
        )

        if not results_per_fn:
            continue

        max_gas = max(g for _, g in results_per_fn)
        max_sel = max(results_per_fn, key=lambda x: x[1])[0]

        all_findings.append(StaticAnalysisFinding(
            detector="function-gas-profile",
            severity="Informational",
            file=label,
            line=0,
            description=(
                f"Gas profile: {len(results_per_fn)} function(s), "
                f"worst-case {max_gas:,} gas (selector {max_sel})"
                # "empty ≠ clean": a truncated walk must not read as a cheap
                # function. Say so, and drop the confidence accordingly. (#2784)
                + (f". LOWER BOUND for {len(incomplete)} function(s) whose walk "
                   f"hit an unresolved stack-passed jump: "
                   + ", ".join(incomplete[:5]) if incomplete else "")
            ),
            confidence="Low" if incomplete else "Medium",
        ))

        high_gas_fns = [(s, g) for s, g in results_per_fn if g > gas_threshold]
        if high_gas_fns:
            all_findings.append(StaticAnalysisFinding(
                detector="function-gas-high",
                severity="Medium",
                file=label,
                line=0,
                description=(
                    f"{len(high_gas_fns)} function(s) exceed {gas_threshold:,} gas "
                    "(worst-case estimate): "
                    + ", ".join(
                        f"{s}={g:,}" for s, g in
                        sorted(high_gas_fns, key=lambda x: -x[1])[:5]
                    )
                ),
                confidence="Medium",
            ))

        # SLOAD-in-loop heuristic: SLOAD count per path exceeding 5
        sload_count = opcodes_list.count(0x54)
        jumpi_count = opcodes_list.count(0x57)
        if sload_count >= 3 and jumpi_count >= 1:
            # Rough heuristic: many SLOADs + branching → possible loop with SLOAD
            ratio = sload_count / max(len(opcodes_list), 1)
            if ratio > 0.02:
                all_findings.append(StaticAnalysisFinding(
                    detector="function-gas-sload-loop",
                    severity="Medium",
                    file=label,
                    line=0,
                    description=(
                        f"High SLOAD density ({sload_count} SLOADs, {jumpi_count} branches). "
                        "Possible SLOAD inside loop; cache storage reads in memory"
                    ),
                    confidence="Low",
                ))

    _log(
        f"function-gas: {len(all_findings)} findings "
        f"across {len(bytecodes)} targets"
    )

    return StaticAnalysisRun(
        tool="function-gas",
        command="(built-in per-function gas path analysis)",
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


#: Wall-clock ceiling for the whole pass, in seconds. Per-target and per-tool
#: timeouts existed, but nothing bounded the *pass*, so ~225 decompiles ran until
#: an external 40-minute cap killed the tool — and because runs are only folded
#: at the end, every completed decompile went with it. (#3348)
DEFAULT_BUDGET_SECONDS = 900

#: The decompilers. Each re-derives, from bytecode, what the source already
#: states outright, and together they are almost the entire wall-clock cost of
#: this pass. On a source-available target they are supplementary; on a
#: bytecode-only target they are the whole audit.
_DECOMPILER_TOOLS = frozenset({
    "heimdall", "mythril-bytecode", "ethersolve",
    "evm-cfg-builder",
})


def _source_is_available(repo: Path, scope: dict) -> bool:
    """Whether the audit has real Solidity source for the target.

    When it does, the decompilers recover a strictly weaker view of code that is
    already readable, so spending most of p3's wall-clock on them buys little.
    """
    in_scope = [
        str(p) for p in (scope.get("inScope") or [])
        if str(p).strip().endswith(".sol")
    ]
    if in_scope:
        return True
    return any(repo.rglob("*.sol"))


def _anchor_findings_at_source(
    runs: list[StaticAnalysisRun], bytecodes: list[dict],
) -> None:
    """Rewrite every finding's bare contract-name anchor to its source path.

    One choke point rather than fifty call sites: each producer anchors at the
    target's ``label`` (the contract name), which is the right thing to say in
    prose and the wrong thing to put in ``file``. `sol_scope` filters on a
    source suffix, so a bare name bypassed the scope filter entirely and
    out-of-scope dependency contracts were reported as findings about the
    target. (#3652)
    """
    paths = {
        str(t.get("label") or ""): str(t.get("path") or "")
        for t in bytecodes if t.get("path")
    }
    if not paths:
        return
    for row in runs:
        for finding in row.findings:
            path = paths.get(finding.file)
            if path:
                finding.file = path


def run_bytecode_evm_analysis(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    attack_surface: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    budget_seconds: float = DEFAULT_BUDGET_SECONDS,
    include_decompilers: bool | None = None,
) -> StaticAnalysis:
    """Phase 3.1.3 — run bytecode / EVM analysis tools.

    Executes Heimdall and Mythril (bytecode mode) on collected bytecodes. Returns a :class:`StaticAnalysis` with
    runs and findings.

    *budget_seconds* bounds the whole pass. When it is exhausted the remaining
    tools are recorded as skipped **with the runs completed so far kept** —
    discarding 225 finished decompiles because the 226th did not fit was the
    actual loss, not the timeout.

    *include_decompilers* forces the expensive decompiler set on or off; the
    default decides from whether the audit has source. Set
    ``AUDIT_CORE_BYTECODE_DECOMPILERS=1`` to force them on. (#3348)
    """
    _log("starting bytecode / EVM analysis")

    bytecodes = _collect_bytecodes(
        repo, scope, fingerprint, output_dir=output_dir, skip_tools=skip_tools)
    _log(f"bytecode targets: {len(bytecodes)}")

    notes = _build_notes(fingerprint, attack_surface)

    # A non-EVM chain in scope (a dual-VM bridge's Tron side) is dropped by the
    # address selector. Say so in the artifact: silently absent reads as absent
    # from the engagement. It used to raise ValueError out of `int()` and end
    # the pass with no artifact at all. (#3801)
    from audit_core import bytecode_source

    for skipped in bytecode_source.unresolved_chains(scope):
        _log(skipped["reason"])
        notes = f"{notes}; {skipped['reason']}" if notes else skipped["reason"]

    runs: list[StaticAnalysisRun] = []

    if skip_tools:
        _log("skip_tools=True, so all external tools are skipped")
        return StaticAnalysis(runs=runs, notes=notes)

    if not bytecodes:
        _log("no bytecode targets found, so there is nothing to analyze")
        return StaticAnalysis(runs=runs, notes=notes)

    if include_decompilers is None:
        if os.environ.get("AUDIT_CORE_BYTECODE_DECOMPILERS") == "1":
            include_decompilers = True
        else:
            include_decompilers = not _source_is_available(repo, scope)
    decompiler_reason = (
        "" if include_decompilers else
        "the audit has Solidity source, so the decompilers would re-derive a "
        "weaker view of code that is already readable. They are the bulk of "
        "this pass's wall-clock. Set AUDIT_CORE_BYTECODE_DECOMPILERS=1 to run "
        "them anyway"
    )
    if decompiler_reason:
        _log(f"decompilers held back: {decompiler_reason}")

    deadline = time.monotonic() + max(float(budget_seconds), 0.0)
    exhausted: list[str] = []

    def _stage(tool: str, available: bool, fn, unavailable: str = "") -> None:
        """Run one tool unless it is unavailable, gated out, or out of budget.

        Every outcome is *recorded*: a tool that did not run for a reason the
        reader can act on is a decision, and a silent absence is not.
        """
        if not available:
            _log(f"{tool} unavailable, skipping: {unavailable}")
            return
        if tool in _DECOMPILER_TOOLS and not include_decompilers:
            runs.append(StaticAnalysisRun(
                tool=tool, command="", pathFilters=[], findings=[],
                returnCode=None, status="skipped", error=decompiler_reason,
            ))
            return
        if time.monotonic() >= deadline:
            exhausted.append(tool)
            runs.append(StaticAnalysisRun(
                tool=tool, command="", pathFilters=[], findings=[],
                returnCode=None, status="skipped",
                error=f"the {budget_seconds:g}s budget for this pass was "
                      f"exhausted before {tool} ran, so it analysed nothing",
            ))
            return
        runs.append(fn())

    ethersolve_jar = _resolve_ethersolve_jar()

    _stage("heimdall", bool(which("heimdall")),
           lambda: run_heimdall(bytecodes, repo, output_dir=output_dir),
           "heimdall not found")
    _stage("mythril-bytecode", bool(which("myth")),
           lambda: run_mythril_bytecode(bytecodes, repo, output_dir=output_dir),
           "mythril not found")
    _stage("evm-cfg-builder", bool(which("evm-cfg-builder")),
           lambda: run_evm_cfg_builder(bytecodes, repo, output_dir=output_dir),
           "evm-cfg-builder not found")
    # Unavailable (no java or no JAR) → skip entirely. A skipped tool records
    # no run at all, which is distinct from a clean 0-finding scan. (#1038)
    # ``or ""`` only satisfies the type checker: the availability flag already
    # proves the jar is non-empty, so the lambda never runs with the fallback.
    _stage("ethersolve", bool(which("java") and ethersolve_jar),
           lambda: run_ethersolve(
               bytecodes, repo, ethersolve_jar or "", output_dir=output_dir),
           "ethersolve needs java + $ETHERSOLVE_JAR")
    # run_whatsabi drives `npm install` + a `node` shim (WhatsABI has no CLI
    # bin), so gate on those binaries — not `npx`, which the runner never uses.
    _stage("whatsabi", bool(which("npm") and which("node")),
           lambda: run_whatsabi(bytecodes, repo, output_dir=output_dir),
           "npm+node not found")
    _stage("evmole", bool(which("evmole")),
           lambda: run_evmole(bytecodes, repo, output_dir=output_dir),
           "evmole not found")

    # The built-ins are pure in-process analysis over bytecode already collected
    # — cheap next to a decompile — so they run whatever the source situation,
    # and only the budget can hold them back.
    for name, fn in (
        ("opcode-frequency", run_opcode_frequency_analysis),
        ("bytecode-similarity", run_bytecode_similarity),
        ("create2-metamorphic", run_create2_metamorphic_scan),
        ("dispatcher-topology", run_dispatcher_topology_analysis),
        # The call-OUT surface beside the call-IN one. (#3633)
        ("outbound-call-surface", run_outbound_call_surface),
        # ...and which of the call-IN selectors mean somebody else calls US. (#3635)
        ("callback-signature", run_callback_signature_analysis),
        # The worst thing the call-out surface can contain. (#3634)
        ("arbitrary-call-primitive", run_arbitrary_call_primitive),
        # Which of the call-IN selectors anyone may reach. (#3640)
        ("inbound-composition", run_inbound_composition_surface),
        # The sharpest call-out edge, graded by where its target comes from.
        # (#3638)
        ("delegatecall-composition", run_delegatecall_composition),
        # ...and the same edges as a graph over addresses, past the in-scope
        # boundary. (#3636, #3637)
        ("composability-graph", run_composability_graph),
        ("interface-drift", run_interface_drift),
        ("transient-storage", run_transient_storage_analysis),
        ("jumpdest-dead-code", run_jumpdest_dead_code_analysis),
        ("bytecode-upgrade-diff", run_bytecode_upgrade_diff),
        ("function-gas-path", run_function_gas_analysis),
    ):
        _stage(
            name, True,
            lambda fn=fn: fn(bytecodes, repo, output_dir=output_dir),
        )

    _anchor_findings_at_source(runs, bytecodes)

    total = sum(len(r.findings) for r in runs)
    _log(f"total: {len(runs)} tools, {total} findings")

    result = StaticAnalysis(runs=runs, notes=notes)

    # A pass that ran out of budget still analysed everything up to that point,
    # and those runs are folded above rather than thrown away. Say what was left
    # undone so the coverage is a recorded decision, not an apparent zero.
    if exhausted:
        limitation = (
            f"the {budget_seconds:g}s budget was exhausted after "
            f"{len(runs) - len(exhausted)} tool(s); "
            f"{', '.join(exhausted)} did not run. Results above are partial: "
            f"raise budget_seconds to complete the pass"
        )
        _log(limitation)
        for run in runs:
            if run.tool in exhausted:
                run.coverageLimitation = limitation
        result.notes = (result.notes + "\n" + limitation).strip()

    # ── save summary ────────────────────────────────────────────────────
    summary_lines = [
        "=== Phase 3.1.3: Bytecode / EVM Analysis ===",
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


# ── Bytecode cross-referencing / synthesis helpers ────────────────────────

_METAMORPHIC_DETECTORS: frozenset[str] = frozenset({
    "metamorphic-create2-selfdestruct",
    "metamorphic-delegatecall-selfdestruct",
    "metamorphic-create-selfdestruct",
    "selfdestruct-present",
    "bytecode-upgrade-gained-selfdestruct",
})

_DANGEROUS_OPCODE_DETECTORS: frozenset[str] = frozenset({
    "delegatecall-detected",
    "selfdestruct-detected",
    "callcode-detected",
    "callcode-deprecated",
    "metamorphic-create2-selfdestruct",
    "metamorphic-delegatecall-selfdestruct",
})

_UPGRADE_RISK_DETECTORS: frozenset[str] = frozenset({
    "bytecode-upgrade-new-selectors",
    "bytecode-upgrade-new-storage-slots",
    "bytecode-upgrade-gained-selfdestruct",
    "bytecode-upgrade-gained-create2",
    "bytecode-upgrade-gained-callcode",
    "bytecode-upgrade-gained-delegatecall",
    "bytecode-upgrade-new-call-sites",
})

_TRANSIENT_RISK_DETECTORS: frozenset[str] = frozenset({
    "transient-storage-reentrancy-risk",
    "transient-storage-uninitialised-read",
})

# Severity ranking for the cross-reference functions below. The map used to be
# keyed on the Title-case canonical ladder alone, but every in-repo ``*_scan``
# detector folds lowercase labels ("high"/"medium"/"low") into the *same*
# static-analysis.json, and triage leads carry whatever case their producer
# emitted. A Title-case-only lookup scored all of those 0, so a lowercase
# "high" bytecode finding ranked *below* an Informational one and the
# correlation reported ``highestSeverity: Informational`` — a real corroborated
# lead presented as noise, and a lowercase "informational" finding survived the
# noise filter that was meant to drop it. ``Critical`` was missing outright, so
# the top of the ladder collapsed the same way. Keys are lowercase now and
# every lookup goes through ``_sev_rank``. (#2683)
_SEV_ORDER: dict[str, int] = {
    "critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0,
}

# rank → the canonical Title-case label the correlation output speaks.
_SEV_LABEL: dict[int, str] = {rank: name.capitalize()
                              for name, rank in _SEV_ORDER.items()}


def _sev_rank(value: str, default: int = 0) -> int:
    """Rank a finding severity case-insensitively.

    Returns *default* for an empty or unrecognised label, so an odd dialect
    degrades to the bottom of the ladder rather than raising.
    """
    return _SEV_ORDER.get((value or "").strip().lower(), default)


def _is_informational(value: str) -> bool:
    """True when *value* is the Informational tier, in any case dialect."""
    return (value or "").strip().lower() == "informational"


def _bytecode_custody_labels(value_flow: dict) -> set[str]:
    """Return the set of direct-custody contract labels from *value_flow*."""
    return set(value_flow.get("valueCustody", {}).get("direct", []))


def _label_in_custody(label: str, custody: set[str]) -> bool:
    return any(label.endswith(c) or c.endswith(label) for c in custody)


def cross_ref_bytecode_with_triage(
    static_analysis: dict,
    triage: dict,
) -> list[dict]:
    """Cross-reference bytecode findings with Phase 3 triage confirmed leads.

    Returns contracts where the same contract label (or address) appears in
    both bytecode tool output and in ``triage.confirmedLeads``.  Surfaces
    bytecode-confirmed evidence that corroborates a source-level finding.

    Args:
        static_analysis: Serialised :class:`StaticAnalysis` dict
            (``runs[].findings[]``).
        triage: Serialised triage artifact with ``confirmedLeads``.

    Returns:
        List of dicts with keys:
            ``label``, ``bytecodeDetectors``, ``triageDetectors``,
            ``bytecodeFindings``, ``triageFindings``, ``highestSeverity``.
        Sorted descending by severity.
    """
    confirmed: list[dict] = triage.get("confirmedLeads", [])
    if not confirmed:
        return []

    triage_by_label: dict[str, list[dict]] = {}
    for lead in confirmed:
        lbl = lead.get("file", "")
        if lbl:
            triage_by_label.setdefault(lbl, []).append(lead)

    # Collect non-informational bytecode findings per label
    bytecode_by_label: dict[str, list[dict]] = {}
    for sa_run in static_analysis.get("runs", []):
        for f in sa_run.get("findings", []):
            if _is_informational(f.get("severity", "")):
                continue
            lbl = f.get("file", "")
            if lbl:
                bytecode_by_label.setdefault(lbl, []).append(f)

    results: list[dict] = []
    for b_label, b_findings in bytecode_by_label.items():
        matching_triage: list[dict] = []
        for t_label, t_findings in triage_by_label.items():
            if b_label == t_label or b_label.endswith(t_label) or t_label.endswith(b_label):
                matching_triage.extend(t_findings)
        if not matching_triage:
            continue

        all_sevs = [
            _sev_rank(f.get("severity", ""))
            for f in b_findings + matching_triage
        ]
        highest = _SEV_LABEL.get(max(all_sevs, default=0), "Low")

        results.append({
            "label": b_label,
            "bytecodeDetectors": sorted({f.get("detector", "") for f in b_findings}),
            "triageDetectors": sorted({f.get("detector", "") for f in matching_triage}),
            "bytecodeFindings": b_findings[:10],
            "triageFindings": matching_triage[:10],
            "highestSeverity": highest,
        })

    results.sort(key=lambda x: _sev_rank(x["highestSeverity"]), reverse=True)
    return results


def find_metamorphic_custody_risk(
    static_analysis: dict,
    value_flow: dict,
) -> list[dict]:
    """Flag metamorphic deployment patterns in direct-custody contracts.

    CREATE2+SELFDESTRUCT or DELEGATECALL+SELFDESTRUCT in a contract that
    holds direct custody of funds means the contract can be atomically
    replaced while users believe the address is immutable.

    Args:
        static_analysis: Serialised :class:`StaticAnalysis` dict.
        value_flow: Serialised value-flow artifact with ``valueCustody``.

    Returns:
        List of dicts with keys:
            ``label``, ``detector``, ``severity``, ``description``, ``inCustody``.
        Sorted descending by severity.
    """
    custody = _bytecode_custody_labels(value_flow)
    if not custody:
        return []

    results: list[dict] = []
    seen: set[tuple[str, str]] = set()

    for sa_run in static_analysis.get("runs", []):
        for f in sa_run.get("findings", []):
            if f.get("detector") not in _METAMORPHIC_DETECTORS:
                continue
            label = f.get("file", "")
            if not label or not _label_in_custody(label, custody):
                continue
            key = (label, f.get("detector", ""))
            if key in seen:
                continue
            seen.add(key)
            results.append({
                "label": label,
                "detector": f.get("detector"),
                "severity": f.get("severity"),
                "description": f.get("description"),
                "inCustody": True,
            })

    results.sort(key=lambda x: _sev_rank(x.get("severity", "")), reverse=True)
    return results


def find_dangerous_opcode_in_custody(
    static_analysis: dict,
    value_flow: dict,
) -> list[dict]:
    """Detect dangerous low-level opcodes in direct-custody contracts.

    Bytecode tools (Heimdall, Mythril) and the built-in scanner confirm
    DELEGATECALL, CALLCODE, and SELFDESTRUCT in deployed bytecode, bypassing
    source-level obfuscation.  Finding them in a value-custody contract is a
    priority review signal.

    Args:
        static_analysis: Serialised :class:`StaticAnalysis` dict.
        value_flow: Serialised value-flow artifact with ``valueCustody``.

    Returns:
        List of dicts with keys:
            ``label``, ``tool``, ``detector``, ``severity``, ``description``.
        Sorted descending by severity.
    """
    custody = _bytecode_custody_labels(value_flow)
    if not custody:
        return []

    results: list[dict] = []
    seen: set[tuple[str, str, str]] = set()

    for sa_run in static_analysis.get("runs", []):
        tool = sa_run.get("tool", "")
        for f in sa_run.get("findings", []):
            if f.get("detector") not in _DANGEROUS_OPCODE_DETECTORS:
                continue
            label = f.get("file", "")
            if not label or not _label_in_custody(label, custody):
                continue
            key = (label, tool, f.get("detector", ""))
            if key in seen:
                continue
            seen.add(key)
            results.append({
                "label": label,
                "tool": tool,
                "detector": f.get("detector"),
                "severity": f.get("severity"),
                "description": f.get("description"),
            })

    results.sort(key=lambda x: _sev_rank(x.get("severity", "")), reverse=True)
    return results


def find_upgrade_diff_risks(
    static_analysis: dict,
    triage: dict,
) -> list[dict]:
    """Cross upgrade-diff bytecode findings with triage confirmed leads.

    When an upgraded contract gains new ABI selectors, new storage slots, or
    dangerous new opcodes AND that same contract has confirmed source-level
    findings, the combination signals a regression or hidden-backdoor risk.

    Args:
        static_analysis: Serialised :class:`StaticAnalysis` dict.
        triage: Serialised triage artifact with ``confirmedLeads``.

    Returns:
        List of dicts with keys:
            ``label``, ``upgradeDiffDetectors``, ``triageDetectors``,
            ``severity``, ``upgradeFindings``, ``triageFindings``.
        Sorted descending by severity.
    """
    confirmed: list[dict] = triage.get("confirmedLeads", [])

    triage_by_label: dict[str, list[dict]] = {}
    for lead in confirmed:
        lbl = lead.get("file", "")
        if lbl:
            triage_by_label.setdefault(lbl, []).append(lead)

    upgrade_by_label: dict[str, list[dict]] = {}
    for sa_run in static_analysis.get("runs", []):
        for f in sa_run.get("findings", []):
            if f.get("detector") not in _UPGRADE_RISK_DETECTORS:
                continue
            lbl = f.get("file", "")
            if lbl:
                upgrade_by_label.setdefault(lbl, []).append(f)

    if not upgrade_by_label:
        return []

    results: list[dict] = []
    for u_label, u_findings in upgrade_by_label.items():
        matching_triage: list[dict] = []
        for t_label, t_findings in triage_by_label.items():
            if u_label == t_label or u_label.endswith(t_label) or t_label.endswith(u_label):
                matching_triage.extend(t_findings)

        all_sevs = [
            _sev_rank(f.get("severity", ""))
            for f in u_findings + matching_triage
        ]
        sev = max(all_sevs, default=1)
        sev_label = _SEV_LABEL.get(sev, "Low")

        results.append({
            "label": u_label,
            "upgradeDiffDetectors": sorted({f.get("detector", "") for f in u_findings}),
            "triageDetectors": sorted({f.get("detector", "") for f in matching_triage}),
            "severity": sev_label,
            "upgradeFindings": u_findings[:10],
            "triageFindings": matching_triage[:10],
        })

    results.sort(key=lambda x: _sev_rank(x.get("severity", "")), reverse=True)
    return results


def score_high_entropy_contracts(
    static_analysis: dict,
    value_flow: dict,
) -> list[dict]:
    """Score contracts by opcode entropy and flag high-entropy custody contracts.

    High Shannon entropy in the opcode distribution (> 5.5 bits) indicates
    obfuscated, complex, or compiler-generated code.  Custody contracts with
    high entropy deserve extra scrutiny as they may hide control-flow paths.

    Parses ``entropy=X.XX`` from ``opcode-frequency`` finding descriptions.

    Args:
        static_analysis: Serialised :class:`StaticAnalysis` dict.
        value_flow: Serialised value-flow artifact with ``valueCustody``.

    Returns:
        List of dicts sorted descending by entropy, with keys:
            ``label``, ``entropy``, ``inCustody``, ``highEntropy``, ``topOpcodes``.
    """
    custody = _bytecode_custody_labels(value_flow)
    _ENTROPY_THRESHOLD = 5.5

    results: list[dict] = []
    for sa_run in static_analysis.get("runs", []):
        for f in sa_run.get("findings", []):
            if f.get("detector") != "opcode-frequency":
                continue
            label = f.get("file", "")
            desc = f.get("description", "")
            m = re.search(r"entropy=(\d+\.\d+)", desc)
            if not m:
                continue
            entropy = float(m.group(1))
            top_match = re.search(r"top:\s*(.+)$", desc)
            top_opcodes = top_match.group(1).strip() if top_match else ""
            in_custody = _label_in_custody(label, custody) if custody else False
            results.append({
                "label": label,
                "entropy": entropy,
                "inCustody": in_custody,
                "highEntropy": entropy > _ENTROPY_THRESHOLD,
                "topOpcodes": top_opcodes,
            })

    results.sort(key=lambda x: x["entropy"], reverse=True)
    return results


def find_transient_storage_risks(
    static_analysis: dict,
    triage: dict,
) -> list[dict]:
    """Cross EIP-1153 transient storage risks with triage confirmed leads.

    ``transient-storage-reentrancy-risk`` or ``transient-storage-uninitialised-read``
    combined with a reentrancy or accounting confirmed lead on the same
    contract creates a high-priority cross-function risk.

    Args:
        static_analysis: Serialised :class:`StaticAnalysis` dict.
        triage: Serialised triage artifact with ``confirmedLeads``.

    Returns:
        List of dicts with keys:
            ``label``, ``transientDetectors``, ``triageDetectors``,
            ``reentrancyTriageHits``, ``transientFindings``, ``triageFindings``.
        Sorted descending by ``reentrancyTriageHits``.
    """
    confirmed: list[dict] = triage.get("confirmedLeads", [])

    triage_by_label: dict[str, list[dict]] = {}
    for lead in confirmed:
        lbl = lead.get("file", "")
        if lbl:
            triage_by_label.setdefault(lbl, []).append(lead)

    transient_by_label: dict[str, list[dict]] = {}
    for sa_run in static_analysis.get("runs", []):
        for f in sa_run.get("findings", []):
            if f.get("detector") not in _TRANSIENT_RISK_DETECTORS:
                continue
            lbl = f.get("file", "")
            if lbl:
                transient_by_label.setdefault(lbl, []).append(f)

    if not transient_by_label:
        return []

    _REENTRANCY_KEYWORDS = frozenset({
        "reentrancy", "reentrant", "accounting", "balance", "transfer",
    })

    results: list[dict] = []
    for ts_label, ts_findings in transient_by_label.items():
        matching_triage: list[dict] = []
        for t_label, t_findings in triage_by_label.items():
            if ts_label == t_label or ts_label.endswith(t_label) or t_label.endswith(ts_label):
                matching_triage.extend(t_findings)

        reentrancy_hits = sum(
            1 for tl in matching_triage
            if any(
                kw in tl.get("detector", "").lower()
                or kw in tl.get("description", "").lower()
                for kw in _REENTRANCY_KEYWORDS
            )
        )
        results.append({
            "label": ts_label,
            "transientDetectors": sorted({f.get("detector", "") for f in ts_findings}),
            "triageDetectors": sorted({f.get("detector", "") for f in matching_triage}),
            "reentrancyTriageHits": reentrancy_hits,
            "transientFindings": ts_findings[:10],
            "triageFindings": matching_triage[:10],
        })

    results.sort(key=lambda x: x["reentrancyTriageHits"], reverse=True)
    return results


def find_dead_code_in_custody(
    static_analysis: dict,
    value_flow: dict,
) -> list[dict]:
    """Detect unreachable JUMPDEST regions in direct-custody contracts.

    Unreachable bytecode in custody contracts may hide deprecated logic,
    emergency backdoors, or compiler artefacts that could be activated by
    a future upgrade or unusual call path.

    Args:
        static_analysis: Serialised :class:`StaticAnalysis` dict.
        value_flow: Serialised value-flow artifact with ``valueCustody``.

    Returns:
        List of dicts with keys:
            ``label``, ``detector``, ``description``, ``inCustody``.
    """
    custody = _bytecode_custody_labels(value_flow)
    if not custody:
        return []

    # Only ``jumpdest-dead-code`` is emitted by a producer; the reachability
    # walker never emits a ``jumpdest-unreachable`` detector, so listing it here
    # matched nothing.
    _DEAD_CODE_DETECTORS: frozenset[str] = frozenset({
        "jumpdest-dead-code",
    })

    results: list[dict] = []
    seen: set[str] = set()

    for sa_run in static_analysis.get("runs", []):
        for f in sa_run.get("findings", []):
            if f.get("detector") not in _DEAD_CODE_DETECTORS:
                continue
            label = f.get("file", "")
            if not label or not _label_in_custody(label, custody):
                continue
            if label in seen:
                continue
            seen.add(label)
            results.append({
                "label": label,
                "detector": f.get("detector"),
                "description": f.get("description"),
                "inCustody": True,
            })

    return results


def score_gas_cliff_functions(
    static_analysis: dict,
    threat_model: dict,
) -> list[dict]:
    """Flag high-gas functions that overlap with the threat-model review queue.

    A function with a worst-case gas estimate exceeding the threshold that is
    also listed as a review entry point is a concrete DoS / gas-griefing
    candidate.

    Parses ``selector=gas`` pairs from ``function-gas-high`` finding
    descriptions (e.g. ``"0xabc123=120,000"``).

    Args:
        static_analysis: Serialised :class:`StaticAnalysis` dict.
        threat_model: Serialised threat-model artifact with ``reviewQueue``.

    Returns:
        List of dicts sorted descending by ``worstCaseGas``, with keys:
            ``label``, ``selector``, ``worstCaseGas``, ``inReviewQueue``,
            ``reviewQueueEntry``.
    """
    review_queue: list[dict] = threat_model.get("reviewQueue", [])

    # ReviewQueueEntry exposes a single ``entryPoint`` string (not
    # ``entryPoints``/``name``/``contract``).
    rq_names: set[str] = set()
    for entry in review_queue:
        ep = entry.get("entryPoint", "")
        if ep:
            rq_names.add(ep.lower())

    results: list[dict] = []
    for sa_run in static_analysis.get("runs", []):
        for f in sa_run.get("findings", []):
            if f.get("detector") != "function-gas-high":
                continue
            label = f.get("file", "")
            desc = f.get("description", "")
            # Parse "selector=gas" pairs. The producer writes bare 8-hex selectors
            # (`a9059cbb=120,000`), not 0x-prefixed, so match a bare 4-byte
            # selector too — else every named-function row failed to parse and only
            # `(root)` survived. (#1034)
            pairs = re.findall(
                r"(0x[0-9a-fA-F]+|\b[0-9a-fA-F]{8}|\(root\))=(\d[\d,]*)", desc)
            for sel, gas_str in pairs:
                gas = int(gas_str.replace(",", ""))
                in_rq = sel.lower() in rq_names or label.lower() in rq_names
                rq_match = next(
                    (
                        e for e in review_queue
                        if sel.lower() in e.get("entryPoint", "").lower()
                        or (label and label.lower() in e.get("entryPoint", "").lower())
                    ),
                    None,
                )
                results.append({
                    "label": label,
                    "selector": sel,
                    "worstCaseGas": gas,
                    "inReviewQueue": in_rq,
                    "reviewQueueEntry": rq_match,
                })

    results.sort(key=lambda x: x["worstCaseGas"], reverse=True)
    return results
