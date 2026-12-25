"""Multi-substrate ``p3`` Static Analyzers & SARIF 2.1.0 Normalizer (BASANOS-226).

Implements:
- ``standard-static-analyzers`` runner across all 5 verification substrates
  supporting Clippy, Clang-Tidy, Semgrep, Joern, Bandit, SpotBugs, Trivy,
  alongside EVM analyzers (Slither, Aderyn), with optional Bubblewrap air-gap
  sandboxing (``--unshare-net``).
- Honest missing-binary reporting: missing optional analyzer binaries record
  ``status = "skipped"`` in ``static-analysis.json`` AND record ``skipped`` or
  ``degraded`` honestly in ``phase-ledger.json`` (never silently succeeding as
  ``"ran"`` when applicable binaries are absent).
- SARIF 2.1.0 normalizer + cross-tool deduplication collapsing duplicate
  findings across tools by ``(file, line, cwe)`` while preserving provenance of
  all reporting tools.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from audit_core import phase_closure as pc
from audit_core.artifact_io import atomic_write_text
from audit_core.sarif import SARIF_SCHEMA, SARIF_VERSION
from audit_core.substrates.protocol import SubstrateId, parse_substrate_id

_CWE_RE = re.compile(r"\bCWE[-_]?(\d+)\b", re.IGNORECASE)

_SEVERITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "error": 1,
    "medium": 2,
    "warning": 2,
    "low": 3,
    "note": 3,
    "info": 4,
    "informational": 4,
}

_SARIF_LEVEL_TO_SEVERITY: dict[str, str] = {
    "error": "high",
    "warning": "medium",
    "note": "low",
    "none": "informational",
}

_SEVERITY_TO_SARIF_LEVEL: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "informational": "note",
    "info": "note",
}

#: Deterministic fallback CWE map for well-known tool rule IDs when raw output omits CWE tags.
_RULE_CWE_MAP: dict[str, str] = {
    "B102": "CWE-78",
    "B105": "CWE-798",
    "B106": "CWE-798",
    "B107": "CWE-798",
    "B301": "CWE-502",
    "B303": "CWE-327",
    "B307": "CWE-94",
    "B311": "CWE-330",
    "B324": "CWE-327",
    "B501": "CWE-295",
    "B602": "CWE-78",
    "B605": "CWE-78",
    "B608": "CWE-89",
    "SQL_INJECTION_JDBC": "CWE-89",
    "COMMAND_INJECTION": "CWE-78",
    "PATH_TRAVERSAL_IN": "CWE-22",
    "clippy::unwrap_used": "CWE-755",
    "clippy::transmute_ptr_to_ptr": "CWE-704",
    "clang-analyzer-core.NullDereference": "CWE-476",
    "clang-analyzer-unix.Malloc": "CWE-416",
    "bugprone-use-after-move": "CWE-416",
    "reentrancy-eth": "CWE-841",
    "arbitrary-send-eth": "CWE-284",
}


@dataclass(frozen=True, slots=True)
class AnalyzerSpec:
    """Descriptor for one multi-substrate static analyzer."""

    name: str
    binary: str
    substrates: tuple[SubstrateId, ...]
    output_format: str  # "sarif" | "clippy_json" | "bandit_json" | "clang_tidy_text" | "slither_json"
    command_builder: Callable[[Path], list[str]]


def _cmd_clippy(repo: Path) -> list[str]:
    del repo
    return ["cargo", "clippy", "--message-format=json", "--all-targets"]


def _cmd_clang_tidy(repo: Path) -> list[str]:
    c_files = sorted(
        str(p)
        for ext in ("*.c", "*.cc", "*.cpp")
        for p in repo.rglob(ext)
        if p.is_file()
    )[:20]
    return ["clang-tidy", *c_files]


def _cmd_semgrep(repo: Path) -> list[str]:
    return ["semgrep", "--config", "auto", "--sarif", "--metrics=off", str(repo)]


def _cmd_joern(repo: Path) -> list[str]:
    return ["joern-scan", "--sarif", str(repo)]


def _cmd_bandit(repo: Path) -> list[str]:
    return ["bandit", "-r", "-f", "json", str(repo)]


def _cmd_spotbugs(repo: Path) -> list[str]:
    return ["spotbugs", "-textui", "-sarif", str(repo)]


def _cmd_trivy(repo: Path) -> list[str]:
    return ["trivy", "fs", "--format", "sarif", "--offline-scan", str(repo)]


def _cmd_slither(repo: Path) -> list[str]:
    return ["slither", str(repo), "--sarif", "-"]


def _cmd_aderyn(repo: Path) -> list[str]:
    return ["aderyn", str(repo), "--output", "-"]


ANALYZER_SPECS: dict[str, AnalyzerSpec] = {
    "clippy": AnalyzerSpec(
        name="clippy",
        binary="cargo",
        substrates=(SubstrateId.SYSTEMS_NATIVE,),
        output_format="clippy_json",
        command_builder=_cmd_clippy,
    ),
    "clang-tidy": AnalyzerSpec(
        name="clang-tidy",
        binary="clang-tidy",
        substrates=(SubstrateId.SYSTEMS_NATIVE,),
        output_format="clang_tidy_text",
        command_builder=_cmd_clang_tidy,
    ),
    "semgrep": AnalyzerSpec(
        name="semgrep",
        binary="semgrep",
        substrates=(
            SubstrateId.APP_SERVICE,
            SubstrateId.SYSTEMS_NATIVE,
            SubstrateId.INFRA_POLICY,
            SubstrateId.EVM_PROTOCOL,
        ),
        output_format="sarif",
        command_builder=_cmd_semgrep,
    ),
    "joern": AnalyzerSpec(
        name="joern",
        binary="joern-scan",
        substrates=(SubstrateId.SYSTEMS_NATIVE, SubstrateId.APP_SERVICE),
        output_format="sarif",
        command_builder=_cmd_joern,
    ),
    "bandit": AnalyzerSpec(
        name="bandit",
        binary="bandit",
        substrates=(SubstrateId.APP_SERVICE,),
        output_format="bandit_json",
        command_builder=_cmd_bandit,
    ),
    "spotbugs": AnalyzerSpec(
        name="spotbugs",
        binary="spotbugs",
        substrates=(SubstrateId.APP_SERVICE,),
        output_format="sarif",
        command_builder=_cmd_spotbugs,
    ),
    "trivy": AnalyzerSpec(
        name="trivy",
        binary="trivy",
        substrates=(SubstrateId.INFRA_POLICY, SubstrateId.SUPPLY_CHAIN),
        output_format="sarif",
        command_builder=_cmd_trivy,
    ),
    "slither": AnalyzerSpec(
        name="slither",
        binary="slither",
        substrates=(SubstrateId.EVM_PROTOCOL,),
        output_format="sarif",
        command_builder=_cmd_slither,
    ),
    "aderyn": AnalyzerSpec(
        name="aderyn",
        binary="aderyn",
        substrates=(SubstrateId.EVM_PROTOCOL,),
        output_format="sarif",
        command_builder=_cmd_aderyn,
    ),
}


@dataclass(frozen=True, slots=True)
class NormalizedFinding:
    """Unified static-analysis finding normalized across tools & SARIF 2.1.0."""

    file: str
    line: int
    cwe: str
    rule_id: str
    tool: str
    severity: str
    message: str
    tools: tuple[str, ...] = field(default_factory=tuple)
    rule_ids: tuple[str, ...] = field(default_factory=tuple)
    duplicate_count: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "line": self.line,
            "cwe": self.cwe,
            "ruleId": self.rule_id,
            "tool": self.tool,
            "tools": list(self.tools or (self.tool,)),
            "ruleIds": list(self.rule_ids or (self.rule_id,)),
            "severity": self.severity,
            "message": self.message,
            "duplicateCount": self.duplicate_count,
        }


# ── Normalization Helpers ────────────────────────────────────────────────────


def normalize_file_path(raw: str, repo: Path | None = None) -> str:
    text = (raw or "").strip()
    if text.startswith("file://"):
        text = text[len("file://") :]
    text = text.replace("\\", "/")
    if repo is not None:
        try:
            rel = Path(text).resolve().relative_to(Path(repo).resolve()).as_posix()
            return rel
        except (OSError, ValueError):
            pass
    while text.startswith("./"):
        text = text[2:]
    return text


def normalize_cwe(raw: object, *, rule_id: str = "", message: str = "") -> str:
    """Normalize a CWE identifier to canonical ``CWE-<digits>`` form (or ``""``)."""
    for candidate in (raw, rule_id, message):
        if isinstance(candidate, (list, tuple, set)):
            for item in candidate:
                found = normalize_cwe(item)
                if found:
                    return found
        elif isinstance(candidate, str) and candidate:
            m = _CWE_RE.search(candidate)
            if m:
                return f"CWE-{int(m.group(1))}"
    if rule_id in _RULE_CWE_MAP:
        return _RULE_CWE_MAP[rule_id]
    return ""


def normalize_severity(raw: str) -> str:
    low = (raw or "").strip().lower()
    if low in _SARIF_LEVEL_TO_SEVERITY:
        return _SARIF_LEVEL_TO_SEVERITY[low]
    if low in ("critical", "high", "medium", "low", "informational", "info"):
        return "informational" if low == "info" else low
    return "medium"


def _extract_sarif_rule_cwes(run_obj: Mapping[str, Any]) -> dict[str, str]:
    """Map SARIF rule IDs -> normalized CWE strings from ``tool.driver.rules``."""
    out: dict[str, str] = {}
    driver = (run_obj.get("tool") or {}).get("driver") or {}
    for rule in driver.get("rules") or ():
        if not isinstance(rule, Mapping):
            continue
        rid = str(rule.get("id") or "")
        if not rid:
            continue
        raw_props = rule.get("properties")
        props: Mapping[str, Any] = raw_props if isinstance(raw_props, Mapping) else {}
        short_desc = rule.get("shortDescription")
        full_desc = rule.get("fullDescription")
        cwe = normalize_cwe(
            [
                props.get("cwe"),
                props.get("tags"),
                short_desc.get("text") if isinstance(short_desc, Mapping) else "",
                full_desc.get("text") if isinstance(full_desc, Mapping) else "",
                [
                    rel.get("target", {}).get("id")
                    for rel in (rule.get("relationships") or ())
                    if isinstance(rel, Mapping) and isinstance(rel.get("target"), Mapping)
                ],
            ],
            rule_id=rid,
        )
        if cwe:
            out[rid] = cwe
    return out


def normalize_sarif_210(
    sarif_doc: Mapping[str, Any],
    *,
    default_tool: str = "",
    repo: Path | None = None,
) -> list[NormalizedFinding]:
    """Parse any SARIF 2.1.0 document into :class:`NormalizedFinding` entries."""
    findings: list[NormalizedFinding] = []
    for run_obj in sarif_doc.get("runs") or ():
        if not isinstance(run_obj, Mapping):
            continue
        driver = (run_obj.get("tool") or {}).get("driver") or {}
        tool_name = str(driver.get("name") or default_tool or "unknown").strip().lower()
        rule_cwes = _extract_sarif_rule_cwes(run_obj)
        for res in run_obj.get("results") or ():
            if not isinstance(res, Mapping):
                continue
            rule_id = str(res.get("ruleId") or "unknown-rule")
            msg_obj = res.get("message")
            message = str(msg_obj.get("text") if isinstance(msg_obj, Mapping) else msg_obj or rule_id)
            raw_res_props = res.get("properties")
            props: Mapping[str, Any] = raw_res_props if isinstance(raw_res_props, Mapping) else {}
            severity = normalize_severity(
                str(props.get("severity") or res.get("level") or "warning")
            )
            cwe = (
                normalize_cwe(
                    [
                        props.get("cwe"),
                        props.get("tags"),
                        [t.get("id") for t in (res.get("taxa") or ()) if isinstance(t, Mapping)],
                    ],
                    rule_id=rule_id,
                    message=message,
                )
                or rule_cwes.get(rule_id, "")
            )
            locs = res.get("locations") or ()
            file_uri = ""
            line_no = 0
            if locs and isinstance(locs[0], Mapping):
                phys = locs[0].get("physicalLocation")
                if isinstance(phys, Mapping):
                    art = phys.get("artifactLocation")
                    reg = phys.get("region")
                    if isinstance(art, Mapping):
                        file_uri = normalize_file_path(str(art.get("uri") or ""), repo=repo)
                    if isinstance(reg, Mapping) and isinstance(reg.get("startLine"), int):
                        line_no = int(reg["startLine"])
            findings.append(NormalizedFinding(
                file=file_uri,
                line=line_no,
                cwe=cwe,
                rule_id=rule_id,
                tool=tool_name,
                severity=severity,
                message=message,
                tools=(tool_name,),
                rule_ids=(rule_id,),
            ))
    return findings


def normalize_clippy_json(raw_stdout: str, *, repo: Path | None = None) -> list[NormalizedFinding]:
    """Parse newline-delimited ``cargo clippy --message-format=json`` output."""
    findings: list[NormalizedFinding] = []
    for line in raw_stdout.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if obj.get("reason") != "compiler-message":
            continue
        msg = obj.get("message")
        if not isinstance(msg, Mapping):
            continue
        level = str(msg.get("level") or "warning")
        if level not in ("error", "warning"):
            continue
        code_obj = msg.get("code")
        rule_id = str(code_obj.get("code") if isinstance(code_obj, Mapping) else "clippy")
        text = str(msg.get("message") or rule_id)
        spans = msg.get("spans") or ()
        file_uri = ""
        line_no = 0
        for sp in spans:
            if isinstance(sp, Mapping) and sp.get("is_primary"):
                file_uri = normalize_file_path(str(sp.get("file_name") or ""), repo=repo)
                line_no = int(sp.get("line_start") or 0)
                break
        if not file_uri and spans and isinstance(spans[0], Mapping):
            file_uri = normalize_file_path(str(spans[0].get("file_name") or ""), repo=repo)
            line_no = int(spans[0].get("line_start") or 0)
        findings.append(NormalizedFinding(
            file=file_uri,
            line=line_no,
            cwe=normalize_cwe("", rule_id=rule_id, message=text),
            rule_id=rule_id,
            tool="clippy",
            severity=normalize_severity(level),
            message=text,
            tools=("clippy",),
            rule_ids=(rule_id,),
        ))
    return findings


def normalize_bandit_json(raw_stdout: str, *, repo: Path | None = None) -> list[NormalizedFinding]:
    """Parse ``bandit -f json`` output into :class:`NormalizedFinding` entries."""
    try:
        data = json.loads(raw_stdout)
    except ValueError:
        return []
    findings: list[NormalizedFinding] = []
    for item in data.get("results") or ():
        if not isinstance(item, Mapping):
            continue
        rule_id = str(item.get("test_id") or "bandit")
        issue_cwe = item.get("issue_cwe")
        cwe_raw = f"CWE-{issue_cwe['id']}" if isinstance(issue_cwe, Mapping) and issue_cwe.get("id") else ""
        msg = str(item.get("issue_text") or rule_id)
        findings.append(NormalizedFinding(
            file=normalize_file_path(str(item.get("filename") or ""), repo=repo),
            line=int(item.get("line_number") or 0),
            cwe=normalize_cwe(cwe_raw, rule_id=rule_id, message=msg),
            rule_id=rule_id,
            tool="bandit",
            severity=normalize_severity(str(item.get("issue_severity") or "medium")),
            message=msg,
            tools=("bandit",),
            rule_ids=(rule_id,),
        ))
    return findings


_CLANG_TIDY_LINE_RE = re.compile(
    r"^(.+?):(\d+):(?:\d+:)?\s*(warning|error):\s*(.+?)\s*\[([^\]]+)\]\s*$"
)


def normalize_clang_tidy_output(raw_stdout: str, *, repo: Path | None = None) -> list[NormalizedFinding]:
    """Parse ``clang-tidy`` diagnostics into :class:`NormalizedFinding` entries."""
    findings: list[NormalizedFinding] = []
    for line in raw_stdout.splitlines():
        m = _CLANG_TIDY_LINE_RE.match(line.strip())
        if not m:
            continue
        fpath, lno, level, msg, rule_id = m.groups()
        findings.append(NormalizedFinding(
            file=normalize_file_path(fpath, repo=repo),
            line=int(lno),
            cwe=normalize_cwe("", rule_id=rule_id, message=msg),
            rule_id=rule_id,
            tool="clang-tidy",
            severity=normalize_severity(level),
            message=msg,
            tools=("clang-tidy",),
            rule_ids=(rule_id,),
        ))
    return findings


def merge_and_deduplicate_findings(
    findings: Sequence[NormalizedFinding],
) -> list[NormalizedFinding]:
    """Collapse duplicate findings across tools by ``(file, line, cwe)``.

    Findings without a CWE fall back to ``(file, line, rule_id)`` so distinct
    non-CWE lints on the same line stay distinct while CWE-tagged duplicates
    across e.g. Semgrep + Bandit + Joern collapse deterministically into one
    record preserving every reporting tool.
    """
    buckets: dict[tuple[str, int, str], list[NormalizedFinding]] = {}
    for f in findings:
        dedup_tag = f.cwe if f.cwe else f"rule:{f.rule_id}"
        key = (f.file, f.line, dedup_tag)
        buckets.setdefault(key, []).append(f)

    merged: list[NormalizedFinding] = []
    for key in sorted(buckets.keys()):
        group = buckets[key]
        group.sort(key=lambda item: (_SEVERITY_RANK.get(item.severity, 9), item.tool, item.rule_id))
        primary = group[0]
        all_tools = tuple(sorted({t for item in group for t in (item.tools or (item.tool,))}))
        all_rules = tuple(sorted({r for item in group for r in (item.rule_ids or (item.rule_id,))}))
        merged.append(NormalizedFinding(
            file=primary.file,
            line=primary.line,
            cwe=primary.cwe,
            rule_id=primary.rule_id,
            tool=primary.tool,
            severity=primary.severity,
            message=primary.message,
            tools=all_tools,
            rule_ids=all_rules,
            duplicate_count=len(group),
        ))
    return merged


def export_normalized_sarif_210(
    findings: Sequence[NormalizedFinding],
    *,
    tool_name: str = "basanos-static-analyzers",
) -> dict[str, Any]:
    """Export deduplicated :class:`NormalizedFinding` entries as SARIF 2.1.0."""
    rules: list[dict[str, Any]] = []
    rule_idx: dict[str, int] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        rid = f.rule_id or f.cwe or "basanos-finding"
        if rid not in rule_idx:
            rule_idx[rid] = len(rules)
            rule_entry: dict[str, Any] = {
                "id": rid,
                "name": rid,
                "shortDescription": {"text": rid},
            }
            if f.cwe:
                rule_entry["properties"] = {"tags": [f.cwe]}
            rules.append(rule_entry)

        res: dict[str, Any] = {
            "ruleId": rid,
            "ruleIndex": rule_idx[rid],
            "level": _SEVERITY_TO_SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f.message},
            "properties": {
                "severity": f.severity,
                "tools": list(f.tools or (f.tool,)),
                "ruleIds": list(f.rule_ids or (f.rule_id,)),
                "duplicateCount": f.duplicate_count,
                **({"cwe": f.cwe, "tags": [f.cwe]} if f.cwe else {}),
            },
        }
        if f.file:
            phys: dict[str, Any] = {"artifactLocation": {"uri": f.file}}
            if f.line > 0:
                phys["region"] = {"startLine": f.line}
            res["locations"] = [{"physicalLocation": phys}]
        results.append(res)

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "informationUri": "https://github.com/KrasForge/audit-core",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


# ── Air-Gapped Runner & Ledger Integration ───────────────────────────────────


def wrap_bubblewrap_cmd(
    cmd: Sequence[str],
    repo: Path,
    *,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> tuple[list[str], bool]:
    """Wrap *cmd* in air-gapped Bubblewrap (``--unshare-net``) when ``bwrap`` is installed."""
    if not which_fn("bwrap"):
        return list(cmd), False
    repo_str = str(Path(repo).resolve())
    wrapped = [
        "bwrap",
        "--unshare-net",
        "--ro-bind", "/", "/",
        "--dev", "/dev",
        "--proc", "/proc",
        "--bind", repo_str, repo_str,
        "--",
        *cmd,
    ]
    return wrapped, True


def _parse_tool_output(
    spec: AnalyzerSpec, stdout: str, *, repo: Path
) -> list[NormalizedFinding]:
    if not stdout.strip():
        return []
    if spec.output_format == "sarif":
        try:
            doc = json.loads(stdout)
        except ValueError:
            return []
        return normalize_sarif_210(doc, default_tool=spec.name, repo=repo) if isinstance(doc, Mapping) else []
    if spec.output_format == "clippy_json":
        return normalize_clippy_json(stdout, repo=repo)
    if spec.output_format == "bandit_json":
        return normalize_bandit_json(stdout, repo=repo)
    if spec.output_format == "clang_tidy_text":
        return normalize_clang_tidy_output(stdout, repo=repo)
    return []


def select_analyzers_for_substrates(
    substrates: Sequence[str | SubstrateId],
) -> list[AnalyzerSpec]:
    """Return ordered applicable static analyzers for the active *substrates*."""
    active = {parse_substrate_id(s) for s in substrates}
    return [
        spec for spec in ANALYZER_SPECS.values()
        if any(sub in active for sub in spec.substrates)
    ]


def _default_subprocess_runner(
    cmd: list[str], cwd: Path, timeout: int
) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, "", str(exc)


def run_multi_substrate_static_analyzers(
    repo: Path,
    output_dir: Path,
    *,
    substrates: Sequence[str | SubstrateId] | None = None,
    tools: Sequence[str] | None = None,
    airgap: bool = True,
    timeout: int = 120,
    which_fn: Callable[[str], str | None] = shutil.which,
    runner_fn: Callable[[list[str], Path, int], tuple[int, str, str]] | None = None,
    record_ledger: bool = True,
) -> dict[str, Any]:
    """Run applicable static analyzers, normalize to SARIF 2.1.0, and record honest ledger status."""
    from audit_core.substrates import default_registry

    repo_path = Path(repo)
    out_dir = Path(output_dir)
    exec_fn = runner_fn or _default_subprocess_runner

    if substrates is None:
        detections = default_registry().detect_all(repo_path)
        active_subs = tuple(d.substrate for d in detections if d.detected)
    else:
        active_subs = tuple(parse_substrate_id(s) for s in substrates)

    if tools is not None:
        selected = [ANALYZER_SPECS[t] for t in tools if t in ANALYZER_SPECS]
    else:
        selected = select_analyzers_for_substrates(active_subs)

    runs: list[dict[str, Any]] = []
    raw_findings: list[NormalizedFinding] = []
    missing_tools: list[str] = []
    errored_tools: list[str] = []
    ok_tools: list[str] = []

    for spec in selected:
        if not which_fn(spec.binary):
            missing_tools.append(spec.name)
            runs.append({
                "tool": spec.name,
                "binary": spec.binary,
                "status": "skipped",
                "skippedReason": f"optional analyzer binary {spec.binary!r} not installed",
                "findingsCount": 0,
                "airgapped": False,
            })
            continue

        cmd = spec.command_builder(repo_path)
        airgapped = False
        if airgap:
            cmd, airgapped = wrap_bubblewrap_cmd(cmd, repo_path, which_fn=which_fn)

        rc, stdout, stderr = exec_fn(cmd, repo_path, timeout)
        parsed = _parse_tool_output(spec, stdout, repo=repo_path)
        # Many static analyzers (bandit, semgrep, clippy, trivy) exit 1 when findings are reported
        if rc == 0 or parsed:
            ok_tools.append(spec.name)
            raw_findings.extend(parsed)
            runs.append({
                "tool": spec.name,
                "binary": spec.binary,
                "status": "ok",
                "exitCode": rc,
                "findingsCount": len(parsed),
                "airgapped": airgapped,
            })
        else:
            errored_tools.append(spec.name)
            runs.append({
                "tool": spec.name,
                "binary": spec.binary,
                "status": "error",
                "exitCode": rc,
                "error": (stderr or stdout or f"{spec.name} exited with code {rc}").strip()[:300],
                "findingsCount": 0,
                "airgapped": airgapped,
            })

    deduped = merge_and_deduplicate_findings(raw_findings)
    sarif_doc = export_normalized_sarif_210(deduped)

    # Honest ledger classification: NEVER silently report "ran" when applicable binaries are missing
    if not selected or (missing_tools and not ok_tools and not errored_tools):
        ledger_status = pc.SKIPPED
        status_reason = (
            "missing optional analyzer binaries: " + ", ".join(missing_tools)
            if missing_tools
            else "no static analyzers applicable to active substrates"
        )
    elif ok_tools and (missing_tools or errored_tools):
        ledger_status = pc.DEGRADED
        parts: list[str] = []
        if missing_tools:
            parts.append("missing binaries: " + ", ".join(missing_tools))
        if errored_tools:
            parts.append("failed analyzers: " + ", ".join(errored_tools))
        status_reason = "; ".join(parts)
    elif errored_tools and not ok_tools:
        ledger_status = pc.ERRORED
        status_reason = "all installed analyzers failed: " + ", ".join(errored_tools)
    else:
        ledger_status = "ran"
        status_reason = ""

    payload: dict[str, Any] = {
        "schema": "basanos.p3-static-analysis/v2",
        "substrates": [s.value for s in active_subs],
        "ledgerStatus": ledger_status,
        "degraded": ledger_status == pc.DEGRADED,
        **({"skippedReason": status_reason} if ledger_status == pc.SKIPPED else {}),
        **({"degradedReason": status_reason} if ledger_status == pc.DEGRADED else {}),
        "runs": runs,
        "rawFindingsCount": len(raw_findings),
        "deduplicatedFindingsCount": len(deduped),
        "collapsedDuplicates": len(raw_findings) - len(deduped),
        "findings": [f.to_dict() for f in deduped],
        "sarif": sarif_doc,
    }

    p3_dir = out_dir / "p3_automated_triage"
    p3_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_text(
        p3_dir / "static-analysis.json",
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
    )
    atomic_write_text(
        p3_dir / "static-analysis.sarif.json",
        json.dumps(sarif_doc, indent=2, sort_keys=True) + "\n",
    )

    if record_ledger:
        pc.record_run(
            out_dir,
            "standard_static_analyzers",
            via="p3_static",
            status=ledger_status,
            reason=status_reason,
        )

    return payload
