"""
Phase 3.2.1 — Triage Workflow

Sorts, deduplicates, and classifies raw static-analysis findings
into confirmed leads, suspicious items, and dismissed false positives.

→ writes ``triage.json``
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.exploit_chaining import SEVERITY_RANK as _CANONICAL_RANK
from audit_core.models import (
    ConfirmedLead,
    DismissedItem,
    ExtraReviewTarget,
    SuspiciousItem,
    Triage,
)
from audit_core.runner import log, save_raw

PHASE = "3.2.1"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── DASP-10 classification ─────────────────────────────────────────────────

#: DASP-10 vulnerability categories mapped from detector keywords.
_DASP_10: list[tuple[str, list[str]]] = [
    ("DASP-1: Reentrancy", [
        "reentrancy", "reentrant", "read-only-reentrancy",
    ]),
    ("DASP-2: Access Control", [
        "missing-auth", "unprotected", "suicidal", "tx-origin",
        "access-control", "authorization", "privilege",
    ]),
    ("DASP-3: Arithmetic", [
        "overflow", "underflow", "divide-before-multiply",
        "precision", "rounding",
    ]),
    ("DASP-4: Unchecked Returns", [
        "unused-return", "unchecked-send", "unchecked-lowlevel",
        "unchecked-call",
    ]),
    ("DASP-5: Denial of Service", [
        "dos", "gas-limit", "unbounded-loop", "unbounded",
    ]),
    ("DASP-6: Bad Randomness", [
        "weak-prng", "blockhash", "randomness",
    ]),
    ("DASP-7: Front-Running", [
        "front-running", "sandwich", "mev",
    ]),
    # NOTE (#1056): doc 3.2.1.2 lists `timestamp` under DASP-6, but a bare
    # `timestamp` detector (e.g. Slither's "dangerous use of block.timestamp")
    # is a time-manipulation finding, not a PRNG one — timestamp-seeded PRNGs
    # surface via `weak-prng` (→ DASP-6) above. This DASP-8 mapping is therefore
    # intentional; DASP-6 keeps the randomness-specific detectors.
    ("DASP-8: Time Manipulation", [
        "timestamp", "block-number", "block.timestamp",
    ]),
    ("DASP-9: Short Addresses", [
        "short-address", "calldata",
    ]),
    ("DeFi-1: Flash Loan Manipulation", [
        "flash-loan", "flashloan", "flash-mint", "callback-manipulation",
    ]),
    ("DeFi-2: Oracle Manipulation", [
        "oracle", "price-manipulation", "stale-price", "twap",
        "spot-price", "oracle-manipulation",
    ]),
    ("DeFi-3: Governance Manipulation", [
        "governance", "vote-manipulation", "flash-governance",
        "proposal", "quorum",
    ]),
    ("DeFi-4: Cross-Chain / L2", [
        "cross-chain", "bridge", "sequencer", "l2",
        "message-replay", "relayer",
    ]),
]


def classify_dasp10(detector: str) -> str:
    """Map a detector name to a DASP-10 category.

    Returns the DASP-10 label or ``"DASP-10: Unknown"`` if no match.
    """
    det_lower = detector.lower()
    for label, keywords in _DASP_10:
        for kw in keywords:
            if kw in det_lower:
                return label
    return "DASP-10: Unknown"


# ── severity ordering ─────────────────────────────────────────────────────

# This phase sorts *ascending* (lower rank = more severe, high first) and also
# ranks raw static-tool severities (Slither/SARIF ``optimization`` /
# ``warning`` / ``error``) that the canonical finding ladder doesn't model.
# The finding levels are DERIVED from the canonical descending ladder in
# ``audit_core.exploit_chaining`` (so this table can never drift from it), then
# inverted into this phase's ascending order; the tool-only severities extend
# the tail. ``critical`` is intentionally left off — p3 static tools never emit
# it and it historically fell through to the unknown default. (#1285)
_FINDING_CEIL = max(_CANONICAL_RANK.values()) - 1  # high sits at rank 0
_SEVERITY_ORDER: dict[str, int] = {
    label: _FINDING_CEIL - rank
    for label, rank in _CANONICAL_RANK.items()
    if label != "critical"
}
_SEVERITY_ORDER.update({"optimization": 4, "warning": 2, "error": 0})


def _severity_rank(severity: str) -> int:
    """Return sort rank for a severity string (lower = more severe)."""
    return _SEVERITY_ORDER.get(severity.lower().strip(), 5)


# ── root-cause correlation grouping ────────────────────────────────────────

#: Line window for correlating findings within a file (doc Step 3 lineBucket).
_LINE_BUCKET = 50


def assign_correlation_groups(
    confirmed: list[ConfirmedLead],
    suspicious: list[SuspiciousItem],
) -> None:
    """Assign ``correlationGroup`` to findings sharing
    ``(normalizedFile, lineBucket, dasp10Category)`` that at least two
    *independent* tools corroborate.

    Grouping only on ``(file, category)`` merged unrelated findings far apart in
    one file (an L50 and an L900 reentrancy), and counting raw occurrences let two
    hits from the *same* tool look like independent corroboration. The key now
    carries a line bucket and a group forms only when ≥2 distinct tools agree.
    The group ID is ``<file>:<lineBucket>:<DASP-category>``. (#1051)

    Mutates the input lists in-place.
    """
    from collections import defaultdict

    all_items: list[ConfirmedLead | SuspiciousItem] = [*confirmed, *suspicious]

    def _key(item: ConfirmedLead | SuspiciousItem) -> str | None:
        if item.category and item.file and item.category != "DASP-10: Unknown":
            return f"{item.file}:{item.line // _LINE_BUCKET}:{item.category}"
        return None

    # (file, lineBucket, category) → the distinct tools that reported it.
    group_tools: dict[str, set[str]] = defaultdict(set)
    for item in all_items:
        key = _key(item)
        if key is not None and item.tool:
            group_tools[key].add(item.tool)

    multi_groups = {k for k, tools in group_tools.items() if len(tools) >= 2}

    for item in all_items:
        key = _key(item)
        if key is not None and key in multi_groups:
            item.correlationGroup = key


# ── flatten & sort ─────────────────────────────────────────────────────────

def _static_analysis_degraded(static_analysis: dict) -> bool:
    """True when the static-analysis input is degraded, not genuinely clean.

    Degraded means no scanner produced a usable result: the producer flagged it
    (``degraded``), or a missing/``{}`` artefact left no ``runs`` at all, or every
    recorded run errored (#1027 ``status``). A clean run — a scanner executed and
    simply found nothing — has an ``ok`` run and is *not* degraded, so it still
    reads exactly as before. (#1279)
    """
    if static_analysis.get("degraded"):
        return True
    runs = static_analysis.get("runs") or []
    if not runs:
        return True
    return all(
        (r or {}).get("status", "ok") == "error"
        for r in runs
        if isinstance(r, dict)
    )


def _flatten_findings(static_analysis: dict) -> list[dict]:
    """Flatten all runs[].findings[] into a single list with tool tag."""
    findings: list[dict] = []
    for run_entry in static_analysis.get("runs", []):
        tool = run_entry.get("tool", "")
        for f in run_entry.get("findings", []):
            entry = dict(f)
            entry["tool"] = tool
            findings.append(entry)
    return findings


def sort_findings(findings: list[dict]) -> list[dict]:
    """Sort findings by severity (High → Medium → Low → Info)."""
    return sorted(findings, key=lambda f: _severity_rank(f.get("severity", "")))


# ── deduplication ──────────────────────────────────────────────────────────

def deduplicate_findings(findings: list[dict]) -> list[dict]:
    """Deduplicate findings by (file, line, DASP-10 category).

    One root cause reported by several tools/detectors — Slither ``reentrancy-eth``
    and Aderyn ``reentrancy`` at the same line — collapses to a single finding
    (the highest-severity one) rather than surviving as cross-tool duplicates that
    inflate counts. Findings with no DASP-10 category keep their detector in the
    key so unrelated informational findings at the same line are not merged. (#1053)
    """
    seen: dict[tuple[str, int, str], dict] = {}
    for f in findings:
        dasp = classify_dasp10(f.get("detector", ""))
        category = dasp if dasp != "DASP-10: Unknown" else f.get("detector", "")
        key = (f.get("file", ""), f.get("line", 0), category)
        if key in seen:
            existing = seen[key]
            if _severity_rank(f.get("severity", "")) < _severity_rank(
                existing.get("severity", "")
            ):
                seen[key] = f
        else:
            seen[key] = f
    return list(seen.values())


# ── false positive classification ──────────────────────────────────────────

#: Patterns that are likely false positives — (detector_substring, file/context pattern)
_FP_RULES: list[tuple[str, str, str]] = [
    # (detector pattern, file/context pattern, reason)
    # Specific Slither reentrancy sub-variants must come BEFORE the generic
    # "reentrancy" rule so the more-specific match wins.
    ("reentrancy-benign", "", "Slither reentrancy-benign — state change after CALL with no exploitable desync"),
    ("reentrancy-events", "", "Slither reentrancy-events — event emission after external call; not exploitable"),
    ("reentrancy", "view", "Reentrancy on view function — no state mutation"),
    ("reentrancy", "nonreentrant", "Reentrancy with nonReentrant guard"),
    ("uninitialized", "default", "Uninitialized variable with default-is-correct"),
    ("unused-return", "", "Unused return value on known-safe call"),
    ("strict-equality", "enum", "Strict equality on enum comparison — exact by design"),
    ("missing-zero-check", "constructor", "Missing zero-address check in constructor — deployer controls input"),
    ("constable-states", "", "State variable could be constant — informational"),
    ("naming-convention", "", "Naming convention violation — style only"),
    ("solc-version", "", "Compiler version pragma — informational"),
    ("dead-code", "", "Dead code detection — informational"),
    ("pragma", "", "Pragma-related finding — informational"),
    ("assembly", "", "Inline assembly usage — flagged but may be intentional"),
]

_TEST_PATH_SEGMENTS = ("test/", "tests/", "test_", ".t.sol", "mock/", "mocks/",
                       "Mock", "script/", "scripts/")


def _is_test_file(file_path: str) -> bool:
    """Check if a file path looks like a test/mock file."""
    return any(seg in file_path for seg in _TEST_PATH_SEGMENTS)


def _match_fp_rule(finding: dict) -> str | None:
    """Return dismissal reason if the finding matches a known FP pattern."""
    detector = finding.get("detector", "").lower()
    description = finding.get("description", "").lower()
    file_path = finding.get("file", "").lower()
    combined = f"{detector} {description} {file_path}"

    for det_pattern, ctx_pattern, reason in _FP_RULES:
        if det_pattern and det_pattern not in detector:
            continue
        if ctx_pattern and ctx_pattern not in combined:
            continue
        return reason

    return None


def _is_informational(finding: dict) -> bool:
    """Check if a finding is informational/optimization severity."""
    sev = finding.get("severity", "").lower().strip()
    return sev in ("informational", "info", "optimization")


# ── risk cluster matching ──────────────────────────────────────────────────

def _matches_risk_cluster(finding: dict, risk_clusters: list[dict]) -> str:
    """Return the name of a matching risk cluster, or empty string."""
    if not risk_clusters:
        return ""

    detector = finding.get("detector", "").lower()
    description = finding.get("description", "").lower()
    combined = f"{detector} {description}"

    for rc in risk_clusters:
        name = rc.get("name", "")
        # A blank-named cluster must not match anything — otherwise a substring
        # or term match would promote every finding to confirmedLeads. (#1054)
        if not name:
            continue
        # RiskCluster has no ``keywords`` field; match against the real
        # fields (name, description text, and the risks / relatedBoundaries
        # lists).
        if name.lower() in combined:
            return name
        terms: list[str] = []
        if rc.get("description"):
            terms.extend(str(rc["description"]).lower().split())
        for key in ("risks", "relatedBoundaries"):
            for item in rc.get(key) or []:
                terms.append(str(item).lower())
        for term in terms:
            term = term.strip()
            if len(term) > 3 and term in combined:
                return name

    return ""


# ── zero coverage check ──────────────────────────────────────────────────

def _is_zero_coverage(finding: dict, zero_coverage_files: list[str]) -> bool:
    """Check if the finding is in a zero-coverage file."""
    if not zero_coverage_files:
        return False
    file_path = finding.get("file", "")
    return any(zc in file_path or file_path in zc for zc in zero_coverage_files)


# ── review queue matching ────────────────────────────────────────────────

def _entry_point_tokens(entry_point: str) -> list[str]:
    """Reduce a ``ReviewQueueEntry.entryPoint`` to file/contract tokens.

    ``entryPoint`` (the real field — ReviewQueueEntry has no ``file`` or
    ``contract``) is heterogeneous: a file path, a ``Contract.func``
    reference, a boundary name, a tagged string (``lifecycle:X``,
    ``encoding-risk:Y``) or a ``f (pattern)`` annotation. Return the
    matchable tokens (the path/name plus, for ``Contract.func``, the
    contract name).
    """
    ep = (entry_point or "").strip()
    if not ep:
        return []
    # Drop tag prefixes like "lifecycle:" / "encoding-risk:" (but keep paths).
    if ":" in ep and "/" not in ep.split(":", 1)[0]:
        ep = ep.split(":", 1)[1].strip()
    # Drop trailing " (pattern)" annotations.
    if " (" in ep:
        ep = ep.split(" (", 1)[0].strip()
    tokens = [ep]
    # "Contract.func" -> also match the contract name.
    if "." in ep and "/" not in ep:
        tokens.append(ep.split(".", 1)[0])
    return [t for t in tokens if t]


def _review_queue_tokens(review_queue: list[dict]) -> set[str]:
    """All matchable tokens for the entries on the review queue."""
    toks: set[str] = set()
    for entry in review_queue:
        for tok in _entry_point_tokens(entry.get("entryPoint", "")):
            toks.add(tok)
    return toks


def _matches_review_queue(file_path: str, rq_tokens: set[str]) -> bool:
    """True if *file_path* corresponds to any review-queue entry token."""
    if not file_path:
        return False
    return any(tok in file_path or file_path in tok for tok in rq_tokens)


def _is_critical_function(finding: dict, review_queue: list[dict]) -> bool:
    """Check if the finding affects a function in the review queue."""
    if not review_queue:
        return False
    file_path = finding.get("file", "")
    return _matches_review_queue(file_path, _review_queue_tokens(review_queue))


# ── LLM-assisted triage reasoning ───────────────────────────────────────

_SOURCE_DIRS = ("src", "contracts", "solidity", "protocol")

_TRIAGE_SYSTEM = """\
You are a smart-contract security researcher performing triage on static \
analysis findings.  For each finding you are given (detector, file, line, \
severity, current classification, reason), produce a one-paragraph reasoning \
chain that explains why the finding is likely a **true positive** or a \
**false positive**.

Reference the specific code context (function name, state variable, \
control-flow path) when possible.  Be concise — aim for 2-4 sentences.

Return a JSON array of objects, one per finding, in the same order as the \
input.  Each object has:
  "index"     — 0-based position matching the input order
  "reasoning" — your one-paragraph explanation
  "verdict"   — "likely-tp" | "likely-fp" | "uncertain"

Do NOT include markdown fences.  Do NOT skip findings.\
"""


def _collect_sources(repo: Path, *, max_chars: int = 120_000) -> str:
    """Concatenate in-scope Solidity source for the LLM prompt."""
    source_root = repo
    for d in _SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.sol")):
            source_root = candidate
            break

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


def _findings_to_prompt(
    confirmed: list[ConfirmedLead],
    suspicious: list[SuspiciousItem],
    dismissed: list[DismissedItem],
) -> tuple[list[dict], str]:
    """Build a numbered finding list for the LLM prompt.

    Returns ``(entries, text)`` where *entries* is the list of dicts
    (for mapping back) and *text* is the formatted prompt section.
    """
    entries: list[dict] = []
    lines: list[str] = []
    idx = 0
    for c in confirmed:
        entries.append({"kind": "confirmed", "idx": idx, "obj": c})
        lines.append(
            f"[{idx}] detector={c.detector}  file={c.file}  line={c.line}  "
            f"classification=confirmed  reason={c.reason}  category={c.category}"
        )
        idx += 1
    for s in suspicious:
        entries.append({"kind": "suspicious", "idx": idx, "obj": s})
        lines.append(
            f"[{idx}] detector={s.detector}  file={s.file}  line={s.line}  "
            f"classification=suspicious  reason={s.reason}  category={s.category}"
        )
        idx += 1
    for d in dismissed:
        entries.append({"kind": "dismissed", "idx": idx, "obj": d})
        lines.append(
            f"[{idx}] detector={d.detector}  file={d.file}  line={d.line}  "
            f"classification=dismissed  reason={d.dismissalReason}"
        )
        idx += 1
    return entries, "\n".join(lines)


def generate_triage_reasoning(
    repo: Path,
    confirmed: list[ConfirmedLead],
    suspicious: list[SuspiciousItem],
    dismissed: list[DismissedItem],
    fingerprint: dict,
    *,
    output_dir: Path | None = None,
) -> None:
    """Enrich triage items with LLM reasoning (mutates in-place).

    On failure, items are left unchanged (graceful degradation).
    """
    from audit_core.llm import available, complete_json, model_for_task

    if not available():
        _log("LLM backend not available, skipping triage reasoning")
        return

    total = len(confirmed) + len(suspicious) + len(dismissed)
    if total == 0:
        return

    source_text = _collect_sources(repo)
    entries, findings_text = _findings_to_prompt(confirmed, suspicious, dismissed)

    user_parts = []
    if source_text:
        user_parts.append(f"## Solidity Source\n\n{source_text}")
    if fingerprint:
        user_parts.append(
            "## Fingerprint\n\n```json\n"
            + json.dumps(fingerprint, indent=2)[:8000]
            + "\n```"
        )
    user_parts.append(f"## Findings ({total} items)\n\n{findings_text}")
    user_prompt = "\n\n".join(user_parts)

    _log(f"generating LLM reasoning for {total} findings …")

    try:
        raw = complete_json(
            _TRIAGE_SYSTEM,
            user_prompt,
            schema={
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "index": {"type": "integer"},
                        "reasoning": {"type": "string"},
                        "verdict": {"type": "string"},
                    },
                },
            },
            model=model_for_task("triage_reasoning"),
        )
    except RuntimeError as exc:
        _log(f"LLM triage reasoning failed: {exc}")
        return

    # Accept both a raw list and a wrapped {"items": [...]} response
    if isinstance(raw, dict):
        for key in ("items", "findings", "results"):
            if isinstance(raw.get(key), list):
                raw = raw[key]
                break
    if not isinstance(raw, list):
        _log("LLM returned unexpected type for triage reasoning")
        return

    save_raw(output_dir, "llm-triage-reasoning", json.dumps(raw, indent=2))

    # Map reasoning back to items
    reasoning_map: dict[int, str] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        idx = item.get("index")
        reasoning = item.get("reasoning", "").strip()
        if isinstance(idx, int) and reasoning:
            reasoning_map[idx] = reasoning

    applied = 0
    for entry in entries:
        reasoning = reasoning_map.get(entry["idx"])
        if reasoning:
            entry["obj"].llmReasoning = reasoning
            applied += 1

    _log(f"LLM reasoning applied to {applied}/{total} findings")


# ── orchestrator ───────────────────────────────────────────────────────────

def run_triage_workflow(
    static_analysis: dict,
    threat_model: dict,
    fingerprint: dict,
    attack_surface: dict,
    *,
    repo: Path | None = None,
    output_dir: Path | None = None,
    llm: bool = False,
) -> Triage:
    """Phase 3.2.1 — triage workflow.

    Sorts and deduplicates raw findings, then classifies them into:
    - **confirmedLeads**: matches risk cluster or critical function
    - **suspicious**: high/medium severity, no clear FP match
    - **dismissed**: matches a known false-positive pattern
    - **extraReviewTargets**: findings in files not on the review queue

    Returns a :class:`Triage`.
    """
    _log("starting triage workflow")

    # ── flatten & sort & dedup ──────────────────────────────────────────
    # SARIF output (e.g. CodeQL) is parsed upstream in phase 3.1.2 via
    # ``custom_pattern_matching.parse_sarif`` into ``StaticAnalysisRun.findings``,
    # so it already arrives here as ``runs[].findings[]``. A former
    # ``ingest_sarif_runs`` re-parse read ``static_analysis["sarifFiles"]`` — a
    # key never written by any producer nor present on the ``StaticAnalysis``
    # model — and was a dead path that always returned ``[]``. Removed. (#1055)
    raw = _flatten_findings(static_analysis)

    _log(f"raw findings: {len(raw)}")

    sorted_findings = sort_findings(raw)
    deduped = deduplicate_findings(sorted_findings)
    _log(f"after dedup: {len(deduped)} (removed {len(raw) - len(deduped)} duplicates)")

    # ── DASP-10 tag each finding ────────────────────────────────────────
    for f in deduped:
        f["dasp10"] = classify_dasp10(f.get("detector", ""))

    # ── gather context ──────────────────────────────────────────────────
    risk_clusters = threat_model.get("riskClusters", [])
    review_queue = threat_model.get("reviewQueue", [])
    zero_coverage = (
        attack_surface.get("testCoverage", {}).get("zeroCoverage", [])
        or fingerprint.get("testCoverage", {}).get("zeroCoverage", [])
    )

    # Tokens (paths / contract names) already on the review queue.
    rq_files = _review_queue_tokens(review_queue)

    # ── classify findings ───────────────────────────────────────────────
    confirmed: list[ConfirmedLead] = []
    suspicious: list[SuspiciousItem] = []
    dismissed: list[DismissedItem] = []
    extra_targets: set[str] = set()

    for f in deduped:
        file_path = f.get("file", "")

        # 1. Dismiss test/mock files
        if _is_test_file(file_path):
            dismissed.append(DismissedItem(
                detector=f.get("detector", ""),
                file=file_path,
                line=f.get("line", 0),
                dismissalReason="Finding in test/mock file",
            ))
            continue

        # 2. Check known FP patterns
        fp_reason = _match_fp_rule(f)
        if fp_reason and _is_informational(f):
            dismissed.append(DismissedItem(
                detector=f.get("detector", ""),
                file=file_path,
                line=f.get("line", 0),
                dismissalReason=fp_reason,
            ))
            continue

        # 3. Check risk cluster match
        cluster = _matches_risk_cluster(f, risk_clusters)

        # 4. Check zero coverage
        in_zero_cov = _is_zero_coverage(f, zero_coverage)

        # 5. Check critical function
        is_critical = _is_critical_function(f, review_queue)

        # Classify
        sev_rank = _severity_rank(f.get("severity", ""))
        dasp_category = f.get("dasp10", "")

        if cluster or (is_critical and sev_rank <= 1):
            reason_parts = []
            if cluster:
                reason_parts.append(f"matches risk cluster '{cluster}'")
            if is_critical:
                reason_parts.append("affects critical function")
            if in_zero_cov:
                reason_parts.append("in zero-coverage area")
            confirmed.append(ConfirmedLead(
                detector=f.get("detector", ""),
                file=file_path,
                line=f.get("line", 0),
                matchesRiskCluster=cluster,
                reason="; ".join(reason_parts),
                category=dasp_category,
                tool=f.get("tool", ""),
            ))
        elif sev_rank <= 1:
            # High/Medium without cluster match — suspicious
            reason = "high/medium finding"
            if in_zero_cov:
                reason += " in zero-coverage area — can't dismiss"
            suspicious.append(SuspiciousItem(
                detector=f.get("detector", ""),
                file=file_path,
                line=f.get("line", 0),
                reason=reason,
                category=dasp_category,
                tool=f.get("tool", ""),
            ))
        elif fp_reason:
            dismissed.append(DismissedItem(
                detector=f.get("detector", ""),
                file=file_path,
                line=f.get("line", 0),
                dismissalReason=fp_reason,
            ))
        elif _is_informational(f):
            dismissed.append(DismissedItem(
                detector=f.get("detector", ""),
                file=file_path,
                line=f.get("line", 0),
                dismissalReason="Informational/optimization — low priority",
            ))
        else:
            # Low severity, no FP match — suspicious
            reason = "low severity, no clear FP match"
            if in_zero_cov:
                reason += " — in zero-coverage area"
            suspicious.append(SuspiciousItem(
                detector=f.get("detector", ""),
                file=file_path,
                line=f.get("line", 0),
                reason=reason,
                category=dasp_category,
                tool=f.get("tool", ""),
            ))

        # Track extra review targets — files not on existing review queue
        if file_path and not _matches_review_queue(file_path, rq_files):
            extra_targets.add(file_path)

    # Build extra review target entries
    extra_review: list[ExtraReviewTarget] = []
    for fp in sorted(extra_targets):
        extra_review.append(ExtraReviewTarget(
            file=fp,
            function="",
            reason="scanner found findings in file not on review queue",
        ))

    # ── root-cause correlation ──────────────────────────────────────────
    assign_correlation_groups(confirmed, suspicious)

    # ── heuristic confidence scoring for suspicious items ───────────────
    scope_files: set[str] = set()
    for sf in fingerprint.get("sourceFiles") or []:
        if isinstance(sf, str):
            scope_files.add(sf)
        elif isinstance(sf, dict):
            scope_files.add(sf.get("path", ""))
    zero_cov_files: set[str] = set()
    for zc in zero_coverage:
        if isinstance(zc, dict):
            zero_cov_files.add(zc.get("file", ""))
        elif isinstance(zc, str):
            zero_cov_files.add(zc)
    cluster_names: set[str] = {
        c.get("name", "") for c in risk_clusters if isinstance(c, dict)
    }

    for s in suspicious:
        conf = 0.3  # base confidence for suspicious items

        # Severity boost: check if reason mentions high/medium
        reason_lower = s.reason.lower()
        if "high" in reason_lower:
            conf += 0.3
        elif "medium" in reason_lower:
            conf += 0.15

        # In-scope file boost
        if s.file and (s.file in scope_files or any(s.file.endswith(sf) for sf in scope_files if sf)):
            conf += 0.1

        # Zero-coverage area boost
        if s.file and (s.file in zero_cov_files or any(s.file.endswith(zf) for zf in zero_cov_files if zf)):
            conf += 0.1

        # Correlation group boost (correlated findings are more credible)
        if s.correlationGroup:
            conf += 0.05

        # Risk cluster match boost
        if s.category and s.category in cluster_names:
            conf += 0.15

        s.confidence = min(conf, 1.0)

    # ── LLM-assisted reasoning ──────────────────────────────────────────
    if llm and repo is not None:
        generate_triage_reasoning(
            repo, confirmed, suspicious, dismissed, fingerprint,
            output_dir=output_dir,
        )

    _log(
        f"classified: {len(confirmed)} confirmed, "
        f"{len(suspicious)} suspicious, {len(dismissed)} dismissed, "
        f"{len(extra_review)} extra targets"
    )

    result = Triage(
        confirmedLeads=confirmed,
        suspicious=suspicious,
        dismissed=dismissed,
        extraReviewTargets=extra_review,
        # Carry the degradation forward only when it actually produced an empty
        # result: a degraded input that still yielded findings is not "unknown".
        # p4 reads this to treat an empty lead set as "not analysed", not "clean".
        # (#1279)
        degraded=_static_analysis_degraded(static_analysis) and not deduped,
    )
    if result.degraded:
        _log("static-analysis input was degraded and empty — triage marked unknown")

    # ── save summary ────────────────────────────────────────────────────
    summary_lines = [
        "=== Phase 3.2.1 — Triage Workflow ===",
        "",
        f"Raw findings: {len(raw)}",
        f"After dedup: {len(deduped)}",
        f"Confirmed leads: {len(confirmed)}",
        f"Suspicious: {len(suspicious)}",
        f"Dismissed: {len(dismissed)}",
        f"Extra review targets: {len(extra_review)}",
        "",
        "--- Confirmed Leads ---",
    ]
    for c in confirmed:
        summary_lines.append(f"  [{c.detector}] {c.file}:{c.line} — {c.reason}")
    summary_lines.append("")
    summary_lines.append("--- Suspicious ---")
    for s in suspicious:
        summary_lines.append(f"  [{s.detector}] {s.file}:{s.line} — {s.reason}")
    summary_lines.append("")
    summary_lines.append("--- Dismissed ---")
    for d in dismissed:
        summary_lines.append(
            f"  [{d.detector}] {d.file}:{d.line} — {d.dismissalReason}"
        )
    summary_lines.append("")
    save_raw(output_dir, "phase-3.2.1-summary", "\n".join(summary_lines))

    return result
