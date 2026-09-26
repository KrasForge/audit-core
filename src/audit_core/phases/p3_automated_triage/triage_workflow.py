"""
Phase 3.2.1 — Triage Workflow

Sorts, deduplicates, and classifies raw static-analysis findings
into confirmed leads, suspicious items, and dismissed false positives.

→ writes ``triage.json``
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.exploit_chaining import SEVERITY_RANK as _CANONICAL_RANK
from audit_core.models import (
    ConfirmedLead,
    DismissedItem,
    ExtraReviewTarget,
    SuspiciousItem,
    Triage,
)
from audit_core.phases.p3_automated_triage.custom_pattern_matching import (
    canonical_shape,
    cross_source_authority,
)
from audit_core.phases.p3_automated_triage import jev_triage as jt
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
# the tail. ``critical`` is INCLUDED and derives to rank −1 (most severe): p3
# static tools do surface it — ``standard_static_analyzers._normalize_severity``
# maps ``critical``/``crit`` → ``"Critical"`` for any tool, and those runs fold
# into the same ``static-analysis.json`` this module reads. Leaving it off made a
# Critical fall through to the unknown default (5), sorting it below even
# Informational and dropping it on the losing side of a dedup collision.
# (#1285, #1846)
_FINDING_CEIL = max(_CANONICAL_RANK.values()) - 1  # high sits at rank 0
_SEVERITY_ORDER: dict[str, int] = {
    label: _FINDING_CEIL - rank
    for label, rank in _CANONICAL_RANK.items()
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
    *,
    skip_files: set[str] | frozenset[str] = frozenset(),
) -> None:
    """Assign ``correlationGroup`` to findings sharing
    ``(normalizedFile, lineBucket, dasp10Category)`` that at least two
    *independent* tools corroborate.

    Grouping only on ``(file, category)`` merged unrelated findings far apart in
    one file (an L50 and an L900 reentrancy), and counting raw occurrences let two
    hits from the *same* tool look like independent corroboration. The key now
    carries a line bucket and a group forms only when ≥2 distinct tools agree.
    The group ID is ``<file>:<lineBucket>:<DASP-category>``. (#1051)

    *skip_files* are files whose grouping the typed model already decided
    (Jev 3.5): a model "same defect?" answer replaces the 50-line bucket there,
    which split a bug sitting on a bucket edge (#1051). Empty without a key.

    Mutates the input lists in-place.
    """
    from collections import defaultdict

    all_items: list[ConfirmedLead | SuspiciousItem] = [
        it for it in (*confirmed, *suspicious) if it.file not in skip_files]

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


#: How many lines apart two cross-source findings for the same shape may sit and
#: still be judged the same bug. A semgrep rule anchors to the call/decl line and
#: the Python pass to a nearby statement, so an exact-line match under-collapses.
_CROSS_SOURCE_LINE_WINDOW = 3


def _source_layer(tool: str) -> str:
    """Classify a finding's producing tool as the offline ``floor`` or a
    compile/binary-gated ``complement`` (custom semgrep rule or slither plugin)."""
    return "complement" if tool.startswith(
        ("semgrep-custom/", "slither-custom/")) else "floor"


def collapse_cross_source_duplicates(findings: list[dict]) -> list[dict]:
    """Collapse a semgrep/slither complement and its Python-floor twin. (#1935)

    A single root cause is often reported once by a category-gated semgrep rule
    (or a compile-gated slither plugin) and again by the offline ``*_scan`` pass
    that owns the same shape. Keyed on ``(file, canonical-shape)`` within a small
    line window, such a pair is merged into one finding — keeping the
    authoritative layer for that shape — so triage does not count it twice.

    Only findings from **different tools** are ever merged: two hits from the
    *same* pass are distinct sites the pass already deduplicated, and are left
    untouched. Findings whose shape has no cross-source twin pass through.
    """
    # Group by (file, canonical shape); each group is a candidate merge cluster.
    groups: dict[tuple[str, str], list[dict]] = {}
    order: list[dict] = []
    for f in findings:
        shape = canonical_shape(f.get("detector", ""))
        groups.setdefault((f.get("file", ""), shape), []).append(f)
        order.append(f)

    dropped: set[int] = set()
    for (_file, shape), group in groups.items():
        if len(group) < 2:
            continue
        authority = cross_source_authority(shape)
        # Compare every pair once; drop the loser of a cross-tool, in-window pair.
        for i in range(len(group)):
            fi = group[i]
            if id(fi) in dropped:
                continue
            for j in range(i + 1, len(group)):
                fj = group[j]
                if id(fj) in dropped:
                    continue
                if fi.get("tool", "") == fj.get("tool", ""):
                    continue  # same pass — distinct sites, never merge
                if abs(int(fi.get("line", 0)) - int(fj.get("line", 0))) > \
                        _CROSS_SOURCE_LINE_WINDOW:
                    continue
                loser = _cross_source_loser(fi, fj, authority)
                dropped.add(id(loser))
                if loser is fi:
                    break  # fi is gone; move to the next i
    return [f for f in order if id(f) not in dropped]


def _cross_source_loser(a: dict, b: dict, authority: str) -> dict:
    """Pick which of a cross-source pair to drop: the non-authoritative layer,
    then (as a tiebreaker) the lower-severity finding, then ``b``."""
    la, lb = _source_layer(a.get("tool", "")), _source_layer(b.get("tool", ""))
    if la != lb:
        # Keep the layer that owns this shape; drop the other.
        return a if la != authority else b
    # Same layer (two different complements, or two different floor passes):
    # keep the higher-severity finding.
    if _severity_rank(a.get("severity", "")) <= _severity_rank(b.get("severity", "")):
        return b
    return a


# ── false positive classification ──────────────────────────────────────────

#: Patterns that are likely false positives — (detector_substring, file/context pattern)
_FP_RULES: list[tuple[str, str, str]] = [
    # (detector pattern, file/context pattern, reason)
    # Specific Slither reentrancy sub-variants must come BEFORE the generic
    # "reentrancy" rule so the more-specific match wins.
    ("reentrancy-benign", "", "Slither reentrancy-benign: state change after CALL with no exploitable desync"),
    ("reentrancy-events", "", "Slither reentrancy-events: event emission after external call; not exploitable"),
    ("reentrancy", "view", "Reentrancy on view function: no state mutation"),
    ("reentrancy", "nonreentrant", "Reentrancy with nonReentrant guard"),
    ("uninitialized", "default", "Uninitialized variable with default-is-correct"),
    ("unused-return", "", "Unused return value on known-safe call"),
    ("strict-equality", "enum", "Strict equality on enum comparison: exact by design"),
    ("missing-zero-check", "constructor", "Missing zero-address check in constructor: deployer controls input"),
    ("constable-states", "", "State variable could be constant: informational"),
    ("naming-convention", "", "Naming convention violation: style only"),
    ("solc-version", "", "Compiler version pragma: informational"),
    ("dead-code", "", "Dead code detection: informational"),
    ("pragma", "", "Pragma-related finding: informational"),
    ("assembly", "", "Inline assembly usage: flagged but may be intentional"),
]

_TEST_PATH_SEGMENTS = ("test/", "tests/", "test_", ".t.sol", "mock/", "mocks/",
                       "Mock", "script/", "scripts/")


def _is_test_file(file_path: str, scope: dict | None = None) -> bool:
    """Check if a file path looks like a test/mock file.

    *scope* is the engagement's scope.json: a path it lists in ``inScope`` is
    the auditor's own statement that this is target source, and it outranks the
    path-segment guess. Without that, a project whose audited contracts live
    under `test/` had `triage_workflow` dismiss 1732 of 1732 findings as
    "Finding in test/mock file" and return `confirmedLeads: 0` — while the
    `extraReviewTargets` it did populate pointed at the generated `build/`
    duplicate the same scope.json lists as `outOfScope`. (#3514)
    """
    if _explicitly_in_scope(file_path, scope):
        return False
    return any(seg in file_path for seg in _TEST_PATH_SEGMENTS)


def _explicitly_in_scope(file_path: str, scope: dict | None) -> bool:
    """Whether *file_path* is named by ``scope.inScope`` and not ``outOfScope``."""
    if not scope:
        return False
    text = str(file_path or "").replace("\\", "/")
    if not text:
        return False
    out_scope = [str(o) for o in (scope.get("outOfScope") or []) if o]
    if any(o in text for o in out_scope):
        return False
    in_scope = [str(s) for s in (scope.get("inScope") or []) if s]
    return any(s in text for s in in_scope)


def _match_fp_rule(finding: dict) -> str | None:
    """Return dismissal reason if the finding matches a known FP pattern."""
    detector = finding.get("detector", "").lower()
    description = finding.get("description", "").lower()
    # Match the FP context against detector + description ONLY — never the file
    # path. Folding the path in re-introduced the path-match FP bug (#1016/#1017)
    # already fixed in ``fp_classification.classify_static_fp``: e.g. a
    # cross-function reentrancy in ``src/views/Router.sol`` was dismissed as
    # "reentrancy on a view function" purely because the path contains "view".
    # (#1846)
    combined = f"{detector} {description}"

    for det_pattern, ctx_pattern, reason in _FP_RULES:
        if det_pattern and det_pattern not in detector:
            continue
        if ctx_pattern and ctx_pattern not in combined:
            continue
        return reason

    return None


#: Phase directories audit-core writes its own artefacts into.
_AUDIT_ARTEFACT_SEGMENTS = tuple(
    f"p{n}_" for n in range(11)
) + ("audit-output/",)


def _is_audit_artefact(path: str) -> bool:
    """True when *path* names an audit-core artefact, not target source. (#3586)"""
    p = str(path or "").replace("\\", "/")
    if not p.endswith(".json"):
        return False
    return any(seg in p for seg in _AUDIT_ARTEFACT_SEGMENTS)


def _is_informational(finding: dict, answers: dict | None = None) -> bool:
    """Check if a finding is informational/optimization severity.

    Keyed on the severity STRING alone, this dismissed slither's
    `naming-convention` (which it labels `informational`) and parked solhint's
    `use-natspec` (which it labels `Low`) as suspicious — the same class, two
    tools, two outcomes, decided by the emitting tool's severity vocabulary
    rather than by what the row is. 425 `use-natspec` warnings then reached
    Phase 3.2.2 as suspicious and were promoted to confirmed leads. The
    DETECTOR NAME is what says which class a row belongs to. (#3583)
    """
    from audit_core.phases.p3_automated_triage.cross_referencing import (
        is_style_or_gas,
    )

    sev = finding.get("severity", "").lower().strip()
    if sev in ("informational", "info", "optimization"):
        return True
    # A style/gas row is informational whatever the tool called it — but never
    # override a tool that called it High or Critical, which would be a real
    # claim this heuristic has no standing to dismiss.
    if sev in ("high", "critical", "medium"):
        return False
    # With a model answer the detector-name substring list gives way to the
    # per-finding "style, gas or QA?" Noul: a detector whose name was not on
    # the list was carried into the confirmed bucket as security. (Jev 3.7,
    # #3777)
    style = (answers or {}).get("styleOrGas")
    if style is not None:
        return style.holds(jt.STYLE_GAS_THRESHOLD)
    return is_style_or_gas(str(finding.get("detector") or ""))


# ── risk cluster matching ──────────────────────────────────────────────────

_DESC_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# Words that carry no discriminating power in a threat-model cluster
# description — every Solidity finding mentions most of them, so a single hit
# proved nothing. Promotion is the one triage decision nothing downstream can
# undo, so the bar for it must be evidence, not vocabulary overlap. (#2595)
_CLUSTER_STOPWORDS = frozenset({
    "this", "that", "with", "from", "into", "over", "when", "then", "than",
    "them", "they", "their", "there", "these", "those", "have", "has", "had",
    "been", "being", "will", "would", "could", "should", "must", "may", "can",
    "does", "done", "each", "such", "some", "any", "all", "not", "and", "but",
    "for", "the", "are", "was", "were", "which", "while", "where", "what",
    "function", "functions", "contract", "contracts", "external", "internal",
    "public", "private", "value", "values", "state", "call", "calls", "data",
    "user", "users", "code", "case", "cases", "type", "types", "check",
    "checks", "return", "returns", "address", "addresses", "block", "risk",
    "risks", "attack", "attacker", "issue", "issues", "behaviour", "behavior",
    "protocol", "system", "logic", "input", "output", "result", "results",
    "without", "before", "after", "other", "same", "more", "less", "only",
})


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
        # A cluster's prose description is ordinary English, so a single
        # >3-char token from it ("function", "external", "state") matched
        # almost any finding and promoted Informational/Optimization noise to a
        # priority-1 confirmed lead that nothing downstream can demote. Require
        # a *distinctive* term: stop-words are dropped, and a description token
        # must corroborate a second one before it counts. The risks /
        # relatedBoundaries lists are curated phrases, not prose, so a single
        # whole-phrase hit there still stands. (#2595)
        for key in ("risks", "relatedBoundaries"):
            for item in rc.get(key) or []:
                phrase = str(item).strip().lower()
                if len(phrase) > 3 and phrase in combined:
                    return name
        desc_terms = {
            t for t in _DESC_TOKEN_RE.findall(str(rc.get("description") or "").lower())
            if len(t) > 3 and t not in _CLUSTER_STOPWORDS
        }
        if sum(1 for t in desc_terms if t in combined) >= 2:
            return name

    return ""


# ── zero coverage check ──────────────────────────────────────────────────

def _is_zero_coverage(finding: dict, zero_coverage_files: list[str]) -> bool:
    """Check if the finding is in a zero-coverage file."""
    if not zero_coverage_files:
        return False
    file_path = finding.get("file", "")
    for zc in zero_coverage_files:
        # zeroCoverage entries may be plain paths or ``{"file": ...}`` dicts —
        # the caller normalizes the same shape at the confidence-scoring step.
        # Normalize here too so a dict entry doesn't raise ``TypeError`` on the
        # ``in`` membership test. (#1846)
        if isinstance(zc, dict):
            zc = zc.get("file", "")
        if not isinstance(zc, str) or not zc:
            continue
        if zc in file_path or file_path in zc:
            return True
    return False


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


# ── typed-model (Jev) answers for the bucket ───────────────────────────────
#
# One request per file carries every question the bucket needs about that
# file's hits: true positive (3.8), style/gas (3.7), severity (3.1), DASP
# category (3.4), known-benign for a hit a test-path or FP rule would dismiss
# (3.6), and "same defect?" for each nearby pair (3.5). Asked over the RAW hits,
# before dedup, so a pair and its members' own answers share one request and
# the same body is never sent twice (docs/jev-integration.md §2.2). Nothing here
# runs without TYPESAFE_API_KEY: every helper then returns empty and the bucket
# below is the code that ran before.

_DASP_LABELS: list[str] = [label for label, _ in _DASP_10] + ["DASP-10: Unknown"]


def _heuristic_same_defect(a: dict, b: dict) -> bool:
    """Whether today's dedup / cross-source collapse would merge *a* and *b*."""
    la, lb = int(a.get("line", 0) or 0), int(b.get("line", 0) or 0)
    if la == lb:
        def _cat(f: dict) -> str:
            d = classify_dasp10(f.get("detector", ""))
            return d if d != "DASP-10: Unknown" else f.get("detector", "")
        if _cat(a) == _cat(b):
            return True
    if a.get("tool", "") == b.get("tool", ""):
        return False
    return (canonical_shape(a.get("detector", "")) == canonical_shape(b.get("detector", ""))
            and abs(la - lb) <= _CROSS_SOURCE_LINE_WINDOW)


def _benign_rule(f: dict, scope: dict | None) -> str:
    """The rule a heuristic would dismiss *f* by, or ``""``."""
    if _is_test_file(f.get("file", ""), scope):
        return "Finding in test/mock file"
    return _match_fp_rule(f) or ""


def ask_jev_bucket(
    js, raw: list[dict], repo: Path | None, scope: dict | None,
) -> tuple[dict[int, dict], dict[tuple[int, int], tuple], set[str], list]:
    """Ask the per-file bucket questions. The imperative shell. (#3715)

    Returns ``(answers, pairs, answered_files, results)``: ``answers`` maps
    ``id(finding)`` to ``{question: JevAnswer}``; ``pairs`` maps
    ``(id(a), id(b))`` to ``(JevAnswer, heuristic_merge)``. All empty when the
    model is off.
    """
    answers: dict[int, dict] = {}
    pairs: dict[tuple[int, int], tuple] = {}
    answered: set[str] = set()
    if js is None or not js.enabled:
        return answers, pairs, answered, []
    by_file: dict[str, list[dict]] = {}
    for f in raw:
        if f.get("file"):
            by_file.setdefault(str(f["file"]), []).append(f)

    groups: list[tuple] = []
    meta: list[tuple] = []
    for file, fs in sorted(by_file.items()):
        fs = sorted(fs, key=lambda f: (int(f.get("line", 0) or 0),
                                       str(f.get("detector", "")), str(f.get("tool", ""))))
        fid = {id(f): f"F{i + 1}" for i, f in enumerate(fs)}

        def _build(part: list[dict], _file: str = file, _fid: dict = fid) -> dict:
            views = []
            for f in part:
                view = jt.finding_view(repo, f, _fid[id(f)])
                rule = _benign_rule(f, scope)
                if rule:
                    view["matchedRule"] = rule
                views.append(view)
            return jt.file_state(repo, _file, views)

        for part in jt.chunk(fs, _build):
            qs: dict = {}
            for f in part:
                k = fid[id(f)]
                qs[f"{k}.truePositive"] = jt.true_positive_q(k)
                qs[f"{k}.styleOrGas"] = jt.style_gas_q(k)
                qs[f"{k}.severity"] = jt.severity_q(k)
                qs[f"{k}.category"] = jt.dasp_q(k, _DASP_LABELS)
                rule = _benign_rule(f, scope)
                if rule:
                    qs[f"{k}.benign"] = jt.benign_q(k, rule)
            cands = []
            for i, a in enumerate(part):
                for b in part[i + 1:]:
                    d = abs(int(a.get("line", 0) or 0) - int(b.get("line", 0) or 0))
                    if d <= jt.PAIR_WINDOW:
                        cands.append((d, a, b))
            cands.sort(key=lambda t: t[0])
            cands = cands[: jt.MAX_PAIRS_PER_FILE]
            for _d, a, b in cands:
                qs[f"{fid[id(a)]}~{fid[id(b)]}.sameDefect"] = jt.same_defect_q(
                    fid[id(a)], fid[id(b)])
            rel = jt.rel_path(repo, file)
            groups.append((_build(part), qs, f"{jt.P3_DIR}/triage.json#file[{rel}]"))
            meta.append((file, part, fid, cands))

    results = jt.ask_file_groups(js, groups)
    for res, (file, part, fid, cands) in zip(results, meta):
        if not res.ok:
            continue
        answered.add(file)
        for f in part:
            k = fid[id(f)]
            got = {}
            for q in ("truePositive", "styleOrGas", "severity", "category", "benign"):
                a = res.get(f"{k}.{q}")
                if a is not None:
                    got[q] = a
            answers[id(f)] = got
        for _d, a, b in cands:
            ans = res.get(f"{fid[id(a)]}~{fid[id(b)]}.sameDefect")
            if ans is not None:
                pairs[(id(a), id(b))] = (ans, _heuristic_same_defect(a, b))
    return answers, pairs, answered, results


def _jev_dedup(
    sorted_findings: list[dict],
    pairs: dict[tuple[int, int], tuple],
    answered: set[str],
) -> tuple[list[dict], dict[int, str], dict[int, list[dict]]]:
    """Dedup with "same defect?" answers where the model gave them. Pure. (3.5)

    Files the model answered merge by the pair answers (a pair past the cap
    keeps the heuristic verdict); every other file goes through today's
    ``deduplicate_findings`` + ``collapse_cross_source_duplicates`` unchanged.
    A merged group spanning two or more tools keeps that corroboration as its
    survivor's ``correlationGroup``, the field the 50-line bucket used to set,
    so a bug on a bucket edge is no longer split (#1051). Returns
    ``(survivors, groupOf, mergesOf)`` keyed by ``id(finding)``.
    """
    heur_part = [f for f in sorted_findings if f.get("file") not in answered]
    keep = {id(f) for f in collapse_cross_source_duplicates(deduplicate_findings(heur_part))}
    by_id = {id(f): f for f in sorted_findings}
    parent = {i: i for i in by_id}
    order = {id(f): i for i, f in enumerate(sorted_findings)}

    def _find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def _join(ia: int, ib: int) -> None:
        ra, rb = _find(ia), _find(ib)
        if ra != rb:
            # The earlier (more severe, the list is severity-sorted) survives.
            if order[ra] < order[rb]:
                parent[rb] = ra
            else:
                parent[ra] = rb

    notes: dict[int, list[dict]] = {}
    for (ia, ib), (ans, heur) in pairs.items():
        if ia not in by_id or ib not in by_id:
            continue
        merged = ans.holds(jt.SAME_DEFECT_THRESHOLD)
        a, b = by_id[ia], by_id[ib]
        for x, y in ((ia, b), (ib, a)):
            notes.setdefault(x, []).append(jt.prov(
                ans,
                withFinding=f"{y.get('tool', '')}/{y.get('detector', '')}@{y.get('line', 0)}",
                merged=merged, heuristicValue=heur))
        if merged:
            _join(ia, ib)
    # A same-file pair the model never saw (past the per-file cap) keeps the
    # heuristic verdict rather than silently becoming "different".
    answered_rows = [f for f in sorted_findings if f.get("file") in answered]
    for i, a in enumerate(answered_rows):
        for b in answered_rows[i + 1:]:
            if a.get("file") != b.get("file"):
                continue
            if (id(a), id(b)) in pairs or (id(b), id(a)) in pairs:
                continue
            if _heuristic_same_defect(a, b):
                _join(id(a), id(b))

    groups: dict[int, list[dict]] = {}
    for f in answered_rows:
        groups.setdefault(_find(id(f)), []).append(f)
    group_of: dict[int, str] = {}
    merges_of: dict[int, list[dict]] = {}
    for root, members in groups.items():
        keep.add(root)
        tools = {m.get("tool", "") for m in members if m.get("tool")}
        if len(members) > 1 and len(tools) >= 2:
            surv = by_id[root]
            line = min(int(m.get("line", 0) or 0) for m in members)
            cat = surv.get("dasp10") or classify_dasp10(surv.get("detector", ""))
            group_of[root] = f"{surv.get('file', '')}:L{line}:{cat}"
        merged_notes = [n for m in members for n in notes.get(id(m), [])]
        if merged_notes:
            merges_of[root] = merged_notes
    return [f for f in sorted_findings if id(f) in keep], group_of, merges_of


def _jev_benign_ok(a: dict | None) -> bool:
    """A test-path / FP-rule dismissal stands: always without a model answer,
    and with one only when "known benign?" clears its threshold. (3.6)"""
    ans = (a or {}).get("benign")
    return ans is None or ans.holds(jt.BENIGN_THRESHOLD)


def _jev_tp_agrees(a: dict | None) -> bool:
    """A heuristic promotion stands: always without a model answer, and with one
    only when the true-positive probability agrees. The model can withhold a
    promotion; it never makes one. (3.8, #2595)"""
    ans = (a or {}).get("truePositive")
    return ans is None or ans.holds(jt.TP_THRESHOLD)


def _heuristic_bucket(
    f: dict, scope: dict | None, risk_clusters: list[dict], review_queue: list[dict],
) -> str:
    """The bucket today's rules give *f* (at its heuristic severity). Pure."""
    if _is_test_file(f.get("file", ""), scope):
        return "dismissed"
    fp_reason = _match_fp_rule(f)
    if fp_reason and _is_informational(f):
        return "dismissed"
    rank = _severity_rank(f.get("severity", ""))
    if _matches_risk_cluster(f, risk_clusters) or (
            _is_critical_function(f, review_queue) and rank <= 1):
        return "confirmed"
    if rank <= 1:
        return "suspicious"
    if fp_reason or _is_informational(f):
        return "dismissed"
    return "suspicious"


def _stamp_rows(
    js, deduped: list[dict], ja: dict, jmerges: dict, jgroup: dict,
    heur_sev: dict, heur_cat: dict, confirmed: list, suspicious: list,
    dismissed: list, scope: dict | None, risk_clusters: list[dict],
    review_queue: list[dict],
) -> dict[int, dict]:
    """Stamp every bucketed row with its finding's answers. Returns
    ``id(row) -> answers`` for the confidence step. (3.8, 3.19)"""
    src: dict[tuple, dict] = {}
    for f in deduped:
        key = (f.get("detector", ""), f.get("file", ""), f.get("line", 0))
        src.setdefault((*key, f.get("tool", "")), f)
        src.setdefault((*key, None), f)
    out: dict[int, dict] = {}
    for bucket, rows in (("confirmedLeads", confirmed), ("suspicious", suspicious),
                         ("dismissed", dismissed)):
        for i, row in enumerate(rows):
            key = (row.detector, row.file, row.line)
            f = src.get((*key, getattr(row, "tool", None))) or src.get((*key, None))
            if f is None:
                continue
            fa = ja.get(id(f)) or {}
            heur_f = {**f, "severity": heur_sev.get(id(f), f.get("severity", ""))}
            heuristic = {
                "bucket": _heuristic_bucket(heur_f, scope, risk_clusters, review_queue),
                "severity": heur_f["severity"],
                "category": heur_cat.get(id(f), f.get("dasp10", "")),
            }
            _stamp_row(row, fa, heuristic, jmerges.get(id(f)))
            if id(f) in jgroup and hasattr(row, "correlationGroup"):
                row.correlationGroup = jgroup[id(f)]
            out[id(row)] = fa
            for ans in fa.values():
                js.set_consumer(ans, f"{jt.P3_DIR}/triage.json#{bucket}[{i}]")
    return out


def _stamp_row(row, a: dict | None, heuristic: dict, merges: list[dict] | None) -> None:
    """Write the model answers onto a bucketed row. Never touches the bucket,
    ``matchesRiskCluster`` or an agent's ``llmReasoning``. (3.8, 3.19)"""
    a = a or {}
    tp = a.get("truePositive")
    if tp is not None:
        row.jevProbability = round(float(tp.probability or 0.0), 4)
        row.jevDecisionId = tp.decisionId
        row.llmReasoning = jt.merge_reasoning(row.llmReasoning, tp)
    signals: dict = {}
    if (st := a.get("styleOrGas")) is not None:
        signals["styleOrGas"] = jt.prov(st)
    if (sv := a.get("severity")) is not None:
        signals["severity"] = jt.prov(sv, label=sv.label(jt.SEVERITY_CONFIDENCE))
    if (ct := a.get("category")) is not None:
        signals["category"] = jt.prov(ct, label=ct.label(jt.CATEGORY_CONFIDENCE))
    if (bn := a.get("benign")) is not None:
        signals["benign"] = jt.prov(bn)
    if merges:
        signals["sameDefect"] = merges
    if signals:
        row.jevSignals = {**row.jevSignals, **signals}
    if a or merges:
        row.heuristicValue = {**row.heuristicValue, **heuristic}


# ── orchestrator ───────────────────────────────────────────────────────────

def run_triage_workflow(
    static_analysis: dict,
    threat_model: dict,
    fingerprint: dict,
    attack_surface: dict,
    *,
    output_dir: Path | None = None,
    scope: dict | None = None,
    repo: Path | None = None,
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

    # ── typed-model answers (Jev), one request per file ─────────────────
    # Off without TYPESAFE_API_KEY: every map below is then empty and each
    # step is the code that ran before. (#3715)
    from audit_core import jev

    js = jev.session(jt.jev_root(output_dir), phase=jt.PHASE)
    ja, jpairs, janswered, jresults = ask_jev_bucket(
        js, raw, jt.resolve_repo(repo, output_dir), scope)
    # The lookup severity and the keyword category, kept as `heuristicValue`
    # wherever an answer replaces them. (3.1, 3.4)
    heur_sev: dict[int, str] = {}
    for f in raw:
        sv = ja.get(id(f), {}).get("severity")
        label = sv.label(jt.SEVERITY_CONFIDENCE) if sv is not None else "unknown"
        if label != "unknown":
            heur_sev[id(f)] = str(f.get("severity", "") or "")
            f["severity"] = jt.SEVERITY_CANON[label]

    sorted_findings = sort_findings(raw)
    jgroup: dict[int, str] = {}
    jmerges: dict[int, list[dict]] = {}
    if janswered:
        # "Same defect?" per pair replaces the line window and shape table in
        # the files the model answered. (3.5, #1935, #1051)
        deduped, jgroup, jmerges = _jev_dedup(sorted_findings, jpairs, janswered)
    else:
        deduped = deduplicate_findings(sorted_findings)
        # Cross-source collapse: a semgrep/slither complement and its Python-floor
        # twin describe one root cause — merge them so triage counts it once. (#1935)
        deduped = collapse_cross_source_duplicates(deduped)
    _log(f"after dedup: {len(deduped)} (removed {len(raw) - len(deduped)} duplicates)")

    # ── DASP-10 tag each finding ────────────────────────────────────────
    heur_cat: dict[int, str] = {}
    for f in deduped:
        f["dasp10"] = classify_dasp10(f.get("detector", ""))
        ct = ja.get(id(f), {}).get("category")
        label = ct.label(jt.CATEGORY_CONFIDENCE) if ct is not None else "unknown"
        if label != "unknown":
            heur_cat[id(f)] = f["dasp10"]
            f["dasp10"] = label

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
    # SuspiciousItem has no ``severity`` field, so record each item's real
    # severity rank here (keyed by object identity) for the confidence-scoring
    # step below — scoring off the finding's actual severity instead of sniffing
    # the bundled reason string. (#1846)
    susp_severity_rank: dict[int, int] = {}

    for f in deduped:
        file_path = f.get("file", "")
        a = ja.get(id(f))  # the model's answers for f; None without a key

        # 1. Dismiss test/mock files
        if _is_test_file(file_path, scope) and _jev_benign_ok(a):
            dismissed.append(DismissedItem(
                detector=f.get("detector", ""),
                file=file_path,
                line=f.get("line", 0),
                dismissalReason="Finding in test/mock file",
            ))
            continue

        # 2. Check known FP patterns
        fp_reason = _match_fp_rule(f)
        if fp_reason and _is_informational(f, a) and _jev_benign_ok(a):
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

        if (cluster or (is_critical and sev_rank <= 1)) and _jev_tp_agrees(a):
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
                # The ordering key phase 4 reads. It is right here in `f` and
                # the promotion used to drop it. (#3652)
                severity=str(f.get("severity", "") or ""),
                matchesRiskCluster=cluster,
                reason="; ".join(reason_parts),
                category=dasp_category,
                tool=f.get("tool", ""),
            ))
        elif sev_rank <= 1:
            # High/Medium without cluster match — suspicious
            reason = "high/medium finding"
            if in_zero_cov:
                reason += " in zero-coverage area, can't dismiss"
            item = SuspiciousItem(
                detector=f.get("detector", ""),
                file=file_path,
                line=f.get("line", 0),
                severity=str(f.get("severity", "") or ""),
                reason=reason,
                category=dasp_category,
                tool=f.get("tool", ""),
            )
            suspicious.append(item)
            susp_severity_rank[id(item)] = sev_rank
        elif fp_reason and _jev_benign_ok(a):
            dismissed.append(DismissedItem(
                detector=f.get("detector", ""),
                file=file_path,
                line=f.get("line", 0),
                dismissalReason=fp_reason,
            ))
        elif _is_informational(f, a):
            dismissed.append(DismissedItem(
                detector=f.get("detector", ""),
                file=file_path,
                line=f.get("line", 0),
                dismissalReason="Informational/optimization: low priority",
            ))
        else:
            # Low severity, no FP match — suspicious
            reason = "low severity, no clear FP match"
            if in_zero_cov:
                reason += ", in zero-coverage area"
            item = SuspiciousItem(
                detector=f.get("detector", ""),
                file=file_path,
                line=f.get("line", 0),
                severity=str(f.get("severity", "") or ""),
                reason=reason,
                category=dasp_category,
                tool=f.get("tool", ""),
            )
            suspicious.append(item)
            susp_severity_rank[id(item)] = sev_rank

        # Track extra review targets — files not on existing review queue.
        # An audit-core ARTEFACT is never something a reviewer opens: the
        # process-defect rows anchor at `<output>/p0_scoping/intake.json` to
        # answer "where did this claim come from?" (#3290), and that anchor was
        # being promoted into a review target. On the Mochi run it was one of
        # only two entries in the list. (#3586)
        if (file_path and not _matches_review_queue(file_path, rq_files)
                and not _is_audit_artefact(file_path)):
            extra_targets.add(file_path)

    # Build extra review target entries
    extra_review: list[ExtraReviewTarget] = []
    for fp in sorted(extra_targets):
        extra_review.append(ExtraReviewTarget(
            file=fp,
            function="",
            reason="scanner found findings in file not on review queue",
        ))

    # ── model answers onto the rows (3.8, 3.19) ─────────────────────────
    row_answers = _stamp_rows(
        js, deduped, ja, jmerges, jgroup, heur_sev, heur_cat,
        confirmed, suspicious, dismissed, scope, risk_clusters, review_queue,
    ) if (ja or jmerges) else {}

    # ── root-cause correlation ──────────────────────────────────────────
    assign_correlation_groups(confirmed, suspicious, skip_files=frozenset(janswered))

    # ── heuristic confidence scoring for suspicious items ───────────────
    # The in-scope list lives at ``fingerprint["scope"]["contracts"]``; reading
    # a ``sourceFiles`` key no producer writes left ``scope_files`` empty in
    # every real run, so the +0.1 in-scope boost never applied and every
    # suspicious item was under-scored. (#2721)
    scope_files: set[str] = set()
    scope_block = fingerprint.get("scope")
    contracts = (scope_block or {}).get("contracts") if isinstance(
        scope_block, dict) else None
    for sf in (contracts or []) or (fingerprint.get("sourceFiles") or []):
        if isinstance(sf, str):
            scope_files.add(sf)
        elif isinstance(sf, dict):
            scope_files.add(sf.get("path") or sf.get("file") or "")
    scope_files.discard("")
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

        # Severity boost off the finding's REAL severity rank (recorded at
        # classification time). Sniffing ``s.reason`` for "high"/"medium" was
        # dead code — every high/medium item carries the literal reason
        # "high/medium finding", so the "medium" branch never fired and a Medium
        # scored identically to a High. (#1846)
        sev_rank_s = susp_severity_rank.get(id(s), 5)
        if sev_rank_s <= 0:  # high / error / critical(−1)
            conf += 0.3
        elif sev_rank_s == 1:  # medium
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

        # 3.9: with a true-positive answer the additive stack is one input and
        # the probability the other, and a style/gas answer lowers the result.
        # The stack's value stays beside it. (#3788)
        sa = row_answers.get(id(s)) or {}
        tp = sa.get("truePositive")
        if tp is not None:
            heur_conf = s.confidence
            conf = (jt.SUSPICIOUS_TP_WEIGHT * float(tp.probability or 0.0)
                    + (1 - jt.SUSPICIOUS_TP_WEIGHT) * heur_conf)
            style = sa.get("styleOrGas")
            if style is not None:
                conf *= 1 - jt.STYLE_GAS_PENALTY * float(style.probability or 0.0)
            s.confidence = round(min(max(conf, 0.0), 1.0), 4)
            s.heuristicValue = {**s.heuristicValue, "confidence": heur_conf}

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
        _log("static-analysis input was degraded and empty, so triage is marked unknown")
    # Only when the model was on: a no-key run records nothing new. (#3715)
    note = jt.skip_note(jresults, "per-file triage")
    if note:
        result.notes = f"{result.notes}; {note}" if result.notes else note
    js.flush()

    # ── save summary ────────────────────────────────────────────────────
    summary_lines = [
        "=== Phase 3.2.1: Triage Workflow ===",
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
        summary_lines.append(f"  [{c.detector}] {c.file}:{c.line}: {c.reason}")
    summary_lines.append("")
    summary_lines.append("--- Suspicious ---")
    for s in suspicious:
        summary_lines.append(f"  [{s.detector}] {s.file}:{s.line}: {s.reason}")
    summary_lines.append("")
    summary_lines.append("--- Dismissed ---")
    for d in dismissed:
        summary_lines.append(
            f"  [{d.detector}] {d.file}:{d.line}: {d.dismissalReason}"
        )
    summary_lines.append("")
    save_raw(output_dir, "phase-3.2.1-summary", "\n".join(summary_lines))

    return result
