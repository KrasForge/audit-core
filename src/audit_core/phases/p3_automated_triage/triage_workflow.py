"""
Phase 3.2.1 — Triage Workflow

Sorts, deduplicates, and classifies raw static-analysis findings
into confirmed leads, suspicious items, and dismissed false positives.

→ writes ``triage.json``
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from audit_core.exploit_chaining import SEVERITY_RANK as _CANONICAL_RANK
from audit_core.jev import enabled as _jev_enabled
from audit_core.jev import noul_state as _jev_noul_state
from audit_core.jev_questions import TRUE_POSITIVE_KEY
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
from audit_core.phases.p3_automated_triage.fp_classification import (
    _STATIC_FP_RULES,
    _unused_return_is_safe,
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


#: ``(a, b) -> the recorded same-defect answer`` for two findings, or None. (#3760)
PairAnswer = Callable[[Any, Any], Any]


def _pair_state(pair_answer: PairAnswer | None, a: Any, b: Any) -> tuple[str | None, Any]:
    """``(yes | no | None, answer)`` for a pair; None is undecided or not asked."""
    if pair_answer is None:
        return None, None
    from audit_core import jev

    ans = pair_answer(a, b)
    if ans is None:
        return None, None
    st = jev.noul_state(ans)
    return (None if st == "unknown" else st), ans


def _note_pair(store: Any, other: Any, ans: Any, heuristic: str) -> None:
    """Record a same-defect answer on *store* (a finding dict or a row)."""
    if ans is None:
        return
    from audit_core.phases.p3_automated_triage.jev_p3 import finding_ref

    rec = ans.record(other=finding_ref(other), heuristicValue=heuristic)
    if isinstance(store, dict):
        bucket = store.setdefault("_jev", {}).setdefault("sameDefect", [])
    else:
        block = dict(store.jev or {})
        bucket = block.setdefault("sameDefect", [])
        store.jev = block
    if rec not in bucket:
        bucket.append(rec)


def assign_correlation_groups(
    confirmed: list[ConfirmedLead],
    suspicious: list[SuspiciousItem],
    *,
    pair_answer: PairAnswer | None = None,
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

    if pair_answer is not None:
        _assign_groups_with_answers(all_items, _key, pair_answer)
        return

    for item in all_items:
        key = _key(item)
        if key is not None and key in multi_groups:
            item.correlationGroup = key


def _assign_groups_with_answers(items: list, key_of: Callable, pair_answer: PairAnswer) -> None:
    """Correlation groups where the same-defect answers decide the edges. (#3760)

    The heuristic edge (same file, same 50-line bucket, same category) stands
    unless the pair was answered ``no``; a pair answered ``yes`` is an edge
    whatever its bucket, which is what heals a bug sitting on a bucket edge
    (#1051). A group still needs two distinct tools, so corroboration keeps its
    meaning. The heuristic verdict is recorded beside each answer.
    """
    from audit_core.phases.p3_automated_triage.jev_p3 import PAIR_WINDOW

    parent = list(range(len(items)))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(x: int, y: int) -> None:
        rx, ry = find(x), find(y)
        if rx != ry:
            parent[max(rx, ry)] = min(rx, ry)

    keys = [key_of(it) for it in items]
    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            a, b = items[i], items[j]
            if not a.file or a.file != b.file:
                continue
            heuristic_edge = keys[i] is not None and keys[i] == keys[j]
            if not heuristic_edge and abs(int(a.line) - int(b.line)) > PAIR_WINDOW:
                continue
            verdict, ans = _pair_state(pair_answer, a, b)
            if ans is not None:
                h = "same-group" if heuristic_edge else "different-group"
                _note_pair(a, b, ans, h)
                _note_pair(b, a, ans, h)
            if verdict == "yes" or (heuristic_edge and verdict != "no"):
                union(i, j)
    comps: dict[int, list[int]] = {}
    for i in range(len(items)):
        comps.setdefault(find(i), []).append(i)
    for members in comps.values():
        if len(members) < 2 or len({items[m].tool for m in members if items[m].tool}) < 2:
            continue
        first = min(members, key=lambda m: (int(items[m].line), m))
        lead = items[first]
        gid = keys[first] or f"{lead.file}:{int(lead.line) // _LINE_BUCKET}:{lead.category}"
        for m in members:
            items[m].correlationGroup = gid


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

def deduplicate_findings(
    findings: list[dict],
    *,
    category_of: Callable[[dict], str] | None = None,
    pair_answer: PairAnswer | None = None,
) -> list[dict]:
    """Deduplicate findings by (file, line, DASP-10 category).

    One root cause reported by several tools/detectors — Slither ``reentrancy-eth``
    and Aderyn ``reentrancy`` at the same line — collapses to a single finding
    (the highest-severity one) rather than surviving as cross-tool duplicates that
    inflate counts. Findings with no DASP-10 category keep their detector in the
    key so unrelated informational findings at the same line are not merged. (#1053)

    *category_of* and *pair_answer* are the typed-model hooks (#3753, #3760):
    the category the key uses, and the same-defect answer for two hits. A pair
    answered ``no`` is kept as two findings even when the key collides; a pair
    answered ``yes`` merges even across keys. Without them this is unchanged.
    """
    seen: dict[tuple[str, int, str], dict] = {}
    distinct: list[dict] = []
    for f in findings:
        if category_of is not None:
            dasp = category_of(f)
        else:
            dasp = classify_dasp10(f.get("detector", ""))
        category = dasp if dasp != "DASP-10: Unknown" else f.get("detector", "")
        key = (f.get("file", ""), f.get("line", 0), category)
        if key in seen:
            existing = seen[key]
            verdict, ans = _pair_state(pair_answer, f, existing)
            if verdict == "no":
                _note_pair(f, existing, ans, "duplicate")
                distinct.append(f)
                continue
            winner, loser = (f, existing) if _severity_rank(f.get("severity", "")) < \
                _severity_rank(existing.get("severity", "")) else (existing, f)
            _note_pair(winner, loser, ans, "duplicate")
            seen[key] = winner
        else:
            seen[key] = f
    kept = list(seen.values()) + distinct
    if pair_answer is None:
        return kept
    return _merge_answered_duplicates(kept, pair_answer)


def _merge_answered_duplicates(findings: list[dict], pair_answer: PairAnswer) -> list[dict]:
    """Merge the pairs answered ``yes`` that the line/category key kept apart."""
    from audit_core.phases.p3_automated_triage.jev_p3 import PAIR_WINDOW

    dropped: set[int] = set()
    for i, a in enumerate(findings):
        if id(a) in dropped:
            continue
        for b in findings[i + 1:]:
            if id(b) in dropped or a.get("file", "") != b.get("file", ""):
                continue
            if abs(int(a.get("line", 0) or 0) - int(b.get("line", 0) or 0)) > PAIR_WINDOW:
                continue
            verdict, ans = _pair_state(pair_answer, a, b)
            if verdict != "yes":
                continue
            loser = b if _severity_rank(a.get("severity", "")) <= \
                _severity_rank(b.get("severity", "")) else a
            winner = a if loser is b else b
            _note_pair(winner, loser, ans, "distinct")
            dropped.add(id(loser))
            if loser is a:
                break
    return [f for f in findings if id(f) not in dropped]


#: How many lines apart two cross-source findings for the same shape may sit and
#: still be judged the same bug. A semgrep rule anchors to the call/decl line and
#: the Python pass to a nearby statement, so an exact-line match under-collapses.
_CROSS_SOURCE_LINE_WINDOW = 3


def _source_layer(tool: str) -> str:
    """Classify a finding's producing tool as the offline ``floor`` or a
    compile/binary-gated ``complement`` (custom semgrep rule or slither plugin)."""
    return "complement" if tool.startswith(
        ("semgrep-custom/", "slither-custom/")) else "floor"


def collapse_cross_source_duplicates(
    findings: list[dict], *, pair_answer: PairAnswer | None = None,
) -> list[dict]:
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
                # A pair the typed model answered "different defects" is not
                # a twin, whatever the shape table says. (#3760)
                verdict, ans = _pair_state(pair_answer, fi, fj)
                if verdict == "no":
                    _note_pair(fi, fj, ans, "duplicate")
                    _note_pair(fj, fi, ans, "duplicate")
                    continue
                loser = _cross_source_loser(fi, fj, authority)
                _note_pair(fj if loser is fi else fi, loser, ans, "duplicate")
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

#: Patterns that are likely false positives — (detector_substring, context
#: pattern, reason). This used to be a second hand-kept copy of
#: ``fp_classification._STATIC_FP_RULES``, and the copies drifted: the
#: ``_unused_return_is_safe`` guard (#1850) landed on 3.2.3's table only, so the
#: blanket ``unused-return`` row here dismissed a real unchecked
#: ``token.transfer()`` in 3.2.1 before the guarded path ever saw it. One table,
#: one guard. (#3902)
_FP_RULES: list[tuple[str, str, str]] = _STATIC_FP_RULES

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
        # The empty context pattern would blanket-dismiss every unused-return
        # hit, a real unchecked transfer/approve included; only a known-safe
        # callee is a documented FP. The snippet is read too, because it is
        # where the ignored call is spelled out. (#1850, #3902)
        if det_pattern == "unused-return" and not _unused_return_is_safe(
                f"{combined} {str(finding.get('snippet', '') or '').lower()}"):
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


def _is_informational(finding: dict) -> bool:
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


# ── typed-model hooks (rows 3.1, 3.4-3.9, 3.19; #3715) ─────────────────────
#
# Each hook runs only when `_ask_typed_model` returned answers, which needs the
# key, the repo and at least one answer. Each one keeps the heuristic verdict
# beside the answer, and none promotes a row on its own.

_TP = TRUE_POSITIVE_KEY


def _index_of(f: Any) -> int | None:
    i = f.get("_jev_i") if isinstance(f, dict) else None
    return i if isinstance(i, int) else None


def _ask_typed_model(raw: list[dict], scope: dict | None, repo: Path | None,
                     output_dir: Path | None):
    """Ask rows 3.1 and 3.4-3.8 about every raw hit, and apply 3.1 and 3.4.

    The severity (3.1) and the DASP category (3.4) are applied here, before
    sort and dedup, because both are what those steps key on. Each replaces
    the lookup only when its confidence clears the bar; the lookup value is
    kept beside it as ``heuristicValue`` and the tool's own label as
    ``rawSeverity``. Returns ``None`` when there is nothing to apply, so the
    caller takes today's path.
    """
    if repo is None or not _jev_enabled():
        return None
    from audit_core.phases.p3_automated_triage.jev_p3 import ask_triage, choice_override

    benign_rules: dict[int, str] = {}
    for i, f in enumerate(raw):
        f["_jev_i"] = i
        parts: list[str] = []
        if _is_test_file(str(f.get("file", "") or ""), scope):
            parts.append("a test, mock or script file (its path looks like test code)")
        reason = _match_fp_rule(f)
        if reason:
            parts.append(reason)
        if parts:
            benign_rules[i] = "; or ".join(parts)
    answers = ask_triage(repo, raw, benign_rules=benign_rules, output_dir=output_dir)
    if not answers.per and not answers.pairs:
        for f in raw:
            f.pop("_jev_i", None)
        return None
    for i, f in enumerate(raw):
        sev = answers.get(i, "severity")
        if sev is not None:
            heuristic = str(f.get("severity", "") or "")
            value, rec = choice_override(sev, heuristic)
            if rec is None:
                continue
            rec["rawSeverity"] = str(f.get("rawSeverity", "") or "")
            f["severity"] = value
            f.setdefault("_jev", {})["severity"] = rec
        cat = answers.get(i, "category")
        if cat is not None:
            value, rec = choice_override(cat, classify_dasp10(str(f.get("detector", "") or "")))
            f["_dasp"] = value
            f.setdefault("_jev", {})["category"] = rec
    return answers


def _typed_test_dismissal(f: dict, file_path: str, scope: dict | None, benign: Any) -> bool:
    """Row 3.6, test half: dismiss a test-path hit only on an answer that says so.

    p0's per-file answer (row 0.2) decides first: ``yes`` (target code) keeps
    the hit, ``no`` dismisses it. Otherwise the benign-pattern answer must be
    ``yes``. With neither answer the path test stands, as before. The path
    verdict is kept as ``heuristicValue``. (#3771, #3514)
    """
    from audit_core.phases.p3_automated_triage.jev_p3 import scope_answer

    p0_state, p0_rec = scope_answer(scope, file_path)
    if benign is None and p0_rec is None:
        return True
    b_state = _jev_noul_state(benign) if benign is not None else "unknown"
    if p0_state == "yes":
        dismiss = False
    else:
        dismiss = p0_state == "no" or b_state == "yes"
    block = f.setdefault("_jev", {})
    if benign is not None:
        block["benign"] = benign.record(heuristicValue="test/mock path", applied=not dismiss)
    if p0_rec is not None:
        block["inScope"] = {**p0_rec, "heuristicValue": "test/mock path"}
    return dismiss


def _typed_fp_rule(f: dict, fp_reason: str, benign: Any) -> str | None:
    """Row 3.6, rule half: a matched FP rule dismisses only on a ``yes``. (#3771)"""
    if benign is None:
        return fp_reason
    keep = _jev_noul_state(benign) == "yes"
    f.setdefault("_jev", {})["benign"] = benign.record(heuristicValue=fp_reason, applied=not keep)
    return fp_reason if keep else None


def _typed_informational(f: dict, style: Any) -> bool:
    """Row 3.7: the style/gas answer in place of the detector-name substrings.

    A tool's own informational label, and its High/Medium/Critical label, are
    respected exactly as :func:`_is_informational` respects them; only the
    rows that function decides from the name are decided by the answer, and
    an ``unknown`` answer leaves the name test standing. (#3777)
    """
    from audit_core.phases.p3_automated_triage.cross_referencing import is_style_or_gas

    sev = str(f.get("severity", "") or "").lower().strip()
    if sev in ("informational", "info", "optimization"):
        return True
    if sev in ("high", "critical", "medium"):
        return False
    heuristic = is_style_or_gas(str(f.get("detector") or ""))
    if style is None:
        return heuristic
    st = _jev_noul_state(style)
    return heuristic if st == "unknown" else st == "yes"


def _typed_confidence(s: SuspiciousItem, f: dict | None, answers: Any) -> None:
    """Row 3.9: fold the true-positive probability into the confidence."""
    from audit_core.phases.p3_automated_triage.jev_p3 import combine_suspicious_confidence

    i = _index_of(f)
    if i is None or f is None:
        return
    tp = answers.get(i, _TP)
    if tp is None:
        return
    heuristic = s.confidence
    s.confidence = combine_suspicious_confidence(heuristic, tp, answers.get(i, "styleGas"))
    f.setdefault("_jev", {})["confidence"] = tp.record(heuristicValue=heuristic)


def _stamp(row: Any, f: dict | None, bucket: str, answers: Any) -> None:
    """Rows 3.8 and 3.19: the records and the llmReasoning line on one row."""
    from audit_core.phases.p3_automated_triage.cross_referencing import is_style_or_gas
    from audit_core.phases.p3_automated_triage.jev_p3 import stamp_row

    i = _index_of(f)
    if f is None or i is None:
        return
    live = answers.per.get(i, {})
    recs: dict = {k: v for k, v in (f.get("_jev") or {}).items() if k != "heldBack"}
    style = live.get("styleGas")
    if style is not None:
        recs["styleGas"] = style.record(
            heuristicValue=is_style_or_gas(str(f.get("detector") or "")))
    tp = live.get(_TP)
    if tp is not None:
        recs[_TP] = tp.record(heuristicValue=bucket, state=_jev_noul_state(tp))
    pairs = list((row.jev or {}).get("sameDefect") or [])
    for rec in recs.pop("sameDefect", []):
        if rec not in pairs:
            pairs.append(rec)
    if pairs:
        recs["sameDefect"] = pairs
    stamp_row(row, {_TP: tp}, recs)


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

    *repo* is the target source. With it, and with the typed model on, every
    hit is also asked the questions of rows 3.1 and 3.4 to 3.8
    (:func:`jev_p3.ask_triage`); without either, nothing here changes. (#3715)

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

    # ── typed-model answers (rows 3.1, 3.4-3.8), asked before dedup ─────
    # Off, `answers` is None and every hook below is None: the path is the
    # one this function took before the model existed. (#3715)
    answers = _ask_typed_model(raw, scope, repo, output_dir)
    pair_answer = category_of = None
    if answers is not None:
        def pair_answer(a, b):  # noqa: E306 - closes over this run's answers
            ia, ib = _index_of(a), _index_of(b)
            if ia is None or ib is None:
                return None
            return answers.pairs.get(frozenset((ia, ib)))

        def category_of(f):  # noqa: E306
            return f.get("_dasp") or classify_dasp10(f.get("detector", ""))

    sorted_findings = sort_findings(raw)
    deduped = deduplicate_findings(
        sorted_findings, category_of=category_of, pair_answer=pair_answer)
    # Cross-source collapse: a semgrep/slither complement and its Python-floor
    # twin describe one root cause — merge them so triage counts it once. (#1935)
    deduped = collapse_cross_source_duplicates(deduped, pair_answer=pair_answer)
    _log(f"after dedup: {len(deduped)} (removed {len(raw) - len(deduped)} duplicates)")

    # ── DASP-10 tag each finding ────────────────────────────────────────
    for f in deduped:
        f["dasp10"] = f.get("_dasp") or classify_dasp10(f.get("detector", ""))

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

    # Typed-model provenance per row: the finding each row came from, and the
    # heuristic bucket it would have taken, for the records written below.
    row_finding: dict[int, dict] = {}
    heuristic_bucket: dict[int, str] = {}

    def _emit(row, f, bucket):  # noqa: E306 - local bookkeeping only
        if answers is not None:
            row_finding[id(row)] = f
            heuristic_bucket[id(row)] = f.get("_jev", {}).get("heldBack") or bucket
        return row

    for f in deduped:
        file_path = f.get("file", "")
        style_ans = benign_ans = tp_ans = None
        if answers is not None and _index_of(f) is not None:
            i = _index_of(f)
            style_ans = answers.get(i, "styleGas")
            benign_ans = answers.get(i, "benign")
            tp_ans = answers.get(i, _TP)

        # 1. Dismiss test/mock files
        is_test = _is_test_file(file_path, scope)
        if is_test and answers is not None:
            is_test = _typed_test_dismissal(f, file_path, scope, benign_ans)
        if is_test:
            dismissed.append(_emit(DismissedItem(
                detector=f.get("detector", ""),
                file=file_path,
                line=f.get("line", 0),
                dismissalReason="Finding in test/mock file",
            ), f, "dismissed"))
            continue

        # 2. Check known FP patterns
        fp_reason = _match_fp_rule(f)
        if fp_reason and answers is not None:
            fp_reason = _typed_fp_rule(f, fp_reason, benign_ans)
        informational = _is_informational(f) if answers is None else \
            _typed_informational(f, style_ans)
        if fp_reason and informational:
            dismissed.append(_emit(DismissedItem(
                detector=f.get("detector", ""),
                file=file_path,
                line=f.get("line", 0),
                dismissalReason=fp_reason,
            ), f, "dismissed"))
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

        promote = bool(cluster or (is_critical and sev_rank <= 1))
        if promote and tp_ans is not None and _jev_noul_state(tp_ans) == "no":
            # The promotion signals and the true-positive answer must agree:
            # a confident "not a bug" holds the heuristic promotion back, and
            # the row takes the bucket it would take without one. It never
            # promotes on its own. (#3783)
            f.setdefault("_jev", {})["heldBack"] = "confirmed"
            promote = False
        if promote:
            reason_parts = []
            if cluster:
                reason_parts.append(f"matches risk cluster '{cluster}'")
            if is_critical:
                reason_parts.append("affects critical function")
            if in_zero_cov:
                reason_parts.append("in zero-coverage area")
            confirmed.append(_emit(ConfirmedLead(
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
            ), f, "confirmed"))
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
            suspicious.append(_emit(item, f, "suspicious"))
            susp_severity_rank[id(item)] = sev_rank
        elif fp_reason:
            dismissed.append(_emit(DismissedItem(
                detector=f.get("detector", ""),
                file=file_path,
                line=f.get("line", 0),
                dismissalReason=fp_reason,
            ), f, "dismissed"))
        elif informational:
            dismissed.append(_emit(DismissedItem(
                detector=f.get("detector", ""),
                file=file_path,
                line=f.get("line", 0),
                dismissalReason="Informational/optimization: low priority",
            ), f, "dismissed"))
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
            suspicious.append(_emit(item, f, "suspicious"))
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

    # ── root-cause correlation ──────────────────────────────────────────
    row_pair_answer = None
    if answers is not None:
        def row_pair_answer(a, b):  # noqa: E306
            fa, fb = row_finding.get(id(a)), row_finding.get(id(b))
            return None if fa is None or fb is None else pair_answer(fa, fb)
    assign_correlation_groups(confirmed, suspicious, pair_answer=row_pair_answer)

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
        if answers is not None:
            _typed_confidence(s, row_finding.get(id(s)), answers)

    if answers is not None:
        for row in (*confirmed, *suspicious, *dismissed):
            _stamp(row, row_finding.get(id(row)), heuristic_bucket.get(id(row), ""), answers)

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
