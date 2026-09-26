"""Cross-tier finding dedup/merge by code-locus fingerprint (#1305).

The same underlying bug is often reported independently by static analysis
(p3), manual review (p4) and dynamic analysis (p5), producing several finding
records that describe *one* issue. The framework's historical dedup was
title-only (the code-locus chaining in #1181/#1197 read ``affectedCode`` /
``affectedFunction`` fields that never existed on the finding models), so real
duplicates on the same function slipped through as separate findings — inflating
counts and auditor effort.

This module adds a real dedup/merge pass keyed on a **code-locus fingerprint**:

    (normalized file) :: (normalized function) :: (normalized classification)

Findings that share a fingerprint are merged into one canonical finding that
carries the *union* of the tiers' evidence (static rule + manual note +
dynamic PoC), preserving the strongest severity/confidence and recording the
merged source ids in ``mergedFrom``. Crucially, **classification is part of the
key** — two genuinely different bugs in the same function keep different
classifications and therefore stay separate (no over-merge).

Builds on the canonical identity from #1284 (``canonical_finding_id``). The
merge is recorded in a simple ``mergedFrom[]`` field on the surviving record so
this does not depend on the full lineage system (#1292).
"""

from __future__ import annotations

import re
from collections.abc import Callable

from audit_core.exploit_chaining import severity_rank
from audit_core.models import canonical_finding_id

# Evidence fields unioned across a merge group. Ordered so the "strongest"
# narrative fields (root cause, impact, PoC) are preserved from whichever tier
# supplied them. A blank field on the survivor is back-filled from any sibling.
_EVIDENCE_FIELDS: tuple[str, ...] = (
    "rootCause",
    "impact",
    "attackScenario",
    "recommendation",
    "conditions",
    "invariantViolated",
)

_CONFIDENCE_RANK: dict[str, int] = {"high": 3, "medium": 2, "low": 1}


def _get(finding: dict, key: str) -> str:
    """Read ``key`` off a finding dict as a stripped string."""
    return str(finding.get(key) or "").strip()


def _norm_classification(finding: dict) -> str:
    """Normalize the bug-class token (classification / impactCategory)."""
    raw = (
        _get(finding, "classification")
        or _get(finding, "impactCategory")
        or _get(finding, "suggestedClassification")
    )
    token = raw.lower().strip()
    # Collapse spaces / underscores to a single hyphen so "oracle abuse",
    # "oracle_abuse" and "oracle-abuse" fingerprint identically.
    token = re.sub(r"[\s_]+", "-", token)
    return token


def _split_affected(finding: dict) -> tuple[str, str]:
    """Parse a combined ``file:function`` locus string.

    Static/prefill records often carry the locus as one string, e.g.
    ``"src/Vault.sol:deposit()"`` in ``affectedCode`` (or ``location`` /
    ``affectedCode``). Returns ``(file, function)`` — either may be empty.
    """
    combined = (
        _get(finding, "affectedCode")
        or _get(finding, "location")
        or _get(finding, "locus")
    )
    if not combined:
        return "", ""
    # Only treat a ":" as a file:function separator when the right side looks
    # like a function reference (contains a paren or no path separator), never
    # a "file.sol:12" line number.
    if ":" in combined:
        left, _, right = combined.partition(":")
        right = right.strip()
        if right and not right.split()[0].isdigit():
            return left.strip(), right
        return left.strip(), ""
    return combined, ""


def _raw_file(finding: dict) -> str:
    """The finding's best available *source* path, unnormalized.

    Falls back to parsing ``affectedCode`` / ``location`` when there is no
    explicit ``file`` field. Both name a location in the audited code.

    It used to fall back once more, to ``poc.file`` — and that is not a code
    locus at all. A PoC path records how the *exploits* were organised, and
    several findings deliberately share one test file, so p6 grouping several
    bugs into ``Exploit_DutchMisc.t.sol`` made them one locus. p7 writes records
    without ``file``, so on a real run every one of them took this fallback and
    p8's ``report_prep`` collapsed 80 findings to 64, silently dropping three
    Highs and five Mediums. ``_split_by_file`` cannot rescue it either: the
    records genuinely do share that path.

    A finding with no source locus now yields ``""``, which
    :func:`merge_findings_by_locus` already treats as unmergeable — the correct
    outcome, since a locus-less finding is exactly one we cannot prove is a
    duplicate of anything. (#3348)
    """
    raw = _get(finding, "file")
    if not raw:
        raw, _ = _split_affected(finding)
    return raw or ""


def _norm_file(finding: dict) -> str:
    """Normalized file component of the locus (basename, lowercased).

    Different tiers disagree on how much path they report (absolute vs
    repo-relative vs bare filename); the basename is the stable common
    denominator for grouping. Two same-named files in different directories are
    kept apart later by :func:`_split_by_file`, so the basename key stays broad
    on purpose.
    """
    raw = _raw_file(finding)
    if not raw:
        return ""
    base = re.split(r"[\\/]", raw.strip())[-1]
    return base.lower()


def _file_segments(finding: dict) -> list[str]:
    """Lowercased path segments of a finding's file (``''`` / ``.`` dropped).

    Used to decide whether two findings that share a basename-keyed locus name
    the *same* file: one path is a path-suffix of the other. A tool reporting
    ``contracts/src/Vault.sol`` and one reporting the bare ``Vault.sol`` match;
    ``staking/Token.sol`` and ``bridge/Token.sol`` do not.
    """
    raw = _raw_file(finding)
    return [p.lower() for p in re.split(r"[\\/]", raw.strip()) if p not in ("", ".")]


def _same_file(a: list[str], b: list[str]) -> bool:
    """Whether two segment paths (from :func:`_file_segments`) name one file.

    True when one is a path-suffix of the other, so a bare basename matches any
    fuller path ending in it while two diverging directories with the same
    basename do not. An empty side (function-only locus, no path) is treated as
    compatible — the basename fingerprint already matched.
    """
    if not a or not b:
        return True
    n = min(len(a), len(b))
    return a[-n:] == b[-n:]


def _split_by_file(members: list[dict]) -> list[list[dict]]:
    """Partition a basename-keyed locus group into per-file buckets.

    Findings whose paths are path-suffix compatible share a bucket; a same
    basename under a divergent directory starts a new one. First-appearance
    order is preserved, and a fuller path refines a bucket's known segments so a
    later bare basename still lands with it.
    """
    buckets: list[list[dict]] = []
    bucket_segs: list[list[str]] = []
    for f in members:
        segs = _file_segments(f)
        for i, bsegs in enumerate(bucket_segs):
            if _same_file(segs, bsegs):
                buckets[i].append(f)
                if len(segs) > len(bsegs):
                    bucket_segs[i] = segs
                break
        else:
            buckets.append([f])
            bucket_segs.append(segs)
    return buckets


def _norm_function(finding: dict) -> str:
    """Normalized function/contract component of the locus."""
    raw = _get(finding, "function")
    if not raw:
        _, raw = _split_affected(finding)
    if not raw:
        raw = _get(finding, "contract")
    if not raw:
        return ""
    # Drop a trailing argument list and any parentheses, lowercase.
    fn = raw.split("(")[0].strip()
    return fn.lower()


def locus_fingerprint(finding: dict) -> str:
    """Stable code-locus key for a finding-shaped dict (#1305).

    Combines the normalized ``file``, ``function`` and ``classification`` into
    one key. Returns ``""`` when there is no usable code locus — the caller must
    treat an empty fingerprint as *unmergeable* so locus-less findings are never
    collapsed together.

    Both halves of the locus are required. A file alone is not a locus: on a
    three-contract protocol with five impact categories, 46 hand-curated
    findings fingerprinted to at most 15 buckets and collapsed to 19, folding a
    Low about a rebalance bond into a Critical about a Dutch curve because they
    named the same file. `affectedCode` of the form `contracts/Auction.sol:89`
    is *correctly* not parsed as a function (a line number is not one), so the
    function component came back "" -- and an empty component was being treated
    as a matchable value rather than as unknown. That is the same reasoning
    #3348 applied to an empty file: a locus-less finding is exactly one we
    cannot prove is a duplicate of anything. (#3451)
    """
    file_ = _norm_file(finding)
    function = _norm_function(finding)
    if not file_ or not function:
        return ""
    classification = _norm_classification(finding)
    return f"{file_}::{function}::{classification}"


# A high-confidence flagship must not absorb a nearby site whose ROOT CAUSE
# differs — two genuinely different bugs at the same file+function+classification
# (a `_burn` revert DoS vs a post-slash underflow sink) are separately gradeable
# and collapsing them into one flagship drops a real finding (#1965). A rooted
# member merges into a cluster only when its root-cause description overlaps the
# cluster's; a member with NO root cause is a bare cross-tier confirmation of the
# same bug and stays mergeable (preserving the #1305 cross-tier dedup).
_MECHANISM_MERGE_THRESHOLD = 0.4
_MECHANISM_STOPWORDS = frozenset({
    "the", "and", "for", "with", "when", "that", "this", "from", "into", "via",
    "due", "does", "not", "but", "was", "are", "its", "his", "her", "before",
    "after", "then", "than", "can", "may", "will", "have", "has", "a", "an",
})


def _rootcause_tokens(finding: dict) -> set[str]:
    """Distinctive word tokens of a finding's root-cause description."""
    text = _get(finding, "rootCause")
    return {
        t for t in re.split(r"\W+", text.lower())
        if len(t) > 2 and t not in _MECHANISM_STOPWORDS
    }


#: A judge of "do these two same-locus records exploit the same mechanism?":
#: True / False, or None to fall back to the root-cause token overlap. The typed
#: model answers it in the shell; the merge stays pure. (#3774)
MechanismJudge = Callable[[dict, dict], "bool | None"]


def mechanism_overlap(a: dict, b: dict) -> float | None:
    """Root-cause token overlap of two records, or None when either has none."""
    ta, tb = _rootcause_tokens(a), _rootcause_tokens(b)
    if not ta or not tb:
        return None
    return len(ta & tb) / min(len(ta), len(tb))


def _mechanisms_compatible(a: dict, b: dict, judge: MechanismJudge | None = None) -> bool:
    """True when *a* and *b* describe the same underlying mechanism. (#1965)

    A record with no root-cause tokens (a bare static hit / a fuzzer confirmation)
    is compatible with anything at the same locus — it merely corroborates the
    described bug. Two records that BOTH carry a root cause merge only when their
    descriptions share enough distinctive tokens; otherwise they are different
    bugs and must not be folded together.

    *judge* replaces the 0.4 overlap threshold for a described pair: a fixed
    fraction of shared words is what decided two write-ups of one bug were two
    bugs (#1965). It is asked only past the locus gate, which it can never
    bypass (#1305, #3451), and an undescribed corroboration stays compatible
    without asking. (#3774)
    """
    overlap = mechanism_overlap(a, b)
    if overlap is None:
        return True
    if judge is not None:
        verdict = judge(a, b)
        if verdict is not None:
            return verdict
    return overlap >= _MECHANISM_MERGE_THRESHOLD


def _partition_by_mechanism(members: list[dict],
                            judge: MechanismJudge | None = None) -> list[list[dict]]:
    """Split a same-locus group into per-mechanism clusters. (#1965)

    Greedy: each member joins the first cluster all of whose members it is
    mechanism-compatible with, else it starts a new cluster. Same-bug records
    (including undescribed corroborations) cluster together; a distinct-root-cause
    finding forms its own cluster instead of being absorbed by a flagship.
    """
    clusters: list[list[dict]] = []
    for m in members:
        for cluster in clusters:
            if all(_mechanisms_compatible(m, x, judge) for x in cluster):
                cluster.append(m)
                break
        else:
            clusters.append([m])
    return clusters


def mechanism_candidate_pairs(findings: list[dict]) -> list[tuple[int, int]]:
    """Index pairs a :data:`MechanismJudge` could be asked about. Pure. (#3774)

    Exactly the pairs :func:`merge_findings_by_locus` would decide on root-cause
    overlap: same locus fingerprint, same file, and both described. The locus
    gate is applied here, before any question is asked, so no answer can reach
    a pair the gate refuses.
    """
    groups: dict[str, list[int]] = {}
    for i, f in enumerate(findings):
        fp = locus_fingerprint(f)
        if fp:
            groups.setdefault(fp, []).append(i)
    pairs: list[tuple[int, int]] = []
    for idxs in groups.values():
        if len(idxs) < 2:
            continue
        for i_pos, i in enumerate(idxs):
            for j in idxs[i_pos + 1:]:
                if (_same_file(_file_segments(findings[i]), _file_segments(findings[j]))
                        and mechanism_overlap(findings[i], findings[j]) is not None):
                    pairs.append((i, j))
    return pairs


def _has_poc(finding: dict) -> bool:
    """Whether a finding carries any PoC evidence (string or {file,...})."""
    poc = finding.get("poc")
    if isinstance(poc, dict):
        return any(str(v).strip() for v in poc.values())
    return bool(str(poc or "").strip())


def _merge_rank(finding: dict) -> tuple[int, int, int]:
    """Ranking used to pick the survivor of a merge group.

    Prefer (1) a finding with a PoC — the strongest single piece of evidence,
    (2) higher severity, (3) higher confidence. The survivor's non-evidence
    scalar fields (title, ids, …) are kept; evidence is unioned in from the
    rest.
    """
    conf = _CONFIDENCE_RANK.get(
        (finding.get("confidence") or finding.get("autoConfidence") or "")
        .strip().lower(),
        0,
    )
    return (int(_has_poc(finding)), severity_rank(_get(finding, "severity")), conf)


def _union_into(survivor: dict, other: dict) -> None:
    """Fold ``other``'s evidence into ``survivor`` (survivor wins ties)."""
    # Back-fill blank narrative evidence fields from the sibling tier.
    for key in _EVIDENCE_FIELDS:
        if not _get(survivor, key) and _get(other, key):
            survivor[key] = other[key]

    # PoC: a real PoC (dynamic tier) is the strongest evidence — adopt it if the
    # survivor has none.
    if not _has_poc(survivor) and _has_poc(other):
        survivor["poc"] = other.get("poc")

    # Strongest severity / confidence across the group.
    if severity_rank(_get(other, "severity")) > severity_rank(_get(survivor, "severity")):
        survivor["severity"] = other["severity"]
    surv_conf = _CONFIDENCE_RANK.get(
        (survivor.get("confidence") or survivor.get("autoConfidence") or "")
        .strip().lower(), 0,
    )
    other_conf = _CONFIDENCE_RANK.get(
        (other.get("confidence") or other.get("autoConfidence") or "")
        .strip().lower(), 0,
    )
    if other_conf > surv_conf and _get(other, "confidence"):
        survivor["confidence"] = other["confidence"]


def merge_findings_by_locus(findings: list[dict], *,
                            same_mechanism: MechanismJudge | None = None) -> list[dict]:
    """Merge cross-tier duplicate findings by code-locus fingerprint (#1305).

    Groups ``findings`` by :func:`locus_fingerprint` (file + function +
    classification) and collapses each group to one canonical finding whose
    evidence is the union of the group's members. The surviving record gains a
    ``mergedFrom`` list naming every canonical source id that fed the merge
    (present only when >1 finding merged — a lone finding is returned
    unchanged, so ``mergedFrom`` stays absent and the record is byte-for-byte
    the same object).

    Findings with no usable code locus (empty fingerprint) and singleton groups
    pass through untouched. Order is preserved by first appearance.

    *same_mechanism* (see :data:`MechanismJudge`) decides described same-locus
    pairs in place of the token-overlap threshold. Omitted, the merge is what it
    was. (#3774)
    """
    order: list[str] = []
    groups: dict[str, list[dict]] = {}

    for f in findings:
        fp = locus_fingerprint(f)
        if not fp:
            # No locus → unmergeable; keep as its own record.
            key = f"\x00solo\x00{id(f)}"
            groups[key] = [f]
            order.append(key)
            continue
        if fp not in groups:
            groups[fp] = []
            order.append(fp)
        groups[fp].append(f)

    result: list[dict] = []
    for key in order:
        # A basename-keyed locus can hold several genuinely different files that
        # merely share a filename (Token.sol, Vault.sol, IERC20.sol recur across
        # directories); split it per-file so a real second finding is not merged
        # away, while a bare basename still groups with a fuller path.
        # Split first by file (a basename can hold several real files), then by
        # mechanism so a flagship never absorbs a distinct-root-cause site (#1965).
        file_groups = _split_by_file(groups[key])
        member_groups = [
            cluster
            for members in file_groups
            for cluster in _partition_by_mechanism(members, same_mechanism)
        ]
        for members in member_groups:
            if len(members) == 1:
                result.append(members[0])
                continue

            # Deterministic survivor: strongest evidence, then first-seen order
            # (``max`` keeps the first element on ties).
            survivor_src = max(members, key=_merge_rank)
            survivor = dict(survivor_src)
            merged_ids: list[str] = []
            for m in members:
                cid = canonical_finding_id(m)
                if cid and cid not in merged_ids:
                    merged_ids.append(cid)
                if m is not survivor_src:
                    _union_into(survivor, m)

            survivor["mergedFrom"] = merged_ids
            result.append(survivor)

    return result


__all__ = [
    "MechanismJudge", "locus_fingerprint", "mechanism_candidate_pairs",
    "mechanism_overlap", "merge_findings_by_locus",
]
