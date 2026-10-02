"""
Phase 8 — CWE / SWC taxonomy mapping (8A.6)

A small, self-contained mapping from a finding's vulnerability class
(classification / category / bug-class) to its SWC id (smart-contract weakness
registry) and CWE id (MITRE common weakness enumeration).

The map is deliberately conservative: it covers the common smart-contract
weakness classes and the p7 impact-classification vocabulary, and returns
empty strings for anything it does not recognise (so findings without a known
mapping degrade to blank tags rather than a wrong one). The SARIF exporter
(8A.7, #1293) consumes these tags: ``audit_core.sarif`` joins them onto matching
results by finding id and emits them as ``properties.tags`` plus a CWE ``taxa``
entry, which GitHub code scanning surfaces. This module only produces them.
(Consumer wired in #2201 — before that, the tags reached no reader at all.)
"""

from __future__ import annotations

# Canonical vulnerability-class token → (SWC id, CWE id).
# SWC is often empty (not every weakness has an SWC entry); CWE is the primary
# tag. Keys are normalised tokens (lower-case, hyphen-separated).
_CLASS_TO_TAGS: dict[str, tuple[str, str]] = {
    # ── Common SWC smart-contract weakness classes ──────────────────────
    "reentrancy": ("SWC-107", "CWE-841"),
    "access-control": ("", "CWE-284"),
    # SWC-105 is specifically "Unprotected Ether Withdrawal"; a missing-modifier
    # bug on a non-withdrawal path (e.g. a config setter) isn't that, so leave
    # SWC blank and keep the generic access-control CWE. (#1780)
    "missing-access-control": ("", "CWE-284"),
    "unprotected-selfdestruct": ("SWC-106", "CWE-284"),
    "arithmetic": ("SWC-101", "CWE-682"),
    "integer-overflow": ("SWC-101", "CWE-682"),
    "unchecked-return": ("SWC-104", "CWE-252"),
    "unchecked-call": ("SWC-104", "CWE-252"),
    "delegatecall": ("SWC-112", "CWE-829"),
    "tx-origin": ("SWC-115", "CWE-477"),
    "timestamp-dependence": ("SWC-116", "CWE-829"),
    "weak-randomness": ("SWC-120", "CWE-330"),
    "signature-malleability": ("SWC-117", "CWE-347"),
    "front-running": ("SWC-114", "CWE-362"),
    "uninitialized-storage": ("SWC-109", "CWE-824"),
    # ── p7 impact-classification vocabulary ─────────────────────────────
    "theft": ("", "CWE-284"),
    "governance-capture": ("", "CWE-284"),
    # A trust-boundary / authorization violation. CWE-863 is Incorrect
    # Authorization; SWC has no matching entry. (#1780)
    "trust-violation": ("", "CWE-863"),
    # CWE-1339 is numeric-precision, not price-manipulation / stale-feed; an
    # oracle-abuse finding is a data-authenticity failure. (#1780)
    "oracle-abuse": ("", "CWE-345"),
    "replay": ("SWC-121", "CWE-347"),
    "dos": ("SWC-113", "CWE-400"),
    "permanent-freeze": ("", "CWE-400"),
    "temporary-freeze": ("", "CWE-400"),
    "dilution": ("", "CWE-682"),
    "unfair-redemption": ("", "CWE-682"),
    "insolvency": ("", "CWE-682"),
    "misconfiguration": ("", "CWE-1188"),
    "information-leak": ("", "CWE-200"),
}

# Aliases that normalise onto a canonical key above.
_ALIASES: dict[str, str] = {
    "re-entrancy": "reentrancy",
    "reentrant": "reentrancy",
    "authorization": "access-control",
    "authz": "access-control",
    "auth": "access-control",
    "privilege-escalation": "access-control",
    "overflow": "integer-overflow",
    "underflow": "integer-overflow",
    "integer-underflow": "integer-overflow",
    "unchecked-low-level-call": "unchecked-call",
    "unchecked-send": "unchecked-call",
    "arbitrary-delegatecall": "delegatecall",
    "bad-randomness": "weak-randomness",
    "randomness": "weak-randomness",
    "transaction-ordering": "front-running",
    "frontrunning": "front-running",
    "sandwich": "front-running",
    "oracle": "oracle-abuse",
    "price-manipulation": "oracle-abuse",
    "denial-of-service": "dos",
    "selfdestruct": "unprotected-selfdestruct",
    "signature-replay": "replay",
}

# Keyword → canonical class, scanned over the finding's title + root cause when
# no explicit classification is present. Ordered most-specific first.
_KEYWORD_TO_CLASS: list[tuple[str, str]] = [
    ("reentran", "reentrancy"),
    ("tx.origin", "tx-origin"),
    ("delegatecall", "delegatecall"),
    ("selfdestruct", "unprotected-selfdestruct"),
    ("overflow", "integer-overflow"),
    ("underflow", "integer-overflow"),
    ("unchecked return", "unchecked-return"),
    ("unchecked call", "unchecked-call"),
    ("unchecked low-level", "unchecked-call"),
    ("oracle", "oracle-abuse"),
    ("stale price", "oracle-abuse"),
    ("price manipulation", "oracle-abuse"),
    ("front-run", "front-running"),
    ("frontrun", "front-running"),
    ("sandwich", "front-running"),
    ("replay", "replay"),
    ("signature malleab", "signature-malleability"),
    ("block.timestamp", "timestamp-dependence"),
    ("timestamp depend", "timestamp-dependence"),
    ("randomness", "weak-randomness"),
    ("access control", "access-control"),
    ("unauthorized", "access-control"),
    ("missing modifier", "access-control"),
    ("denial of service", "dos"),
]


def _normalise(token: str) -> str:
    """Lower-case a class token and hyphen-separate its words."""
    t = str(token or "").strip().lower()
    for ch in (" ", "_", "/"):
        t = t.replace(ch, "-")
    while "--" in t:
        t = t.replace("--", "-")
    return t.strip("-")


def canonical_class(token: str) -> str:
    """Resolve a raw class token to a canonical key (via aliases), or ""."""
    norm = _normalise(token)
    if not norm:
        return ""
    if norm in _CLASS_TO_TAGS:
        return norm
    return _ALIASES.get(norm, "")


def explicit_finding_class(finding: dict) -> str:
    """The class an explicit field resolves to, or "". (#3842)"""
    for key in ("classification", "category", "bugClass", "vulnClass",
                "impactCategory"):
        cls = canonical_class(finding.get(key, ""))
        if cls:
            return cls
    return ""


def keyword_finding_class(finding: dict) -> str:
    """The first keyword hit over title + root cause + impact, or "". (#3842)"""
    haystack = " ".join(
        str(finding.get(k, "")) for k in ("title", "rootCause", "impact")
    ).lower()
    for keyword, cls in _KEYWORD_TO_CLASS:
        if keyword in haystack:
            return cls
    return ""


#: The class labels the fallback Choice picks from, in table order. (#3842)
FINDING_CLASSES: tuple[str, ...] = tuple(_CLASS_TO_TAGS)


def class_from_label(label: str, keyword_class: str) -> str:
    """The fallback class given a typed Choice *label*. (#3842)

    A canonical key is the answer; ``none`` is "" as a keyword miss is today;
    ``unknown`` (below the bar) leaves the keyword answer standing.
    """
    if label in _CLASS_TO_TAGS:
        return label
    if label == "none":
        return ""
    return keyword_class


def derive_finding_class(finding: dict) -> str:
    """Best-effort vulnerability class for a finding dict.

    Prefers an explicit ``classification`` / ``category`` / ``bugClass`` /
    ``vulnClass`` / ``impactCategory`` field; falls back to keyword-matching the
    title + root cause. Returns "" when nothing recognisable is found (→ empty
    CWE/SWC).

    ``impactCategory`` is the canonical class carried by a p7 ``TriagedFinding``
    (which has no ``classification``); scanning it here is what makes the p7
    impact vocabulary reachable for real-pipeline findings. (#1780)
    """
    for key in ("classification", "category", "bugClass", "vulnClass",
                "impactCategory"):
        cls = canonical_class(finding.get(key, ""))
        if cls:
            return cls

    haystack = " ".join(
        str(finding.get(k, "")) for k in ("title", "rootCause", "impact")
    ).lower()
    for keyword, cls in _KEYWORD_TO_CLASS:
        if keyword in haystack:
            return cls
    return ""


def cwe_swc_for(finding: dict, finding_class: str | None = None) -> tuple[str, str]:
    """Return ``(cwe, swc)`` tags for a finding dict; ("", "") when unknown.

    *finding_class*, when given, is the class already resolved for the
    fallback branch (:func:`class_from_label`); the class-to-tag mapping stays
    this table either way. (#3842)
    """
    cls = derive_finding_class(finding) if finding_class is None else finding_class
    swc, cwe = _CLASS_TO_TAGS.get(cls, ("", ""))
    return cwe, swc
