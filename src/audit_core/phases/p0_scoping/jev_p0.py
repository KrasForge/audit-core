"""Phase 0's typed-model (Jev) decisions: thresholds, questions, the stamp. (#3712)

Phase 0 makes fifteen judgements with a regex, a filename or a keyword ladder
(docs/jev-integration.md §3.0). Each consumer lives beside the heuristic it
refines; this module holds what they share, so a threshold or a question is
defined once:

* the **thresholds**. Every one is a provisional default until it is measured
  on bugbench (§2.7). None of them has been; a keyed run records the answer and
  its probability beside the value it fed, so the sweep can re-derive them.
* the **Phase-0-only questions**. The questions another phase also asks (0.1
  upgrade families, 0.2 in-scope, 0.7 protocol type) come from
  :mod:`audit_core.jev_questions` and are never re-worded here: a local copy
  would fork one cached decision into two that can disagree.
* the **stamp** a consumer writes into a row's ``jev`` map: the answer's
  provenance (``jevDecisionId``, ``jevProbability``, ``jevConfidence``) plus the
  heuristic value it sat beside (``heuristicValue``).

Every consumer follows the §2.3 contract: a Noul is read in three bands
(clears ``tau`` / below ``low`` / the unknown band between), a Choice through
``answer.label(threshold)`` so a low-confidence answer lands as ``unknown``,
and nothing here ever sets a measured field (§2.5).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from audit_core import jev
from audit_core.jev import Choice, JevAnswer, Noul, Score

# ── thresholds (provisional until measured on bugbench, §2.7) ──────────────

#: 0.1: a family counts when P(implements or depends on it) clears this, and is
#: ruled out only below ``UPGRADE_FAMILY_LOW``. Provisional default until
#: measured on bugbench (docs/jev-integration.md §2.7).
UPGRADE_FAMILY_TAU = 0.6
UPGRADE_FAMILY_LOW = 0.2

#: 0.2: a file moves into scope at or above ``IN_SCOPE_TAU`` and out of it at
#: or below ``IN_SCOPE_LOW``; between the two the directory-list bucket stands
#: and the file is recorded as undecided. Provisional default until measured on
#: bugbench (§2.7).
IN_SCOPE_TAU = 0.7
IN_SCOPE_LOW = 0.3

#: 0.3 / 0.4: "is this an audit report?" (one question, two consumers, one
#: threshold). Provisional default until measured on bugbench (§2.7).
AUDIT_REPORT_TAU = 0.6
AUDIT_REPORT_LOW = 0.3
#: 0.3: the firm Choice is read only above this confidence. Provisional.
FIRM_CONFIDENCE = 0.6

#: 0.5: severity / status Choices per prior-report row. Provisional.
PRIOR_ROW_CONFIDENCE = 0.6

#: 0.6: "does this sentence declare a known, accepted issue?". Provisional.
KNOWN_ISSUE_TAU = 0.6
KNOWN_ISSUE_LOW = 0.3

#: 0.7: the protocol-type Choice overrides the regex only above this
#: confidence. Provisional default until measured on the contest corpora
#: (the issue's own acceptance: measured before the override is trusted).
PROTOCOL_TYPE_CONFIDENCE = 0.6

#: 0.8: per-contract "non-trivial cryptography or fixed-point math". Provisional.
MATH_HEAVY_TAU = 0.6
MATH_HEAVY_LOW = 0.3

#: 0.9: the segment-complexity Score replaces the keyword tier only above this
#: confidence. Provisional default until measured on bugbench (§2.7).
SEGMENT_TIER_CONFIDENCE = 0.6

#: 0.10: advisory "this vendored diff changes a security property". Provisional.
VENDORED_SECURITY_TAU = 0.7
VENDORED_SECURITY_LOW = 0.3

#: 0.11: address-kind pre-classification. Provisional.
ADDRESS_KIND_CONFIDENCE = 0.6

#: 0.12: dependency include / exclude / review and its reason. Provisional.
DEPENDENCY_CONFIDENCE = 0.6

#: 0.13: "is this a specification / architecture diagram / threat model?".
#: Provisional default until measured on bugbench (§2.7).
READINESS_DOC_TAU = 0.6
READINESS_DOC_LOW = 0.3

#: 0.14: a protocol-type label is pre-filled into the questionnaire when its
#: probability in the 0.7 distribution clears this. Provisional.
PROTOCOL_PREFILL_TAU = 0.25
#: 0.14: "does this token deviate from standard ERC-20 transfer semantics?".
NON_STANDARD_TOKEN_TAU = 0.6
NON_STANDARD_TOKEN_LOW = 0.3


# ── Phase-0-only questions ──────────────────────────────────────────────────

#: 0.3 and 0.4 ask the same question over different states (a document's first
#: page, a README link and its heading window), so it is defined once.
AUDIT_REPORT = Noul(
    "Is this document (or the document this link points at) a security audit "
    "report of smart-contract code, written by an auditing firm or an audit "
    "contest? A design document, a threat model, a coverage or gas report, a "
    "bug-bounty page or an auditor's home page is not an audit report.",
    true="It is a published security audit report.",
    false="It is some other document or page.",
)

KNOWN_ISSUE = Noul(
    "Does this sentence declare a known, accepted issue or limitation of the "
    "protocol, one the sponsor already knows about and will not treat as a new "
    "finding? A navigation link, a general description, or a request for "
    "auditors to look at something is not a declaration.",
    true="The sentence declares a known, accepted issue.",
    false="The sentence is not a known-issue declaration.",
)

PRIOR_SEVERITY_LABELS = ("critical", "high", "medium", "low", "informational", "unknown")
PRIOR_STATUS_LABELS = ("fixed", "mitigated", "acknowledged", "unknown")


def prior_severity_question() -> Choice:
    return Choice("What severity did the report give this finding row?",
                  list(PRIOR_SEVERITY_LABELS))


def prior_status_question() -> Choice:
    return Choice(
        "What is the fix status of this finding row: fixed, mitigated (partly "
        "fixed), acknowledged (not fixed, accepted) or unknown?",
        list(PRIOR_STATUS_LABELS))


MATH_HEAVY = Noul(
    "Does this contract implement non-trivial cryptography (a proof verifier, "
    "pairing or elliptic-curve arithmetic, a hash-based commitment scheme) or "
    "non-trivial fixed-point math (WAD/RAY arithmetic, mulDiv, exponentials, "
    "logarithms, square roots)? A comment, an import it never uses, or a plain "
    "ECDSA signature check does not count.",
    true="The contract implements non-trivial cryptography or fixed-point math.",
    false="The contract's arithmetic and cryptography are routine.",
)

#: 0.9: the four existing tiers, lowest first (``effort_estimation``).
SEGMENT_TIERS = ("trivial", "standard", "complex", "very-complex")
SEGMENT_TIER = Score(
    "How hard is this segment of the codebase to review? Judge from the code: "
    "inline assembly, novel cryptography, advanced math, cross-chain messaging, "
    "upgradeability and heavy composition raise it; words in comments do not.",
    SEGMENT_TIERS,
)

VENDORED_SECURITY = Noul(
    "Does this diff to a vendored third-party library change a security "
    "property of the library (an access check, a reentrancy guard, a "
    "validation, arithmetic, an external call, or storage layout)? Edits to "
    "comments, formatting, pragma or documentation only do not count.",
    true="The diff changes a security property of the library.",
    false="The diff does not change what the library does securely.",
)

ADDRESS_KINDS = {
    "proxy": "a proxy that delegates to an implementation (ERC-1967, transparent, UUPS, beacon)",
    "factory": "a factory that deploys other contracts or clones",
    "singleton": "a plain contract with its own logic and no proxy in front",
    "unknown": "the deploy context does not say",
}


def address_kind_question() -> Choice:
    return Choice("What kind of contract was deployed at this address?", ADDRESS_KINDS)


DEPENDENCY_RECOMMENDATIONS = {
    "include": "the dependency's code should be in audit scope",
    "exclude": "the dependency can be left out of audit scope",
    "review": "the auditor has to decide",
}
DEPENDENCY_REASONS = {
    "well-known-library": "an unmodified, widely audited library (OpenZeppelin, solmate, ...)",
    "fork-modified": "a fork or a locally modified copy of a library",
    "in-scope-import": "in-scope code imports and relies on it",
    "unused": "no in-scope code imports it",
    "unknown": "the evidence does not say",
}


def dependency_questions() -> dict[str, Choice]:
    return {
        "recommendation": Choice(
            "Should this dependency be included in the audit scope, excluded, or "
            "left for the auditor to review?", DEPENDENCY_RECOMMENDATIONS),
        "reason": Choice("Why?", DEPENDENCY_REASONS),
    }


IS_SPEC = Noul(
    "Is this document a specification or whitepaper of the protocol under audit: "
    "a description of what the contracts are meant to do that a reviewer could "
    "check the code against? A changelog, a contributing guide, a README of a "
    "dependency or a test fixture is not.",
)
IS_DIAGRAM = Noul(
    "Is this an architecture diagram of the protocol under audit (components, "
    "contracts, call or value flows, state machines)? A logo, a badge, a banner, "
    "a screenshot or a chart of metrics is not.",
)
IS_THREAT_MODEL = Noul(
    "Is this document a threat model of the protocol under audit: who the "
    "adversaries are, what they can do, and which trust assumptions hold? A "
    "passing mention of the words 'threat model' in a dependency's policy is not.",
)

#: 0.14 (and p2 row 2.6, which should import it rather than re-word it).
NON_STANDARD_TOKEN = Noul(
    "Does this token deviate from standard ERC-20 transfer semantics: a fee on "
    "transfer, rebasing balances, a blocklist or pause on transfers, transfer "
    "hooks or callbacks, or a transfer that does not move exactly the amount "
    "requested?",
    true="The token's transfer semantics are non-standard.",
    false="The token behaves like a standard ERC-20.",
)


# ── reading an answer ───────────────────────────────────────────────────────


def band(p: float | None, tau: float, low: float) -> str:
    """``yes`` at or above *tau*, ``no`` at or below *low*, else ``unknown``."""
    if p is None:
        return "unknown"
    if p >= tau:
        return "yes"
    if p <= low:
        return "no"
    return "unknown"


_UNSET = object()


def stamp(answer: JevAnswer, heuristic: Any = _UNSET, **extra: Any) -> dict:
    """What a row's ``jev`` map holds for one field the answer fed."""
    out: dict[str, Any] = dict(answer.provenance())
    if heuristic is not _UNSET:
        out["heuristicValue"] = heuristic
    for k, v in extra.items():
        out[k] = v
    return out


def root_of(output_dir: Path | str | None) -> Path | None:
    """The audit-output root (where ``jev-decisions.json`` lives) of a p0 dir."""
    return Path(output_dir).parent if output_dir is not None else None


def session(output_dir: Path | str | None) -> jev.JevSession:
    """The Phase-0 session, recording at the audit-output root."""
    return jev.session(root_of(output_dir), phase="p0")


def add_consumer(root: Path | str | None, decision_id: str, consumer: str) -> None:
    """Name one more field a decision recorded by another step fed. (#3712)

    For an answer this step did not ask for itself: the p1 actor trust level
    (0.15) or the p0 protocol-type distribution the questionnaire pre-fill
    reads (0.14). The record already exists, so it only grows a consumer; an id
    with no record is left alone rather than given a stub record, because a
    stub would make ``validate`` accept an id nothing ever answered.
    """
    if root is None or not jev.is_decision_id(decision_id):
        return
    if not any(str(r.get("id")) == decision_id for r in jev.load_decisions(root)):
        return
    jev.record_decisions(root, [{"id": decision_id, "consumer": "",
                                 "consumers": [consumer]}])


def decision_record(root: Path | str | None, decision_id: str) -> dict | None:
    for r in jev.load_decisions(root):
        if str(r.get("id")) == decision_id:
            return r
    return None


# ── state helpers ───────────────────────────────────────────────────────────

#: Skeleton characters per file in a Phase-0 file state; the same cap the
#: shared questions use, so a pathological generated file is refused, not cut.
FILE_SKELETON_CHARS = 24_000

#: The arithmetic- or crypto-heavy signals whose function BODIES go into the
#: 0.8 / 0.9 state beside the skeleton. Matched against comment-blanked code,
#: so the English "repairing" in a comment flags nothing (#2819).
ARITH_CRYPTO_RE = re.compile(
    r"\bverify_?proof\b|\bpairing\b|ecpairing|\bbn254\b|\bgroth16\b|\bplonk"
    r"|\becAdd\b|\becMul\b|\bmodexp\b|mulmod|addmod"
    r"|mulDiv|FullMath|PRBMath|FixedPoint|UD60x18|SD59x18|\bWAD\b|\bRAY\b"
    r"|\bsqrt\s*\(|\bexp\s*\(|\bln\s*\(|\blog2\s*\(|\bpow\s*\(|\bassembly\b",
    re.IGNORECASE)
#: Bodies per file and characters per body in that state.
FLAGGED_BODIES_PER_FILE = 5
FLAGGED_BODY_CHARS = 4_000


def read_text(repo: Path | str | None, rel: str) -> str | None:
    p = Path(rel)
    if not p.is_absolute() and repo is not None:
        p = Path(repo) / p
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def file_skeleton(repo: Path | str | None, rel: str, text: str | None = None) -> dict:
    """``{"path", "skeleton"}`` for one file, or ``{"path", "skippedReason"}``."""
    if text is None:
        text = read_text(repo, rel)
    if text is None:
        return {"path": rel, "skippedReason": f"Jev state not built. The file {rel} cannot be read."}
    try:
        from audit_core.phases.p1_fingerprinting.skeleton import skeletonize

        skel = skeletonize(text, Path(rel).suffix or ".sol")
    except Exception:  # noqa: BLE001 - fall back to the raw text
        skel = text
    if len(skel) > FILE_SKELETON_CHARS:
        return {"path": rel, "skippedReason": (
            f"Jev state not built. The skeleton of {rel} is {len(skel)} characters and the "
            f"cap is {FILE_SKELETON_CHARS}.")}
    return {"path": rel.replace("\\", "/"), "skeleton": skel}


def flagged_bodies(text: str) -> list[dict]:
    """The bodies of the functions whose CODE carries an arithmetic/crypto signal."""
    from audit_core.jev_state import _blank_comments, functions

    code = _blank_comments(text)
    out: list[dict] = []
    for fn in functions(text):
        if ARITH_CRYPTO_RE.search(code[fn["start"]:fn["end"]]):
            out.append({"name": fn["name"],
                        "source": text[fn["start"]:fn["end"]][:FLAGGED_BODY_CHARS]})
            if len(out) >= FLAGGED_BODIES_PER_FILE:
                break
    return out


__all__ = [
    "ADDRESS_KINDS", "AUDIT_REPORT", "DEPENDENCY_REASONS", "DEPENDENCY_RECOMMENDATIONS",
    "IS_DIAGRAM", "IS_SPEC", "IS_THREAT_MODEL", "KNOWN_ISSUE", "MATH_HEAVY",
    "NON_STANDARD_TOKEN", "SEGMENT_TIER", "SEGMENT_TIERS", "VENDORED_SECURITY",
    "add_consumer", "address_kind_question", "band", "decision_record",
    "dependency_questions", "prior_severity_question", "prior_status_question",
    "root_of", "session", "stamp",
]
