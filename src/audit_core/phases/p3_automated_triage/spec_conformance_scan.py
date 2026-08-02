"""Phase 3 - Spec-conformance seeds pass.

The hardest bug class is code that is internally consistent and plausible but
wrong relative to *intent* — no smell, no missing check, no type error for a
detector or a careful reader to trip on. The only handle on it is the intent the
developers wrote down. This pass surfaces two deterministic, high-signal intent
seeds so they reach the manual-review queue instead of being dropped:

1. **NatSpec-vs-code access contradiction** (`natspec-access-contradiction`) — a
   function whose NatSpec ascribes control to one authority ("Allows the *owner*
   to …") while the code enforces a *different* explicit authority
   (``onlyRole(MANAGER_ROLE)``). The doc and the code disagree about who may call
   it; one of them is wrong (Karak F-002 == a graded C4 finding). Only flagged
   when BOTH sides name an authority and they conflict — an unprotected function
   (no enforcement) is access_scan's job, and a NatSpec that merely mentions an
   authority without an access claim ("returns the owner's balance") is ignored.

2. **Spec / incompleteness marker** (`spec-todo-marker`) — a developer
   ``TODO`` / ``FIXME`` / ``BUG`` comment whose text states an unmet requirement
   ("TODO: make the more recent snapshot compulsory" — Karak F-006 was exactly
   this). Scoped to markers carrying a requirement word so cosmetic TODOs stay
   quiet.

Advisory / review-seed pass (NOT in the zero-false-positive ``scan_all`` sweep):
these are leads for a spec-conformance review, not confirmed vulnerabilities.
Folds into triage. (#1979)
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

# ── authorities: how each is NAMED in prose vs ENFORCED in code ──────────────
#
# Each authority carries a prose matcher (how NatSpec refers to it) and a code
# matcher (the modifier / check that enforces it). A role identifier is
# additionally bucketed by keyword (``OWNER_ROLE`` → owner, ``MANAGER_ROLE`` →
# manager) so ``onlyRole(OWNER_ROLE)`` agrees with a NatSpec "owner".
_AUTHORITIES: dict[str, tuple[re.Pattern[str], re.Pattern[str]]] = {
    "owner": (
        re.compile(r"\bowner(?:'s|s)?\b", re.IGNORECASE),
        re.compile(r"\bonlyOwner\b|\b_checkOwner\b|msg\.sender\s*==\s*owner"),
    ),
    "admin": (
        re.compile(r"\badmin(?:istrator)?\b", re.IGNORECASE),
        re.compile(r"\bonlyAdmin\b|DEFAULT_ADMIN_ROLE"),
    ),
    "governance": (
        re.compile(r"\bgovernance\b|\bgovernor\b|\bdao\b", re.IGNORECASE),
        re.compile(r"\bonlyGovernance\b|\bonlyGovernor\b"),
    ),
    "manager": (
        re.compile(r"\bmanager\b", re.IGNORECASE),
        re.compile(r"\bonlyManager\b"),
    ),
    "operator": (
        re.compile(r"\boperator\b", re.IGNORECASE),
        re.compile(r"\bonlyOperator\b"),
    ),
    "keeper": (
        re.compile(r"\bkeeper\b", re.IGNORECASE),
        re.compile(r"\bonlyKeeper\b"),
    ),
}
_KNOWN_AUTHORITIES = frozenset(_AUTHORITIES)

# The claimed CALLER must be bound to the access phrase — "allows the owner to
# change the manager" claims *owner*, not manager (the object being changed). So
# the authority is captured only when it is the grammatical subject/target of an
# access verb, never on a bare mention elsewhere in the sentence.
_AUTH_ALT = (
    r"(owner|admin(?:istrator)?|governance|governor|dao"
    r"|manager|operator|keeper)s?\b"
)
# access-phrase → authority   ("only the owner", "restricted to the admin", …)
_CLAIM_PREFIX_RE = re.compile(
    r"(?:\bonly\s+(?:the\s+)?"
    r"|\ballows?\s+(?:the\s+)?"
    r"|\ballowed\s+(?:for\s+|to\s+)?(?:the\s+)?"
    r"|\brestricted\s+to\s+(?:the\s+)?"
    r"|\breserved\s+(?:for|to)\s+(?:the\s+)?"
    r"|\b(?:callable|called)\s+by\s+(?:the\s+)?"
    r"|\bcan\s+be\s+called\s+by\s+(?:the\s+)?)"
    + _AUTH_ALT,
    re.IGNORECASE,
)
# authority → access verb   ("the owner can", "governance may", …)
_CLAIM_SUBJECT_RE = re.compile(
    _AUTH_ALT + r"\s+(?:can|may|is\s+allowed|is\s+permitted|shall)\b",
    re.IGNORECASE,
)

_PROSE_BUCKETS: tuple[tuple[str, str], ...] = (
    ("owner", "owner"), ("admin", "admin"), ("governance", "governance"),
    ("governor", "governance"), ("dao", "governance"), ("manager", "manager"),
    ("operator", "operator"), ("keeper", "keeper"),
)

# Role identifiers → authority bucket (keyword match on the CONSTANT name).
_ROLE_TOKEN_RE = re.compile(r"\b([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*_ROLE)\b")
_ONLY_MODIFIER_RE = re.compile(r"\bonly([A-Z]\w+)\b")
_ROLE_KEYWORD_BUCKETS: tuple[tuple[str, str], ...] = (
    ("OWNER", "owner"), ("ADMIN", "admin"), ("GOVERN", "governance"),
    ("MANAGER", "manager"), ("OPERATOR", "operator"), ("KEEPER", "keeper"),
)

# TODO/FIXME markers that state an unmet REQUIREMENT (a spec seed), not cosmetics.
#
# The prefix alternation covers all three ways Solidity carries a comment: a
# ``//`` line comment, a ``/* ... */`` block opener, and a ``*`` continuation
# line inside a NatSpec block. It used to anchor on ``//+`` alone, so every
# requirement-bearing marker written in a block comment — the form a
# ``/** ... */`` NatSpec header naturally produces — was missed outright and the
# seed never reached the review queue. The tail is ``(?!\*/)``-guarded so a
# block marker's snippet stops at the closing delimiter instead of spilling into
# whatever follows it on the same line. (#2736)
_SPEC_MARKER_RE = re.compile(
    r"(?://+|/\*+|^[ \t]*\*+)\s*(?:TODO|FIXME|BUG|HACK|XXX)\b"
    r"(?:(?!\*/)[^\n])*"
    r"(?:compulsor|mandator|must\b|should\b|require|enforce|missing|"
    r"before|not\s+safe|unsafe|vulnerab|incorrect|wrong|verify|check\b|"
    r"snapshot|reentran|overflow|underflow|validate)"
    r"(?:(?!\*/)[^\n])*",
    re.IGNORECASE | re.MULTILINE,
)

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")


@dataclass(frozen=True)
class SpecConformanceIssue:
    shape: str
    file: str
    line: int
    snippet: str
    rationale: str

    def to_dict(self) -> dict:
        return {
            "shape": self.shape,
            "file": self.file,
            "line": self.line,
            "snippet": self.snippet,
            "rationale": self.rationale,
        }


def _bucket_role(token: str) -> str:
    """Map a role constant / modifier name to an authority bucket."""
    up = token.upper()
    for kw, auth in _ROLE_KEYWORD_BUCKETS:
        if kw in up:
            return auth
    return "role-other"


def _preceding_doc(lines: list[str], func_idx: int) -> str:
    """The contiguous NatSpec / comment block immediately above a function."""
    doc: list[str] = []
    k = func_idx - 1
    while k >= 0:
        s = lines[k].strip()
        if not s:
            break  # a blank line ends the doc block
        if (s.startswith("///") or s.startswith("*") or s.startswith("/**")
                or s.endswith("*/") or s.startswith("//")):
            doc.append(s)
            if s.startswith("/**"):
                break
            k -= 1
            continue
        break
    return " ".join(reversed(doc))


def _prose_bucket(word: str) -> str:
    w = word.lower()
    for prefix, auth in _PROSE_BUCKETS:
        if w.startswith(prefix):
            return auth
    return ""


def _claimed_authorities(text: str) -> set[str]:
    """Authorities NatSpec *ascribes access to* — the caller, not a mentioned object.

    Only a term bound to an access phrase ("only the owner", "the owner can")
    counts, so "allows the owner to change the manager" claims owner alone.
    """
    out: set[str] = set()
    for rx in (_CLAIM_PREFIX_RE, _CLAIM_SUBJECT_RE):
        for m in rx.finditer(text):
            bucket = _prose_bucket(m.group(1))
            if bucket:
                out.add(bucket)
    return out


def _code_authorities(sig: str) -> set[str]:
    """Authorities a function signature actually enforces."""
    found = {a for a, pats in _AUTHORITIES.items() if pats[1].search(sig)}
    for tok in _ROLE_TOKEN_RE.findall(sig):
        found.add(_bucket_role(tok))
    for name in _ONLY_MODIFIER_RE.findall(sig):
        if name.lower() not in _KNOWN_AUTHORITIES:
            found.add(_bucket_role(name))
    return found


def _signature_span(lines: list[str], i: int) -> str:
    """The function signature text (name → opening brace / semicolon)."""
    sig = lines[i] if i < len(lines) else ""
    j = i
    while "{" not in sig and ";" not in sig and j + 1 < len(lines) and j - i < 6:
        j += 1
        sig += " " + lines[j]
    return sig.split("{", 1)[0]


def find_spec_conformance_issues(
    sources: list[tuple[str, str]],
) -> list[SpecConformanceIssue]:
    """Return NatSpec-vs-code access contradictions and spec TODO markers.

    Graceful-degradation house rule: coerce + guard every access — never crash
    on ``None``, a non-``str`` body, or an otherwise malformed upstream row.
    """
    issues: list[SpecConformanceIssue] = []
    for entry in sources or ():
        if not isinstance(entry, (tuple, list)) or len(entry) != 2:
            continue
        path, raw = entry
        if not isinstance(raw, str):
            continue

        # ── shape 2: spec TODO/FIXME markers (needs raw comments) ──
        for m in _SPEC_MARKER_RE.finditer(raw):
            issues.append(SpecConformanceIssue(
                shape="spec-todo-marker",
                file=path,
                line=_line_of(raw, m.start()),
                snippet=m.group(0).strip()[:120],
                rationale=(
                    "developer marker states an unmet requirement, which is a spec "
                    "seed. Confirm the intended behaviour is actually enforced."
                ),
            ))

        # ── shape 1: NatSpec-vs-code access contradiction ──
        # NatSpec lives in comments (raw); enforcement is read from the signature
        # with comments/strings blanked so a modifier name inside a comment is not
        # mistaken for real enforcement.
        code = strip_noncode(raw)
        raw_lines = raw.splitlines()
        code_lines = code.splitlines()
        for i in range(len(raw_lines)):
            # The declaration search reads the COMMENT-STRIPPED line, the same
            # split the doc side already relies on. It used to search the raw
            # line, so a doc line that merely *mentions* a function ("mirrors
            # function configure() on the peer chain") was taken for a
            # declaration: _signature_span then walked down into the real
            # function below and supplied its enforcement, emitting a second,
            # duplicate contradiction anchored to the comment — and naming
            # whatever function the prose mentioned, which need not even exist
            # in the file. (#2600)
            fm = _FUNC_RE.search(code_lines[i] if i < len(code_lines) else "")
            if not fm:
                continue
            doc = _preceding_doc(raw_lines, i)
            if not doc:
                continue
            claimed = _claimed_authorities(doc)
            if not claimed:
                continue
            enforced = _code_authorities(_signature_span(code_lines, i))
            if not enforced:
                continue  # unprotected → access_scan's concern, not a contradiction
            if claimed.isdisjoint(enforced):
                issues.append(SpecConformanceIssue(
                    shape="natspec-access-contradiction",
                    file=path,
                    line=_line_of(raw, sum(len(x) + 1 for x in raw_lines[:i])),
                    snippet=fm.group(1),
                    rationale=(
                        f"NatSpec ascribes control to {sorted(claimed)} but "
                        f"function '{fm.group(1)}' enforces {sorted(enforced)}. "
                        f"Doc and code disagree about who may call it, so one is "
                        f"wrong (spec-conformance seed)."
                    ),
                ))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "spec-conformance"
_META: dict[str, tuple[str, str]] = {
    "natspec-access-contradiction": ("medium", "medium"),
    "spec-todo-marker": ("informational", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_spec_conformance_issues(sources):
        sev, conf = _META.get(issue.shape, ("medium", "low"))
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity=sev, file=issue.file, line=issue.line,
            description=f"[{_TAG}] {issue.rationale}", confidence=conf))
    return out


def scan_repo(repo: Path) -> list[StaticAnalysisFinding]:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    return scan_findings(gather_sources(Path(repo)))


def fold_into_static_analysis(
    existing: dict | None, findings: list[StaticAnalysisFinding],
) -> dict:
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.append(asdict(StaticAnalysisRun(
        tool="spec-conformance-scan", command="audit-core spec-conformance-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
