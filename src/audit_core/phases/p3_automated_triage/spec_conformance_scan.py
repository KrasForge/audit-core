"""Phase 3 - Spec-conformance seeds pass.

The hardest bug class is code that is internally consistent and plausible but
wrong relative to *intent* — no smell, no missing check, no type error for a
detector or a careful reader to trip on. The only handle on it is the intent the
developers wrote down. This pass surfaces four deterministic, high-signal intent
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

3. **Documented precondition, unenforced** (`natspec-precondition-unenforced`) —
   documentation states a requirement about protocol *state* or *timing*
   ("Needs to be before auction starts") and the function enforces no guard that
   reads state: only caller and parameter checks, which say who may call and
   what they may pass, never *when*. The doc is read from the function's own
   NatSpec **and** from the docs of the events it emits, because a protocol
   often states the policy on the event rather than the setter.

4. **Sibling-guard asymmetry** (`sibling-guard-asymmetry`) — within one
   contract, a family of same-prefixed mutators where a majority enforce a guard
   and at least one omits it. This needs no external spec at all: the siblings
   *are* the developers' statement of the intended policy, which makes it the
   highest-signal shape here.

Shapes 1 and 2 need the doc and the code to contradict each other, or a
developer to have written TODO. Neither catches the commonest spec-conformance
bug: a precondition the docs state plainly and the code simply omits. On Sushi
MISO, ``setAuctionTime`` and ``setAuctionPrice`` both enforce
``require(marketStatus.commitmentsTotal == 0)`` while ``setAuctionWallet`` — the
one that redirects the entire raise after bidders have committed — does not, and
the NatSpec on ``AuctionWalletUpdated`` states the missing rule outright. Every
detector in the p3 sweep walked past it; shapes 3 and 4 both catch it. (#3348)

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

# ── shapes 3 & 4: a stated precondition the code does not enforce ────────────
#
# The two shapes above need the doc and the code to *contradict* each other, or a
# developer to have written TODO. Neither catches the commonest spec-conformance
# bug there is: a precondition the docs state plainly and the code simply omits.
# On Sushi MISO, `DutchAuction` documents "Needs to be before auction starts" for
# the wallet update, `setAuctionTime` and `setAuctionPrice` both enforce
# `require(marketStatus.commitmentsTotal == 0)`, and `setAuctionWallet` — the one
# that redirects the entire raise — does not. Every detector in the p3 sweep
# walked past it. (#3348)

#: A doc phrase that states a requirement rather than describing behaviour.
_REQUIREMENT_RE = re.compile(
    r"\b(?:needs?\s+to\s+be|must\s+be|must\s+not|should\s+be|should\s+only|"
    r"can\s+only|may\s+only|only\s+(?:be\s+)?(?:called|set|updated|changed)|"
    r"cannot\s+be|can't\s+be|is\s+required\s+to\s+be|has\s+to\s+be)\b",
    re.IGNORECASE,
)

#: …and the requirement has to be about protocol *state* or *time*, not about a
#: parameter's shape ("must be a valid address"), which is ordinary input
#: validation rather than a policy the state machine has to hold.
_TEMPORAL_STATE_RE = re.compile(
    r"\b(?:before|after|once|while|until|during|start(?:s|ed)?|end(?:s|ed)?|"
    r"begin(?:s|un)?|open(?:ed)?|clos(?:e|ed)|activ(?:e|ated)|live|"
    r"initiali[sz]ed|finali[sz]ed|paused|settled|expired|live|pending)\b",
    re.IGNORECASE,
)

#: The guard forms a function can carry.
_GUARD_RE = re.compile(r"\b(?:require|assert)\s*\(", re.IGNORECASE)
#: Text of each `require(...)` / `assert(...)` predicate, up to the message arg.
_REQUIRE_PRED_RE = re.compile(r"\b(?:require|assert)\s*\(")

#: A guard that only checks the CALLER or a PARAMETER is auth / input validation.
#: A precondition on protocol state has to read protocol state.
_AUTH_OR_PARAM_RE = re.compile(
    r"\bmsg\s*\.\s*sender\b|\bhas\w*Role\b|\bonly\w+\b|\b_?checkRole\b"
    r"|\b_?checkOwner\b|\bowner\s*\(\s*\)",
    re.IGNORECASE,
)

#: `emit SomeEvent(` inside a function body.
_EMIT_RE = re.compile(r"\bemit\s+(\w+)\s*\(")
#: An event declaration, so its doc comment can be attached to the emitter.
_EVENT_DECL_RE = re.compile(r"\bevent\s+(\w+)\s*\(")

#: A setter family shares this much of its name (`setAuction` from
#: `setAuctionTime` / `setAuctionPrice` / `setAuctionWallet`).
_CAMEL_SEGMENT_RE = re.compile(r"[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])")

#: Below this many siblings a "family" is too small for an omission to be
#: evidence of anything.
_MIN_FAMILY = 3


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


def _require_predicates(body: str) -> list[str]:
    """The predicate text of each ``require`` / ``assert`` in *body*.

    Brace/paren-matched so a nested call (``require(a.b(c) == 0, "msg")``) is
    read whole, and the revert-message argument is dropped so two siblings that
    enforce the same condition with different wording still compare equal.
    """
    out: list[str] = []
    for m in _REQUIRE_PRED_RE.finditer(body or ""):
        depth = 0
        start = m.end()
        i = start - 1
        for i in range(start - 1, len(body)):
            ch = body[i]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
        inner = body[start:i]
        # Drop the message argument: split on the top-level comma only.
        depth = 0
        cut = len(inner)
        for j, ch in enumerate(inner):
            if ch in "([":
                depth += 1
            elif ch in ")]":
                depth -= 1
            elif ch == "," and depth == 0:
                cut = j
                break
        pred = " ".join(inner[:cut].split())
        if pred:
            out.append(pred)
    return out


#: Chain context a guard can read. ``require(block.timestamp <= deadline)`` in a
#: `permit` is a real temporal enforcement even though `deadline` is a parameter,
#: so treating only declared state vars as "state" made every EIP-2612 permit a
#: false positive.
_CHAIN_STATE_RE = re.compile(
    r"\bblock\s*\.\s*(?:timestamp|number)\b|\bnow\b"
    r"|\baddress\s*\(\s*this\s*\)\s*\.\s*balance\b",
)


def _reads_state(pred: str, state_vars: set[str]) -> bool:
    """Whether *pred* checks protocol state rather than the caller or a param."""
    if _AUTH_OR_PARAM_RE.search(pred):
        return False
    if _CHAIN_STATE_RE.search(pred):
        return True
    return any(re.search(rf"\b{re.escape(v)}\b", pred) for v in state_vars)


def _family(name: str) -> str:
    """The sibling family a function name belongs to (``setAuction`` for
    ``setAuctionWallet``). Two leading CamelCase segments, so ``setAuctionTime``
    and ``setAuctionWallet`` group while ``setWallet`` and ``setFee`` do not."""
    segs = _CAMEL_SEGMENT_RE.findall(name or "")
    if len(segs) < 3:
        return ""
    return "".join(segs[:2])


def _event_docs(raw: str) -> dict[str, str]:
    """Event name → the doc block above its declaration.

    MISO states the missing precondition on the *event* (``Event for updating
    auction wallet. Needs to be before auction starts.``), not on the setter, so
    a detector that only reads function docs cannot see it.
    """
    lines = raw.splitlines()
    out: dict[str, str] = {}
    for i, line in enumerate(lines):
        m = _EVENT_DECL_RE.search(line)
        if m:
            doc = _preceding_doc(lines, i)
            if doc:
                out[m.group(1)] = doc
    return out


def _find_precondition_issues(
    path: str, raw: str,
) -> list[SpecConformanceIssue]:
    """Shapes 3 and 4: a documented precondition the code does not enforce."""
    from audit_core.frontend import parse

    issues: list[SpecConformanceIssue] = []
    try:
        unit = parse(raw, path)
    except Exception:                       # a malformed source degrades, never crashes
        return issues

    raw_lines = raw.splitlines()
    ev_docs = _event_docs(raw)

    for contract in unit.contracts:
        state_vars = {v.name for v in contract.state_vars}
        # Mapping/struct slots the frontend does not model as state vars still
        # read as state in a guard, so recover the bare identifiers a predicate
        # could name. Conservative: a name that is neither a state var nor a
        # parameter simply does not count as a state read.
        mutators = [
            fn for fn in contract.functions
            if fn.kind == "function" and fn.reachable
            and fn.mutability not in ("view", "pure")
        ]

        # ── shape 4: sibling-guard asymmetry ──
        families: dict[str, list] = {}
        for fn in mutators:
            fam = _family(fn.name)
            if fam:
                families.setdefault(fam, []).append(fn)
        for fam, members in families.items():
            if len(members) < _MIN_FAMILY:
                continue
            preds = {fn.name: set(_require_predicates(fn.body)) for fn in members}
            # A guard is "shared" when a strict majority of the family carries it
            # and at least one does not.
            counts: dict[str, int] = {}
            for pset in preds.values():
                for p in pset:
                    counts[p] = counts.get(p, 0) + 1
            for pred, n in sorted(counts.items()):
                if n < 2 or n == len(members):
                    continue
                if not _reads_state(pred, state_vars):
                    continue           # auth / input validation, not a policy
                for fn in members:
                    if pred in preds[fn.name]:
                        continue
                    holders = sorted(m.name for m in members if pred in preds[m.name])
                    issues.append(SpecConformanceIssue(
                        shape="sibling-guard-asymmetry",
                        file=path,
                        line=fn.line,
                        snippet=fn.name,
                        rationale=(
                            f"'{fn.name}' omits the guard `{pred}` that "
                            f"{n} of its {len(members)} siblings in the "
                            f"'{fam}*' family enforce ({', '.join(holders)}). "
                            f"The siblings state the intended policy, so either "
                            f"the omission is a missing check or the policy is "
                            f"not what the siblings imply (spec-conformance seed)."
                        ),
                    ))

        # ── shape 3: a documented precondition with no state guard ──
        for fn in mutators:
            idx = fn.line - 1
            doc = _preceding_doc(raw_lines, idx) if 0 <= idx < len(raw_lines) else ""
            emitted = [ev_docs.get(e, "") for e in _EMIT_RE.findall(fn.body or "")]
            full_doc = " ".join([doc, *emitted]).strip()
            if not full_doc:
                continue
            if not (_REQUIREMENT_RE.search(full_doc)
                    and _TEMPORAL_STATE_RE.search(full_doc)):
                continue
            # Any guard that reads protocol state discharges the concern. Auth
            # and parameter validation do not: they say who may call and what
            # they may pass, never *when*.
            if any(_reads_state(p, state_vars)
                   for p in _require_predicates(fn.body)):
                continue
            issues.append(SpecConformanceIssue(
                shape="natspec-precondition-unenforced",
                file=path,
                line=fn.line,
                snippet=fn.name,
                rationale=(
                    f"documentation for '{fn.name}' states a precondition on "
                    f"protocol state or timing, but the function enforces no "
                    f"guard that reads state, only caller and parameter checks. "
                    f"Doc: \"{full_doc[:160].strip()}\" (spec-conformance seed)."
                ),
            ))
    return issues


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

        issues.extend(_find_precondition_issues(path, raw))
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
    # A guard a majority of siblings enforce is the developers' own statement of
    # the intended policy, so an omission is high-signal and needs no external
    # spec. On MISO this is a redirect-the-whole-raise bug.
    "sibling-guard-asymmetry": ("medium", "high"),
    "natspec-precondition-unenforced": ("medium", "medium"),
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
