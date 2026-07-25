"""Phase 3 - ERC-2771 trusted-forwarder context-spoofing pass (taxonomy 2.11).

ERC-2771 lets a *trusted forwarder* relay meta-transactions: the forwarder
verifies the meta-tx signature and appends the real sender's 20-byte address to
the end of the calldata, and the recipient recovers it with `_msgSender()`
(instead of `msg.sender`). The whole scheme's safety rests on three things
being exactly right, and each has a concrete, matchable failure shape:

* **Inconsistent identity.** A contract that reads the meta-tx sender with
  `_msgSender()` in one place but authorizes with a raw `msg.sender` in the same
  path treats the forwarder and the end-user as the same principal in one branch
  and different principals in another — either the forwarder gains the user's
  authority or a spoofed `_msgSender()` slips past a `msg.sender` gate.
* **Over-trusted / mutable forwarder.** `isTrustedForwarder` must gate exactly
  one audited forwarder. If the trusted-forwarder address is settable
  post-deploy (a plain setter, not an `immutable` fixed in the constructor), a
  compromised or attacker-set forwarder appends any `from` it likes and every
  `_msgSender()` becomes attacker-controlled.
* **Unbounded `_msgSender()` / `_msgData()` override.** The canonical override
  slices the last 20 bytes of calldata *only after* bounding the calldata length
  (`msg.data.length >= 20`, or OZ v5's `calldataLength >= contextSuffixLength`).
  Without that guard, a direct (un-forwarded) call with short calldata reads
  out-of-range / attacker-shaped bytes as the sender.

Scoped to files that reference the ERC-2771 surface. Heuristic, folds into
triage. Maps under `access-control-bypass`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import strip_noncode

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")

# Only scan files that touch the ERC-2771 surface: a forwarder concept, or an
# actual `_msgSender()` / `_msgData()` override.
_SCOPE_RE = re.compile(
    r"ERC2771|trustedforwarder|function\s+_msg(?:Sender|Data)\b",
    re.IGNORECASE)

# The meta-tx sender being read.
_MSGSENDER_CALL_RE = re.compile(r"_msgSender\s*\(\s*\)")
# A raw `msg.sender` used as an authorization decision (an equality test), as
# opposed to being *passed* to `isTrustedForwarder(msg.sender)` (a legitimate
# gate) or read into a variable.
_RAW_SENDER_AUTH_RE = re.compile(
    r"msg\.sender\s*(?:==|!=)|(?:==|!=)\s*msg\.sender")

# The override reads the appended sender bytes off calldata.
_CALLDATA_SLICE_RE = re.compile(
    r"msg\.data\s*\[|calldataload|calldatacopy|msg\.data\.length\s*-\s*20")

# A local alias for the calldata length. OZ v5.x hoists it
# (`uint256 calldataLength = msg.data.length;`) and compares the *alias*, so the
# guard is invisible unless the alias is resolved back to the length it holds.
# `(?!=)` keeps a comparison (`x == msg.data.length`) from reading as a binding.
# (#2564)
_LENGTH_ALIAS_RE = re.compile(
    r"(?:\b(?:u?int\d*)\s+)?(\w+)\s*=(?!=)\s*msg\.data\.length\b")
# A comparison bounding a calldata-length term. The other side may be a literal
# (`>= 20`), a constant or local (`>= contextSuffixLength`) or a call
# (`>= _contextSuffixLength()`) — OZ v5 uses the latter two. (#2564)
_CMP = r"(?:>=|<=|>|<)"
_OPERAND = r"[\w.]+(?:\s*\(\s*\))?"
# The Yul spelling of the same bound: `calldatasize() < 20` in an expression, or
# `lt(calldatasize(), 20)` inside an assembly block — the comma form was
# previously unrecognised. (#2564)
_CALLDATASIZE_GUARD_RE = re.compile(
    rf"calldatasize\s*\(\s*\)\s*{_CMP}"
    rf"|{_CMP}\s*calldatasize\s*\(\s*\)"
    r"|\b(?:lt|gt|slt|sgt)\s*\(\s*calldatasize\s*\(\s*\)\s*,")

# An assignment to a forwarder-named identifier inside a (non-constructor)
# function — i.e. the trusted forwarder is settable post-deploy.
_FORWARDER_ASSIGN_RE = re.compile(
    r"(?<![.\w])(_?(?:trusted)?forwarder\w*)\s*=(?!=)", re.IGNORECASE)
# A type token right before the identifier marks a LOCAL declaration
# (`address forwarder = trustedForwarder;`), not a state write.
_DECL_PREFIX_RE = re.compile(
    r"(?:address|contract|[A-Z]\w*)"
    r"\s+(?:memory\s+|storage\s+|calldata\s+)?$")

_OVERRIDE_FN = ("_msgSender", "_msgData")

# On an upgradeable contract the trusted forwarder is set in the initialiser
# (there is no constructor), so an initialiser set is the
# effectively-immutable-after-init pattern, not a live post-deploy setter — it is
# treated as acceptable, mirroring how a constructor set stays quiet. (#1887)
#
# The decisive signal for "this runs exactly once" is the OZ Initializable
# modifier (`initializer`, or `reinitializer(N)`) on the function header — NOT
# the function's name. The earlier name-prefix carve-out (a `startswith` over
# `initialize`/`init`/`setup`/...) silently swallowed ordinary runtime setters
# whose name merely *starts with* an init word (`initForwarder`, `setupRelay`,
# `initiateSwap`) and, worse, an *unprotected* `initialize()` with no modifier —
# a public setter anyone can call to reset the forwarder — hiding a real
# erc2771-mutable-forwarder hazard (a false negative). Requiring the modifier is
# what keeps those firing while a genuinely-guarded initialiser (whatever its
# name) stays quiet, preserving the #1887 fix.
_INIT_MODIFIER_RE = re.compile(r"\b(?:reinitializer|initializer)\b")


def _signature_modifiers(unit: str) -> str:
    """The modifier region of a function *unit* (its full text): the slice
    between the parameter list's closing ``)`` and the body-opening ``{`` (e.g.
    ``external initializer``). Isolating it means an ``initializer`` token in a
    parameter name, the return clause, the body, or the function's own name is
    never mistaken for the modifier."""
    open_paren = unit.find("(")
    if open_paren == -1:
        return ""
    depth = 0
    k = open_paren
    n = len(unit)
    while k < n:
        c = unit[k]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                break
        k += 1
    brace = unit.find("{", k)
    return unit[k + 1:brace] if brace != -1 else unit[k + 1:]


def _is_initializer(unit: str) -> bool:
    """True only for a genuine one-time initialiser: the function *unit* carries
    an OZ ``initializer`` / ``reinitializer`` modifier. A matching *name* alone is
    deliberately not enough — an unprotected ``initialize`` with no modifier is a
    live post-deploy setter, and names like ``initiateSwap`` / ``setupRelay``
    merely start with an init word."""
    return bool(_INIT_MODIFIER_RE.search(_signature_modifiers(unit)))


def _has_length_guard(body: str) -> bool:
    """True when the function *body* bounds the calldata length before slicing
    the appended sender off it.

    The bound counts however it is spelled: on ``msg.data.length``, on a local
    alias of it, or on ``calldatasize()`` — and against *anything*, not only a
    numeric literal. Insisting on a literal right-hand side
    (``msg.data.length >= 20``, the old test) made the canonical OpenZeppelin
    v5.x guard invisible: v5 hoists the length into a local and compares it to a
    virtual suffix length (``calldataLength >= contextSuffixLength``), so verbatim
    upstream ``ERC2771Context`` fired ``erc2771-msgsender-no-length-guard`` on
    *both* overrides — a false alarm on the very code the detector holds up as
    correct. A comparison, not a subtraction, is required, so the slice's own
    ``calldataLength - contextSuffixLength`` never counts as its own guard.
    (#2564)
    """
    if _CALLDATASIZE_GUARD_RE.search(body):
        return True
    terms = [r"msg\.data\.length"]
    terms += [re.escape(a) for a in _LENGTH_ALIAS_RE.findall(body)]
    for term in terms:
        if re.search(rf"{term}\s*{_CMP}\s*{_OPERAND}", body):
            return True
        if re.search(rf"{_OPERAND}\s*{_CMP}\s*{term}", body):
            return True
    return False


@dataclass(frozen=True)
class Erc2771Issue:
    """An ERC-2771 trusted-forwarder / context-spoofing exposure."""

    shape: str  # erc2771-mixed-identity | erc2771-mutable-forwarder
    #             | erc2771-msgsender-no-length-guard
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


def _func_units(text: str) -> list[tuple[str, str, int]]:
    """Return (name, full-snippet-including-signature, 1-based line) per
    function definition (declarations without a body are skipped)."""
    out: list[tuple[str, str, int]] = []
    for m in _FUNC_RE.finditer(text):
        brace = text.find("{", m.end())
        semi = text.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        depth, j = 0, brace
        while j < len(text):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        out.append((m.group(1), text[m.start():j + 1],
                    text.count("\n", 0, m.start()) + 1))
    return out


def find_erc2771_issues(sources: list[tuple[str, str]]) -> list[Erc2771Issue]:
    """Flag ERC-2771 trusted-forwarder context-spoofing hazards."""
    issues: list[Erc2771Issue] = []
    for path, raw in sources:
        # Strip comments + string literals before matching so a forwarder
        # assignment, a `msg.sender ==` gate, or an ERC-2771 scope marker parked
        # in a comment/string is not mistaken for live code (e.g. a
        # `// forwarder = x` note wrongly firing the High
        # `erc2771-mutable-forwarder`). Offsets are preserved, so every reported
        # line stays correct. (#1887)
        text = strip_noncode(raw)
        if not _SCOPE_RE.search(text):
            continue

        for name, body, line in _func_units(text):
            # 1. Inconsistent identity: the same function reads the meta-tx
            #    sender with _msgSender() but authorizes with a raw msg.sender
            #    equality. (The override itself legitimately mentions both.)
            if (name not in _OVERRIDE_FN
                    and _MSGSENDER_CALL_RE.search(body)
                    and _RAW_SENDER_AUTH_RE.search(body)):
                mc = _RAW_SENDER_AUTH_RE.search(body)
                assert mc is not None  # guarded by the search() above
                issues.append(Erc2771Issue(
                    "erc2771-mixed-identity", path,
                    line + body.count("\n", 0, mc.start()),
                    f"function {name}",
                    f"{name} mixes `_msgSender()` with a raw `msg.sender` "
                    "authorization check in the same path; the ERC-2771 sender "
                    "and the direct caller are treated as the same principal in "
                    "one branch and different in another, so a spoofed "
                    "`_msgSender()` bypasses the `msg.sender` gate (or the "
                    "forwarder inherits the user's authority) — authorize "
                    "consistently on `_msgSender()`"))

            # 2. Settable/over-trusted forwarder: a non-constructor function
            #    assigns the trusted-forwarder address (constructors are not
            #    matched by _FUNC_RE, so an `immutable` set only in the
            #    constructor stays quiet). A set inside a genuine one-time
            #    initialiser — one carrying an OZ `initializer`/`reinitializer`
            #    modifier — is the effectively-immutable-after-init pattern, not a
            #    live post-deploy setter, so it is likewise treated as acceptable
            #    and does not fire this shape. An init-*looking* name with no such
            #    modifier (an unprotected `initialize`, or a runtime setter like
            #    `initForwarder`/`setupRelay`) is NOT carved out. (#1887)
            for am in (() if _is_initializer(body)
                       else _FORWARDER_ASSIGN_RE.finditer(body)):
                if _DECL_PREFIX_RE.search(body[max(0, am.start(1) - 60):
                                               am.start(1)]):
                    continue  # a local declaration, not a state write
                issues.append(Erc2771Issue(
                    "erc2771-mutable-forwarder", path,
                    line + body.count("\n", 0, am.start()),
                    f"function {name}",
                    f"{name} sets the trusted forwarder ({am.group(1)}) after "
                    "deployment; a mutable/settable forwarder that is later "
                    "compromised or attacker-set appends an arbitrary sender to "
                    "the calldata, so every `_msgSender()` becomes "
                    "attacker-controlled — fix the forwarder as `immutable` in "
                    "the constructor or gate the setter behind strong "
                    "governance"))
                break  # one finding per function is enough

            # 3. Unbounded override: a _msgSender()/_msgData() override slices
            #    the appended calldata with no minimum-length guard — in any of
            #    the spellings _has_length_guard recognises, including the OZ v5
            #    hoisted-local form. (#2564)
            if (name in _OVERRIDE_FN
                    and _CALLDATA_SLICE_RE.search(body)
                    and not _has_length_guard(body)):
                issues.append(Erc2771Issue(
                    "erc2771-msgsender-no-length-guard", path, line,
                    f"function {name}",
                    f"{name} reads the appended sender off calldata without a "
                    "minimum-length guard (`msg.data.length >= 20`); a direct, "
                    "un-forwarded call with short calldata makes the "
                    "attacker-shaped trailing bytes the recovered sender — guard "
                    "the slice on the calldata length"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "access-control-bypass"
_META = {
    "erc2771-mixed-identity": ("high", "medium"),
    "erc2771-mutable-forwarder": ("high", "medium"),
    "erc2771-msgsender-no-length-guard": ("medium", "medium"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_erc2771_issues(sources):
        sev, conf = _META.get(issue.shape, ("medium", "medium"))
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
        tool="erc2771-scan", command="audit-core erc2771-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
