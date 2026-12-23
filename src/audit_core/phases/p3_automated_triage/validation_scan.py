"""Phase 3 - Input-validation pass.

Two cheap, high-frequency omissions: a setter or constructor that stores an
address argument without a zero-address guard (a zero owner / feed / recipient
bricks the contract or burns funds), and an unbounded `type(uint256).max`
approval that leaves an infinite allowance outstanding. Source-level pass, folds
into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._grouping import one_per_contract
from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

_FUNC_RE = re.compile(r"\b(?:function\s+(\w+)|(constructor))\s*\(")
_SETTER_NAME_RE = re.compile(
    r"^(?:set|update|change|initialize|initialise|__?init|configure|register|add)",
    re.IGNORECASE)
# An address parameter: allow an array marker (``address[] validators``) and an
# optional data location (``memory`` / ``calldata`` / ``storage``) between the
# type and the name, so reference-type address params are not missed.
_ADDR_PARAM_RE = re.compile(
    r"\baddress\b(?:\s+payable)?(?:\s*\[\s*\])?"
    r"(?:\s+(?:memory|calldata|storage))?\s+(\w+)")
_ZERO_ADDR_RE = re.compile(r"address\(0\)|address\(0x0\)")
# ``approve`` and its allowance-setting relatives -- OZ SafeERC20 ``safeApprove``
# / ``forceApprove``, the internal ``_approve``, and the ``token.approve`` method
# form. A leading-word-boundary lookbehind (``(?<!\w)`` rather than ``\b``) so a
# ``safe`` / ``force`` / ``_`` prefix or a ``.`` receiver does not defeat the
# match, and IGNORECASE so ``safeApprove``'s capital ``A`` still matches.
_INF_APPROVE_RE = re.compile(
    r"(?<!\w)(?:safe|force)?_?approve\s*\([^;]*"
    r"(?:type\s*\(\s*uint256\s*\)\s*\.\s*max|"
    r"2\s*\*\*\s*256|uint256\s*\(\s*-\s*1\s*\))",
    re.IGNORECASE)


@dataclass(frozen=True)
class ValidationIssue:
    """An input-validation exposure."""

    shape: str      # missing-zero-address-check | unbounded-approval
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


@dataclass(frozen=True)
class _Func:
    name: str
    params: str
    mods: str
    body: str
    line: int


def _functions(text: str) -> list[_Func]:
    funcs: list[_Func] = []
    for m in _FUNC_RE.finditer(text):
        name = m.group(1) or "constructor"
        paren = text.find("(", m.end() - 1)
        depth, j = 0, paren
        while j < len(text):
            if text[j] == "(":
                depth += 1
            elif text[j] == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        brace = text.find("{", j)
        semi = text.find(";", j)
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        mods = text[j + 1:brace]
        depth, k = 0, brace
        while k < len(text):
            if text[k] == "{":
                depth += 1
            elif text[k] == "}":
                depth -= 1
                if depth == 0:
                    break
            k += 1
        funcs.append(_Func(name, text[paren + 1:j], mods, text[brace:k + 1],
                           text.count("\n", 0, m.start()) + 1))
    return funcs


def _reachable(f: _Func) -> bool:
    return f.name == "constructor" or "external" in f.mods or "public" in f.mods


def _param_guarded(f: _Func, param: str) -> bool:
    """True when *param*'s zero-address check is delegated off the inline body.

    The body scan only sees an inline ``address(0)`` guard; two idioms put the
    check elsewhere and must not be reported as a missing check: a guard
    **modifier** that takes the parameter (``setFeed(address feed) nonZero(feed)``),
    or a body that hands the parameter to an **internal helper**
    (``_setFeed(feed)``) instead of storing it here -- the helper owns the guard.
    A helper that runs *beside* a direct store (``feed = feed_; _afterSet(feed_);``)
    is only a hook, so it is not treated as delegation.
    """
    name = re.escape(param)
    # Only a GUARD-named modifier that takes the parameter counts as an external
    # check — a base-constructor call (`ERC20(name_)`) or an authorization
    # modifier (`onlyOwner`) that merely mentions the name must not suppress a
    # genuinely missing zero-check. (re-review of #1908)
    if re.search(
            rf"\b(?:non[_ ]?zero|not[_ ]?zero|valid(?:address)?|non[_ ]?null"
            rf"|not[_ ]?null|require[_ ]?non[_ ]?zero)\w*\s*\(\s*{name}\b",
            f.mods, re.I):
        return True
    # Delegation only counts when the parameter is handed to a *setter*-named
    # helper that owns the store; a plain check/log hook (`_afterSet(x)`) beside a
    # real store is not delegation. Recognise `.push(x)` and index-assign stores
    # too, not just `= … x`, so a store into an array/mapping still counts.
    passed_to_helper = re.search(
        rf"\b_(?:set|update|change|init\w*|configure|register|add)\w*\s*\("
        rf"[^;{{}}]*\b{name}\b", f.body, re.I)
    return bool(passed_to_helper and not _param_stored(f, param))


# A plain `=` assignment (not ==, !=, <=, >=, =>, +=, ...).
_TOP_LEVEL_ASSIGN_RE = re.compile(r"(?<![=!<>+\-*/%&|^])=(?![=>])")
# An LHS that declares a *local* rather than naming a state slot: a tuple
# destructuring, or a `<type> <name>` pair with an optional data location.
_LOCAL_DECL_LHS_RE = re.compile(
    r"^\(|^[A-Za-z_]\w*(?:\[\s*\])?\s+(?:memory\s+|storage\s+|calldata\s+)?"
    r"[A-Za-z_]\w*$")


def _param_stored(f: _Func, param: str) -> bool:
    """True when *param* is actually written to storage in this body.

    The rationale text has always claimed the function "stores an address
    argument", but nothing verified it: any reachable setter-named function with
    an address parameter and no literal ``address(0)`` fired, so the verbatim
    UniswapV2Router02 ``addLiquidity`` — which stores nothing at all — was
    reported. A missing-check finding that names a store that does not exist
    costs the auditor exactly as much as a missed bug. (#2647)
    """
    name = re.escape(param)
    # `.push(param)` — an array store.
    if re.search(rf"\.push\s*\(\s*(?:[A-Za-z_]\w*\s*\(\s*)?{name}\s*\)?\s*\)", f.body):
        return True
    for stmt in re.split(r"[;{}]", f.body):
        eq = _TOP_LEVEL_ASSIGN_RE.search(stmt)
        if not eq:
            continue
        lhs, rhs = stmt[:eq.start()].strip(), stmt[eq.end():].strip()
        if _LOCAL_DECL_LHS_RE.match(lhs):
            continue          # `address pair = …` / `(a, b) = …` — a local, not a store
        # The param supplies the mapping *key*: `isValidator[validators[i]] =
        # true` stores it as surely as an rvalue would. (#1908)
        if re.search(rf"\[[^\]]*\b{name}\b", lhs):
            return True
        # The param IS the assigned value (bare, or wrapped in a cast). Merely
        # appearing as an argument to the call on the right —
        # `(a, b) = _addLiquidity(tokenA, …)` — is not a store; reading it as one
        # is what made the verbatim UniswapV2Router02 fire. (#2647)
        if re.fullmatch(rf"(?:[A-Za-z_]\w*\s*\(\s*)?{name}\s*\)?", rhs):
            return True
    return False


def _delegates_to_base_ctor(f: _Func, param: str) -> bool:
    """True when an empty-bodied constructor hands *param* to a base initialiser.

    ``constructor(address initialOwner) Ownable(initialOwner) {}`` stores nothing
    here — the base owns both the store and the guard. (#2647)
    """
    if f.name != "constructor" or f.body.strip("{} \t\r\n"):
        return False
    return re.search(rf"\b[A-Z]\w*\s*\([^;{{}}]*\b{re.escape(param)}\b", f.mods) \
        is not None


def _zero_guarded(f: _Func, param: str) -> bool:
    """True when ``address(0)`` is compared against *param* specifically.

    The old test was body-wide, so a guard on one parameter silently cleared
    every other address parameter of the same function. Require the zero literal
    and the parameter to meet in one statement. (#2803)
    """
    name = re.escape(param)
    for stmt in re.split(r"[;{}]", f.body):
        if _ZERO_ADDR_RE.search(stmt) and re.search(rf"\b{name}\b", stmt):
            return True
    return False


def find_validation_issues(sources: list[tuple[str, str]]) -> list[ValidationIssue]:
    """Flag unchecked address inputs and unbounded approvals."""
    issues: list[ValidationIssue] = []
    for path, raw in sources:
        # Blank comments/strings first: an ``address(0)`` guard that lives only
        # in a comment must not mask a genuinely missing check, and an
        # ``approve(`` / ``function`` token inside a comment or string must not
        # read as live code. strip_noncode replaces each span with same-length
        # spaces (newlines kept), so every offset -- and the line numbers
        # _functions / _line_of report -- is unchanged.
        text = strip_noncode(raw)
        for f in _functions(text):
            is_setter = f.name == "constructor" or _SETTER_NAME_RE.match(f.name)
            if not (is_setter and _reachable(f)):
                continue
            # Every address parameter, not just the first: a guard on one used
            # to clear all the others in the same function. (#2803)
            for param in _ADDR_PARAM_RE.findall(f.params):
                if not _param_stored(f, param):
                    continue          # nothing is stored — no store to guard (#2647)
                if _zero_guarded(f, param) or _param_guarded(f, param):
                    continue
                if _delegates_to_base_ctor(f, param):
                    continue
                issues.append(ValidationIssue(
                    "missing-zero-address-check", path, f.line,
                    f"{'constructor' if f.name == 'constructor' else 'function ' + f.name}",
                    f"stores an address argument ({param}) with no "
                    "address(0) guard; a zero owner / feed / recipient bricks the "
                    "contract or burns funds"))

        for m in _INF_APPROVE_RE.finditer(text):
            issues.append(ValidationIssue(
                "unbounded-approval", path, _line_of(text, m.start()),
                m.group(0).strip()[:80], "unbounded (infinite) approval; the "
                "allowance stays outstanding and is drainable if the spender is "
                "later compromised, approve the exact amount needed"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "input-validation"
_META = {
    "missing-zero-address-check": ("medium", "medium"),
    "unbounded-approval": ("low", "low"),
}


def _parameter(finding: StaticAnalysisFinding) -> str:
    m = re.search(r"address argument \((\w+)\)", finding.description)
    return m.group(1) if m else ""


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_validation_issues(sources):
        sev, conf = _META.get(issue.shape, ("medium", "medium"))
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity=sev, file=issue.file, line=issue.line,
            description=f"[{_TAG}] {issue.rationale}", confidence=conf))
    return one_per_contract(out, sources, frozenset({"missing-zero-address-check"}), _parameter)


def scan_repo(repo: Path) -> list[StaticAnalysisFinding]:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    return scan_findings(gather_sources(Path(repo)))


def fold_into_static_analysis(
    existing: dict | None, findings: list[StaticAnalysisFinding],
) -> dict:
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.append(asdict(StaticAnalysisRun(
        tool="validation-scan", command="audit-core validation-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
