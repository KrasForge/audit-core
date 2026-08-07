"""Phase 3 - codeless-call-target pass ("phantom function call").

A low-level ``call`` / ``staticcall`` that **encodes a function invocation** (an
``abi.encode*`` payload or a ``bytes`` calldata argument), **checks the returned
success bool**, yet never verifies the target address actually has code. The EVM
returns ``success == true`` for a call to an address with **no code** and leaves
returndata empty — so the guarded ``require(ok)`` passes, any decoded return is
zero, and the caller credits a transfer / trusts a verification that never ran.

This is distinct from ``lowlevel_scan``'s unchecked-return shape: here the
success bool *is* checked. The bug is the missing existence check, which bites
whenever the target can be an EOA or an address that is not deployed on this
chain (cross-chain deploys), a user-supplied token that turns out to be an EOA,
or a post-``selfdestruct`` address. OpenZeppelin ``Address.functionCall`` and
Solady ``SafeTransferLib`` guard this explicitly for exactly this reason.

Precision gates (any one missing → silent):

* the call payload must be an **encoded function call** (``abi.encode*`` or a
  ``bytes`` variable), never an empty ``""`` (a bare ``call{value:}("")`` ETH
  send legitimately targets EOAs);
* the success bool must be **captured and checked** (``require(ok)`` / ``if
  (!ok)`` / ``assert(ok)``) — an unchecked low-level call is ``lowlevel_scan``'s
  domain, not this pass;
* the target must be a **state variable or parameter** — ``address(this)``, an
  ``immutable`` / ``constant``, and a locally ``new``-constructed contract all
  have known code and are excluded; and
* the enclosing function must carry **no** existence guard for the target
  (``target.code.length``, ``extcodesize(target)``, ``isContract(target)``, or an
  OpenZeppelin ``Address.``/``AddressUpgradeable.`` helper).

Source-level pass, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from audit_core.logic import Datalog

from ._solparse import strip_noncode

# The variable-keyed decision as a rule (Shape 1): a checked low-level call whose
# target is not `this` / an immutable-or-constant / a locally `new`-ed contract,
# and which carries no code-existence guard. Each condition is recorded as a
# site-scoped fact (pinned is file-level, newed is per-function — the site key
# preserves that scoping). (#2001)
_RULES = """
codeless(S) :- call(S), checked(S), not is_this(S), not pinned(S),
               not newed(S), not guarded(S).
"""

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")
# (bool ok[, bytes ret]) = RECV.call{...}(ARG...) — a checked-style low-level
# call whose first argument is an encoded function payload (abi.encode*) or a
# bytes variable (an identifier), never an empty string literal.
#: The receiver used to be a BARE IDENTIFIER, which excluded the detector's own
#: canonical case. A low-level call on an interface-typed variable ALWAYS needs
#: the explicit cast — `address(asset).call(...)`, `payable(x).call{value:…}(…)`
#: — so every SafeERC20-style transfer primitive was invisible. On the Mochi
#: target `CheapERC20` is what `MochiVault` moves all collateral with, and a
#: call to a codeless address returns `success == true` with empty returndata,
#: so `data.length == 0` short-circuits the require and the library reports a
#: successful transfer while zero tokens moved. Swapping the cast for a bare
#: identifier — changing nothing else — made the detector see both sites.
#:
#: A bare MEMBER-ACCESS receiver (`p.target.call(...)`) is deliberately still
#: out: two contracts in the clean EVM precision corpus dispatch a governance
#: proposal that way, and a `good` fixture that flags is a bug in the detector.
#: The cast is the shape this issue is about. (#3580)
_CALL_RE = re.compile(
    r"\(\s*bool\s+([A-Za-z_]\w*)\s*(?:,[^)]*)?\)\s*=\s*"
    r"(?:(?:address|payable)\s*\(\s*)?"
    r"([A-Za-z_]\w*)"
    r"\s*\)?\s*\.\s*(?:call|staticcall)\s*(?:\{[^}]*\})?\s*\(\s*"
    r"(abi\s*\.\s*encode\w*|[A-Za-z_]\w*)")


@dataclass(frozen=True)
class CodelessCallIssue:
    """A checked low-level call to a target with no code-existence guard."""

    shape: str      # unchecked-call-target-existence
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
    body: str
    start: int


def _functions(text: str) -> list[_Func]:
    funcs: list[_Func] = []
    for m in _FUNC_RE.finditer(text):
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
        depth, k = 0, brace
        while k < len(text):
            if text[k] == "{":
                depth += 1
            elif text[k] == "}":
                depth -= 1
                if depth == 0:
                    break
            k += 1
        funcs.append(_Func(m.group(1), text[brace:k + 1], brace))
    return funcs


def _has_existence_guard(recv: str, body: str) -> bool:
    """True if *body* checks that *recv* has code (or routes the call through an
    OpenZeppelin Address helper, which checks internally)."""
    r = re.escape(recv)
    patterns = [
        rf"\b{r}\s*\.\s*code\b",                 # recv.code.length
        rf"extcodesize\s*\(\s*{r}\b",            # assembly extcodesize(recv)
        rf"\bisContract\s*\(\s*{r}\b",           # isContract(recv)
        r"\bAddress(?:Upgradeable)?\s*\.\s*"
        r"(?:functionCall|functionStaticCall|functionCallWithValue|sendValue)\b",
    ]
    return any(re.search(p, body) for p in patterns)


def find_codeless_call_issues(
    sources: list[tuple[str, str]],
) -> list[CodelessCallIssue]:
    """Flag checked low-level calls whose target's code is never verified."""
    issues: list[CodelessCallIssue] = []
    for path, raw in sources:
        text = strip_noncode(raw)
        # Targets known to have code: file-level immutable / constant addresses.
        pinned = set(re.findall(
            r"\b(?:immutable|constant)\s+(?:public\s+|private\s+|internal\s+)?"
            r"([A-Za-z_]\w*)\s*(?:=|;)", text))
        pinned |= set(re.findall(
            r"\baddress\s+(?:public\s+|private\s+|internal\s+)?"
            r"(?:immutable|constant)\s+([A-Za-z_]\w*)", text))
        # Build the per-call-site facts; the rule decides which sites are codeless.
        # The site key (function offset + match offset) keeps newed function-scoped
        # while pinned stays file-scoped, matching the pre-migration behaviour.
        engine = Datalog().add_rules(_RULES)
        site_meta: dict[str, tuple[str, int, str]] = {}
        for f in _functions(text):
            newed = set(re.findall(r"([A-Za-z_]\w*)\s*=\s*new\b", f.body))
            for m in _CALL_RE.finditer(f.body):
                ok, recv = m.group(1), m.group(2)
                site = f"{f.start}:{m.start()}"
                engine.add_fact("call", (site,))
                if recv == "this":
                    engine.add_fact("is_this", (site,))
                if recv in pinned:
                    engine.add_fact("pinned", (site,))
                if recv in newed:
                    engine.add_fact("newed", (site,))
                # The success bool must actually be checked somewhere.
                if re.search(
                        rf"(?:require|assert)\s*\(\s*{re.escape(ok)}\b|"
                        rf"if\s*\(\s*!?\s*{re.escape(ok)}\b", f.body):
                    engine.add_fact("checked", (site,))
                if _has_existence_guard(recv, f.body):
                    engine.add_fact("guarded", (site,))
                line = text.count("\n", 0, f.start + m.start()) + 1
                site_meta[site] = (recv, line, f.name)
        model = engine.run()
        for site, (recv, line, fname) in site_meta.items():
            if not model.contains("codeless", (site,)):
                continue
            issues.append(CodelessCallIssue(
                "unchecked-call-target-existence", path, line,
                f"{recv}.call(...)",
                f"function {fname}(...) makes a checked low-level call to "
                f"'{recv}' with an encoded function payload but never "
                f"verifies '{recv}' has code; a call to a codeless address "
                f"(EOA, not-yet-deployed on this chain, post-selfdestruct) "
                f"returns success=true with empty returndata, so the "
                f"require passes against a silent no-op. Guard with "
                f"{recv}.code.length > 0 or use Address.functionCall"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "codeless-call"


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_codeless_call_issues(sources):
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity="medium", file=issue.file,
            line=issue.line, description=f"[{_TAG}] {issue.rationale}",
            confidence="low"))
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
        tool="codeless-call-scan", command="audit-core codeless-call-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
