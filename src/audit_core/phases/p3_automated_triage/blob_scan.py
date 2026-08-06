"""Phase 3 - EIP-4844 blob-opcode (``blobhash`` / ``blobbasefee``) pass.

Dencun added two opcodes whose values read like ordinary numbers but are not,
and Solidity 0.8.24 exposed both to source (``blobhash(index)`` and
``block.blobbasefee``). Until now they were touched only at the *bytecode* level
(``bytecode_evm_analysis`` decodes 0x49 / 0x4a) and by the known-exploit pattern
matcher, so a Solidity contract that used them got no dedicated triage pass. This
is the source-level sibling of ``transient_scan`` (EIP-1153) on the EVM-semantics
surface, taxonomy family 18. (#3373)

Two shapes, both anchored on the *missing guard* rather than on the opcode:

* **``blobhash-result-unchecked``.** ``BLOBHASH`` returns ``0`` for any index at
  or past the number of blob commitments in the transaction, and for a
  transaction carrying no blobs at all. It does not revert. So a contract that
  indexes a fixed slot (``blobhash(0)``), or a caller-supplied index, or iterates
  a hardcoded blob count, and then uses the result without testing it for zero,
  records ``bytes32(0)`` as a legitimate versioned hash: a DA/batch commitment is
  stored for a blob that was never posted, and a later "commitment matches" check
  passes against an empty slot. The fixed-blob-count assumption named in #3373 is
  the same defect seen from the loop side, because a loop over a constant bound
  is safe exactly when it stops on the zero return, which is what this shape
  requires.
* **``blobbasefee-unbounded-value``.** ``block.blobbasefee`` is a market price on
  its own EIP-4844 exponential curve, moving independently of the execution base
  fee, and an attacker who profits from a high reading can pay to push it there.
  Feeding it straight into an outflow (a poster reimbursement, a refund, a stored
  fee) with no cap turns a price spike into a drain of the paying contract.

Precision gates, any one of which missing means silence:

* the file must actually touch a blob opcode, so ordinary contracts are never
  parsed at all;
* for ``blobhash``, the return must be *used* (a bare discarded call is not a
  finding) and the enclosing function must contain no comparison of any blobhash
  result. Any comparison counts as a guard, not only a literal ``!= 0``, because
  ``require(blobhash(i) == expectedHash)`` really does reject the zero return and
  flagging it would be a false positive; and
* for ``blobbasefee``, the value must reach a value sink: an ETH send, a return
  from a money-named function, a write into money-named storage, or a money-named
  local that something later spends, returns or stores. A local that is only
  logged (``emit BlobFee(fee)``) is telemetry, not a value path. And the enclosing
  function must carry no bound. The bound vocabulary is deliberately over-broad: a
  missed cap costs one false negative, a phantom cap costs a false positive, and
  this pass sits on the false-positive-averse side.

Compiler-free source-level pass. Folds into ``static-analysis.json``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")

# Fingerprint gate: does the file mention a blob opcode at all. Solidity spells
# them `blobhash(i)` / `block.blobbasefee`, Yul spells them `blobhash(i)` /
# `blobbasefee()`; the bare identifiers cover both forms.
_SCOPE_RE = re.compile(r"\bblobhash\b|\bblobbasefee\b")

_BLOBHASH_RE = re.compile(r"\bblobhash\s*\(")
_BLOBBASEFEE_RE = re.compile(r"\bblock\s*\.\s*blobbasefee\b|\bblobbasefee\s*\(\s*\)")

# `name = blobhash(` / `let name := blobhash(` immediately before the call. The
# lookbehind rejects `==`, `!=`, `<=`, `>=` and the compound assignments, so a
# *comparison* against a blobhash result is never mis-read as a binding (which
# would have made every guarded call look like an unguarded one).
_ASSIGN_TAIL_RE = re.compile(r"([A-Za-z_]\w*)\s*(?::=|(?<![=!<>+\-*/%&|^])=(?!=))\s*$")

# Any comparison of a blobhash result written inline, e.g.
# `require(blobhash(i) != bytes32(0))` or `if (0 == blobhash(0))`.
_INLINE_CMP_RE = re.compile(
    r"\bblobhash\s*\([^()]*\)\s*(?:==|!=|>=|<=|>|<)"
    r"|(?:==|!=|>=|<=|>|<)\s*blobhash\s*\(")

# A `;`, `{` or `}` immediately before the call means the call is a statement on
# its own, so its return value is discarded and there is nothing to mis-trust.
# Kept as a tuple rather than a string because `"" in ";{}"` is True in Python,
# which would silently classify a start-of-body match as a discarded statement.
_STATEMENT_HEAD = (";", "{", "}")

# Solidity / Yul noise that must not be mistaken for the assignment target.
_TYPE_WORDS = frozenset({
    "uint", "uint8", "uint16", "uint32", "uint64", "uint128", "uint256",
    "int", "int256", "bytes", "bytes32", "address", "bool", "string",
    "memory", "storage", "calldata", "public", "private", "internal",
    "external", "constant", "immutable", "let", "var", "unchecked", "return",
})

# The assignment target (or the enclosing function) reads as money, so a
# blobbasefee-derived value flowing into it is a price, not telemetry.
_VALUE_NAME_RE = re.compile(
    r"fee|cost|price|charge|refund|reimburs|premium|payment|payout|amount"
    r"|owed|due|reward|subsid|compensat|bounty|rebate", re.IGNORECASE)

# An ETH outflow in the same statement as the blobbasefee read.
_SEND_RE = re.compile(r"\.\s*(?:transfer|send)\s*\(|\.\s*call\s*\{[^}]*value")

# A bound on the value. Over-broad on purpose (see the module docstring): a
# `min(` / `max(` call, a `clamp`, or any identifier carrying a cap / limit /
# ceiling word. Bare lowercase `min` is admitted only in call form, because
# `admin` contains it and crediting `onlyAdmin` as a price cap would be wrong.
_BOUND_RE = re.compile(
    r"\b(?:Math\s*\.\s*)?(?:min|max)\s*\("
    r"|\bclamp\w*\s*\("
    r"|\b\w*(?:MAX|Max|max|CAP|Cap|cap|LIMIT|Limit|limit|CEIL|Ceil|MIN|Min)\w*\b")


@dataclass(frozen=True, slots=True)
class BlobIssue:
    """A single EIP-4844 blob-opcode exposure."""

    shape: str      # blobhash-result-unchecked | blobbasefee-unbounded-value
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


def _func_bodies(text: str) -> list[tuple[str, str, int]]:
    """Each function's ``(name, body-with-braces, offset of the opening brace)``.

    The brace offset anchors finding lines exactly even when the signature spans
    several lines, which adding a body-relative line count to the ``function``
    keyword's own line would not.
    """
    out: list[tuple[str, str, int]] = []
    for m in _FUNC_RE.finditer(text):
        brace = text.find("{", m.end())
        semi = text.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue  # a declaration with no body (interface / abstract)
        depth, j = 0, brace
        while j < len(text):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        out.append((m.group(1), text[brace:j + 1], brace))
    return out


def _prev_nonspace(text: str, pos: int) -> str:
    j = pos - 1
    while j >= 0 and text[j].isspace():
        j -= 1
    return text[j] if j >= 0 else ""


def _statement_of(body: str, pos: int) -> str:
    """The single statement of *body* that contains offset *pos*."""
    start = max(body.rfind(c, 0, pos) for c in _STATEMENT_HEAD) + 1
    end = body.find(";", pos)
    return body[start:end if end != -1 else len(body)]


def _assign_target(stmt: str) -> tuple[str | None, bool]:
    """``(assigned identifier, is-a-local-declaration)`` for *stmt*.

    ``uint256 cost = ...`` yields ``("cost", True)``, ``owed[p] += ...`` yields
    ``("owed", False)``, and a bare expression yields ``(None, False)``. The
    declaration flag matters because a *stored* fee is spent by definition, while
    a fresh local is only a value path once something spends it.
    """
    m = re.search(r"(?<![=!<>+\-*/%&|^])(?:[-+*/%]?=|:=)(?!=)", stmt)
    if not m:
        return None, False
    idents = re.findall(r"[A-Za-z_]\w*", stmt[:m.start()])
    declaration = bool(idents) and idents[0] in _TYPE_WORDS
    for ident in idents:
        if ident not in _TYPE_WORDS:
            return ident, declaration
    return None, False


def _is_spent(body: str, target: str) -> bool:
    """Does *body* actually spend, return or store *target* anywhere?

    A blobbasefee-derived local that is only logged (``emit BlobFee(fee)``) is
    telemetry, not a value path, and flagging it would be a false positive. The
    declaration itself cannot satisfy this: every branch requires *target* on the
    right-hand side or inside a call, and the declaration has it on the left.
    """
    t = re.escape(target)
    return bool(re.search(
        rf"\.\s*(?:transfer|send)\s*\([^;]*\b{t}\b"          # to.transfer(fee)
        rf"|value\s*:\s*[^;)}}]*\b{t}\b"                     # call{value: fee}
        rf"|\breturn\b[^;]*\b{t}\b"                          # return fee
        rf"|\b\w+\s*(?:\[[^\]]*\])*\s*(?:=|[-+]=)\s*[^;]*\b{t}\b",  # owed += fee
        body))


def _blobhash_issues(path: str, text: str) -> list[BlobIssue]:
    """One finding per function that consumes a blobhash return with no check."""
    issues: list[BlobIssue] = []
    for name, body, brace in _func_bodies(text):
        sites = list(_BLOBHASH_RE.finditer(body))
        if not sites:
            continue

        # Every local bound to a blobhash return in this body. A comparison of
        # any one of them is what proves the "no such blob" case was considered.
        bound: set[str] = set()
        used: list[re.Match[str]] = []
        for m in sites:
            if _prev_nonspace(body, m.start()) in _STATEMENT_HEAD:
                continue  # `blobhash(0);` alone - the return is discarded
            used.append(m)
            tail = _ASSIGN_TAIL_RE.search(body[:m.start()])
            if tail:
                bound.add(tail.group(1))
        if not used:
            continue

        guarded = bool(_INLINE_CMP_RE.search(body))
        for var in bound:
            v = re.escape(var)
            if re.search(rf"\b{v}\s*(?:==|!=|>=|<=|>|<)"
                         rf"|(?:==|!=|>=|<=|>|<)\s*{v}\b", body):
                guarded = True
                break
        if guarded:
            continue

        first = used[0]
        issues.append(BlobIssue(
            "blobhash-result-unchecked", path,
            _line_of(text, brace + first.start()), "blobhash(...)",
            f"{name} consumes a blobhash(...) return without ever testing it "
            f"for zero. BLOBHASH does not revert: it yields bytes32(0) for any "
            f"index at or past the transaction's blob count, and for a "
            f"transaction that carries no blobs at all, so an absent blob is "
            f"recorded and later trusted as a valid versioned hash. Require the "
            f"result to be non-zero, or stop the loop on the zero return, "
            f"before using it"))
    return issues


def _blobbasefee_issues(path: str, text: str) -> list[BlobIssue]:
    """One finding per function that spends an unbounded blobbasefee."""
    issues: list[BlobIssue] = []
    for name, body, brace in _func_bodies(text):
        for m in _BLOBBASEFEE_RE.finditer(body):
            stmt = _statement_of(body, m.start())
            target, declared = _assign_target(stmt)
            named_value = (target is not None
                           and bool(_VALUE_NAME_RE.search(target))
                           and (not declared or _is_spent(body, target)))
            sink = (
                named_value
                or (stmt.lstrip().startswith("return")
                    and bool(_VALUE_NAME_RE.search(name)))
                or bool(_SEND_RE.search(stmt))
            )
            if not sink:
                continue  # telemetry (an event, a view) rather than a value path
            if _BOUND_RE.search(body):
                continue
            if target and re.search(
                    rf"\b{re.escape(target)}\s*(?:<=|<|>=|>)"
                    rf"|(?:<=|<|>=|>)\s*{re.escape(target)}\b", body):
                continue
            issues.append(BlobIssue(
                "blobbasefee-unbounded-value", path,
                _line_of(text, brace + m.start()), "block.blobbasefee",
                f"{name} prices a value path directly off block.blobbasefee "
                f"with no cap. The blob base fee follows its own EIP-4844 "
                f"exponential market, independent of the execution base fee, "
                f"and an attacker who profits from a high reading can pay to "
                f"push it there, so one spike scales the payout and drains the "
                f"paying contract. Clamp the derived amount to a configured "
                f"maximum, or price against a smoothed reading"))
            break  # one finding per function is enough to route the review
    return issues


def find_blob_issues(sources: list[tuple[str, str]]) -> list[BlobIssue]:
    """Return every EIP-4844 blob-opcode issue across ``(path, text)`` sources.

    Graceful degradation: a ``None`` source list, a malformed row, or a non-text
    body is skipped rather than raised, so bad upstream input never takes the
    phase down.
    """
    issues: list[BlobIssue] = []
    for entry in sources or ():
        if not isinstance(entry, (tuple, list)) or len(entry) != 2:
            continue
        path, raw = entry
        if not isinstance(raw, str):
            continue
        # Blank comments and string literals first (offset-preserving), so a
        # `// blobhash(0)` note cannot manufacture a finding and a
        # `// require(h != 0)` note cannot suppress one.
        text = strip_noncode(raw)
        if not _SCOPE_RE.search(text):
            continue
        issues.extend(_blobhash_issues(str(path), text))
        issues.extend(_blobbasefee_issues(str(path), text))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "eip4844-blob"
_META: dict[str, tuple[str, str]] = {
    "blobhash-result-unchecked": ("medium", "medium"),
    "blobbasefee-unbounded-value": ("medium", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_blob_issues(sources):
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
    data = dict(existing) if isinstance(existing, dict) else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.append(asdict(StaticAnalysisRun(
        tool="blob-scan", command="audit-core blob-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
