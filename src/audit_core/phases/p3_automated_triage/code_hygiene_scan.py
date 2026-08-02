"""Phase 3 - Code-hygiene & linting pass (taxonomy class 34).

Class 34 (Code Hygiene & Linting) is low-severity individually but heavily
represented in real audit reports. Most of its rows are *already* produced by
the wrapped Slither / Solhint / Aderyn / SMTChecker passes normalized in
Phase 3.1 — they just were not surfaced as a first-class audit-core class. This
module does two things:

* **Normalization (rows 34.1, 34.2, 34.4, 34.5, 34.7, 34.8).** It routes the
  already-produced wrapped-tool findings (Slither ``dead-code`` / ``unused-state``
  / ``unused-return`` / ``events-access`` / ``events-maths`` /
  ``deprecated-standards`` / ``assert-state-change``, Solhint style / naming, and
  SMTChecker ``assert`` targets) into a single ``code-hygiene`` view. It does not
  re-run or re-implement those detectors; it tags and deduplicates their output.

* **Two dedicated pattern-matches (rows with no wrapped-tool backing).**
  - **34.3 evaluation-order-dependent statements** — a side-effecting
    sub-expression (``i++`` / ``--i``) whose result depends on the unspecified
    evaluation order of a single statement (``a[i++] = a[i++]``, ``f(i, i++)``,
    ``x = i++ + i++``).
  - **34.6 hardcoded constants / magic numbers** — inline addresses / magic
    thresholds with no named ``constant`` / ``immutable``.

Everything here is deliberately **LOW severity** so it does not pollute the
critical / high triage lanes. (#1592)
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

# ════════════════════════════════════════════════════════════════════════════
# Part (b) — dedicated pattern detectors (34.3, 34.6)
# ════════════════════════════════════════════════════════════════════════════

@dataclass(frozen=True)
class CodeHygieneIssue:
    """A low-severity code-hygiene finding."""

    shape: str  # code-hygiene-eval-order | code-hygiene-magic-number
    #             | code-hygiene-hardcoded-address
    row: str    # taxonomy row, e.g. "34.3"
    file: str
    line: int
    snippet: str
    rationale: str

    def to_dict(self) -> dict:
        return {
            "shape": self.shape,
            "row": self.row,
            "file": self.file,
            "line": self.line,
            "snippet": self.snippet,
            "rationale": self.rationale,
        }


# -- 34.3 evaluation-order-dependent statements ------------------------------

# A pre- or post- increment / decrement of a bare identifier.
_PRE_MUT_RE = re.compile(r"(?:\+\+|--)\s*([A-Za-z_]\w*)")
_POST_MUT_RE = re.compile(r"([A-Za-z_]\w*)\s*(?:\+\+|--)")


def _ternary_segments(stmt: str) -> list[tuple[int, str]]:
    """Split a statement into ternary-branch segments (offset-in-``stmt``, text).

    A ``cond ? then : else`` expression has three regions, delimited by the ``?``
    (condition | then) and its matching ``:`` (then | else). The ``then`` and
    ``else`` branches are mutually exclusive — only one executes — so a side
    effect on the same var in two different branches (``cond ? a[i++] : b[i++]``)
    must **not** be counted together; splitting there keeps them apart.

    Only *ternary* colons may split. A ``:`` that pairs with a preceding unmatched
    ``?`` at the same bracket depth closes a ternary; every other colon —
    Solidity named-call-argument / struct-initializer syntax (``g({a: x, b: y})``)
    or a calldata-slice (``data[4:8]``) — is left in place. Splitting on those
    would scatter a single argument list's side effects into separate segments and
    hide a real double side effect (``g({a: i++, b: i++})``).

    Each returned segment carries its start offset within *stmt* so the reported
    line stays exact. A statement with no ternary yields a single segment
    identical to the input.
    """
    # Offsets of the delimiters that actually bound ternary regions: every ``?``
    # (only ever a ternary in Solidity) and only those ``:`` that close a still-
    # open ``?`` at the same bracket depth.
    cut_points: list[int] = []
    depth = 0                     # ()/[]/{} nesting depth
    open_q: list[int] = []        # bracket depths of unmatched ``?``s
    for i, ch in enumerate(stmt):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth > 0:
                depth -= 1
        elif ch == "?":
            open_q.append(depth)
            cut_points.append(i)
        elif ch == ":":
            if open_q and open_q[-1] == depth:
                open_q.pop()
                cut_points.append(i)
            # otherwise a non-ternary colon (named arg / slice) — do not split

    segments: list[tuple[int, str]] = []
    start = 0
    for cut in cut_points:
        segments.append((start, stmt[start:cut]))
        start = cut + 1
    segments.append((start, stmt[start:]))
    return segments


def find_eval_order_issues(sources: list[tuple[str, str]]) -> list[CodeHygieneIssue]:
    """Flag statements whose result depends on unspecified evaluation order.

    A single statement that mutates a variable via ``++`` / ``--`` **and** either
    mutates it a second time or reads it again in the same statement relies on
    the evaluation order the language does not guarantee across compilers /
    optimisation levels (``a[i++] = a[i++]``, ``f(i, i++)``, ``x = i++ + i++``).
    Splitting on ``;`` keeps an ordinary ``for (...; ...; i++)`` counter out of
    scope: each loop clause is its own statement.
    """
    issues: list[CodeHygieneIssue] = []
    for path, raw in sources:
        text = strip_noncode(raw, strings=True)
        offset = 0
        # Split on ``;`` and on braces so a ``for (...; ...; i++) { ... }`` update
        # clause never merges with the loop body's first statement. Each
        # delimiter is a single char, so the running offset stays exact.
        for chunk in re.split(r"[;{}]", text):
            found = False
            # A ternary's then / else branches are mutually exclusive, so a
            # ``++`` in each (``cond ? a[i++] : b[i++]``) is not a double side
            # effect — evaluate each ternary segment on its own.
            for seg_off, stmt in _ternary_segments(chunk):
                # Which vars are pre/post in/decremented in this segment, and how
                # many times.
                muts: dict[str, int] = {}
                for m in _PRE_MUT_RE.finditer(stmt):
                    muts[m.group(1)] = muts.get(m.group(1), 0) + 1
                for m in _POST_MUT_RE.finditer(stmt):
                    muts[m.group(1)] = muts.get(m.group(1), 0) + 1
                for var, n_mut in muts.items():
                    n_occ = len(re.findall(rf"\b{re.escape(var)}\b", stmt))
                    # Double side effect on the same var, or mutated *and* read
                    # again.
                    if n_mut >= 2 or (n_mut >= 1 and n_occ > n_mut):
                        rel = stmt.find(var)
                        pos = offset + seg_off + (rel if rel != -1 else 0)
                        snippet = " ".join(stmt.split())[:80]
                        issues.append(CodeHygieneIssue(
                            "code-hygiene-eval-order", "34.3", path,
                            _line_of(text, pos), snippet,
                            f"statement mutates `{var}` and relies on the "
                            "unspecified evaluation order of its side-effecting "
                            "sub-expressions (sequence-point / argument-evaluation "
                            "order is not guaranteed across compilers). Split it "
                            "into separate statements with an explicit order"))
                        found = True
                        break  # one finding per statement is enough
                if found:
                    break
            offset += len(chunk) + 1  # + the ';' that split consumed
    return issues


# -- 34.6 hardcoded constants / magic numbers --------------------------------

# A full 20-byte address literal.
_ADDRESS_RE = re.compile(r"\b0x[0-9a-fA-F]{40}\b")

# A "magic" decimal literal: >=4 digits (>=1000), scientific (`1e18`), or
# underscore-grouped (`1_000_000`). Small structural numbers (uint256, bytes32,
# address(0), `1 ether`, small loop bounds) never match.
_MAGIC_NUM_RE = re.compile(
    r"\b(?:\d{1,3}(?:_\d{3})+|\d+e\d+|\d{4,})\b")

# Lines that legitimately *name* a constant are not magic-number sites.
_NAMED_CONST_RE = re.compile(r"\b(?:constant|immutable)\b")
_DECL_CTX_RE = re.compile(r"\b(?:pragma|enum|error|event)\b")


def _is_named_constant_line(line: str) -> bool:
    return bool(_NAMED_CONST_RE.search(line) or _DECL_CTX_RE.search(line))


def find_magic_number_issues(
    sources: list[tuple[str, str]],
) -> list[CodeHygieneIssue]:
    """Flag inline addresses / magic numbers with no named constant.

    A hardcoded 20-byte address or a magic threshold sitting inline in an
    expression (rather than behind a named ``constant`` / ``immutable``) is
    brittle and un-auditable. Declarations that *do* name the constant, plus
    ``pragma`` / ``enum`` / ``error`` / ``event`` lines, are exempt.
    """
    issues: list[CodeHygieneIssue] = []
    for path, raw in sources:
        text = strip_noncode(raw, strings=True)
        for lineno, line in enumerate(text.split("\n"), start=1):
            named = _is_named_constant_line(line)
            for m in _ADDRESS_RE.finditer(line):
                if named:
                    continue
                issues.append(CodeHygieneIssue(
                    "code-hygiene-hardcoded-address", "34.6", path, lineno,
                    m.group(0),
                    "hardcoded 20-byte address inlined with no named "
                    "`constant` / `immutable`. It is brittle across deployments and "
                    "networks and hard to audit. Hoist it into a named constant"))
            if named:
                continue
            for m in _MAGIC_NUM_RE.finditer(line):
                # ``_MAGIC_NUM_RE`` is ``\b``-anchored and every alternative
                # starts with a digit, so a digit run embedded in an identifier
                # (the ``256`` in ``uint256``) can never match — no adjacency
                # guard is needed here.
                issues.append(CodeHygieneIssue(
                    "code-hygiene-magic-number", "34.6", path, lineno,
                    m.group(0),
                    f"magic number `{m.group(0)}` inlined with no named "
                    "`constant`. Thresholds and scaling factors should be named "
                    "so their intent and units are auditable"))
    return issues


def find_code_hygiene_issues(
    sources: list[tuple[str, str]],
) -> list[CodeHygieneIssue]:
    """All dedicated (non-wrapped) code-hygiene pattern issues: 34.3 + 34.6."""
    return find_eval_order_issues(sources) + find_magic_number_issues(sources)


# ════════════════════════════════════════════════════════════════════════════
# static-analysis output
# ════════════════════════════════════════════════════════════════════════════

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "code-hygiene"

# Every code-hygiene shape is deliberately LOW severity. (confidence tier)
_PATTERN_META: dict[str, tuple[str, str]] = {
    "code-hygiene-eval-order": ("low", "medium"),
    "code-hygiene-hardcoded-address": ("low", "high"),
    "code-hygiene-magic-number": ("low", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    """The dedicated pattern findings (34.3, 34.6) as StaticAnalysisFindings."""
    out: list[StaticAnalysisFinding] = []
    for issue in find_code_hygiene_issues(sources):
        sev, conf = _PATTERN_META.get(issue.shape, ("low", "low"))
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity=sev, file=issue.file, line=issue.line,
            description=f"[{_TAG} {issue.row}] {issue.rationale}", confidence=conf))
    return out


def scan_repo(repo: Path) -> list[StaticAnalysisFinding]:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    return scan_findings(gather_sources(Path(repo)))


# ════════════════════════════════════════════════════════════════════════════
# Part (a) — normalize wrapped-tool lints into the code-hygiene class
# ════════════════════════════════════════════════════════════════════════════

# Wrapped-tool detector id (Slither ``check`` / Solhint ``ruleId``) → taxonomy
# row. These findings are already produced by the wrapped passes; we only route
# and tag them, never re-run the detector.
_DETECTOR_ROW: dict[str, str] = {
    # 34.1 — misused custom errors / revert-reason hygiene (Solhint style)
    "custom-errors": "34.1",
    "reason-string": "34.1",
    "gas-custom-errors": "34.1",
    # 34.2 — insecure / missing event emission (Slither)
    "events-access": "34.2",
    "events-maths": "34.2",
    # 34.4 — dead / unreachable code / unused variables
    "dead-code": "34.4",
    "unused-state": "34.4",
    "unused-return": "34.4",
    "no-unused-vars": "34.4",
    "no-unused-import": "34.4",
    # 34.5 — unnamed / non-conventionally-named function parameters (Solhint)
    "func-param-name-mixedcase": "34.5",
    "named-parameters-mapping": "34.5",
    "no-unused-import-named": "34.5",
    # 34.7 — deprecated constructs (Slither)
    "deprecated-standards": "34.7",
    "no-deprecated": "34.7",
    # 34.8 — assert on a reachable condition (Slither / SMTChecker)
    "assert-state-change": "34.8",
}

# SMTChecker assert targets carry no stable detector id — route by description.
_ASSERT_DESC_RE = re.compile(r"\bassert(?:ion)?\b", re.IGNORECASE)

# Per-row normalized shape + human rationale.
_ROW_META: dict[str, tuple[str, str]] = {
    "34.1": ("code-hygiene-misused-custom-error",
             "custom-error / revert-reason hygiene: a custom error that carries "
             "misleading data or replaces a require with different revert "
             "semantics"),
    "34.2": ("code-hygiene-missing-event",
             "state-changing or privileged action with missing / spoofable event "
             "emission, which blinds off-chain monitoring and incident response"),
    "34.4": ("code-hygiene-dead-code",
             "dead / unreachable code, unused state variable, or unchecked "
             "return value, which hides intent and misleads the review surface"),
    "34.5": ("code-hygiene-unnamed-parameter",
             "unnamed / non-conventionally-named function parameter, which costs "
             "legibility and masks intent"),
    "34.7": ("code-hygiene-deprecated-construct",
             "deprecated construct (suicide / throw / sha3 / callcode / var / "
             "block.blockhash), which has surprising semantics or fails to compile on "
             "modern solc"),
    "34.8": ("code-hygiene-reachable-assert",
             "assert() guarding a caller-reachable condition, which burns gas on a "
             "Panic and mis-signals a should-never-happen invariant"),
}


def _row_for(finding: StaticAnalysisFinding) -> str | None:
    row = _DETECTOR_ROW.get(finding.detector)
    if row is not None:
        return row
    # SMTChecker / generic assert findings have no stable detector id.
    if _ASSERT_DESC_RE.search(finding.detector) or _ASSERT_DESC_RE.search(
            finding.description):
        return "34.8"
    return None


def normalize_findings(
    runs: list[StaticAnalysisRun],
) -> list[StaticAnalysisFinding]:
    """Route wrapped-tool lints into deduplicated LOW-severity code-hygiene
    findings.

    Reads the findings the wrapped Slither / Solhint / SMTChecker passes already
    produced (skipping any prior ``code-hygiene`` run so re-normalization is
    idempotent), maps each recognised detector onto a class-34 row, and emits one
    LOW-severity finding per ``(row, file, line)`` — so the same issue reported by
    two tools, or the raw finding itself, is not double-counted.
    """
    out: list[StaticAnalysisFinding] = []
    seen: set[tuple[str, str, int]] = set()
    for run in runs:
        if run.tool == _TAG:
            continue
        # The `smtcheck` pass now folds into this same artefact (#3313), and its
        # rows already carry an earned severity: high when solc printed a
        # counterexample, medium otherwise. Normalizing them would re-emit each
        # one as a LOW class-34.8 row at the same file:line, so one defect would
        # appear twice at two different severities. `_row_for`'s SMTChecker
        # branch stays: it still catches assert-shaped findings from the tools
        # that have no stable detector id (slither, solhint).
        if run.tool == "smtchecker":
            continue
        for f in run.findings:
            row = _row_for(f)
            if row is None:
                continue
            key = (row, f.file, f.line)
            if key in seen:
                continue
            seen.add(key)
            shape, rationale = _ROW_META[row]
            out.append(StaticAnalysisFinding(
                detector=shape, severity="low", file=f.file, line=f.line,
                description=(
                    f"[{_TAG} {row}] {rationale} "
                    f"(normalized from {run.tool}:{f.detector})"),
                confidence=f.confidence or "medium"))
    return out


def normalize_run(runs: list[StaticAnalysisRun]) -> StaticAnalysisRun:
    """Build the single ``code-hygiene`` StaticAnalysisRun from wrapped runs."""
    return StaticAnalysisRun(
        tool=_TAG,
        command="audit-core code-hygiene (normalized wrapped-tool lints)",
        pathFilters=[],
        findings=normalize_findings(runs),
    )


def fold_into_static_analysis(
    existing: dict | None, findings: list[StaticAnalysisFinding],
) -> dict:
    """Append the dedicated code-hygiene pattern run (34.3 / 34.6) to an
    artefact dict (mirrors the other source-level scan folders)."""
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.append(asdict(StaticAnalysisRun(
        tool="code-hygiene-scan", command="audit-core code-hygiene-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
