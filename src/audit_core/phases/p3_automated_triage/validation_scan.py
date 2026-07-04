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

_FUNC_RE = re.compile(r"\b(?:function\s+(\w+)|(constructor))\s*\(")
_SETTER_NAME_RE = re.compile(
    r"^(?:set|update|change|initialize|initialise|__?init|configure|register|add)",
    re.IGNORECASE)
_ADDR_PARAM_RE = re.compile(r"\baddress\b(?:\s+payable)?\s+(\w+)")
_ZERO_ADDR_RE = re.compile(r"address\(0\)|address\(0x0\)")
_INF_APPROVE_RE = re.compile(
    r"\bapprove\s*\([^;]*(?:type\s*\(\s*uint256\s*\)\s*\.\s*max|"
    r"2\s*\*\*\s*256|uint256\s*\(\s*-\s*1\s*\))")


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


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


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


def find_validation_issues(sources: list[tuple[str, str]]) -> list[ValidationIssue]:
    """Flag unchecked address inputs and unbounded approvals."""
    issues: list[ValidationIssue] = []
    for path, text in sources:
        for f in _functions(text):
            is_setter = f.name == "constructor" or _SETTER_NAME_RE.match(f.name)
            addr_params = _ADDR_PARAM_RE.findall(f.params)
            if (is_setter and _reachable(f) and addr_params
                    and not _ZERO_ADDR_RE.search(f.body)):
                issues.append(ValidationIssue(
                    "missing-zero-address-check", path, f.line,
                    f"{'constructor' if f.name == 'constructor' else 'function ' + f.name}",
                    f"stores an address argument ({addr_params[0]}) with no "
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


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_validation_issues(sources):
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
        tool="validation-scan", command="audit-core validation-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
