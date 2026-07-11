"""Phase 3 - Encoding and assembly-safety pass.

Two subtle bugs: hashing several dynamic values with abi.encodePacked (the packed
form is ambiguous, so different inputs can collide and defeat signature or Merkle
checks) and gating on code size to block contracts (bypassable from a caller's
constructor, where code size is still zero). Source-level pass, folds into
triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")
_KECCAK_PACKED_RE = re.compile(r"keccak256\s*\(\s*abi\.encodePacked\s*\(")
# Dynamic-typed parameters: string / bytes (not bytesNN) / arrays.
_STR_BYTES_PARAM_RE = re.compile(
    r"\b(?:string|bytes)\b(?!\d)\s*(?:memory|calldata|storage)?\s+(\w+)")
_ARRAY_PARAM_RE = re.compile(r"\b\w+\s*\[\s*\]\s*(?:memory|calldata|storage)?\s+(\w+)")
_CODESIZE_RE = re.compile(r"\bextcodesize\s*\(|\.\s*code\s*\.\s*length|\bisContract\s*\(")
_LINE_COMMENT_RE = re.compile(r"//.*$")
# A dynamic-typed argument expression: a string literal, a `string` / dynamic
# `bytes` value or cast. A fixed-width bytesNN (bytes32, ...) is NOT dynamic and
# must not count toward a packed-encoding collision. (#1063)
_DYNAMIC_EXPR_RE = re.compile(r'"|\bstring\b|\bbytes\b(?!\d)')


@dataclass(frozen=True)
class EncodingIssue:
    """An encoding / assembly exposure."""

    shape: str      # encodepacked-collision | extcodesize-eoa-check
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
    dynamic: frozenset[str]
    body: str
    start: int


def _strip_comment(line: str) -> str:
    return _LINE_COMMENT_RE.sub("", line)


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _match(text: str, open_pos: int, opener: str, closer: str) -> int:
    depth, j = 0, open_pos
    while j < len(text):
        if text[j] == opener:
            depth += 1
        elif text[j] == closer:
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return len(text) - 1


def _split_top_level(args: str) -> list[str]:
    out: list[str] = []
    depth, start = 0, 0
    for i, c in enumerate(args):
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            out.append(args[start:i].strip())
            start = i + 1
    tail = args[start:].strip()
    if tail:
        out.append(tail)
    return out


def _functions(text: str) -> list[_Func]:
    funcs: list[_Func] = []
    for m in _FUNC_RE.finditer(text):
        paren = text.find("(", m.end() - 1)
        close = _match(text, paren, "(", ")")
        brace = text.find("{", close)
        semi = text.find(";", close)
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        end = _match(text, brace, "{", "}")
        params = text[paren + 1:close]
        dyn = set(_STR_BYTES_PARAM_RE.findall(params)) | set(
            _ARRAY_PARAM_RE.findall(params))
        funcs.append(_Func(frozenset(dyn), text[brace:end + 1], m.start()))
    return funcs


def _dynamic_arg(arg: str, dynamic: frozenset[str]) -> bool:
    return (_DYNAMIC_EXPR_RE.search(arg) is not None or "[" in arg
            or arg in dynamic)


def find_encoding_issues(sources: list[tuple[str, str]]) -> list[EncodingIssue]:
    """Flag encodePacked hash collisions and code-size EOA gates."""
    issues: list[EncodingIssue] = []
    for path, text in sources:
        for f in _functions(text):
            for km in _KECCAK_PACKED_RE.finditer(f.body):
                packed = f.body.find("(", km.end() - 1)
                close = _match(f.body, packed, "(", ")")
                args = _split_top_level(f.body[packed + 1:close])
                if sum(1 for a in args if _dynamic_arg(a, f.dynamic)) >= 2:
                    issues.append(EncodingIssue(
                        "encodepacked-collision", path,
                        _line_of(text, f.start) + f.body.count("\n", 0, km.start()),
                        "keccak256(abi.encodePacked(...))",
                        "hashing two or more dynamic values with abi.encodePacked; "
                        "the packed encoding is ambiguous so different inputs can "
                        "collide, use abi.encode for hashing"))

        for i, raw in enumerate(text.splitlines(), 1):
            line = _strip_comment(raw)
            m = _CODESIZE_RE.search(line)
            if m:
                issues.append(EncodingIssue(
                    "extcodesize-eoa-check", path, i, m.group(0).strip(),
                    "code size / isContract used to block contracts; a caller "
                    "bypasses it from within its constructor, where code size is "
                    "still zero, do not rely on code size for access control"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "encoding-safety"
_META = {
    "encodepacked-collision": ("medium", "medium"),
    "extcodesize-eoa-check": ("medium", "medium"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_encoding_issues(sources):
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
        tool="encoding-scan", command="audit-core encoding-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
