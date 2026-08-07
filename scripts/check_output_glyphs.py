#!/usr/bin/env python3
"""Fail when audit-core *emits* an AI-tell glyph.

The docs sweep (#3342, #3344) took the em dash, the arrow and the middle dot to
zero across `docs/`. That fixed what we write *about* audit-core and changed
nothing about what audit-core *writes*: report headings, `skippedReason` and
degradation strings, rendered markdown tables. Those go to the client, so a
clean doc set and a machine-written report is the wrong way round.

What is checked, and what is deliberately not:

- **String literals in `src/`** are checked. They are the emitted surface, and
  `SKILL.md` already puts degradation strings and remediation text in *strict*
  mode.
- **Docstrings and `#` comments are NOT checked.** audit-core's comments carry
  the causal narrative ("this used to X, which hid Y on engagement Z, so now W
  (#NNNN)") and `SKILL.md` protects them absolutely. Stripping that would cost
  far more than the glyph does.

Some glyphs are *data*, not punctuation, and deleting them breaks behaviour.
Those are allow-listed below with the reason, one entry per site. The rule that
came out of the docs sweep applies here too: a glyph carrying meaning still has
to go, it just has to be replaced by the meaning rather than deleted. Prefer
fixing the string over adding an entry.
"""

from __future__ import annotations

import argparse
import ast
import sys
from pathlib import Path

# U+2014 em dash, U+2013 en dash, the arrow block, U+00B7 middle dot.
GLYPHS = "—–·" + "".join(chr(c) for c in range(0x2190, 0x21D3))

# (path suffix, exact literal) -> why the glyph is load-bearing here.
ALLOWED: dict[tuple[str, str], str] = {
    ("phases/p0_scoping/scope_recon.py", ")\\]?(?![\\w-])\\s*[-:—]?\\s*(.+)"):
        "regex class: PARSES an em dash out of a client scope document",
    ("phases/p0_scoping/scope_recon.py",
     ")\\]?(?![\\w-])\\*?\\*?\\s*[-:—]?\\s*(.+)"):
        "regex class: PARSES an em dash out of a client scope document",
    ("phases/p8_reporting/poc_prose.py", "\\s*[—–]\\s*"):
        "regex class: FINDS the em/en dash in an inlined PoC comment so the "
        "report's own dash policy can be applied to it. This is the rule that "
        "removes the glyph, not a string that emits one (#3496)",
    ("phases/p4_manual_review/lane_briefing.py", " → "):
        "split separator: PARSES the arrow out of value-flow.json's "
        "valueCustody.external entries, which value_flow_scan.py writes as "
        "'{path} → {protocols}'",
    ("phases/p1_fingerprinting/composability_detectors.py", " → "):
        "split separator: the same valueCustody wire format, parsed here to "
        "recover the path before the arrow",
    ("phases/p4_manual_review/semi_automated_review.py", "→"):
        "split separator: the same valueCustody.external wire format, parsed "
        "here to recover the file stem before the arrow",
    ("phases/p1_fingerprinting/value_flow_scan.py", " → "):
        "wire format: the producing half of the same separator. "
        "lane_briefing.py recovers the path with .split(' → ')[0], so the "
        "arrow is the field delimiter of valueCustody.external, not prose",
    ("phases/p4_manual_review/lifecycle_review.py", "→"):
        "one-way marker: PARSES the arrow out of a pseudo-state name "
        "('Uninitialized → Initialized') so the entry-only shape is not "
        "classified no-exit/high (#2368). p1 now writes the ASCII '->' form, "
        "which the same marker tuple accepts; the arrow stays because a "
        "hand-written or pre-sweep artifact still carries it",
    ("phases/p8_reporting/immunefi_reports.py", "[-–]"):
        "regex class: PARSES an en dash out of a finding's affectedCode line "
        "range ('src/Vault.sol:120–140'), which an auditor types either way",
}

_ARROW_KEY_FILES = ("doctor.py",)


def _is_allowed(path: Path, value: str) -> bool:
    posix = path.as_posix()
    for (suffix, literal), _reason in ALLOWED.items():
        if posix.endswith(suffix) and value == literal:
            return True
    # doctor.py joins a phase pair into a single key ("triage->exploitation").
    # It is an identifier in the artifact, not a sentence.
    if any(posix.endswith(f) for f in _ARROW_KEY_FILES):
        if "→" in value and " " not in value.strip():
            return True
    return False


def _docstring_nodes(tree: ast.AST) -> set[int]:
    """`id()` of every node that is a module/class/function docstring."""
    out: set[int] = set()
    for node in ast.walk(tree):
        if not isinstance(
            node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef
        ):
            continue
        if not node.body or not isinstance(node.body[0], ast.Expr):
            continue
        value = node.body[0].value
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            out.add(id(value))
    return out


def _py_files(root: Path) -> list[Path]:
    """Every ``.py`` under *root*, or *root* itself when it is one file.

    ``rglob`` on a file yields nothing, so ``scan(Path("a/b.py"))`` used to come
    back empty and a per-file invocation reported clean without reading a byte.
    A sweep verified one file at a time was therefore vacuous.
    """
    if root.is_file():
        return [root] if root.suffix == ".py" else []
    return sorted(root.rglob("*.py"))


def scan(root: Path) -> list[tuple[Path, int, str]]:
    findings: list[tuple[Path, int, str]] = []
    for path in _py_files(root):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError):
            continue
        skip = _docstring_nodes(tree)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Constant) or id(node) in skip:
                continue
            if not isinstance(node.value, str):
                continue
            if not any(g in node.value for g in GLYPHS):
                continue
            if _is_allowed(path, node.value):
                continue
            findings.append((path, node.lineno, node.value))
    return findings


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("roots", nargs="*", default=[Path("src")], type=Path,
                        help="files or directories to check (default: src)")
    parser.add_argument("--count", action="store_true", help="print only the total")
    args = parser.parse_args(argv)

    findings: list[tuple[Path, int, str]] = []
    for root in args.roots:
        findings.extend(scan(root))
    if args.count:
        print(len(findings))
        return 1 if findings else 0
    for path, line, value in findings:
        shown = value if len(value) <= 100 else value[:97] + "..."
        print(f"{path}:{line}: {shown!r}")
    if findings:
        print(f"\n{len(findings)} emitted string(s) carry an AI-tell glyph.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
