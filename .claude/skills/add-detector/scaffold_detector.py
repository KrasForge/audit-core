#!/usr/bin/env python3
"""Scaffold a new audit-core source-level (``*_scan``) detector.

Generates a Phase-3 detector module + a golden good/bad test that match the real
scan API (``scan_findings`` / ``scan_repo`` / ``fold_into_static_analysis`` and
the ``Phase 3`` grouping marker), and PRINTS the two big-file registration rows
(``_SCAN_SPECS`` in ``cli.py``, ``_SCAN_TOOL_SPECS`` in ``mcp_server.py``) for
you to paste by hand — those files are large and hand-edited on purpose.

Usage::

    # preview everything without touching the tree (default is a dry run):
    python .claude/skills/add-detector/scaffold_detector.py flashloan_guard

    # actually write the module + test, then paste the printed rows:
    python .claude/skills/add-detector/scaffold_detector.py flashloan_guard \
        --domain core --severity medium --write

Flags:
    --domain {core,erc,aa,crypto}   phase-3 scan sub-group (default: core)
    --severity <label>              default finding severity (default: medium)
    --tag <tag>                     bug-class tag in the finding description
    --write                         write the files (default: dry-run/print only)
    --force                         overwrite an existing module/test

Stdlib only, Python 3.11+.
"""

from __future__ import annotations

import argparse
import re
import string
import sys
from pathlib import Path

# Mirror of ``mcp_phases._P3_SCAN_DOMAINS`` — a ``*_scan`` tool is bucketed into a
# ``p3-scan:<domain>`` sub-group by a keyword match on its NAME (first match wins;
# no match falls to ``core``). Kept in sync by hand; used here only to advise
# whether a chosen name needs a keyword added to ``mcp_phases``.
_P3_SCAN_DOMAINS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("aa", ("aa_scan", "aa_ext", "modular_account", "account_compat",
            "account_sig", "safe_module", "eip7702")),
    ("erc", ("erc20", "erc2771", "erc3009", "erc777", "permit", "vault",
             "token", "xerc20", "tba", "signature", "nft")),
    ("crypto", ("precompile_crypto", "fiat_shamir", "checkpoint", "transient",
                "blob", "zk", "cross_chain", "hook", "restaking", "intent",
                "attested", "vyper", "code_hygiene", "process_defect",
                "composability", "integration_packs")),
)


def _p3_scan_domain(name: str) -> str:
    for domain, keys in _P3_SCAN_DOMAINS:
        if any(k in name for k in keys):
            return domain
    return "core"


# --------------------------------------------------------------------------- #
# Templates. ``string.Template`` ($-substitution) is used so the many literal
# ``{`` / ``}`` braces in the generated Python are left untouched. Braced
# ``${...}`` form is used everywhere a placeholder abuts identifier characters.
# --------------------------------------------------------------------------- #

_MODULE_TEMPLATE = string.Template(
    '''"""Phase 3 - ${title} pass.

${description}

Compiler-free, source-level static pass. Keep it **sink-anchored** and, where
relevant, **fingerprint-gated** so deliberately-safe code stays quiet
(zero-false-positive is the detector discipline). Folds into
``p3_automated_triage/static-analysis.json`` and is picked up by ``scan_all``
once registered there.

TODO(you): replace the placeholder detection below with the real, sink-anchored
heuristic for this bug class. ``empty != clean`` — do not fabricate a finding to
look wired; leave it finding nothing until the logic is real.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import strip_noncode  # also available: line_of(text, pos)

# TODO: anchor on the REAL sink for this bug class (a specific call, modifier, or
# state write) instead of every function header.
_FUNC_RE = re.compile(r"\\bfunction\\s+(\\w+)\\s*\\(")


@dataclass(frozen=True)
class ${cls}Issue:
    """A single ${dash} exposure."""

    shape: str      # short kebab-case sub-class, e.g. "${base_dash}-unguarded"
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


def find_${base}_issues(sources: list[tuple[str, str]]) -> list[${cls}Issue]:
    """Return every ${dash} issue across the given ``(path, text)`` sources.

    Graceful-degradation house rule: coerce + guard every access — never crash
    on ``None``, a non-``str`` body, or an otherwise malformed upstream row.
    """
    issues: list[${cls}Issue] = []
    for entry in sources or ():
        if not isinstance(entry, (tuple, list)) or len(entry) != 2:
            continue  # malformed row — skip, never crash
        path, text = entry
        if not isinstance(text, str):
            continue
        # strip_noncode blanks comments/strings in place (length- and
        # line-number-preserving) so a match inside a comment or string literal
        # is never mistaken for live code.
        text = strip_noncode(text)
        for _m in _FUNC_RE.finditer(text):
            # TODO: inspect the body, decide whether the sink is unguarded, and
            #   issues.append(${cls}Issue(
            #       "${base_dash}-unguarded", path, line_of(text, _m.start()),
            #       f"function {_m.group(1)}", "<why this is a bug>"))
            pass
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "${tag}"
# shape -> (severity, confidence). Severity is lower-case; the runner normalises
# it to canonical Critical/High/Medium/Low/Informational downstream.
_META: dict[str, tuple[str, str]] = {
    # "${base_dash}-unguarded": ("${severity}", "medium"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_${base}_issues(sources):
        sev, conf = _META.get(issue.shape, ("${severity}", "medium"))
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
        tool="${dash}", command="audit-core ${dash}",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
'''
)

_TEST_TEMPLATE = string.Template(
    '''"""Golden good/bad fixtures for the ${dash} source-level detector.

Detector discipline: every ``BAD`` fixture must flag >= 1 finding and every
``GOOD`` fixture must stay quiet. Also asserts the findings fold into
static-analysis.json through the uniform scan API, and that malformed input is
tolerated (graceful-degradation house rule).

TODO(you): replace the placeholder BAD/GOOD Solidity with a real vulnerable /
safe pair for this bug class, then delete the ``pytest.skip`` guard in
``test_bad_fixture_flags`` so it becomes a hard assertion.
"""

from __future__ import annotations

import pytest

from audit_core.phases.p3_automated_triage.${base}_scan import (
    find_${base}_issues,
    fold_into_static_analysis,
    scan_findings,
)

# TODO: a MINIMAL contract exhibiting the bug — must flag >= 1 once logic is real.
BAD = """
contract Bad {
    // TODO: the vulnerable shape this detector must catch
}
"""

# TODO: the same shape, correctly guarded — must stay quiet.
GOOD = """
contract Good {
    // TODO: the safe shape this detector must NOT flag
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_${base}_issues([("T.sol", src)])}


def test_bad_fixture_flags():
    if not _shapes(BAD):
        pytest.skip("scaffold: fill in BAD with a real vulnerable fixture")
    assert _shapes(BAD)


def test_good_fixture_is_quiet():
    assert _shapes(GOOD) == set()


def test_findings_fold_into_static_analysis():
    findings = scan_findings([("Bad.sol", BAD)])
    data = fold_into_static_analysis(None, findings)
    assert data["runs"][-1]["tool"] == "${dash}"


def test_malformed_input_does_not_crash():
    assert find_${base}_issues(None) == []
    assert find_${base}_issues([None, ("only-one",), ("f.sol", 123)]) == []
'''
)


def _camel(base: str) -> str:
    return "".join(part.capitalize() for part in base.split("_") if part)


def _normalize(raw: str) -> str:
    """Fold a raw name to the ``snake`` base with any ``[-_]scan`` suffix removed."""
    s = raw.strip().lower().replace("-", "_")
    s = re.sub(r"_?scan$", "", s)
    s = re.sub(r"[^a-z0-9_]", "_", s)
    s = re.sub(r"_+", "_", s).strip("_")
    return s


def _find_repo_root() -> Path:
    """Locate the repo root (the dir whose ``src/audit_core/phases`` exists)."""
    anchor = Path(__file__).resolve()
    for start in (anchor, Path.cwd().resolve()):
        for cand in (start, *start.parents):
            if (cand / "src" / "audit_core" / "phases"
                    / "p3_automated_triage").is_dir():
                return cand
    sys.exit("error: could not locate the audit-core repo root "
             "(no src/audit_core/phases/p3_automated_triage found)")


def _subs(base: str, *, domain: str, severity: str, tag: str) -> dict[str, str]:
    dash = base.replace("_", "-") + "-scan"
    title = base.replace("_", " ").title()
    return {
        "base": base,
        "base_dash": base.replace("_", "-"),
        "dash": dash,
        "cls": _camel(base),
        "tag": tag,
        "severity": severity,
        "title": title,
        "description": f"{title} — one-line summary of the bug class this "
                       f"detector catches (edit me).",
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Scaffold a new audit-core source-level (*_scan) detector.")
    ap.add_argument("name", help="detector base name, e.g. flashloan_guard "
                                 "(a trailing '-scan'/'_scan' is stripped)")
    ap.add_argument("--domain", choices=("core", "erc", "aa", "crypto"),
                    default="core", help="phase-3 scan sub-group (default: core)")
    ap.add_argument("--severity", default="medium",
                    help="default finding severity (default: medium)")
    ap.add_argument("--tag", default=None,
                    help="bug-class tag in the description (default: <base-dash>)")
    ap.add_argument("--write", action="store_true",
                    help="write the files (default: dry-run, print only)")
    ap.add_argument("--force", action="store_true",
                    help="overwrite an existing module/test")
    args = ap.parse_args(argv)

    base = _normalize(args.name)
    if not base or not base[0].isalpha():
        sys.exit(f"error: {args.name!r} normalises to {base!r}, which is not a "
                 "valid detector base name (must start with a letter)")

    tag = args.tag or base.replace("_", "-")
    sub = _subs(base, domain=args.domain, severity=args.severity, tag=tag)
    module_name = f"{base}_scan"          # MCP tool name / module stem
    cli_name = f"{sub['dash']}"           # dash-cased CLI subcommand

    root = _find_repo_root()
    module_path = (root / "src" / "audit_core" / "phases"
                   / "p3_automated_triage" / f"{module_name}.py")
    test_path = root / "tests" / f"test_{module_name}.py"

    module_src = _MODULE_TEMPLATE.substitute(sub)
    test_src = _TEST_TEMPLATE.substitute(sub)

    print(f"detector base : {base}")
    print(f"module        : {module_path.relative_to(root)}")
    print(f"test          : {test_path.relative_to(root)}")
    print(f"MCP tool name : {module_name}")
    print(f"CLI subcommand: {cli_name}")
    print(f"domain        : {args.domain}")

    # Advise on the phase sub-group. The bucket is decided by a keyword match on
    # the tool NAME; warn if the requested domain won't happen automatically.
    auto = _p3_scan_domain(module_name)
    if args.domain != "core" and auto != args.domain:
        print(f"\n[!] name {module_name!r} does NOT contain a {args.domain!r} "
              f"keyword, so mcp_phases.group_for buckets it as "
              f"'p3-scan:{auto}'.\n    To land it in 'p3-scan:{args.domain}', "
              f"add a keyword to _P3_SCAN_DOMAINS in "
              f"src/audit_core/mcp_phases.py, e.g.:")
        print(f"        (\"{args.domain}\", (..., \"{base}\")),  # add \"{base}\"")
    elif args.domain == "core":
        print(f"    -> mcp_phases buckets it as 'p3-scan:{auto}' automatically "
              f"(no mcp_phases edit needed).")

    if args.write:
        for path, _src in ((module_path, module_src), (test_path, test_src)):
            if path.exists() and not args.force:
                sys.exit(f"error: {path} already exists (pass --force to "
                         "overwrite)")
        module_path.write_text(module_src)
        test_path.write_text(test_src)
        print(f"\nwrote {module_path.relative_to(root)}")
        print(f"wrote {test_path.relative_to(root)}")
    else:
        print("\n(dry run — pass --write to create the files above)")

    _print_snippets(cli_name, module_name, base, sub)
    return 0


def _print_snippets(cli_name: str, module_name: str, base: str,
                    sub: dict[str, str]) -> None:
    """Print the manual edits for the big, hand-maintained registration files."""
    module_dotted = f"audit_core.phases.p3_automated_triage.{module_name}"
    print("\n" + "=" * 72)
    print("MANUAL EDITS — paste these; the scaffold does not touch these files.")
    print("=" * 72)

    print("\n1) src/audit_core/cli.py — add a row to _SCAN_SPECS "
          "(keep it alphabetical):\n")
    print(f"    ('{cli_name}', (), 'Phase 3.1.NN — {sub['title']} "
          f"→ static-analysis.json',\n"
          f"     '{module_dotted}', '{cli_name}'),")

    print("\n2) src/audit_core/mcp_server.py — add a row to _SCAN_TOOL_SPECS.")
    print("   The docstring MUST start with 'Phase 3' — that is what "
          "mcp_phases.group_for\n   reads to gate the tool into phase 3:\n")
    print(f"    ('{module_name}', '{module_dotted}',\n"
          f"     'Phase 3.1.NN — {sub['title']} (one-line summary of the "
          f"bug class).'),")

    print("\n3) (optional) src/audit_core/phases/p3_automated_triage/scan_all.py"
          " — add to _PASSES\n   to fold into the one-shot `scan_all` sweep "
          "(skip for a standalone/opt-in detector):\n")
    print(f'    ("{cli_name}", "{module_name}", "scan_findings"),')

    print("\nThen run the gate:")
    print("    python -m pytest -q -p no:cacheprovider")
    print("    ruff check --select E,W,F,I,B,C4,UP --ignore E501 "
          f"src/audit_core/phases/p3_automated_triage/{module_name}.py "
          f"tests/test_{module_name}.py")
    print("  (tests/test_cli_mcp_scan_parity.py fails CI if the CLI row and "
          "the MCP row\n   are not BOTH present — CLI dash-case <-> MCP "
          "snake_case must match.)")


if __name__ == "__main__":
    raise SystemExit(main())
