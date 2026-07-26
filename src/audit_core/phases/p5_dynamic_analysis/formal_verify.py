"""Phase 5 - EVM formal-verification aggregator (#698).

The four EVM formal tools -- Halmos (:mod:`halmos_harness`), the Certora Prover
(:mod:`certora_spec`), Scribble (:mod:`scribble_instrument`) and solc's
SMTChecker (:mod:`smtchecker`) -- each prove (or refute) the protocol's
invariants with a different engine, and each degrades gracefully to
``available: false`` when its binary or key is missing. Running them one at a
time and reconciling four separate verdicts by hand is tedious, so this module
exposes a single ``formal-verify`` entry point that runs whichever of the four
are available and merges their results into one verdict.

:func:`run_formal_verify` loads the shared invariants once, dispatches each
selected tool through the :data:`TOOLS` registry (catching any tool that
raises so one broken engine never fails the whole run), folds every tool's
result into ``test-results.json`` via that tool's own
``fold_into_test_results``, and writes a merged ``formal-verification.json``
summary with deduped proven properties and violations.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

from audit_core.phases.p5_dynamic_analysis.certora_spec import (
    fold_into_test_results as _fold_certora,
)
from audit_core.phases.p5_dynamic_analysis.certora_spec import run_certora
from audit_core.phases.p5_dynamic_analysis.halmos_harness import (
    fold_into_test_results as _fold_halmos,
)
from audit_core.phases.p5_dynamic_analysis.halmos_harness import run_halmos
from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    Invariant,
    invariants_from_artefacts,
)
from audit_core.phases.p5_dynamic_analysis.scribble_instrument import (
    fold_into_test_results as _fold_scribble,
)
from audit_core.phases.p5_dynamic_analysis.scribble_instrument import run_scribble
from audit_core.phases.p5_dynamic_analysis.smtchecker import (
    fold_into_test_results as _fold_smtchecker,
)
from audit_core.phases.p5_dynamic_analysis.smtchecker import run_smtchecker

# The four EVM formal tools, in run order (which also fixes the per-tool table
# layout). This used to be a `name -> run_* callable` dict whose VALUES were
# never dereferenced — `_call_tool` hardcoded the four calls — so adding a fifth
# entry silently never ran it (`_call_tool` raised KeyError) and patching
# `TOOLS["halmos"]` still ran the real halmos. A plain ordered tuple cannot
# mislead: the dispatch table is `_call_tool` and nothing else. Bare-name calls
# there resolve through module globals, so monkeypatching `run_*` in place still
# works. (#2336)
TOOLS: tuple[str, ...] = ("halmos", "certora", "scribble", "smtcheck")

# name -> the module global holding its ``fold_into_test_results``.
_FOLDERS: dict[str, Callable[[dict | None, dict], dict]] = {
    "halmos": _fold_halmos,
    "certora": _fold_certora,
    "scribble": _fold_scribble,
    "smtcheck": _fold_smtchecker,
}


def _call_tool(
    name: str,
    repo: Path,
    *,
    invariants: list[Invariant],
    engine: str,
    output_dir: Path | None,
    skip_tools: bool,
) -> dict:
    """Invoke a single tool's ``run_*`` with the arguments it expects.

    smtcheck takes ``engine`` and no invariants; the other three take the shared
    invariants. Bare-name calls resolve through module globals so a monkeypatched
    ``run_*`` is honoured.
    """
    if name == "halmos":
        return run_halmos(
            repo, invariants=invariants, output_dir=output_dir, skip_tools=skip_tools,
        )
    if name == "certora":
        return run_certora(
            repo, invariants=invariants, output_dir=output_dir, skip_tools=skip_tools,
        )
    if name == "scribble":
        return run_scribble(
            repo, invariants=invariants, output_dir=output_dir, skip_tools=skip_tools,
        )
    if name == "smtcheck":
        return run_smtchecker(
            repo, output_dir=output_dir, engine=engine, skip_tools=skip_tools,
        )
    # Unreachable for a name in TOOLS; a new entry added there without a branch
    # here fails loudly rather than being silently skipped. (#2336)
    raise KeyError(
        f"{name!r} is listed in TOOLS but _call_tool has no branch for it")


def _proven_key(prop: dict) -> str:
    """Dedupe key for a proven property: its property/target name."""
    return str(prop.get("property") or prop.get("target") or "").strip()


def _violation_key(viol: dict) -> tuple[str, str, str, str]:
    """Dedupe key for a violation: (name/target, file, line, message).

    ``line`` and a message/counterexample discriminant are part of the key so
    two distinct SMTChecker safety targets in the same file -- same ``property``
    *category* (``"overflow"``, ``"assert"``, ...) but a different ``line`` --
    are not collapsed into one, under-reporting the merged violation count.
    Non-dict input yields the empty key ``("", "", "", "")`` so a malformed
    violation degrades gracefully instead of raising.
    """
    if not isinstance(viol, dict):
        return "", "", "", ""
    name = str(
        viol.get("property") or viol.get("name") or viol.get("target") or ""
    ).strip()
    file = str(viol.get("file") or "").strip()
    line = str(viol.get("line") or "").strip()
    message = str(
        viol.get("message") or viol.get("counterexample") or viol.get("detail") or ""
    ).strip()
    return name, file, line, message


def _dedupe_proven(items: list[dict]) -> list[dict]:
    seen: set[str] = set()
    out: list[dict] = []
    for item in items:
        key = _proven_key(item)
        if key and key in seen:
            continue
        if key:
            seen.add(key)
        out.append(item)
    return out


def _dedupe_violations(items: list[dict]) -> list[dict]:
    seen: set[tuple[str, str, str, str]] = set()
    out: list[dict] = []
    for item in items:
        key = _violation_key(item)
        # Mirror :func:`_dedupe_proven`: only dedupe on a non-empty key, so two
        # location-less / malformed violations are both kept rather than one
        # silently dropped (the unsafe direction).
        if any(key) and key in seen:
            continue
        if any(key):
            seen.add(key)
        out.append(item)
    return out


def _select_tools(tools: list[str] | None) -> list[str]:
    """Resolve the requested tool-name filter against the registry (in order)."""
    if tools is None:
        return list(TOOLS)
    wanted = {t.strip().lower() for t in tools if t and t.strip()}
    return [name for name in TOOLS if name in wanted]


def run_formal_verify(
    repo: Path,
    *,
    tools: list[str] | None = None,
    invariants: list[Invariant] | None = None,
    invariants_data: dict | None = None,
    engine: str = "chc",
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> dict:
    """Run the selected EVM formal tools and merge their results into one verdict.

    Loads the shared invariants once (from *invariants*, else *invariants_data*,
    else an empty set) and passes them to each selected tool -- the default is all
    four; *tools* is a case-insensitive name filter (``halmos``, ``certora``,
    ``scribble``, ``smtcheck``). smtcheck receives *engine* instead of invariants.
    Each tool's result is folded into ``test-results.json`` via that tool's own
    ``fold_into_test_results`` and a merged ``formal-verification.json`` summary is
    written under ``<output_dir>/p5_dynamic_analysis/`` (when *output_dir* is set).

    A tool that raises is caught and recorded as ``available: false, ok: false``
    with the error as its ``skippedReason`` -- one broken engine never fails the
    whole run. Returns the merged summary::

        {"tools": [{tool, available, ran, ok, skippedReason,
                    violationCount, provenCount}, ...],
         "provenProperties": [...deduped...], "violations": [...merged...],
         "available": [names...],
         "counts": {"proven": N, "violations": M, "toolsRun": K}}
    """
    repo = Path(repo)
    selected = _select_tools(tools)
    invs = (
        list(invariants)
        if invariants is not None
        else invariants_from_artefacts(invariants_data or {})
    )

    p5_dir = Path(output_dir) / "p5_dynamic_analysis" if output_dir else None

    tool_rows: list[dict] = []
    all_proven: list[dict] = []
    all_violations: list[dict] = []
    available: list[str] = []
    results: list[tuple[str, dict]] = []

    for name in selected:
        try:
            result = _call_tool(
                name, repo,
                invariants=invs, engine=engine,
                output_dir=p5_dir, skip_tools=skip_tools,
            )
        except Exception as exc:  # a broken engine must not fail the whole run
            result = {
                "tool": name, "available": False, "ran": False, "ok": False,
                "skippedReason": f"{type(exc).__name__}: {exc}",
                "violations": [], "provenProperties": [], "testRuns": [],
            }
        results.append((name, result))

        proven = list(result.get("provenProperties") or [])
        violations = list(result.get("violations") or [])
        all_proven.extend(proven)
        all_violations.extend(violations)
        if result.get("available"):
            available.append(name)
        tool_rows.append({
            "tool": result.get("tool", name),
            "available": bool(result.get("available")),
            "ran": bool(result.get("ran")),
            "ok": bool(result.get("ok")),
            "skippedReason": str(result.get("skippedReason") or ""),
            "violationCount": len(violations),
            "provenCount": len(proven),
        })

    proven_merged = _dedupe_proven(all_proven)
    violations_merged = _dedupe_violations(all_violations)
    summary: dict = {
        "tools": tool_rows,
        "provenProperties": proven_merged,
        "violations": violations_merged,
        "available": available,
        "counts": {
            "proven": len(proven_merged),
            "violations": len(violations_merged),
            "toolsRun": sum(1 for row in tool_rows if row["ran"]),
        },
    }

    if p5_dir is not None:
        _fold_all(p5_dir, results)
        _write_summary(p5_dir, summary)
    return summary


def _fold_all(p5_dir: Path, results: list[tuple[str, dict]]) -> None:
    """Fold each tool's result into ``test-results.json`` in registry order."""
    tr_path = p5_dir / "test-results.json"
    existing: dict | None = None
    if tr_path.is_file():
        try:
            loaded = json.loads(tr_path.read_text())
            existing = loaded if isinstance(loaded, dict) else None
        except (json.JSONDecodeError, OSError):
            existing = None
    for name, result in results:
        existing = _FOLDERS[name](existing, result)
    p5_dir.mkdir(parents=True, exist_ok=True)
    tr_path.write_text(json.dumps(existing, indent=2))


def _write_summary(p5_dir: Path, summary: dict) -> None:
    p5_dir.mkdir(parents=True, exist_ok=True)
    (p5_dir / "formal-verification.json").write_text(json.dumps(summary, indent=2))
