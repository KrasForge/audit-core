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

from audit_core.artifact_io import write_text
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

#: The prover the pipeline leads with. Certora reasons over CVL rules written
#: against the protocol's own spec, so it is the one engine whose verdict is
#: about the intended policy rather than about the bytecode alone.
PRIMARY = "certora"

#: Where the merged formal summary lives, relative to the audit-output root.
_P5_DIR = "p5_dynamic_analysis"

#: Held back and run only when :data:`PRIMARY` could not deliver a verdict.
#: Both re-derive, by a weaker route, what a discharged CVL rule already
#: establishes: Halmos duplicates a large part of Certora's coverage at a much
#: higher wall-clock cost, and SMTChecker answers a bounded-model question about
#: the source rather than about the intended policy. Running either alongside a
#: healthy Certora buys little and dilutes the verdict, so a *usable* Certora
#: result switches both off. (#3348)
FALLBACKS: tuple[str, ...] = ("halmos", "smtcheck")

#: Kept as the historical single-name alias; :data:`FALLBACKS` is authoritative.
FALLBACK = FALLBACKS[0]

#: What a bare ``run_formal_verify`` selects: everything except the fallbacks.
DEFAULT_TOOLS: tuple[str, ...] = tuple(t for t in TOOLS if t not in FALLBACKS)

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
    target_name: str = "",
) -> dict:
    """Invoke a single tool's ``run_*`` with the arguments it expects.

    smtcheck takes ``engine`` and no invariants; the other three take the shared
    invariants. Bare-name calls resolve through module globals so a monkeypatched
    ``run_*`` is honoured.

    *target_name* reaches the two tools that select a contract. It used to not:
    ``run_certora`` and ``run_scribble`` both accept ``target_name`` and both
    were called without it, so each fell back to "the busiest in-scope contract"
    — and there was no argument any caller could have passed to change that,
    because ``run_formal_verify`` had no target parameter either. Prepping
    ``MochiVault`` with ``certora_prep`` and then running ``formal_verify``
    verified ``MochiEngine`` instead, leaving the prepared spec on disk beside a
    different contract's, both looking like outputs of the same run. (#3602)
    """
    if name == "halmos":
        # This module IS the Certora-first policy: reaching here means it has
        # already decided the fallback is warranted, and re-deciding from the
        # *stored* summary would consult a previous run's verdict and could
        # block the very escalation we are performing. (#3348)
        return run_halmos(
            repo, invariants=invariants, output_dir=output_dir,
            skip_tools=skip_tools, respect_primary=False,
        )
    if name == "certora":
        return run_certora(
            repo, invariants=invariants, output_dir=output_dir,
            skip_tools=skip_tools, target_name=target_name or None,
        )
    if name == "scribble":
        return run_scribble(
            repo, invariants=invariants, output_dir=output_dir,
            skip_tools=skip_tools, target_name=target_name or None,
        )
    if name == "smtcheck":
        # Same reasoning as halmos above: this module already made the call.
        return run_smtchecker(
            repo, output_dir=output_dir, engine=engine, skip_tools=skip_tools,
            respect_primary=False,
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


def primary_verdict_reason(p5_dir: Path | None) -> str:
    """Why :data:`PRIMARY`'s *stored* verdict is unusable, or ``""`` when it is.

    ``run_formal_verify`` holds :data:`FALLBACK` back until the primary prover
    fails to deliver, but ``halmos_check`` is also exposed as a standalone tool
    and is an *expected* p5 tool in the phase ledger — so the completeness
    contract pushed an agent to run Halmos directly, and the Certora-first
    policy was defeated by the surface rather than by a decision. Reading the
    stored verdict here lets the tool apply the same policy however it is
    invoked. (#3348)

    Reconstructs the substance test :func:`degraded_reason` applies, from the
    trimmed per-tool row ``formal-verification.json`` carries. An absent file
    means the primary has not run, which is itself a reason to escalate.
    """
    if p5_dir is None:
        return f"{PRIMARY} has not run"
    # Callers hand this whatever output dir their own tool writes to, and that
    # is not always p5: `smtcheck` is a *p3* tool, so it passes
    # `p3_automated_triage`. Resolving only the literal path made the gate a
    # silent no-op there — it would never find the summary, always read "has not
    # run", and always escalate. Try the phase dir, its sibling, and the
    # audit-output root. (#3348)
    base = Path(p5_dir)
    candidates = (
        base / "formal-verification.json",
        base.parent / _P5_DIR / "formal-verification.json",
        base / _P5_DIR / "formal-verification.json",
    )
    for path in candidates:
        try:
            summary = json.loads(path.read_text())
            break
        except (OSError, json.JSONDecodeError, ValueError):
            continue
    else:
        return f"{PRIMARY} has not run"
    row = next(
        (r for r in (summary.get("tools") or [])
         if isinstance(r, dict) and r.get("tool") == PRIMARY),
        None,
    )
    if row is None:
        return f"{PRIMARY} has not run"
    return degraded_reason({
        "available": row.get("available"),
        "ran": row.get("ran"),
        "ok": row.get("ok"),
        "skippedReason": row.get("skippedReason"),
        # degraded_reason only asks whether either is non-empty.
        "provenProperties": [None] * int(row.get("provenCount") or 0),
        "violations": [None] * int(row.get("violationCount") or 0),
    })


def degraded_reason(result: dict) -> str:
    """Why *result* is not a usable verdict, or ``""`` when it is one.

    "Did the process exit 0" is the wrong question for a prover. On the
    reference target Certora reported ``ran: true`` while emitting 47 CVL rules
    of which **46 were `assert true`** -- a green run that discharged nothing.
    Keying the fallback off ``ok`` alone would leave Halmos switched off
    forever behind a prover that never proves anything, which is the failure
    this whole lane keeps repeating: a flag nobody checked the substance of.

    So a run is degraded when it did not happen *or* when it decided nothing:
    an engine that proves no property and refutes none has produced no
    evidence, whatever its exit code. (#3313)
    """
    if not result.get("available"):
        return str(result.get("skippedReason") or "not available")
    if not result.get("ran"):
        return str(result.get("skippedReason") or "did not run")
    if not result.get("ok"):
        return str(result.get("skippedReason") or "reported a failure")
    if not (result.get("provenProperties") or result.get("violations")):
        return ("ran but discharged nothing: no property proven and none "
                "refuted, so it is not evidence")
    return ""


def _select_tools(tools: list[str] | None) -> list[str]:
    """Resolve the requested tool-name filter against the registry (in order).

    ``None`` selects :data:`DEFAULT_TOOLS` -- every engine except the fallback,
    which :func:`run_formal_verify` adds only if the primary degrades.
    """
    if tools is None:
        return list(DEFAULT_TOOLS)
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
    fallback: bool = True,
    target_name: str = "",
) -> dict:
    """Run the selected EVM formal tools and merge their results into one verdict.

    Loads the shared invariants once (from *invariants*, else *invariants_data*,
    else an empty set) and passes them to each selected tool. The default is
    :data:`DEFAULT_TOOLS` -- certora, scribble and smtcheck. **Halmos is held
    back**: it duplicates much of Certora's coverage at a far higher wall-clock
    cost, so it joins the run only when the primary (:data:`PRIMARY`, certora)
    produced no usable verdict, as judged by :func:`degraded_reason` -- which
    counts "ran but discharged nothing" as degraded, not just a non-zero exit.
    Pass ``fallback=False`` to suppress the escalation, or name halmos in
    *tools* to run it outright. *tools* is a case-insensitive name filter
    (``halmos``, ``certora``, ``scribble``, ``smtcheck``); smtcheck receives
    *engine* instead of invariants. *target_name* names the contract certora and
    scribble verify; left empty each falls back to the busiest in-scope contract
    and says so in its ``contractSelection``. (#3602)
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

    def _run_one(name: str) -> dict:
        try:
            return _call_tool(
                name, repo,
                invariants=invs, engine=engine,
                output_dir=p5_dir, skip_tools=skip_tools,
                target_name=target_name,
            )
        except Exception as exc:  # a broken engine must not fail the whole run
            return {
                "tool": name, "available": False, "ran": False, "ok": False,
                "skippedReason": f"{type(exc).__name__}: {exc}",
                "violations": [], "provenProperties": [], "testRuns": [],
            }

    # Escalate to the fallbacks only when the primary produced no verdict, so a
    # healthy Certora run keeps both of them (and their wall-clock) out.
    #
    # An explicit *tools* filter suppresses the escalation outright. It used to
    # not: `formal_verify(tools="certora")` still ran Halmos whenever Certora
    # degraded, because the escalation only looked at whether the fallbacks were
    # in `selected`, never at whether the caller had *chosen* that set. On an
    # engagement that excluded Halmos by instruction, the tool silently ran it
    # anyway — a filter that does not filter cannot carry a constraint, and the
    # run then re-enabled a parked Halmos harness and broke the target's build.
    # A named filter is a decision, not a hint. (#3312)
    explicit = tools is not None
    escalation = ""
    _prerun: dict = {}
    missing = [f for f in FALLBACKS if f not in selected]
    # An explicit filter wins outright: no probe run, no escalation.
    if not explicit and fallback and PRIMARY in selected and missing:
        primary_result = _run_one(PRIMARY)
        escalation = degraded_reason(primary_result)
        _prerun = {PRIMARY: primary_result}
        if escalation:
            selected = [*selected, *missing]

    for name in selected:
        result = _prerun.get(name) or _run_one(name)
        results.append((name, result))

        proven = list(result.get("provenProperties") or [])
        violations = list(result.get("violations") or [])
        all_proven.extend(proven)
        all_violations.extend(violations)
        if result.get("available"):
            available.append(name)
        row = {
            "tool": result.get("tool", name),
            "available": bool(result.get("available")),
            "ran": bool(result.get("ran")),
            "ok": bool(result.get("ok")),
            "skippedReason": str(result.get("skippedReason") or ""),
            "violationCount": len(violations),
            "provenCount": len(proven),
        }
        # WHICH contract a tool verified, and why that one. The summary used to
        # carry only tool/available/ran/ok/counts, so a substituted target was
        # invisible in `formal-verification.json` even though `run_certora`
        # already recorded `contract`. (#3602)
        for key in ("contract", "contractSelection", "skipReasonKind"):
            if result.get(key):
                row[key] = str(result[key])
        tool_rows.append(row)

    proven_merged = _dedupe_proven(all_proven)
    violations_merged = _dedupe_violations(all_violations)
    summary: dict = {
        # Which prover led, and why the fallback did or did not join it. Without
        # this the reader cannot tell "Halmos was not needed" from "Halmos was
        # never wired in", which are opposite facts about the run.
        "primary": PRIMARY,
        "fallback": {
            # `tool` and the boolean `ran` are the published shape and stay
            # exactly as they were; widening them to lists when SMTChecker
            # joined the fallback set would have broken every consumer for no
            # gain. The per-tool detail is additive. (#3348)
            "tool": FALLBACK,
            "tools": list(FALLBACKS),
            "enabled": bool(fallback),
            "ran": any(f in selected for f in FALLBACKS),
            "ranTools": [f for f in FALLBACKS if f in selected],
            # Say which of the three it was, because "Halmos did not run" has
            # opposite meanings: not needed, not wired in, or excluded on
            # purpose. The last one is an engagement constraint and has to be
            # legible as one in the artefact. (#3312)
            "suppressedByFilter": bool(explicit and missing),
            "reason": escalation or (
                f"caller named an explicit tool filter "
                f"({', '.join(selected) or 'none'}), so "
                f"{', '.join(missing)} did not run even as a fallback"
                if explicit and missing
                else "" if not fallback
                else f"{PRIMARY} produced a usable verdict"
                if PRIMARY in selected else f"{PRIMARY} was not selected"),
        },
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

    # "0 proven, 0 violations" from a prover reads as a clean sheet, and a clean
    # sheet from a prover reads as proof. Say which of the two it actually is.
    # Keyed on the tools' own verdicts rather than on the input list, because a
    # tool can synthesise checkable properties the input never carried. (#3348)
    if proven_merged or violations_merged:
        summary["skippedReason"] = ""
    else:
        checkable = len([i for i in invs if str(i.expression or "").strip()])
        reasons = sorted({
            row["skippedReason"] for row in tool_rows if row["skippedReason"]
        })
        summary["skippedReason"] = (
            f"no tool returned a verdict, so NO property was decided: this is "
            f"UNDECIDED, not verified. {checkable} of {len(invs)} invariant(s) "
            f"carried a machine-checkable expression"
            + _input_provenance(p5_dir)
            + (f". Reasons: {'; '.join(reasons)}" if reasons else "")
        )

    if p5_dir is not None:
        _fold_all(p5_dir, results)
        _write_summary(p5_dir, summary)
    return summary


def _input_provenance(p5_dir: Path | None) -> str:
    """Which files the count above was read from, and what each holds. (#3526)

    "0 of 59 carried an expression" is unfalsifiable from the outside. On one
    target it was technically true and causally wrong: `invariants.json` held 59
    records with 0 expressions while `invariant-expression-apply.json`, in the
    same tree, held 67 proposals with 67 expressions -- and no p5 consumer
    opened it. Naming both files and both counts turns the message into
    something a reader can act on in seconds.
    """
    if p5_dir is None:
        return ""
    root = Path(p5_dir).parent
    parts: list[str] = []
    for rel, families in (
        ("p5_dynamic_analysis/invariants-consolidated.json", ("invariants",)),
        ("p2_threat_modeling/invariants.json",
         ("accounting", "authorization", "lifecycle", "economic")),
    ):
        data = _read_json(root / rel)
        if data is None:
            continue
        rows = [
            r for family in families for r in (data.get(family) or [])
            if isinstance(r, dict)
        ]
        with_expr = sum(1 for r in rows if str(r.get("expression") or "").strip())
        parts.append(f"read {rel} ({len(rows)} record(s), {with_expr} with "
                     f"expressions)")
    receipt = _read_json(root / "p2_threat_modeling/invariant-expression-apply.json")
    if receipt is not None:
        applied = [
            r for r in (receipt.get("applied") or []) if isinstance(r, dict)]
        with_expr = sum(1 for r in applied if str(r.get("expression") or "").strip())
        parts.append(
            f"p2_threat_modeling/invariant-expression-apply.json holds "
            f"{len(applied)} applied proposal(s), {with_expr} with expressions "
            f"(consolidate_invariants merges these, #3526)")
    return (". " + "; ".join(parts)) if parts else ""


def _read_json(path: Path) -> dict | None:
    """*path* as a dict, or ``None`` when absent/unreadable. Never raises."""
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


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
    write_text(tr_path, json.dumps(existing, indent=2))


def _write_summary(p5_dir: Path, summary: dict) -> None:
    p5_dir.mkdir(parents=True, exist_ok=True)
    write_text(p5_dir / "formal-verification.json", json.dumps(summary, indent=2))
