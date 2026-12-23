"""Phase 5 — reference-implementation differential: the oracle is the other impl (#3371).

For fixed-point libraries, curve math, tick arithmetic and share/asset
conversions, the highest-yield check is a **reference cross-check**: reimplement
the same math independently, in exact arithmetic, run both over the same inputs,
and diff. The oracle is the *other implementation*, so this needs **no invariant
at all** — which is exactly why it complements the whole invariant-derivation
stack, whose structural weak point is nonlinear and rounding math. Karr, the zone
and the octagon are all linear; ``x * y = k`` and ``mulDiv`` rounding escape every
one of them.

``differential_harness`` (#3301) is a different thing: it varies the *token* a
call is made against (USDT-style missing return value, fee-on-transfer) and diffs
the protocol's behaviour. Nothing reimplemented the target's arithmetic against
an independent oracle.

The split, which is the point
-----------------------------
The tooling **selects** and **scaffolds**; the agent **authors the reference**.

* Selection keeps the pure/near-pure numeric fragment: an externally callable
  ``pure``/``view`` function over unsigned or signed integers returning one
  number, with no external call and no storage write. A function with side
  effects is reported ``outOfFragment`` with the reason rather than cross-checked
  against a pure reference — the comparison would not be meaningful, and quietly
  dropping it would hide a whole class of function from the reader.
* The Foundry side fuzzes an input vector per selected function, captures the
  on-chain result, and appends one ``REFDIFF|…`` line per observation to a vector
  file. A machine-readable file, not scraped test output: forge's formatting is
  not an interface.
* The Python side is a **stub the agent fills in**. Python's ``int`` is
  arbitrary-precision natively and ``fractions.Fraction`` is exact, so the
  reference can be written without reproducing the target's own rounding — which
  is the whole point, since the divergence IS the finding.
* :func:`diff_vectors` compares the two and reports the diverging input, both
  values, the rounding direction, and who that direction favours — resolved
  through ``rounding_scan``'s own caller-favourable rule, so this lane and the
  static scan cannot disagree about who gains.

Every diverging input is emitted as a p6 PoC seed: a concrete argument tuple that
reproduces the divergence is already most of an exploit.

Math libraries need no author: what ``sqrt`` returns is not up to the target.
:mod:`math_reference` checks those, and the result is in ``libraries`` whatever the
status of the authored half is.

Honest degradation: with no reference authored the lane reports ``scaffolded``
and says what is missing. That is *not* "no divergence" — nothing was compared.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path

from audit_core.artifact_io import write_text
from audit_core.models import (
    MathFragment,
    MathLibraryCheck,
    ReferenceDifferential,
    ReferenceDivergence,
)
from audit_core.phases.p3_automated_triage.rounding_scan import (
    Credits,
    Direction,
    caller_favourable,
    classify_function,
)
from audit_core.phases.p5_dynamic_analysis.harness_shim import (
    needs_shim,
    test_import,
)
from audit_core.runner import audit_core_test_dir, audit_core_test_rel, log

PHASE = "5.11"

#: The generated Foundry vector suite and the file it appends observations to.
SUITE_NAME = "ReferenceDifferential.t.sol"
SUITE_CONTRACT = "ReferenceDifferentialTest"
VECTORS_NAME = "reference-vectors.txt"
REFERENCE_NAME = "reference_impl.py"
RESULTS_NAME = "reference-results.json"

#: One captured observation: ``REFDIFF|<fn>|<arg>|<arg>|=|<result>``.
VECTOR_TAG = "REFDIFF"
_VECTOR_RE = re.compile(rf"^{VECTOR_TAG}\|([A-Za-z_]\w*)\|(.*)\|=\|(-?\d+)\s*$")

_UINT_RE = re.compile(r"^uint(\d*)$")
_INT_RE = re.compile(r"^int(\d*)$")

#: What makes a function worth cross-checking rather than merely eligible. These
#: are the shapes whose rounding decides who profits: a mulDiv, a sqrt, a tick
#: conversion, a share/asset round trip.
_MATH_HINTS = (
    "muldiv", "mulwad", "divwad", "raymul", "raydiv", "wadmul", "waddiv",
    "sqrt", "pow", "exp", "log", "tick", "price", "convertto", "preview",
    "toshares", "toassets", "getamount", "quote", "compound", "ratio",
    "reserve", "liquidity",
)

_EXTERNAL_CALL_RE = re.compile(
    r"\.call\s*[({]|\.delegatecall|\.staticcall|\.transfer\s*\(|\.send\s*\(|"
    r"safeTransfer(?:From)?\s*\(|\.transferFrom\s*\(")

_DEFAULT_PRAGMA = "^0.8.0"


# ── selection ───────────────────────────────────────────────────────────────


def _numeric_kind(ptype: str) -> str:
    """``"uint"`` / ``"int"`` for a fuzzable numeric type, else ``""``."""
    text = ptype.strip()
    if _UINT_RE.match(text):
        return "uint"
    if _INT_RE.match(text):
        return "int"
    return ""


def _math_score(name: str, body: str) -> int:
    """How much arithmetic a function does, for ordering the fragment."""
    low = name.lower()
    score = sum(3 for hint in _MATH_HINTS if hint in low)
    score += len(re.findall(r"[*/]|<<|>>|\*\*", body))
    score += 2 * len(re.findall(r"\b1e\d+|\bWAD\b|\bRAY\b|\bPRECISION\b", body))
    return score


def select_math_functions(
    source_text: str, contract: str,
) -> tuple[list[MathFragment], list[dict]]:
    """``(cross-checkable fragment, out-of-fragment with reasons)``. Pure.

    Out-of-fragment is reported, never dropped. "This function was not
    cross-checked because it writes storage" is a coverage statement a reader can
    act on; an absence is not.
    """
    from audit_core.phases.p3_automated_triage.taint import parse_functions
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
        _contract_body,
    )

    body_text = _contract_body(source_text, contract) or source_text
    fragment: list[MathFragment] = []
    outside: list[dict] = []
    for fn in parse_functions(body_text, contract):
        reason = _out_of_fragment_reason(fn)
        if reason:
            outside.append({"function": fn.name, "reason": reason})
            continue
        fragment.append(MathFragment(
            name=fn.name,
            paramTypes=[p.type.split()[0] for p in fn.params],
            returnType=_single_return_type(fn.mods),
            mathScore=_math_score(fn.name, fn.body),
            rationale=(
                f"{fn.name} is externally callable, side-effect free and numeric, "
                f"so an exact Python reimplementation is a sound oracle for it"),
        ))
    fragment.sort(key=lambda f: (-f.mathScore, f.name))
    outside.sort(key=lambda d: d["function"])
    return fragment, outside


def _single_return_type(mods: str) -> str:
    m = re.search(r"\breturns\s*\(([^)]*)\)", mods)
    if not m:
        return ""
    parts = [p.strip() for p in m.group(1).split(",") if p.strip()]
    if len(parts) != 1:
        return ""
    return parts[0].split()[0]


def _out_of_fragment_reason(fn) -> str:  # noqa: ANN001 — taint.Function
    """Why *fn* cannot be cross-checked against a pure reference, or ``""``."""
    if not fn.is_external:
        return ("not externally callable, so the vector harness has no way to "
                "invoke it and capture a result")
    if not ("pure" in fn.mods or "view" in fn.mods):
        return ("state-changing: its result depends on storage the reference "
                "does not model, so a pure reference is not an oracle for it")
    if _EXTERNAL_CALL_RE.search(fn.body):
        return ("makes an external call, so its result depends on another "
                "contract rather than on arithmetic alone")
    ret = _single_return_type(fn.mods)
    if not ret:
        return ("returns nothing, or returns several values: the vector format "
                "captures one number per call")
    if not _numeric_kind(ret):
        return f"returns {ret}, which is not an integer the reference can compare"
    if not fn.params:
        return "takes no argument, so there is no input vector to fuzz over"
    for p in fn.params:
        ptype = p.type.split()[0] if p.type else ""
        if not _numeric_kind(ptype):
            return (f"takes a {ptype or 'non-numeric'} parameter, which the "
                    f"numeric vector scaffold cannot fuzz reproducibly")
    return ""


# ── the Foundry side: capture an input vector and the on-chain result ────────


def _arg_local(ptype: str, index: int) -> tuple[str, str]:
    """``(local declaration, expression)`` binding fuzz input *index* to *ptype*.

    Every fuzz parameter is declared ``uint256`` and converted here. An explicit
    narrowing conversion truncates rather than reverting, so the conversion
    cannot itself abort a vector — only the function under test can, and that is
    what the ``try``/``catch`` is for.
    """
    kind = _numeric_kind(ptype)
    raw = f"_v{index}"
    name = f"a{index}"
    if kind == "uint":
        cast = raw if ptype == "uint256" \
            else f"{ptype}(bound({raw}, 0, type({ptype}).max))"
        return f"        {ptype} {name} = {cast};", name
    return f"        {ptype} {name} = {ptype}(int256({raw}));", name


def generate_vector_suite(
    contract: str,
    import_path: str,
    fragment: Sequence[MathFragment],
    *,
    pragma: str = _DEFAULT_PRAGMA,
    deployable: bool = True,
) -> str:
    """A Foundry suite that fuzzes each selected function and logs its result.

    Observations leave through ``console.log``, not ``vm.writeLine``. Writing a
    file needs an ``fs_permissions`` entry in the target's own ``foundry.toml``,
    which this generator has no business editing — and without it every vector
    test reverts, so the lane would report "not run" on a perfectly good target.
    The log line is tagged and pipe-delimited, so recovering it does not depend
    on forge's formatting; the shell persists the recovered lines to a file for
    the reference driver to read.
    """
    blocks: list[str] = []
    for frag in fragment:
        params = ", ".join(f"uint256 _v{i}" for i in range(len(frag.paramTypes)))
        locals_, names = [], []
        for i, ptype in enumerate(frag.paramTypes):
            decl, name = _arg_local(ptype, i)
            locals_.append(decl)
            names.append(name)
        parts = "".join(f'"|", vm.toString({n}), ' for n in names)
        blocks.append(
            f"    /// @notice Vector capture for {frag.name} "
            f"(math score {frag.mathScore}).\n"
            f"    function test_vectors_{frag.name}({params}) public {{\n"
            + "\n".join(locals_) + "\n"
            f"        try target.{frag.name}({', '.join(names)}) "
            f"returns ({frag.returnType} out) {{\n"
            f"            console.log(string(abi.encodePacked(\n"
            f'                "{VECTOR_TAG}|{frag.name}", {parts}"|=|", '
            f"vm.toString(out))));\n"
            f"        }} catch {{\n"
            f"            // A revert is not a divergence: the reference is only\n"
            f"            // an oracle for inputs the target accepts.\n"
            f"        }}\n"
            f"    }}"
        )
    import_line = f'import "{import_path}";\n' if import_path else ""
    if deployable:
        kind = "contract"
        hook = (f"    function _deployTarget() internal virtual returns "
                f"({contract}) {{\n"
                f"        return new {contract}();\n"
                f"    }}")
    else:
        # No default deployment is possible, so the suite is abstract and a
        # fixture has to bind it. Emitting a concrete contract with an
        # unimplemented hook would not compile, and guessing constructor
        # arguments would deploy a target that is not the audited one.
        kind = "abstract contract"
        hook = (f"    /// @dev {contract} takes constructor arguments, so bind "
                f"this to your\n"
                f"    ///      existing fixture: deployment is the half a "
                f"generator cannot guess.\n"
                f"    function _deployTarget() internal virtual returns "
                f"({contract});")
    return f"""// SPDX-License-Identifier: MIT
// Generated by audit-core: reference-implementation differential vectors (#3371).
// Each test logs one `{VECTOR_TAG}|<fn>|<args>|=|<result>` line. Run the
// independent reference over the SAME vectors and diff: the oracle is the other
// implementation, so no invariant is asserted here.
pragma solidity {pragma};

{test_import(pragma)}
import "forge-std/console.sol";
{import_line}
{kind} {SUITE_CONTRACT} is Test {{
    {contract} internal target;

{hook}

    function setUp() public virtual {{
        target = _deployTarget();
    }}

{(chr(10) * 2).join(blocks)}
}}
"""


_STUB_HEADER = '''"""Independent reference implementation. AUTHOR THE BODIES.

Generated by audit-core (#3371). This is the *other* implementation: the oracle
the on-chain math is diffed against. Two rules make it an oracle rather than a
second copy of the bug:

1. Write it from the SPEC, not from the Solidity. A transcription of the target
   reproduces the target's rounding and diverges nowhere.
2. Use exact arithmetic. Python ``int`` is arbitrary-precision, and
   ``fractions.Fraction`` holds a fixed-point value with no loss at all. Do NOT
   pre-round to the target's precision. The divergence IS the finding.

Fill in each body, then::

    python {reference} {vectors} > {results}

and re-run ``audit-core reference-differential <repo>`` to diff.
"""

from __future__ import annotations

import json
import sys
from fractions import Fraction  # noqa: F401  (exact fixed-point references)
'''


def generate_reference_stub(
    fragment: Sequence[MathFragment],
    *,
    vectors_path: str = VECTORS_NAME,
    results_path: str = RESULTS_NAME,
) -> str:
    """The Python reference module the agent fills in, plus its vector driver."""
    header = _STUB_HEADER.format(
        reference=REFERENCE_NAME, vectors=vectors_path, results=results_path)
    bodies: list[str] = []
    for frag in fragment:
        args = ", ".join(f"a{i}: int" for i in range(len(frag.paramTypes)))
        bodies.append(
            f"def {frag.name}({args}) -> int:\n"
            f'    """Exact reference for {frag.name}'
            f"({', '.join(frag.paramTypes)}) -> {frag.returnType}.\n\n"
            f"    Author this from the specification. Raise NotImplementedError\n"
            f"    until it is written: an unwritten reference must not report a\n"
            f"    clean diff.\n"
            f'    """\n'
            f"    raise NotImplementedError({frag.name!r})\n"
        )
    dispatch = ",\n".join(
        f"    {frag.name!r}: {frag.name}" for frag in fragment) or "    # none"
    driver = f'''

REFERENCE = {{
{dispatch}
}}


def main(vectors: str) -> None:
    """Evaluate the reference over every captured vector, as JSON on stdout."""
    out: list[dict] = []
    with open(vectors, encoding="utf-8") as handle:
        for line in handle:
            parts = line.strip().split("|")
            if len(parts) < 4 or parts[0] != "{VECTOR_TAG}":
                continue
            name, args = parts[1], [int(p) for p in parts[2:-2]]
            fn = REFERENCE.get(name)
            if fn is None:
                continue
            out.append({{"function": name, "args": args, "value": fn(*args)}})
    json.dump({{"results": out}}, sys.stdout, indent=2)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else {vectors_path!r})
'''
    return header + "\n\n" + "\n\n".join(bodies) + driver


# ── the diff ────────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class Observation:
    """One captured ``(function, arguments) -> value`` pair."""

    function: str
    args: tuple[int, ...]
    value: int

    @property
    def key(self) -> tuple[str, tuple[int, ...]]:
        return self.function, self.args


def parse_vectors(text: str) -> list[Observation]:
    """On-chain observations from the vector file. Pure.

    A malformed line is skipped rather than raising: the file is appended to by a
    fuzz campaign, and one truncated write must not cost the whole comparison.
    """
    out: list[Observation] = []
    seen: set[tuple[str, tuple[int, ...]]] = set()
    for line in (text or "").splitlines():
        m = _VECTOR_RE.match(line.strip())
        if m is None:
            continue
        try:
            args = tuple(int(p) for p in m.group(2).split("|") if p.strip())
            value = int(m.group(3))
        except ValueError:
            continue
        obs = Observation(m.group(1), args, value)
        if obs.key in seen:
            continue
        seen.add(obs.key)
        out.append(obs)
    return out


def parse_reference(data: Mapping | None) -> list[Observation]:
    """Reference results (``{"results": [{function, args, value}]}``). Pure."""
    out: list[Observation] = []
    for entry in (data or {}).get("results") or []:
        if not isinstance(entry, Mapping):
            continue
        name = str(entry.get("function") or "")
        raw_args = entry.get("args")
        value = entry.get("value")
        if not name or not isinstance(raw_args, list) or not isinstance(value, int):
            continue
        try:
            args = tuple(int(a) for a in raw_args)
        except (TypeError, ValueError):
            continue
        out.append(Observation(name, args, int(value)))
    return out


def diff_vectors(
    onchain: Sequence[Observation], reference: Sequence[Observation],
    *,
    credits_by_function: Mapping[str, tuple[Credits, Mapping]] | None = None,
) -> list[ReferenceDivergence]:
    """Every input where the two implementations disagree. Pure.

    The direction is read off the comparison — an on-chain result ABOVE the exact
    reference rounded up — and who it favours comes from ``rounding_scan``'s own
    rule, applied to the function's name. An equal pair is not reported: this
    lane reports divergence, and "they agreed on 4096 inputs" is the campaign
    summary, not a finding.

    *credits_by_function* is the typed-model answer per function
    (:func:`credits_from_bodies`): where present it replaces the name-based
    ``credits`` and its record rides on the row. The measured values, the
    direction and the delta are computed exactly as without it. (#3784)
    """
    by_key = {obs.key: obs for obs in reference}
    out: list[ReferenceDivergence] = []
    for obs in onchain:
        exact = by_key.get(obs.key)
        if exact is None or exact.value == obs.value:
            continue
        direction = Direction.CEIL if obs.value > exact.value else Direction.FLOOR
        credits = classify_function(obs.function)
        model = (credits_by_function or {}).get(obs.function)
        if model is not None:
            credits = model[0]
        favours = caller_favourable(credits, direction)
        out.append(ReferenceDivergence(
            function=obs.function,
            args=list(obs.args),
            onchain=obs.value,
            reference=exact.value,
            delta=obs.value - exact.value,
            direction=str(direction),
            credits=str(credits),
            favoursCaller=bool(favours),
            note=favours or (
                f"the on-chain result is {'above' if obs.value > exact.value else 'below'} "
                f"the exact reference by {abs(obs.value - exact.value)}. Who that "
                f"favours depends on whether {obs.function} credits the caller or "
                f"the protocol, which the name does not settle here"),
            pocSeed=(
                f"{obs.function}({', '.join(str(a) for a in obs.args)}) returns "
                f"{obs.value}; the exact value is {exact.value}"),
            jev=dict(model[1]) if model is not None else {},
        ))
    out.sort(key=lambda d: (not d.favoursCaller, d.function, d.args))
    return out


def credits_from_bodies(
    divergences: Sequence[ReferenceDivergence],
    *,
    repo: Path,
    path: str,
    output_dir: Path | None,
) -> dict[str, tuple[Credits, Mapping]]:
    """Who each diverging function credits, from its body. (#3784)

    ``classify_function`` decides from the NAME, and the note this module
    writes when it cannot says so: "the name does not settle here". One Choice
    per diverging function, over the function body, the contract skeleton and
    the directions the differential MEASURED. Only a confident ``caller`` or
    ``protocol`` replaces the name-based answer; ``undetermined`` or low
    confidence keeps it. Every answer carries the name-based one as
    ``heuristicValue``. Off: ``{}``.
    """
    from audit_core import jev
    from audit_core.jev_questions import ROUNDING_FAVOURS
    from audit_core.jev_state import function_state
    from audit_core.phases.p5_dynamic_analysis import jev_p5

    if not jev.enabled() or not divergences:
        return {}
    observed: dict[str, set[str]] = {}
    for d in divergences:
        observed.setdefault(d.function, set()).add(
            f"{d.direction} (on-chain {'above' if d.delta > 0 else 'below'} the exact value)")
    names = sorted(observed)
    states = []
    for fn in names:
        st = function_state(repo, path, fn, context={
            "measuredRounding": sorted(observed[fn])})
        if "skippedReason" in st:
            st = {"function_name": fn, "measuredRounding": sorted(observed[fn])}
        states.append((st, {"credits": ROUNDING_FAVOURS},
                       f"p5_dynamic_analysis/reference-differential.json#divergences[{fn}]"))
    results = jev_p5.ask_rows(states, output_dir=output_dir)
    out: dict[str, tuple[Credits, Mapping]] = {}
    for fn, res in zip(names, results, strict=True):
        a = res.get("credits") if res else None
        if a is None:
            continue
        heuristic = classify_function(fn)
        label = jev.choice_label(a)
        chosen = {"caller": Credits.CALLER, "protocol": Credits.PROTOCOL}.get(label, heuristic)
        out[fn] = (chosen, {"credits": a.record(heuristicValue=str(heuristic))})
    return out


# ── shell ───────────────────────────────────────────────────────────────────


def _pragma_for(source_text: str) -> str:
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
        _compatible_pragma,
    )

    return _compatible_pragma(source_text or "")


def select_target(
    sources: Sequence[tuple[str, str]], target_name: str = "",
) -> tuple[str, str, str]:
    """``(path, contract, text)`` for the most math-heavy in-scope contract.

    Selection is by the same measure the fragment is scored on, so the contract
    this lane cross-checks is the one with the most arithmetic to get wrong.
    """
    best: tuple[str, str, str] | None = None
    best_score = -1
    for path, text in sources:
        from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
            _concrete_contracts,
        )

        for contract in _concrete_contracts(text):
            if target_name and contract != target_name:
                continue
            fragment, _outside = select_math_functions(text, contract)
            score = sum(f.mathScore for f in fragment)
            if fragment and score > best_score:
                best_score, best = score, (path, contract, text)
    return best or ("", "", "")


def concrete_contract_names(
    sources: Sequence[tuple[str, str]],
) -> list[str]:
    """Every concrete contract in scope, sorted. Pure. (#3595)"""
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
        _concrete_contracts,
    )

    names: set[str] = set()
    for _path, text in sources:
        names.update(_concrete_contracts(text))
    return sorted(names)


def _evidence_candidate(
    sources: Sequence[tuple[str, str]],
) -> tuple[str, list[MathFragment], list[dict]]:
    """The best contract to hand a reader when selection picked nothing. (#3595)

    ``select_target`` only returns a contract that HAS a fragment, so the
    no-target path had nothing to report and shipped ``outOfFragment: []`` —
    throwing away the per-function exclusion reasons that are this lane's best
    output. Ranked by fragment score first, then by how many functions were
    analysed at all, so a codebase with no fragment anywhere still yields the
    contract whose exclusions are worth reading.
    """
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
        _concrete_contracts,
    )

    best: tuple[str, list[MathFragment], list[dict]] = ("", [], [])
    best_key = (-1, -1)
    for _path, text in sources:
        for contract in _concrete_contracts(text):
            fragment, outside = select_math_functions(text, contract)
            key = (sum(f.mathScore for f in fragment), len(outside))
            if key > best_key:
                best_key, best = key, (contract, fragment, outside)
    return best


def _no_target_result(
    sources: Sequence[tuple[str, str]], target_name: str,
) -> ReferenceDifferential:
    """The ``no-target`` artefact, with a reason about the right thing. (#3595)

    An unmatched ``target`` argument used to return the CODEBASE-wide claim
    "no in-scope contract exposes a side-effect-free numeric function". That is
    a statement about every file in the tree, and on the reported target it was
    false — the tool's own selector, run with no name, found a fragment on
    ``DutchAuctionLiquidator`` in the same call. The fact actually established
    was about the requested name. A wrong reason forecloses the follow-up,
    because the operator reads it as "this lane is N/A here" and moves on.
    """
    names = concrete_contract_names(sources)
    contract, fragment, outside = _evidence_candidate(sources)
    evidence = [dict(row, contract=contract) for row in outside]
    if target_name and target_name not in names:
        alt = (
            f"; the unfiltered selector does find a cross-checkable fragment on "
            f"{contract}, so this lane is NOT N/A for this codebase"
            if fragment else
            f"; the unfiltered selector finds no fragment either, and the "
            f"exclusion reasons for {contract} are recorded below"
            if contract else "")
        return ReferenceDifferential(
            status="no-target",
            requestedTarget=target_name,
            outOfFragment=evidence,
            skippedReason=(
                f"requested contract '{target_name}' was not found among the "
                f"{len(names)} concrete contract(s) in scope, so nothing was "
                f"selected{alt}"),
            notes=(
                "nothing was compared. This is a fact about the REQUESTED NAME, "
                "not about the codebase: re-run without a target, or with a "
                "name the tree declares"))
    if target_name:
        return ReferenceDifferential(
            status="no-target",
            requestedTarget=target_name,
            targetContract=target_name,
            outOfFragment=evidence,
            skippedReason=(
                f"requested contract '{target_name}' is in scope but exposes no "
                f"side-effect-free numeric function to cross-check, so there is "
                f"nothing an independent reference could be an oracle for"),
            notes="nothing was compared; this is 'not applicable', not 'clean'")
    return ReferenceDifferential(
        status="no-target",
        outOfFragment=evidence,
        skippedReason=(
            "no in-scope contract exposes a side-effect-free numeric "
            "function to cross-check, so there is nothing an independent "
            "reference could be an oracle for"),
        notes="nothing was compared; this is 'not applicable', not 'clean'")


def check_math_libraries(
    repo: Path, sources: Sequence[tuple[str, str]], *, target_name: str = "",
    execute: bool = True, skip_tools: bool = False,
) -> tuple[list[MathLibraryCheck], str]:
    """``(one row per library function, why nothing was compared)``. Shell."""
    from audit_core.phases.p5_dynamic_analysis import math_reference
    from audit_core.phases.p5_dynamic_analysis.differential_harness import run_forge_suite

    suites = [
        s for s in math_reference.select(sources)
        if not target_name or target_name in {lib for _file, lib in s.libraries}]
    if not suites:
        return [], "no in-scope library has a function whose name says what it computes"
    texts = dict(sources)
    harness_dir = audit_core_test_dir(repo)
    harness_dir.mkdir(parents=True, exist_ok=True)
    for old in harness_dir.glob(f"{math_reference.SUITE_PREFIX}*.t.sol"):
        old.unlink()
    written: list[Path] = []
    for n, suite in enumerate(suites):
        pragma = _pragma_for(texts[suite.cases[0].file])
        if needs_shim(pragma):
            continue
        path = harness_dir / f"{math_reference.SUITE_PREFIX}{n}.t.sol"
        write_text(path, math_reference.generate_suite(
            suite, pragma=pragma, imports=test_import(pragma)))
        written.append(path)
    if not written:
        return [], "the libraries' pragma predates 0.8, which the generated suite needs"
    results: dict = {}
    reason = "suite not executed"
    if execute:
        campaign = run_forge_suite(
            repo, contract=math_reference.SUITE_CONTRACT, suite_file=written[0].name,
            tool="forge test (math libraries)", skip_tools=skip_tools, extra_args=("-vv",))
        results = math_reference.parse_results(str(campaign.get("output") or ""))
        reason = "" if results else str(
            campaign.get("skippedReason") or "forge ran and logged no result")
        if not campaign.get("ran") and not skip_tools:
            # It may be this suite that does not build, and then nothing else does.
            for path in written:
                path.unlink()
    checks = [row for s in suites for row in math_reference.check(s, results)]
    log(PHASE, f"{len(checks)} library function(s) against exact arithmetic, "
               f"{sum(bool(c.problems) for c in checks)} with a problem")
    return checks, reason


def run_reference_differential(
    repo: Path,
    sources: Sequence[tuple[str, str]],
    *,
    target_name: str = "",
    execute: bool = True,
    skip_tools: bool = False,
    output_dir: Path | None = None,
) -> ReferenceDifferential:
    """Both halves: the target against an authored reference, and its math libraries."""
    libraries, reason = check_math_libraries(
        Path(repo), sources, target_name=target_name, execute=execute, skip_tools=skip_tools)
    result = _run_authored_reference(
        repo, sources, target_name=target_name, execute=execute, skip_tools=skip_tools,
        output_dir=output_dir)
    return replace(result, libraries=libraries, librarySkippedReason=reason)


def _run_authored_reference(
    repo: Path,
    sources: Sequence[tuple[str, str]],
    *,
    target_name: str = "",
    execute: bool = True,
    skip_tools: bool = False,
    output_dir: Path | None = None,
) -> ReferenceDifferential:
    """Scaffold the reference differential, run the vector capture, and diff.

    Three outcomes, kept distinct because collapsing them is how a lane that
    checked nothing reads as clean:

    ``no-target``    nothing in scope has a cross-checkable numeric fragment.
    ``scaffolded``   the harness and the reference stub exist, and no reference
                     has been authored yet, so NOTHING was compared.
    ``run``          both sides produced results and they were diffed.
    """
    from audit_core.phases.p5_dynamic_analysis.differential_harness import (
        run_forge_suite,
    )
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
        _constructor_params,
    )

    repo = Path(repo)
    path, contract, text = select_target(sources, target_name)
    if not contract:
        return _no_target_result(sources, target_name)

    fragment, outside = select_math_functions(text, contract)
    pragma = _pragma_for(text)
    harness_dir = audit_core_test_dir(repo)
    harness_dir.mkdir(parents=True, exist_ok=True)
    # The Python reference is worth emitting whatever the target's compiler can
    # do: it is the half a human authors, and it is version-independent.
    write_text(harness_dir / REFERENCE_NAME, generate_reference_stub(fragment))
    # A pre-0.8 target cannot compile forge-std, and the pre-0.8 shim carries
    # neither `console` nor `vm.toString` — the two things the vector capture is
    # built out of. Emitting the suite anyway would break `forge build` for the
    # whole repository, which is the failure #3278/#3301 already paid for once.
    capture_blocked = (
        "the target's pragma predates 0.8, and the pre-0.8 forge-std shim "
        "carries neither console nor vm.toString, so the vector capture cannot "
        "be emitted without breaking the target's own build"
        if needs_shim(pragma) else "")
    if not capture_blocked:
        write_text(harness_dir / SUITE_NAME, generate_vector_suite(
            contract, path, fragment, pragma=pragma,
            deployable=not _constructor_params(text, contract)))
    log(PHASE, f"scaffolded a reference differential over {len(fragment)} "
               f"function(s) of {contract}; {len(outside)} are out of fragment")

    campaign = (
        run_forge_suite(
            repo, contract=SUITE_CONTRACT, suite_file=SUITE_NAME,
            tool="forge test (reference differential)", skip_tools=skip_tools,
            # -vv is what makes `console.log` output visible for a PASSING test.
            # Without it the campaign runs, every vector is captured on chain and
            # none of them reaches this process.
            extra_args=("-vv",))
        if execute and not capture_blocked else
        {"tool": "forge test (reference differential)", "ran": False,
         "ok": False,
         "skippedReason": capture_blocked or "suite not executed"}
    )
    # `campaign` is a heterogeneous dict, so mypy widens `.pop` to object;
    # the captured output is always a string when present.
    onchain = parse_vectors(str(campaign.pop("output", "") or ""))
    vectors_dir = Path(output_dir) if output_dir is not None else harness_dir
    vectors_file = vectors_dir / VECTORS_NAME
    if onchain:
        vectors_dir.mkdir(parents=True, exist_ok=True)
        write_text(vectors_file, "".join(
                f"{VECTOR_TAG}|{o.function}|"
                + "|".join(str(a) for a in o.args)
                + f"|=|{o.value}\n"
                for o in onchain),
            encoding="utf-8")
    elif vectors_file.is_file():
        # A previous run's vectors are still a valid input set: the reference is
        # authored between runs, so re-running to diff must not require
        # re-capturing.
        onchain = parse_vectors(vectors_file.read_text(errors="replace"))
    reference = parse_reference(_read_json(vectors_dir / RESULTS_NAME))

    if not reference:
        return ReferenceDifferential(
            status="scaffolded",
            requestedTarget=target_name,
            targetContract=contract,
            fragment=list(fragment),
            outOfFragment=outside,
            suite="" if capture_blocked else audit_core_test_rel(repo, SUITE_NAME),
            referenceStub=audit_core_test_rel(repo, REFERENCE_NAME),
            vectorsCaptured=len(onchain),
            campaign=campaign,
            skippedReason=capture_blocked or (
                f"no reference results at {RESULTS_NAME}: the independent "
                f"implementation in {REFERENCE_NAME} has not been authored and "
                f"run yet, so no input was compared"),
            notes=(
                f"{len(fragment)} function(s) are cross-checkable and "
                f"{len(onchain)} on-chain vector(s) were captured. Authoring the "
                f"reference is the remaining half: until it exists this lane has "
                f"compared NOTHING, which is not the same as finding no "
                f"divergence"))

    divergences = diff_vectors(onchain, reference)
    # Who each diverging function credits, from its body rather than its name.
    # The diff is recomputed with the answers so `credits` / `favoursCaller`
    # follow them; every measured value is the same computation. A no-op
    # without TYPESAFE_API_KEY. (#3784)
    by_body = credits_from_bodies(divergences, repo=repo, path=path, output_dir=output_dir)
    if by_body:
        divergences = diff_vectors(onchain, reference, credits_by_function=by_body)
    return ReferenceDifferential(
        status="run",
        requestedTarget=target_name,
        targetContract=contract,
        fragment=list(fragment),
        outOfFragment=outside,
        suite=audit_core_test_rel(repo, SUITE_NAME),
        referenceStub=audit_core_test_rel(repo, REFERENCE_NAME),
        vectorsCaptured=len(onchain),
        referenceResults=len(reference),
        divergences=list(divergences),
        campaign=campaign,
        pocSeeds=[d.pocSeed for d in divergences],
        notes=(
            f"{len(divergences)} divergence(s) over {len(onchain)} captured "
            f"vector(s) against an independent reference; "
            f"{sum(1 for d in divergences if d.favoursCaller)} favour the caller. "
            f"Each diverging input is a p6 PoC seed"
            if divergences else
            f"no divergence over {len(onchain)} captured vector(s). The two "
            f"implementations agreed on every input that was tried, which bounds "
            f"the claim to those inputs"))


def _read_json(path: Path) -> dict:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(errors="replace"))
    except (json.JSONDecodeError, OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}
