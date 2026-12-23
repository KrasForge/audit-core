"""Phase 5 - Halmos symbolic-execution property harness.

Fuzzing (see :mod:`invariant_harness`) explores concrete random inputs; symbolic
execution proves an invariant holds for *all* inputs on a bounded path, or hands
back a concrete counterexample. Halmos runs Foundry-style tests where every
parameter is a symbolic value, so the same discovered invariants can be checked
both ways.

This module emits a ``HalmosChecks.t.sol`` with ``check_*`` functions that drive
the protocol's state-changing entry points with symbolic inputs and assert each
invariant's Solidity expression, then runs ``halmos`` and folds counterexamples
(violations) and proved functions (proven properties) into the p5 artefacts.
"""

from __future__ import annotations

import re
import shutil
from pathlib import Path

from audit_core.artifact_io import write_text
from audit_core.dyn_dedupe import dedupe_dynamic_results, record_undecided
from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    EntryPoint,
    Invariant,
    _augment_with_library,
    _compatible_pragma,
    _constructor_params,
    _default_value,
    _deploy_target,
    _driven_entry_points,
    _ident,
    _needs_zeroinit_local,
    _nested_types,
    _qualify,
    invariant_coverage,
    invariants_from_artefacts,
    select_target_contract,
)
from audit_core.runner import (
    audit_core_test_dir,
    audit_core_test_rel,
    run,
    save_raw,
)

_UINT_RE = re.compile(r"^uint(\d*)$")
# Signed integers had no symbolic branch at all, so an `int256 delta` parameter
# fell through to `_default_value` and was explored only at the literal 0 — while
# the result was still recorded as a symbolic proof over all inputs. (#2310)
_INT_RE = re.compile(r"^int(\d*)$")
_BYTESN_RE = re.compile(r"^bytes([1-9]|[12][0-9]|3[0-2])$")
#: Prefix for an invariant that carries no Solidity expression. Deliberately not
#: ``check_``: ``halmos --function check_`` would match the empty stub body,
#: report ``[PASS]``, and record an unencoded property as symbolically proven.
#: (#2264)
_STUB_PREFIX = "todo_"


# -- symbolic test generation ------------------------------------------------


def _symbolic_arg(
    t: str,
    label: str,
    *,
    enums: frozenset[str] | set[str] = frozenset(),
    udvts: frozenset[str] | set[str] = frozenset(),
) -> str:
    """A Halmos ``svm.create*`` symbolic value for a parameter type.

    Types Halmos has no first-class constructor for fall back to the same safe
    defaults the fuzz handler uses, so the harness always compiles. *enums* /
    *udvts* name the source's ``enum`` and user-defined-value types so an enum
    param defaults to the integer cast ``T(0)`` and a UDVT to ``T.wrap(0)`` rather
    than the contract-style ``T(address(0))``, which compiles for neither. (#1819)
    """
    m = _UINT_RE.match(t)
    if m:
        bits = m.group(1) or "256"
        if bits == "256":
            return f'svm.createUint256("{label}")'
        return f'svm.createUint({bits}, "{label}")'
    im = _INT_RE.match(t)
    if im:
        bits = im.group(1) or "256"
        # SymTest exposes createInt256 / createInt(bits, label), the signed
        # counterparts of the uint constructors. Without them a signed parameter
        # was concretised to 0 and the "proof" covered a single input. (#2310)
        if bits == "256":
            return f'svm.createInt256("{label}")'
        return f'svm.createInt({bits}, "{label}")'
    if t == "address":
        return f'svm.createAddress("{label}")'
    if t == "bool":
        return f'svm.createBool("{label}")'
    if t == "bytes":
        return f'svm.createBytes(32, "{label}")'
    if _BYTESN_RE.match(t):
        n = t[len("bytes"):]
        # Only createBytes4 and createBytes32 are real SymTest cheatcodes; for
        # any other width (bytes8, bytes16, …) `createBytes{n}` is not a method
        # and the whole harness fails to compile → zero symbolic results. Derive
        # those widths by truncating a symbolic bytes32 (a valid narrowing cast
        # that keeps the value symbolic). (#1137)
        if n in ("4", "32"):
            return f'svm.createBytes{n}("{label}")'
        return f'bytes{n}(svm.createBytes32("{label}"))'
    return _default_value(t, enums=enums, udvts=udvts)


def _drive_calls(
    entry_points: list[EntryPoint],
    *,
    target_contract: str = "",
    nested: frozenset[str] = frozenset(),
) -> list[str]:
    """Symbolically invoke each state-changing entry point once.

    Mirrors ``invariant_harness._handler_function``'s parameter handling rather
    than diverging from it: the driven set is :func:`_driven_entry_points` (so an
    out-of-scope struct parameter does not produce an uncompilable local, #1963),
    a reference-typed parameter binds a zero-initialised ``memory`` local instead
    of an inline literal, and every user type is qualified as ``Target.T`` when it
    is declared inside the target's body. ``_symbolic_arg`` used to delegate a
    struct parameter to ``_default_value``, whose own docstring asserts structs
    never reach it — producing ``Order(address(0))``: wrong arity for a
    multi-member struct and an unqualified nested name. (#2267)
    """
    lines: list[str] = []
    for ep in _driven_entry_points(entry_points):
        ref = set(ep.ref_params)
        # Enum/UDVT params have no Halmos symbolic constructor and fall back to
        # `_default_value`; pass their type sets through so an enum drives `T(0)`
        # (not the uncompilable `T(address(0))`), mirroring `_handler_function`.
        # (#1819)
        enum_types = {
            _qualify(ep.param_types[i], target_contract, nested)
            for i in ep.enum_params if i < len(ep.param_types)}
        udvt_types = {
            _qualify(ep.param_types[i], target_contract, nested)
            for i in ep.udvt_params if i < len(ep.param_types)}
        args: list[str] = []
        for i, t in enumerate(ep.param_types):
            qt = _qualify(t, target_contract, nested)
            if i in ref and _needs_zeroinit_local(t):
                local = f"_{_ident(ep.name)}_p{i}"
                lines.append(f"        {qt} memory {local};")
                args.append(local)
            else:
                args.append(_symbolic_arg(
                    qt, f"{ep.name}_p{i}", enums=enum_types, udvts=udvt_types))
        lines.append(f"        try target.{ep.name}({', '.join(args)}) {{}}")
        lines.append("        catch {}")
    return lines


def _bind_symbolic_holder(expression: str, ident: str) -> tuple[str, list[str]]:
    """Rebind ``address(this)`` holder references to a symbolic actor.

    In the generated harness ``address(this)`` is the ``HalmosChecks`` test
    contract, which is never funded, so a seeded invariant such as
    ``target.balanceOf(address(this)) <= target.totalSupply()`` collapses to
    ``0 <= supply`` — a vacuous, unconditional PASS that surfaces as a false
    ``provenProperty`` (#1135). Substituting a fresh Halmos symbolic address
    makes Halmos quantify the property over *every* holder, so a passing run
    proves the real bound instead of a tautology. Returns the rewritten
    expression and any ``svm.createAddress`` declarations it introduces.
    """
    if "address(this)" not in expression:
        return expression, []
    holder = f"_holder_{ident}"
    decls = [f'        address {holder} = svm.createAddress("{holder}");']
    return expression.replace("address(this)", holder), decls


def _sol_str_literal(s: str) -> str:
    """Escape *s* for embedding inside a Solidity double-quoted string literal.

    ``inv.id`` is artefact-controlled free text that lands in the
    ``assertTrue(expr, "<id>")`` label. An id carrying a quote, backslash, or
    newline would otherwise break out of the literal and produce an uncompilable
    harness (→ zero symbolic results). Escaping keeps the label a single valid
    literal regardless of the id's contents. (#1819)
    """
    return (
        s.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )


def _check_function(inv: Invariant, seen: set[str], drives: bool) -> list[str]:
    ident = _ident(inv.id)
    base = ident
    n = 1
    while ident in seen:
        n += 1
        ident = f"{base}_{n}"
    seen.add(ident)

    desc = inv.description.replace("\n", " ").strip()
    if inv.expression.strip():
        expr, holder_decls = _bind_symbolic_holder(inv.expression, ident)
        lines = [f"    function check_{ident}() public {{"]
        if desc:
            lines.append(f"        // {desc}")
        if drives:
            lines.append("        _symbolicActions();")
        lines += holder_decls
        lines.append(f'        assertTrue({expr}, "{_sol_str_literal(inv.id)}");')
        lines.append("    }")
    else:
        # No machine-checkable expression yet: emit a stub so the reviewer fills
        # it in, keeping the suite compilable — but NOT under the `check_`
        # prefix. `halmos --function check_` matched the empty body, reported
        # `[PASS]`, and `_to_proven` recorded the prose invariant in
        # provenProperties: a property that was never encoded read downstream as
        # symbolically proven. The `todo_` prefix keeps the stub visible to a
        # reviewer while leaving it outside the symbolic run entirely — the same
        # vacuous-PASS-as-proof failure `_bind_symbolic_holder` fights for
        # #1135. (#2264)
        lines = [
            f"    function {_STUB_PREFIX}{ident}() public {{",
            f"        // TODO: encode invariant: {desc or inv.id}",
            f"        //       then rename to check_{ident} so halmos runs it.",
            "    }",
        ]
    return lines


def generate_halmos_tests(
    invariants: list[Invariant],
    entry_points: list[EntryPoint],
    contract: str,
    import_path: str,
    constructor_params: tuple[str, ...] = (),
    source_text: str = "",
) -> str:
    """Emit ``HalmosChecks.t.sol`` asserting the invariants under symbolic input.

    ``setUp`` deploys the target; a shared ``_symbolicActions`` helper drives each
    state-changing entry point once with Halmos symbolic values; and each
    invariant carrying a Solidity expression becomes a ``check_*`` symbolic
    property test. Expressionless invariants become ``todo_*`` stubs, outside the
    ``--function check_`` selection (#2264). When *constructor_params* are given
    the deploy passes setUp-valid type-default arguments (address→``address(this)``)
    so a constructor-arg target still compiles as ``new C(...)`` instead of the
    invalid bare ``new C()``. (#1819)
    """
    driven = _driven_entry_points(entry_points)
    nested = _nested_types(source_text, contract)
    lines = [
        "// SPDX-License-Identifier: UNLICENSED",
        "pragma solidity ^0.8.13;",
        "",
        'import {Test} from "forge-std/Test.sol";',
        'import {SymTest} from "halmos-cheatcodes/SymTest.sol";',
        # A named-only import brings in the contract and nothing else, but the
        # deploy line and the driven calls reference other file-level types from
        # the same source (`IERC20(address(0))` for a constructor arg, a
        # file-level struct/enum/UDVT for a parameter) — a guaranteed
        # `Identifier not found or not unique`, so HalmosChecks.t.sol never
        # compiled and the symbolic lane silently produced nothing. Emit the
        # global import alongside, matching the fuzz harness (#2257). (#2265)
        f'import {{{contract}}} from "{import_path}";',
        f'import "{import_path}";',
        "",
        "contract HalmosChecks is SymTest, Test {",
        f"    {contract} internal target;",
        "",
        "    function setUp() public {",
        # A constructor parameter whose type is declared *inside* the target must
        # be written `Target.T`; the bare name is undeclared even with the global
        # import. (#2265)
        *_deploy_target(
            contract,
            tuple(_qualify(t, contract, nested) for t in constructor_params),
        ),
        "    }",
    ]
    if driven:
        lines.append("")
        lines.append("    function _symbolicActions() internal {")
        lines += _drive_calls(driven, target_contract=contract, nested=nested)
        lines.append("    }")

    seen: set[str] = set()
    for inv in invariants:
        lines.append("")
        lines += _check_function(inv, seen, bool(driven))
    lines.append("}")
    return "\n".join(lines) + "\n"


# -- run integration ---------------------------------------------------------

_HALMOS_PASS_RE = re.compile(r"\[PASS\]\s*(?P<name>\w+)")
_HALMOS_FAIL_RE = re.compile(r"\[FAIL\]\s*(?P<name>\w+)")
#: "Not proven" is not "violated". A solver timeout or an internal error leaves
#: the property *undecided*; ingesting it as a violation manufactured a
#: high-severity finding with an empty counterexample. Recorded separately and
#: kept out of both ``proven`` and ``violations``, mirroring
#: ``manual_dynamic_analysis._INCONCLUSIVE``. (#2266)
_HALMOS_INCONCLUSIVE_RE = re.compile(
    r"\[(?P<verdict>ERROR|TIMEOUT|UNKNOWN)\]\s*(?P<name>\w+)")
_CEX_RE = re.compile(r"Counterexample:\s*(?P<model>.*)")
_ANY_VERDICT_RE = re.compile(r"\[(?:PASS|FAIL|ERROR|TIMEOUT|UNKNOWN)\]\s*\w+")
_CHECK_NAME = "HalmosChecks.t.sol"
#: Where the harness is parked when ``halmos-cheatcodes`` is not resolvable —
#: not a ``.sol`` path, so ``forge build`` never tries to compile it. (#2268)
_CHECK_PARKED_NAME = _CHECK_NAME + ".disabled"
_INCONCLUSIVE = "inconclusive"


def parse_halmos_output(text: str) -> dict:
    """Extract proven, violated and undecided functions from ``halmos`` output.

    Returns ``{"proven": [...names], "violations": [{"name", "counterexample"}],
    "inconclusive": [{"name", "verdict"}]}``. Only ``[FAIL]`` is a violation;
    ``[ERROR]``/``[TIMEOUT]``/``[UNKNOWN]`` mean the property was not decided
    (#2266). A violation's counterexample model is captured from the
    ``Counterexample:`` block halmos prints *before* the verdict line (#2309).
    """
    proven: list[str] = []
    violations: list[dict] = []
    inconclusive: list[dict] = []
    seen: set[str] = set()
    lines = text.splitlines()
    for i, line in enumerate(lines):
        pm = _HALMOS_PASS_RE.search(line)
        if pm:
            name = pm.group("name")
            if name not in seen:
                seen.add(name)
                proven.append(name)
            continue
        fm = _HALMOS_FAIL_RE.search(line)
        if fm:
            name = fm.group("name")
            if name in seen:
                continue
            seen.add(name)
            violations.append({
                "name": name,
                "counterexample": _counterexample(lines, i),
            })
            continue
        im = _HALMOS_INCONCLUSIVE_RE.search(line)
        if im:
            name = im.group("name")
            if name in seen:
                continue
            seen.add(name)
            inconclusive.append({
                "name": name, "verdict": im.group("verdict").lower()})
    return {
        "proven": proven,
        "violations": violations,
        "inconclusive": inconclusive,
    }


def _counterexample(lines: list[str], start: int) -> str:
    """Collect the ``Counterexample:`` model belonging to the verdict at *start*.

    Halmos prints the model **above** the verdict line it belongs to, so the
    original forward scan stamped each violation with the *next* property's model
    and left the last one empty — the p6 PoC author then built against the wrong
    witness. Scan backwards from the verdict to the nearest ``Counterexample:``
    header, stopping at the preceding verdict line so a model is never stolen
    from an earlier test. (#2309)
    """
    head: re.Match[str] | None = None
    head_at = -1
    for j in range(start - 1, max(start - 13, -1), -1):
        line = lines[j]
        m = _CEX_RE.search(line)
        if m:
            head, head_at = m, j
            break
        if _ANY_VERDICT_RE.search(line):
            return ""
    if head is None:
        return ""
    parts: list[str] = []
    first = head.group("model").strip()
    if first:
        parts.append(first)
    for line in lines[head_at + 1:start]:
        stripped = line.strip()
        if not stripped:
            break
        parts.append(stripped)
    return "; ".join(parts)


def _to_violations(violations: list[dict]) -> list[dict]:
    return [
        {
            "property": v["name"],
            "method": "symbolic",
            "tool": "halmos",
            "counterexample": v.get("counterexample", ""),
            "severity": "high",
            "findingId": "",
        }
        for v in violations
    ]


def _to_proven(proven: list[str]) -> list[dict]:
    return [
        {"property": name, "tool": "halmos", "scope": "symbolic"}
        for name in proven
    ]


def _to_test_runs(parsed: dict, contract: str) -> list[dict]:
    runs: list[dict] = []
    for name in parsed["proven"]:
        runs.append({
            "method": "symbolic", "tool": "halmos", "target": contract,
            "property": name, "result": "pass", "counterexample": "",
            "duration": "", "coverage": "", "notes": "",
        })
    for v in parsed["violations"]:
        runs.append({
            "method": "symbolic", "tool": "halmos", "target": contract,
            "property": v["name"], "result": "fail",
            "counterexample": v.get("counterexample", ""),
            "duration": "", "coverage": "", "notes": "",
        })
    # An undecided property is recorded as a run so it is not silently absent —
    # but with `result: inconclusive`, which the p5 consumers already exclude
    # from the tested/verified sets. It is neither a proof nor a violation. (#2266)
    for u in parsed.get("inconclusive") or []:
        runs.append({
            "method": "symbolic", "tool": "halmos", "target": contract,
            "property": u["name"], "result": _INCONCLUSIVE, "counterexample": "",
            "duration": "", "coverage": "",
            "notes": f"halmos reported {u['verdict']}: property not decided",
        })
    return runs


def _environment_blocker(repo: Path, source_text: str = "") -> str:
    """Why ``HalmosChecks.t.sol`` cannot compile in *repo*, or ``""``. (#3729)

    The target predates 0.8, so the harness's ``^0.8.13`` cannot share a
    compilation unit with it. Unlike the fuzz harnesses there is no pre-0.8
    fallback to emit: ``SymTest`` and halmos both require ``>=0.8``, so the
    hardcoded pragma is CORRECT and there is nothing to templatize. halmos is
    simply not applicable to the target, and the harness has to be parked and
    say so.

    Only the pragma is asked about, not whether forge-std resolves: the shared
    guard explains why (the compiler is the authority on resolution, and
    ``test_remapping_alone_counts_as_resolvable`` pins the existing contract
    that a halmos-cheatcodes remapping alone is enough).
    """
    from audit_core.foundry_env import emission_blocker, target_pragma

    pragma = (
        _compatible_pragma(source_text) if source_text else target_pragma(repo)
    )
    return emission_blocker(repo, pragma, "halmos harness")


def _halmos_cheatcodes_available(repo: Path) -> bool:
    """True when ``halmos-cheatcodes/SymTest.sol`` resolves in *repo*. (#2268)

    The generated harness imports ``SymTest``, and audit-core neither installs
    the library nor adds a remapping. Dropped unconditionally into the compiled
    Foundry test path it broke ``forge build`` for the whole repository — taking
    out the Foundry invariant campaign in the same phase and the target's own
    suite with it.
    """
    if (repo / "lib" / "halmos-cheatcodes").is_dir():
        return True
    if (repo / "node_modules" / "halmos-cheatcodes").is_dir():
        return True
    for cfg in ("remappings.txt", "foundry.toml"):
        f = repo / cfg
        if f.is_file():
            try:
                if "halmos-cheatcodes" in f.read_text(errors="replace"):
                    return True
            except OSError:
                continue
    return False


def write_halmos_harness(
    repo: Path,
    contract: str,
    import_path: str,
    entry_points: list[EntryPoint],
    invariants: list[Invariant],
    constructor_params: tuple[str, ...] = (),
    source_text: str = "",
) -> dict:
    """Write ``HalmosChecks.t.sol`` under ``test/audit-core/`` and return a manifest.

    *constructor_params* (the target's constructor parameter types, when it takes
    any) are threaded into the deploy line so a constructor-arg target compiles.
    (#1819)

    The harness imports ``halmos-cheatcodes/SymTest.sol``. When that dependency
    does not resolve in *repo* the file is parked at ``…​.t.sol.disabled``
    instead, and any stale ``.t.sol`` from an earlier run is removed: a
    ``.t.sol`` that cannot compile fails ``forge build`` for the entire
    repository, not just the symbolic lane. The manifest reports which happened
    via ``status`` and ``blockedReason``. (#2268)
    """
    repo = Path(repo)
    harness_dir = audit_core_test_dir(repo)
    harness_dir.mkdir(parents=True, exist_ok=True)
    source = generate_halmos_tests(
        invariants, entry_points, contract, import_path,
        constructor_params=constructor_params, source_text=source_text)
    # halmos-cheatcodes is not the only thing that has to resolve. The harness
    # is pinned at `pragma ^0.8.13` and imports forge-std, and unlike the sibling
    # generators that pin is CORRECT — SymTest and halmos itself require >=0.8,
    # so a pre-0.8 target cannot host this harness at any pragma and there is
    # nothing to templatize. What was missing is that it must then be parked
    # rather than written live: with a halmos-cheatcodes remapping present on a
    # ^0.6.0 target the proxy said "resolvable" and a live ^0.8.13 `.t.sol`
    # landed in the target's test tree, failing `forge build` for the whole
    # repository. The `verify_build` roll-back below is not a backstop for it —
    # it reports success whenever the target has no `foundry.toml`. Park with the
    # real reason, so the artefact says "halmos does not apply here" instead of
    # "dependency missing". (#3729)
    env_blocker = _environment_blocker(repo, source_text)
    compilable = _halmos_cheatcodes_available(repo) and not env_blocker
    name = _CHECK_NAME if compilable else _CHECK_PARKED_NAME
    rel = audit_core_test_rel(repo, name)
    stale = harness_dir / (_CHECK_PARKED_NAME if compilable else _CHECK_NAME)
    stale.unlink(missing_ok=True)
    write_text(harness_dir / name, source)

    # `_halmos_cheatcodes_available` is a proxy — it greps for the name in
    # remappings.txt / foundry.toml — so it says "resolvable" for a repo where
    # the import still does not compile. When it is wrong the harness lands as a
    # live `.t.sol` and breaks `forge build` for the WHOLE repository, taking out
    # the Foundry invariant campaign in the same phase and the target's own
    # suite. That happened on sushi-trident: a previously parked harness was
    # un-parked and the build went red. Ask the compiler instead of trusting the
    # proxy, and park on failure — the same verify-then-roll-back contract the
    # invariant suite runs under (#3313). (#3312)
    build_error = ""
    if compilable:
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import verify_build

        ok, build_error = verify_build(repo)
        if not ok:
            (harness_dir / _CHECK_NAME).unlink(missing_ok=True)
            compilable = False
            name = _CHECK_PARKED_NAME
            rel = audit_core_test_rel(repo, name)
            write_text(harness_dir / name, source)
    coverage = invariant_coverage(invariants)
    manifest = {
        "contract": contract,
        "functions": [ep.name for ep in _driven_entry_points(entry_points)],
        "invariants": [inv.id for inv in invariants],
        # Which invariants become real `check_*` properties vs `todo_*` stubs the
        # symbolic run never sees, so a prose invariant is not mistaken for a
        # proven one downstream. (#2264)
        "machineChecked": coverage["machineChecked"],
        "descriptiveOnly": coverage["descriptiveOnly"],
        "invariantCoverage": coverage,
        "generatedFiles": [rel],
        "scaffoldPath": rel,
        "status": "generated" if compilable else "parked",
        # The environment reason comes FIRST: on a pre-0.8 target "install
        # halmos-cheatcodes" is advice that cannot work, and a reader following
        # it learns nothing about why the lane is empty. (#3729)
        "blockedReason": "" if compilable else (
            f"the harness does not compile in this repo ({build_error}); parked "
            f"at {audit_core_test_rel(repo, _CHECK_PARKED_NAME)} so it cannot "
            f"break `forge build` for the whole repository"
            if build_error else
            f"{env_blocker}; harness parked at "
            f"{audit_core_test_rel(repo, _CHECK_PARKED_NAME)} so it cannot break "
            f"`forge build` for the whole repository"
            if env_blocker else
            "halmos-cheatcodes not resolvable in this repo; harness parked at "
            f"{audit_core_test_rel(repo, _CHECK_PARKED_NAME)} so it cannot break "
            "`forge build` "
            "(fix: forge install a16z/halmos-cheatcodes)"),
    }
    return manifest


def run_halmos(
    repo: Path,
    *,
    invariants: list[Invariant] | None = None,
    invariants_data: dict | None = None,
    target_name: str | None = None,
    seed_library: bool = True,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    timeout: int = 1800,
    respect_primary: bool = True,
) -> dict:
    """Generate the symbolic harness and run ``halmos`` over it.

    Picks the busiest in-scope contract, writes ``HalmosChecks.t.sol`` from the
    supplied invariants (seeded with protocol-type library invariants when
    *seed_library* is set), then runs Halmos and folds counterexamples into
    ``violations`` and proved functions into ``provenProperties``. The harness is
    always written; the run degrades gracefully (``available: false``) when the
    binary is absent or *skip_tools* is set.

    Halmos is the *fallback* prover: it duplicates much of Certora's coverage at
    a far higher wall-clock cost, so ``run_formal_verify`` holds it back until
    Certora fails to deliver a verdict. With *respect_primary* set (the default)
    this tool applies that same policy when it is invoked directly — which it
    routinely is, because it is a standalone MCP/CLI tool AND an expected p5
    tool in the phase ledger, so the completeness contract asks an agent to run
    it. The skip is recorded, which accounts for the tool and lets the phase
    close on a decision rather than on a wasted campaign. Pass
    ``respect_primary=False`` to run it regardless. (#3348)
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    repo = Path(repo)
    if respect_primary and not skip_tools:
        from audit_core.phases.p5_dynamic_analysis.formal_verify import (
            PRIMARY,
            primary_verdict_reason,
        )
        # "" means the primary DID deliver, so the fallback is not needed.
        if not primary_verdict_reason(output_dir):
            return {
                "tool": "halmos", "available": False, "ran": False, "ok": False,
                "skippedReason": (
                    f"{PRIMARY} already delivered a usable verdict, and halmos is "
                    f"the fallback: it duplicates much of that coverage at a much "
                    f"higher wall-clock cost. It runs automatically when "
                    f"{PRIMARY} degrades. Pass respect_primary=False to run it "
                    f"anyway"
                ),
                "contract": "", "generatedFiles": [],
                "violations": [], "provenProperties": [], "testRuns": [],
            }
    result: dict = {
        "tool": "halmos", "available": False, "ran": False, "ok": False,
        "skippedReason": "", "contract": "", "generatedFiles": [],
        "violations": [], "provenProperties": [], "inconclusiveProperties": [],
        "testRuns": [],
    }

    selected = select_target_contract(gather_sources(repo), target_name)
    if selected is None:
        result["skippedReason"] = "no suitable target contract found"
        return result

    path, text, contract, eps = selected
    invs = list(invariants) if invariants is not None else invariants_from_artefacts(
        invariants_data or {})
    if seed_library:
        invs = _augment_with_library(invs, text, contract)

    # Thread the target's constructor parameter types so a constructor-arg
    # contract deploys as `new C(...)` with setUp-valid defaults, not the invalid
    # bare `new C()`. (#1819)
    ctor = _constructor_params(text, contract)
    manifest = write_halmos_harness(
        repo, contract, path, eps, invs, constructor_params=ctor,
        source_text=text)
    result["contract"] = contract
    result["generatedFiles"] = manifest["generatedFiles"]

    if skip_tools:
        result["skippedReason"] = "skipped (--skip-tools)"
        return result
    if manifest["status"] != "generated":
        # The harness could not be placed where forge would compile it, so
        # `--function check_` has nothing to match. Running halmos anyway would
        # report zero verdicts and read as a clean symbolic lane. (#2268)
        result["skippedReason"] = manifest["blockedReason"]
        return result
    if shutil.which("halmos") is None:
        result["skippedReason"] = "halmos not found on PATH"
        return result

    # No machine-checked invariant AND no driven entry point means the harness
    # holds only `todo_*` stubs the symbolic run never matches, so `--function
    # check_` would return zero verdicts and read as a clean symbolic lane.
    # (#3348)
    if not manifest["machineChecked"] and not manifest["functions"]:
        result["skippedReason"] = (
            f"the harness carries no `check_` property: 0 of {len(invs)} "
            f"invariant(s) were machine-checkable and no entry point was "
            f"driveable, so halmos would return zero verdicts. This is "
            f"UNDECIDED, not verified. Run "
            f"`audit-core consolidate-invariants <repo>` first"
        )
        return result

    result["available"] = True
    proc = run(
        ["halmos", "--function", "check_", "--match-contract", "HalmosChecks"],
        cwd=repo, timeout=timeout,
    )
    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    # The skippedReason below tells the auditor to "inspect the halmos output" —
    # which was impossible, because the only copy was this string and the process
    # had exited. Persist it under `raw/` like every automated_test_prep run. (#2340)
    save_raw(output_dir, "halmos", out)
    parsed = parse_halmos_output(out)
    result["ran"] = True
    result["violations"] = _to_violations(parsed["violations"])
    # Counterexample triage (#3750): a symbolic counterexample is as likely to
    # be an unconstrained harness input as a breach. The class lands beside the
    # violation; its severity is unchanged. A no-op without TYPESAFE_API_KEY.
    from audit_core.phases.p5_dynamic_analysis import jev_p5

    jev_p5.triage_dict_rows(
        result["violations"], repo=repo, output_dir=output_dir,
        consumer=f"{jev_p5.P5}/test-results.json#violations(halmos)")
    result["provenProperties"] = _to_proven(parsed["proven"])
    result["inconclusiveProperties"] = [
        {"property": u["name"], "tool": "halmos", "verdict": u["verdict"]}
        for u in parsed["inconclusive"]
    ]
    result["testRuns"] = _to_test_runs(parsed, contract)
    # A returncode of 0 with no recognized [PASS]/[FAIL] verdict is NOT a clean
    # result: a halmos run that exits 0 with unparseable/empty output (nothing
    # compiled, no check_* matched, a crash swallowed to rc 0) would otherwise
    # read ``ok: true`` while proving nothing. Require at least one recognized
    # verdict and no violations before calling the run clean — the same guard
    # the Certora path applies for #1139. (#1819)
    recognized = bool(
        parsed["proven"] or parsed["violations"] or parsed["inconclusive"])
    # An undecided property is not a clean result either: `ok` means "every
    # matched property was decided and none was violated". (#2266)
    result["ok"] = (
        proc.returncode == 0
        and not parsed["violations"]
        and not parsed["inconclusive"]
        and bool(parsed["proven"])
    )
    if proc.returncode == 0 and not recognized:
        result["skippedReason"] = (
            "halmos exited 0 but emitted no parseable check verdicts; "
            "not treating as clean (inspect the halmos output"
            + (f" saved under {output_dir / 'raw' / 'halmos.txt'}"
               if output_dir else "")
            + ")")
    elif parsed["inconclusive"] and not parsed["violations"]:
        result["skippedReason"] = (
            "halmos left "
            f"{len(parsed['inconclusive'])} property(ies) undecided "
            f"({', '.join(u['name'] for u in parsed['inconclusive'])}); "
            "not proven is not proven safe")
    return result


# -- file manifest / folding -------------------------------------------------


def fold_into_test_results(existing: dict | None, result: dict) -> dict:
    """Append a Halmos run's testRuns, violations and provenProperties."""
    from audit_core.models import DynamicAnalysisResults

    data = dict(existing) if existing else DynamicAnalysisResults().to_dict()
    runs = list(data.get("testRuns") or [])
    runs.extend(result.get("testRuns") or [])
    data["testRuns"] = runs
    viols = list(data.get("violations") or [])
    viols.extend(result.get("violations") or [])
    data["violations"] = viols
    proven = list(data.get("provenProperties") or [])
    proven.extend(result.get("provenProperties") or [])
    data["provenProperties"] = proven
    # A tool that decided nothing must leave a NAMED trace: `test-results.json`
    # is the artifact that represents the phase's results, and it used to carry
    # zero occurrences of the string "halmos" while the tool's own return said
    # it had succeeded. (#3528)
    if not (result.get("testRuns") or result.get("violations")
            or result.get("provenProperties")):
        return record_undecided(
            data, "halmos",
            str(result.get("skippedReason") or result.get("notes")
                or "no property was checked"),
            lane="formal")
    # Idempotent: folding the same run twice (halmos_check then
    # formal_verify, or a re-run while tuning) must not duplicate a
    # violation or a proven property. (#2254, #2295)
    return dedupe_dynamic_results(data)
