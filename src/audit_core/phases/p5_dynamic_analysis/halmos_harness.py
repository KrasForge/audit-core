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

from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    EntryPoint,
    Invariant,
    _augment_with_library,
    _constructor_params,
    _default_value,
    _deploy_target,
    _ident,
    _primary_contract,
    extract_entry_points,
    invariants_from_artefacts,
)
from audit_core.runner import run

_UINT_RE = re.compile(r"^uint(\d*)$")
_BYTESN_RE = re.compile(r"^bytes([1-9]|[12][0-9]|3[0-2])$")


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


def _drive_calls(entry_points: list[EntryPoint]) -> list[str]:
    """Symbolically invoke each state-changing entry point once."""
    lines: list[str] = []
    for ep in entry_points:
        if ep.mutability in ("view", "pure"):
            continue
        # Enum/UDVT params have no Halmos symbolic constructor and fall back to
        # `_default_value`; pass their type sets through so an enum drives `T(0)`
        # (not the uncompilable `T(address(0))`), mirroring `_handler_function`.
        # (#1819)
        enum_types = {
            ep.param_types[i] for i in ep.enum_params if i < len(ep.param_types)}
        udvt_types = {
            ep.param_types[i] for i in ep.udvt_params if i < len(ep.param_types)}
        args = [
            _symbolic_arg(t, f"{ep.name}_p{i}", enums=enum_types, udvts=udvt_types)
            for i, t in enumerate(ep.param_types)
        ]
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
        # it in, keeping the suite compilable.
        lines = [
            f"    function check_{ident}() public {{",
            f"        // TODO: encode invariant: {desc or inv.id}",
            "    }",
        ]
    return lines


def generate_halmos_tests(
    invariants: list[Invariant],
    entry_points: list[EntryPoint],
    contract: str,
    import_path: str,
    constructor_params: tuple[str, ...] = (),
) -> str:
    """Emit ``HalmosChecks.t.sol`` asserting the invariants under symbolic input.

    ``setUp`` deploys the target; a shared ``_symbolicActions`` helper drives each
    state-changing entry point once with Halmos symbolic values; and each
    invariant carrying a Solidity expression becomes a ``check_*`` symbolic
    property test. Expressionless invariants become clearly-marked stubs. When
    *constructor_params* are given the deploy passes setUp-valid type-default
    arguments (address→``address(this)``) so a constructor-arg target still
    compiles as ``new C(...)`` instead of the invalid bare ``new C()``. (#1819)
    """
    state_changing = [
        ep for ep in entry_points if ep.mutability not in ("view", "pure")
    ]
    lines = [
        "// SPDX-License-Identifier: UNLICENSED",
        "pragma solidity ^0.8.13;",
        "",
        'import {Test} from "forge-std/Test.sol";',
        'import {SymTest} from "halmos-cheatcodes/SymTest.sol";',
        f'import {{{contract}}} from "{import_path}";',
        "",
        "contract HalmosChecks is SymTest, Test {",
        f"    {contract} internal target;",
        "",
        "    function setUp() public {",
        *_deploy_target(contract, constructor_params),
        "    }",
    ]
    if state_changing:
        lines.append("")
        lines.append("    function _symbolicActions() internal {")
        lines += _drive_calls(state_changing)
        lines.append("    }")

    seen: set[str] = set()
    for inv in invariants:
        lines.append("")
        lines += _check_function(inv, seen, bool(state_changing))
    lines.append("}")
    return "\n".join(lines) + "\n"


# -- run integration ---------------------------------------------------------

_HALMOS_PASS_RE = re.compile(r"\[PASS\]\s*(?P<name>\w+)")
_HALMOS_FAIL_RE = re.compile(r"\[(?:FAIL|ERROR|TIMEOUT)\]\s*(?P<name>\w+)")
_CEX_RE = re.compile(r"Counterexample:\s*(?P<model>.*)")
_CHECK_REL = "test/audit-core/HalmosChecks.t.sol"


def parse_halmos_output(text: str) -> dict:
    """Extract proven functions and counterexamples from ``halmos`` output.

    Returns ``{"proven": [...names], "violations": [{"name", "counterexample"}]}``.
    A ``[FAIL]`` line's counterexample model (the ``Counterexample:`` block that
    follows it) is captured when present.
    """
    proven: list[str] = []
    violations: list[dict] = []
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
    return {"proven": proven, "violations": violations}


def _counterexample(lines: list[str], start: int) -> str:
    """Collect the ``Counterexample:`` model reported after a failing line."""
    parts: list[str] = []
    in_block = False
    for line in lines[start:start + 12]:
        m = _CEX_RE.search(line)
        if m:
            in_block = True
            model = m.group("model").strip()
            if model:
                parts.append(model)
            continue
        if in_block:
            stripped = line.strip()
            if not stripped or _HALMOS_PASS_RE.search(line) or _HALMOS_FAIL_RE.search(
                line
            ):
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
    return runs


def _select_target(
    sources: list[tuple[str, str]], target_name: str | None,
) -> tuple[str, str, list[EntryPoint]] | None:
    """Pick the source with the most state-changing entry points (or a named one)."""
    best: tuple[str, str, list[EntryPoint]] | None = None
    best_count = -1
    for path, text in sources:
        eps = extract_entry_points(text)
        contract = _primary_contract(text, Path(path).stem)
        if target_name and contract != target_name:
            continue
        state_changing = sum(
            1 for e in eps if e.mutability not in ("view", "pure"))
        if state_changing > best_count:
            best_count, best = state_changing, (path, text, eps)
    if best is None or best_count <= 0:
        return None
    return best


def write_halmos_harness(
    repo: Path,
    contract: str,
    import_path: str,
    entry_points: list[EntryPoint],
    invariants: list[Invariant],
    constructor_params: tuple[str, ...] = (),
) -> dict:
    """Write ``HalmosChecks.t.sol`` under ``test/audit-core/`` and return a manifest.

    *constructor_params* (the target's constructor parameter types, when it takes
    any) are threaded into the deploy line so a constructor-arg target compiles.
    (#1819)
    """
    repo = Path(repo)
    (repo / "test" / "audit-core").mkdir(parents=True, exist_ok=True)
    (repo / _CHECK_REL).write_text(
        generate_halmos_tests(
            invariants, entry_points, contract, import_path,
            constructor_params=constructor_params))
    return {
        "contract": contract,
        "functions": [
            ep.name for ep in entry_points if ep.mutability not in ("view", "pure")
        ],
        "invariants": [inv.id for inv in invariants],
        "generatedFiles": [_CHECK_REL],
        "scaffoldPath": _CHECK_REL,
        "status": "generated",
    }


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
) -> dict:
    """Generate the symbolic harness and run ``halmos`` over it.

    Picks the busiest in-scope contract, writes ``HalmosChecks.t.sol`` from the
    supplied invariants (seeded with protocol-type library invariants when
    *seed_library* is set), then runs Halmos and folds counterexamples into
    ``violations`` and proved functions into ``provenProperties``. The harness is
    always written; the run degrades gracefully (``available: false``) when the
    binary is absent or *skip_tools* is set.
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    repo = Path(repo)
    result: dict = {
        "tool": "halmos", "available": False, "ran": False, "ok": False,
        "skippedReason": "", "contract": "", "generatedFiles": [],
        "violations": [], "provenProperties": [], "testRuns": [],
    }

    selected = _select_target(gather_sources(repo), target_name)
    if selected is None:
        result["skippedReason"] = "no suitable target contract found"
        return result

    path, text, eps = selected
    contract = _primary_contract(text, Path(path).stem)
    invs = list(invariants) if invariants is not None else invariants_from_artefacts(
        invariants_data or {})
    if seed_library:
        invs = _augment_with_library(invs, text)

    # Thread the target's constructor parameter types so a constructor-arg
    # contract deploys as `new C(...)` with setUp-valid defaults, not the invalid
    # bare `new C()`. (#1819)
    ctor = _constructor_params(text, contract)
    manifest = write_halmos_harness(
        repo, contract, path, eps, invs, constructor_params=ctor)
    result["contract"] = contract
    result["generatedFiles"] = manifest["generatedFiles"]

    if skip_tools:
        result["skippedReason"] = "skipped (--skip-tools)"
        return result
    if shutil.which("halmos") is None:
        result["skippedReason"] = "halmos not found on PATH"
        return result

    result["available"] = True
    proc = run(
        ["halmos", "--function", "check_", "--match-contract", "HalmosChecks"],
        cwd=repo, timeout=timeout,
    )
    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    parsed = parse_halmos_output(out)
    result["ran"] = True
    result["violations"] = _to_violations(parsed["violations"])
    result["provenProperties"] = _to_proven(parsed["proven"])
    result["testRuns"] = _to_test_runs(parsed, contract)
    # A returncode of 0 with no recognized [PASS]/[FAIL] verdict is NOT a clean
    # result: a halmos run that exits 0 with unparseable/empty output (nothing
    # compiled, no check_* matched, a crash swallowed to rc 0) would otherwise
    # read ``ok: true`` while proving nothing. Require at least one recognized
    # verdict and no violations before calling the run clean — the same guard
    # the Certora path applies for #1139. (#1819)
    recognized = bool(parsed["proven"] or parsed["violations"])
    result["ok"] = proc.returncode == 0 and not parsed["violations"] and recognized
    if proc.returncode == 0 and not recognized:
        result["skippedReason"] = (
            "halmos exited 0 but emitted no parseable check verdicts; "
            "not treating as clean (inspect the halmos output)")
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
    return data
