"""Phase 5 - Runnable per-protocol invariant fuzz harness.

Fuzzing finds accounting and state-machine bugs manual review misses, and most
contestants skip per-protocol invariant setup because it is tedious. This module
generates a ready-to-run Foundry invariant suite seeded with the protocol's real
functions, actors, and invariants.

This file is the handler generator: it emits a ``Handler.sol`` whose bounded,
pranked actor functions drive the in-scope entry points under the fuzzer.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from audit_core.runner import run, which

_UINT_RE = re.compile(r"^uint\d*$")
_BYTESN_RE = re.compile(r"^bytes([1-9]|[12][0-9]|3[0-2])$")
# A user-defined type token (contract/interface/enum/struct name). By
# convention these are Capitalised, unlike the value keywords (uint, address…).
_USER_TYPE_RE = re.compile(r"^[A-Z]\w*$")
_MAX_UINT_BOUND = "1e24"

# The actor set is shared between the handler (who it pranks as) and the suite
# setUp (who gets funded), so the two stay in sync.
_ACTORS = ("0xA11CE", "0xB0B", "0xCAFE")

# Ghost accumulators — protocol-untracked running totals the handler maintains so
# conservation invariants have something to compare against (doc 5.3 §3.2),
# mirroring the sibling scaffold's ghost_sumDeposits / ghost_sumWithdrawals.
# A value-flow handler is classified by a case-insensitive substring of its
# entry-point name: the ERC4626 quartet (deposit / mint in, withdraw / redeem
# out), a lending supply, and the staking pair. The outflow pattern is matched
# first because "unstake" contains "stake" (an inflow keyword). (#1142)
_GHOST_DEPOSITS = "ghost_sumDeposits"
_GHOST_WITHDRAWALS = "ghost_sumWithdrawals"
_INFLOW_RE = re.compile(r"deposit|mint|stake|supply", re.IGNORECASE)
_OUTFLOW_RE = re.compile(r"withdraw|redeem|unstake|burn", re.IGNORECASE)


@dataclass(frozen=True)
class EntryPoint:
    """An in-scope state-changing function the fuzzer should drive."""

    name: str
    param_types: tuple[str, ...] = field(default_factory=tuple)
    mutability: str = ""  # view | pure | payable | nonpayable
    # ABI return types parsed from the ``returns (...)`` clause, e.g.
    # ``("address",)`` or ``("uint256", "uint256")``. Empty when the function
    # declares no return (or the source lacked an explicit returns clause).
    return_types: tuple[str, ...] = field(default_factory=tuple)
    # Indices of parameters declared with an explicit data location
    # (``memory``/``calldata``/``storage``) — i.e. reference types (struct,
    # fixed/dynamic array, string, bytes). Solidity requires the keyword for
    # these and never for value types, so it distinguishes a struct param
    # (needs a zero-initialised local) from a same-looking contract/interface
    # param (assignable from ``address(0)``). (#1117)
    ref_params: tuple[int, ...] = field(default_factory=tuple)


def _is_fuzzable_uint(t: str) -> bool:
    return bool(_UINT_RE.match(t))


def _default_value(t: str) -> str:
    """A safe default argument for a non-fuzzed parameter type."""
    if t == "address":
        return "actor"
    if t == "bool":
        return "true"
    if t == "string":
        return '""'
    if t == "bytes":
        return "bytes(\"\")"
    if _BYTESN_RE.match(t):
        return f"{t}(0)"
    if t.endswith("[]"):
        return f"new {t}(0)"
    if _USER_TYPE_RE.match(t):
        # A user-defined type token that is not a value keyword above. For an
        # interface/contract param (``setOracle(IOracle)``) a bare ``0`` is not
        # assignable, so the emitted ``setOracle(0)`` fails to compile; cast the
        # zero address to the type instead — the ubiquitous compilable default.
        # Struct params never reach here: the handler binds them to a
        # zero-initialised memory local (a struct has no inline literal). (#1117)
        return f"{t}(address(0))"
    return "0"  # uint/int and other value types


def _needs_zeroinit_local(t: str) -> bool:
    """True for a reference-typed param with no inline default expression.

    Structs and fixed-size arrays cannot be written as an inline literal, so the
    handler declares a zero-initialised ``memory`` local for them. ``string``,
    ``bytes`` and dynamic arrays are reference types too but do have inline
    defaults (``""``, ``bytes("")``, ``new T[](0)``), so they stay inline.
    """
    return not (t in ("string", "bytes") or t.endswith("[]"))


def _amount_arg(ep: EntryPoint) -> str | None:
    """The handler's first bounded-uint input — the amount to accumulate.

    A value-flow entry point with no fuzzed uint (e.g. a payable ``deposit()``
    that reads only ``msg.value``) has no quantity to track, so it is skipped.
    Indices align with :func:`_handler_function`, which names the same fuzzable
    uint ``p{i}`` and bounds it.
    """
    for i, t in enumerate(ep.param_types):
        if _is_fuzzable_uint(t):
            return f"p{i}"
    return None


def _ghost_update(ep: EntryPoint) -> str:
    """A ghost-accumulator update for a value-flow handler, else ``""``.

    Outflow is tested before inflow: ``unstake`` contains ``stake`` (an inflow
    keyword), so an inflow-first check would misclassify a withdrawal.
    """
    amount = _amount_arg(ep)
    if amount is None:
        return ""
    if _OUTFLOW_RE.search(ep.name):
        return f"{_GHOST_WITHDRAWALS} += {amount};"
    if _INFLOW_RE.search(ep.name):
        return f"{_GHOST_DEPOSITS} += {amount};"
    return ""


def _handler_function(ep: EntryPoint) -> list[str]:
    ref = set(ep.ref_params)
    sig = ["uint256 actorSeed"]
    body = ["address actor = actors[actorSeed % actors.length];"]
    args: list[str] = []
    for i, t in enumerate(ep.param_types):
        if _is_fuzzable_uint(t):
            sig.append(f"{t} p{i}")
            body.append(f"p{i} = bound(p{i}, 0, {_MAX_UINT_BOUND});")
            args.append(f"p{i}")
        elif t == "bool":
            # Fuzz the bool as a handler input instead of pinning it to `true`,
            # so both branches of a bool-gated path are reachable. (#1144)
            sig.append(f"bool p{i}")
            args.append(f"p{i}")
        elif t == "address":
            # Draw the address from the shared actor set via its own fuzzed seed
            # (the same mechanism that selects the pranked caller) rather than
            # pinning it to the caller, so cross-actor states — A approves/
            # transfers to B, A liquidates B — are reachable (doc 5.3 §3.2). The
            # actor set keeps the address meaningful: an arbitrary fuzzed address
            # would essentially never coincide with a funded counterparty. (#1144)
            sig.append(f"uint256 p{i}Seed")
            args.append(f"actors[p{i}Seed % actors.length]")
        elif i in ref and _needs_zeroinit_local(t):
            # Struct / fixed-array param: emitting `0` produced e.g. an
            # uncompilable `rebalance(0)`. Bind a zero-initialised memory local
            # and pass it instead. (#1117)
            body.append(f"{t} memory _p{i};")
            args.append(f"_p{i}")
        else:
            args.append(_default_value(t))
    body.append("vm.prank(actor);")
    # Wrap the call in try/catch: under a `fail_on_revert = true` invariant
    # config a precondition revert (onlyOwner hit by a pranked actor,
    # withdraw > balance, …) would otherwise be ingested as a spurious
    # high-severity invariant violation. Mirrors the Halmos harness. (#1143)
    # A value-flow handler bumps its ghost accumulator inside the success block,
    # so only committed deposits/withdrawals count toward the running total the
    # conservation invariants compare against. doc 5.3 §3.2 (#1142)
    ghost = _ghost_update(ep)
    success = f" {ghost} " if ghost else ""
    body.append(
        f"try target.{ep.name}({', '.join(args)}) {{{success}}} catch {{}}")

    lines = [f"    function h_{ep.name}({', '.join(sig)}) public {{"]
    lines += [f"        {b}" for b in body]
    lines.append("    }")
    return lines


def generate_handler(
    target_contract: str, import_path: str, entry_points: list[EntryPoint],
) -> str:
    """Emit ``Handler.sol`` driving the state-changing entry points.

    Each handler function selects a pranked actor, bounds its uint inputs, and
    calls the target. View and pure entry points are skipped (they cannot break
    an invariant). Value-flow handlers (the deposit / withdraw families) bump a
    public ghost accumulator on success, so conservation invariants have a
    protocol-untracked running total to reference (doc 5.3 §3.2).
    """
    state_changing = [
        ep for ep in entry_points if ep.mutability not in ("view", "pure")
    ]
    lines = [
        "// SPDX-License-Identifier: UNLICENSED",
        "pragma solidity ^0.8.13;",
        "",
        'import {Test} from "forge-std/Test.sol";',
        f'import {{{target_contract}}} from "{import_path}";',
        "",
        "contract Handler is Test {",
        f"    {target_contract} internal target;",
        "    address[] internal actors;",
        "",
        "    // Ghost accumulators: protocol-untracked running totals for the",
        "    // conservation invariants to compare against (doc 5.3 §3.2). Public",
        "    // so the suite can read them; each is bumped inside the success",
        "    // block of the matching value-flow handler.",
        f"    uint256 public {_GHOST_DEPOSITS};",
        f"    uint256 public {_GHOST_WITHDRAWALS};",
        "",
        f"    constructor({target_contract} _target) {{",
        "        target = _target;",
        *[f"        actors.push(address({a}));" for a in _ACTORS],
        "    }",
    ]
    for ep in state_changing:
        lines.append("")
        lines += _handler_function(ep)
    lines.append("}")
    return "\n".join(lines) + "\n"


# -- invariant suite generation ----------------------------------------------


@dataclass(frozen=True)
class Invariant:
    """A discovered invariant to assert under the fuzzer."""

    id: str
    expression: str = ""   # a Solidity bool expression, e.g. "t.a() >= t.b()"
    description: str = ""


def _is_machine_checked(inv: Invariant) -> bool:
    """True when *inv* compiles to a real assertion rather than a stub. (#1308)

    An invariant is machine-checked exactly when it carries a formal Solidity
    ``expression`` — that is the body :func:`_invariant_function` turns into an
    ``assertTrue`` over ``target``. Prose-only invariants (no expression) become
    non-asserting ``// TODO`` stubs and are descriptive-only.
    """
    return bool(inv.expression.strip())


def invariant_coverage(invariants: list[Invariant]) -> dict:
    """Machine-checked vs descriptive-only breakdown for reporting. (#1308)

    Feeds p6/p8 and the coverage dashboard (#1296): ``machineChecked`` invariants
    are actually asserted under the fuzzer; ``descriptiveOnly`` ones remain prose
    stubs an auditor still has to encode.
    """
    checked = [inv.id for inv in invariants if _is_machine_checked(inv)]
    descriptive = [inv.id for inv in invariants if not _is_machine_checked(inv)]
    total = len(invariants)
    return {
        "total": total,
        "machineCheckedCount": len(checked),
        "descriptiveOnlyCount": len(descriptive),
        "machineChecked": checked,
        "descriptiveOnly": descriptive,
    }


def _ident(name: str) -> str:
    """Sanitise an invariant id into a valid Solidity identifier suffix."""
    ident = re.sub(r"\W", "_", name).strip("_")
    return ident or "unnamed"


def _invariant_function(inv: Invariant, seen: set[str]) -> list[str]:
    ident = _ident(inv.id)
    base = ident
    n = 1
    while ident in seen:
        n += 1
        ident = f"{base}_{n}"
    seen.add(ident)

    desc = inv.description.replace("\n", " ").strip()
    if inv.expression.strip():
        lines = [f"    function invariant_{ident}() public view {{"]
        if desc:
            lines.append(f"        // {desc}")
        lines.append(f'        assertTrue({inv.expression}, "{inv.id}");')
        lines.append("    }")
    else:
        # No machine-checkable expression yet: emit a stub so the reviewer fills
        # it in, keeping the suite compilable.
        lines = [
            f"    function invariant_{ident}() public view {{",
            f"        // TODO: encode invariant: {desc or inv.id}",
            "    }",
        ]
    return lines


def generate_invariants(
    target_contract: str,
    import_path: str,
    invariants: list[Invariant],
    entry_points: list[EntryPoint] | None = None,
    deal_eth: str = "100 ether",
) -> str:
    """Emit ``Invariants.t.sol`` asserting the discovered invariants.

    The setUp deploys the target, wires the handler as the fuzz target, funds the
    shared actor set, and (when *entry_points* are given) restricts the fuzzer to
    the handler's state-changing selectors with ``targetSelector``. Each
    invariant that carries a Solidity expression is asserted; expressionless ones
    become clearly-marked stubs.
    """
    handlers = [
        ep.name for ep in (entry_points or [])
        if ep.mutability not in ("view", "pure")
    ]
    imports = [
        'import {Test} from "forge-std/Test.sol";',
        f'import {{{target_contract}}} from "{import_path}";',
        'import {Handler} from "./Handler.sol";',
    ]
    # NB: do NOT import FuzzSelector — it is a struct nested inside StdInvariant,
    # not a file-level export, so `import {FuzzSelector} from ".../StdInvariant.sol"`
    # fails to compile ("Declaration FuzzSelector not found"). The generated
    # `contract Invariants is Test` inherits StdInvariant transitively (forge-std
    # Test ⊃ StdInvariant), so FuzzSelector / targetSelector resolve already. (#1116)
    lines = [
        "// SPDX-License-Identifier: UNLICENSED",
        "pragma solidity ^0.8.13;",
        "",
        *imports,
        "",
        "contract Invariants is Test {",
        f"    {target_contract} internal target;",
        "    Handler internal handler;",
        "",
        "    function setUp() public virtual {",
        f"        target = new {target_contract}();",
        "        handler = new Handler(target);",
    ]
    lines += _setup_wiring(handlers, deal_eth)
    lines.append("    }")

    seen: set[str] = set()
    for inv in invariants:
        lines.append("")
        lines += _invariant_function(inv, seen)
    lines.append("}")
    return "\n".join(lines) + "\n"


def _setup_wiring(handlers: list[str], deal_eth: str) -> list[str]:
    """Realistic fuzz setup: fund actors and restrict the fuzzed selectors."""
    lines = [f"        vm.deal(address({a}), {deal_eth});" for a in _ACTORS]
    if handlers:
        lines.append(f"        bytes4[] memory selectors = new bytes4[]({len(handlers)});")
        for i, name in enumerate(handlers):
            lines.append(f"        selectors[{i}] = Handler.h_{name}.selector;")
        lines.append(
            "        targetSelector("
            "FuzzSelector({addr: address(handler), selectors: selectors}));")
    lines.append("        targetContract(address(handler));")
    return lines


# -- run integration ---------------------------------------------------------

_FAIL_RE = re.compile(
    r"\[FAIL[.:]?\s*(?:Reason:\s*)?(?P<reason>[^\]]*)\]\s*(?P<name>\w+)\s*\(")
_HARNESS_GLOB = "test/audit-core/*"


def parse_invariant_failures(text: str) -> list[dict]:
    """Extract failing invariants / tests from ``forge test`` output."""
    seen: set[str] = set()
    out: list[dict] = []
    for m in _FAIL_RE.finditer(text):
        name = m.group("name")
        if name in seen:
            continue
        seen.add(name)
        out.append({"name": name, "reason": m.group("reason").strip()})
    return out


def _to_violations(failures: list[dict]) -> list[dict]:
    return [
        {
            "property": f["name"],
            "method": "invariant",
            "tool": "forge",
            "counterexample": f["reason"],
            "severity": "high",
            "findingId": "",
        }
        for f in failures
    ]


def run_invariants(
    repo: Path, *, skip_tools: bool = False, timeout: int = 1800,
) -> dict:
    """Run the generated invariant suite with ``forge test`` and ingest failures.

    Skips gracefully when Foundry is absent; the parser is covered directly so a
    seeded violation is caught without the toolchain present.
    """
    repo = Path(repo)
    result: dict = {
        "tool": "forge test (invariant)", "ran": False, "ok": False,
        "skippedReason": "", "violations": [], "testRuns": [],
    }
    if skip_tools:
        result["skippedReason"] = "skipped (--skip-tools)"
        return result
    if not which("forge"):
        result["skippedReason"] = "forge not found on PATH"
        return result

    proc = run(["forge", "test", "--match-path", _HARNESS_GLOB],
               cwd=repo, timeout=timeout)
    text = (proc.stdout or "") + "\n" + (proc.stderr or "")
    failures = parse_invariant_failures(text)
    result["ran"] = True
    result["ok"] = proc.returncode == 0 and not failures
    result["violations"] = _to_violations(failures)
    result["testRuns"] = [{
        "method": "invariant", "tool": "forge", "target": "Invariants",
        "property": "", "result": "pass" if result["ok"] else "fail",
        "counterexample": "", "duration": "", "coverage": "", "notes": "",
    }]
    return result


# -- file manifest -----------------------------------------------------------

_HANDLER_REL = "test/audit-core/Handler.sol"
_SUITE_REL = "test/audit-core/Invariants.t.sol"


def write_harness(
    repo: Path,
    target_contract: str,
    import_path: str,
    entry_points: list[EntryPoint],
    invariants: list[Invariant],
) -> dict:
    """Write ``Handler.sol`` and ``Invariants.t.sol`` under ``test/audit-core/``.

    Returns a manifest recording the target, the driven functions, the asserted
    invariants, and the generated file paths (relative to the repo).
    """
    repo = Path(repo)
    (repo / "test" / "audit-core").mkdir(parents=True, exist_ok=True)
    (repo / _HANDLER_REL).write_text(
        generate_handler(target_contract, import_path, entry_points))
    (repo / _SUITE_REL).write_text(
        generate_invariants(target_contract, import_path, invariants, entry_points))
    coverage = invariant_coverage(invariants)
    return {
        "contract": target_contract,
        "functions": [
            ep.name for ep in entry_points if ep.mutability not in ("view", "pure")
        ],
        "invariants": [inv.id for inv in invariants],
        # Which invariants are actually asserted under the fuzzer vs prose-only
        # stubs, so p6/p8 and the coverage dashboard can report it. (#1308)
        "machineChecked": coverage["machineChecked"],
        "descriptiveOnly": coverage["descriptiveOnly"],
        "invariantCoverage": coverage,
        "generatedFiles": [_HANDLER_REL, _SUITE_REL],
        "scaffoldPath": _SUITE_REL,
        "status": "generated",
    }


def fold_into_test_workspace(existing: dict | None, manifest: dict) -> dict:
    """Record a generated harness in a ``test-workspace.json`` artefact dict."""
    from audit_core.models import SuiteWorkspace

    data = dict(existing) if existing else SuiteWorkspace().to_dict()
    scaffolds = list(data.get("handlerScaffolds") or [])
    scaffolds.append({
        "contract": manifest["contract"],
        "functions": manifest["functions"],
        "invariants": manifest["invariants"],
        # Carry the machine-checked / descriptive-only split into the workspace
        # artefact so downstream phases can report verification coverage. (#1308)
        "machineChecked": manifest.get("machineChecked", []),
        "descriptiveOnly": manifest.get("descriptiveOnly", []),
        "scaffoldPath": manifest["scaffoldPath"],
        "status": "generated",
    })
    data["handlerScaffolds"] = scaffolds
    harnesses = list(data.get("invariantHarnesses") or [])
    harnesses.extend(manifest["generatedFiles"])
    data["invariantHarnesses"] = harnesses
    return data


# -- artefact extraction + orchestration -------------------------------------

_SRC_FUNC_RE = re.compile(r"function\s+(\w+)\s*\(([^)]*)\)([^{;]*)", re.DOTALL)
_RETURNS_RE = re.compile(r"\breturns\s*\(([^)]*)\)", re.DOTALL)
_DECL_RE = re.compile(
    r"\b(?:abstract\s+contract|contract|library|interface)\s+(\w+)")
_INV_CATEGORIES = ("accounting", "authorization", "lifecycle", "economic")


def _parse_types(decl: str) -> tuple[str, ...]:
    """Extract the leading type token from each comma-separated declaration.

    Handles both parameter and return lists: ``uint256 assets, address to`` →
    ``("uint256", "address")``; ``bool`` → ``("bool",)``.
    """
    return tuple(p.strip().split()[0] for p in decl.split(",") if p.strip())


_DATA_LOCATIONS = ("memory", "calldata", "storage")


def _ref_param_indices(params_decl: str) -> tuple[int, ...]:
    """Indices of parameters carrying a data-location keyword (reference types).

    Aligns 1:1 with :func:`_parse_types` (both split on ``,`` and drop blanks).
    Matches the keyword as a whole token so a param named ``memoryBuffer`` is
    not misread as a reference type.
    """
    out: list[int] = []
    for i, p in enumerate(x for x in params_decl.split(",") if x.strip()):
        if any(loc in p.split() for loc in _DATA_LOCATIONS):
            out.append(i)
    return tuple(out)


def extract_entry_points(source_text: str) -> list[EntryPoint]:
    """Extract external/public functions of a contract as entry points."""
    eps: list[EntryPoint] = []
    for m in _SRC_FUNC_RE.finditer(source_text):
        name, params, mods = m.group(1), m.group(2), m.group(3)
        if "external" not in mods and "public" not in mods:
            continue
        if "view" in mods:
            mut = "view"
        elif "pure" in mods:
            mut = "pure"
        elif "payable" in mods:
            mut = "payable"
        else:
            mut = "nonpayable"
        types = _parse_types(params)
        rm = _RETURNS_RE.search(mods)
        returns = _parse_types(rm.group(1)) if rm else ()
        eps.append(EntryPoint(name, types, mut, returns, _ref_param_indices(params)))
    return eps


def _primary_contract(source_text: str, fallback: str) -> str:
    m = _DECL_RE.search(source_text)
    return m.group(1) if m else fallback


_CHECKABLE_OP_RE = re.compile(r"==|!=|<=|>=|<|>|&&|\|\|")


def _looks_checkable(text: str) -> bool:
    """True when *text* is a Solidity boolean expression the suite can assert.

    Requires a comparison/logical operator and a reference to the deployed
    ``target`` instance, so the promoted assertion is evaluable in the generated
    ``Invariants`` scope — the same shape the library invariants emit and the
    only shape known to compile there. Free-form prose ("Only admin can
    upgrade") references no in-scope symbol and stays a reviewer stub rather than
    emitting an assertion that would not compile.
    """
    e = text.strip()
    return bool(_CHECKABLE_OP_RE.search(e)) and re.search(r"\btarget\b", e) is not None


def invariants_from_artefacts(data: dict) -> list[Invariant]:
    """Map an invariants.json artefact to :class:`Invariant` objects."""
    invs: list[Invariant] = []
    buckets = list(_INV_CATEGORIES) + ["invariants"]
    for cat in buckets:
        for i, entry in enumerate(data.get(cat) or []):
            if isinstance(entry, str):
                invs.append(Invariant(f"{cat}_{i}", "", entry))
            elif isinstance(entry, dict):
                ident = (entry.get("id") or entry.get("name")
                         or entry.get("property") or f"{cat}_{i}")
                expr = (entry.get("expression") or entry.get("solidity")
                        or entry.get("check") or "")
                # The Solidity suite can only assert a Solidity-surface
                # expression. p2's first-class ``expression`` carries an
                # ``expressionLang`` (default solidity); a Scribble/CVL expression
                # is not compilable here, so ignore it (the reviewer stub stands,
                # and the Scribble/Certora generators consume those bindings). A
                # bare ``solidity``/``check`` key with no lang is assumed Solidity.
                # (#1308)
                lang = str(entry.get("expressionLang") or "solidity").lower()
                if entry.get("expression") and lang not in ("solidity", ""):
                    expr = ""
                desc = (entry.get("description") or entry.get("property")
                        or entry.get("statement") or "")
                # p2's InvariantEntry has no expression/solidity/check field: the
                # invariant text lives in `description`. When that description is
                # already a checkable Solidity expression over `target`, assert
                # it directly instead of shipping a non-asserting `// TODO` stub
                # that can never fail (false formal-verification signal). (#1254)
                if not str(expr).strip() and _looks_checkable(str(desc)):
                    expr = desc
                invs.append(Invariant(str(ident), str(expr), str(desc)))
    return invs


def _augment_with_library(
    invariants: list[Invariant], source_text: str,
) -> list[Invariant]:
    """Append protocol-type library invariants not already present.

    Deduplicated by both expression and id, so a library template that an
    artefact already supplied is not emitted twice.
    """
    from audit_core.phases.p5_dynamic_analysis.invariant_library import (
        library_invariants,
    )

    seen_expr = {i.expression.strip() for i in invariants if i.expression.strip()}
    seen_ids = {i.id for i in invariants}
    merged = list(invariants)
    for inv in library_invariants(source_text):
        if inv.expression.strip() in seen_expr or inv.id in seen_ids:
            continue
        seen_expr.add(inv.expression.strip())
        seen_ids.add(inv.id)
        merged.append(inv)
    return merged


def generate_from_repo(
    repo: Path,
    sources: list[tuple[str, str]],
    invariants_data: dict | None = None,
    target_name: str | None = None,
    seed_library: bool = True,
) -> dict:
    """Pick a target, extract its entry points and invariants, write the suite.

    The target is the named contract if given, else the source with the most
    state-changing entry points. When *seed_library* is set, protocol-type
    invariant templates (ERC20, ERC4626, AMM, lending) detected from the target's
    source are appended to any artefact-supplied invariants, so the suite carries
    real assertions even without an ``invariants.json``. Returns the write
    manifest, or an empty manifest when no suitable target is found.
    """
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
        return {"contract": "", "functions": [], "invariants": [],
                "generatedFiles": [], "scaffoldPath": "", "status": "no-target"}

    path, text, eps = best
    contract = _primary_contract(text, Path(path).stem)
    invariants = invariants_from_artefacts(invariants_data or {})
    if seed_library:
        invariants = _augment_with_library(invariants, text)
    return write_harness(repo, contract, path, eps, invariants)


def fold_into_test_results(existing: dict | None, result: dict) -> dict:
    """Append a run's testRuns and violations to a test-results.json dict."""
    from audit_core.models import DynamicAnalysisResults

    data = dict(existing) if existing else DynamicAnalysisResults().to_dict()
    runs = list(data.get("testRuns") or [])
    runs.extend(result.get("testRuns") or [])
    data["testRuns"] = runs
    viols = list(data.get("violations") or [])
    viols.extend(result.get("violations") or [])
    data["violations"] = viols
    return data
