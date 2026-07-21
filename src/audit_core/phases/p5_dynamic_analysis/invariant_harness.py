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
    # Indices of parameters whose type is an ``enum`` declared in the source. An
    # enum is a value type (never in ``ref_params``); its zero default is an
    # integer cast ``T(0)`` to the first member, not the contract-style
    # ``T(address(0))`` (which does not compile for an enum). (#1801)
    enum_params: tuple[int, ...] = field(default_factory=tuple)
    # Indices of parameters whose type is a user-defined value type
    # (``type T is <valueType>``); its zero default is ``T.wrap(0)``. (#1801)
    udvt_params: tuple[int, ...] = field(default_factory=tuple)
    # Indices of parameters whose type is a struct NOT declared in the target's
    # own source — an ERC-4337 ``UserOperation``, a protocol request struct pulled
    # in from another file. The handler imports only the target contract, so such
    # a type is not in scope: a ``UserOperation memory _p0;`` local would not
    # compile. These entry points are not driven (see :func:`_driven_entry_points`)
    # so the generated suite compiles instead of shipping a broken harness. (#1963)
    unscoped_params: tuple[int, ...] = field(default_factory=tuple)


def _is_fuzzable_uint(t: str) -> bool:
    return bool(_UINT_RE.match(t))


def _default_value(
    t: str,
    *,
    enums: frozenset[str] | set[str] = frozenset(),
    udvts: frozenset[str] | set[str] = frozenset(),
) -> str:
    """A safe default argument for a non-fuzzed parameter type.

    *enums* / *udvts* name the source's ``enum`` and user-defined-value types, so
    an enum param defaults to an integer cast ``T(0)`` and a UDVT to ``T.wrap(0)``
    rather than the contract-style ``T(address(0))`` — invalid for both. With no
    context (the default) a bare Capitalised token is still treated as a
    contract/interface. (#1801)
    """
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
    if t in udvts:
        # User-defined value type (``type T is uint256``): the zero value is
        # produced with the generated ``.wrap``; a contract/address cast or a
        # bare ``0`` would not compile. (#1801)
        return f"{t}.wrap(0)"
    if t in enums:
        # Enum: an explicit integer conversion selects the first member; the
        # contract-style ``T(address(0))`` does not compile for an enum. (#1801)
        return f"{t}(0)"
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


def _handler_function(ep: EntryPoint, hname: str | None = None) -> list[str]:
    # The handler function is named ``h_<hname>`` (disambiguated for overloads by
    # the caller); the driven call still uses the real ``ep.name``, which
    # Solidity resolves by argument types. (#1801)
    hname = hname or ep.name
    ref = set(ep.ref_params)
    enum_types = {
        ep.param_types[i] for i in ep.enum_params if i < len(ep.param_types)}
    udvt_types = {
        ep.param_types[i] for i in ep.udvt_params if i < len(ep.param_types)}
    sig = ["uint256 actorSeed"]
    body = ["address actor = actors[actorSeed % actors.length];"]
    args: list[str] = []
    for i, t in enumerate(ep.param_types):
        if _is_fuzzable_uint(t):
            sig.append(f"{t} p{i}")
            if t in ("uint", "uint256"):
                body.append(f"p{i} = bound(p{i}, 0, {_MAX_UINT_BOUND});")
            else:
                # forge-std ``bound`` returns uint256; assigning that back into a
                # narrower uintN is an illegal implicit narrowing that fails to
                # compile the whole handler. Cast the bounded value to the
                # declared width. (#1801)
                body.append(f"p{i} = {t}(bound(p{i}, 0, {_MAX_UINT_BOUND}));")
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
            args.append(_default_value(t, enums=enum_types, udvts=udvt_types))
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

    lines = [f"    function h_{hname}({', '.join(sig)}) public {{"]
    lines += [f"        {b}" for b in body]
    lines.append("    }")
    return lines


def _unique_handler_names(entry_points: list[EntryPoint]) -> list[str]:
    """Distinct ``h_<name>`` bases for the driven entry points. (#1801)

    Overloads share a function name (``deposit(uint256)`` +
    ``deposit(uint256, address)``), so a naive ``h_<name>`` collides — a duplicate
    handler definition and an ambiguous ``.selector``. Repeats are suffixed with
    ``_N`` so each handler (and the selector the suite wires) is unique; the
    underlying ``target.<name>(...)`` call keeps the real overloaded name.
    """
    names: list[str] = []
    used: set[str] = set()
    counts: dict[str, int] = {}
    for ep in entry_points:
        base = ep.name
        cand = base
        while cand in used:
            counts[base] = counts.get(base, 0) + 1
            cand = f"{base}_{counts[base]}"
        used.add(cand)
        names.append(cand)
    return names


def _driven_entry_points(entry_points: list[EntryPoint]) -> list[EntryPoint]:
    """State-changing entry points the generated handler can actually call. (#1963)

    Drops view/pure functions (they cannot break an invariant) and any function
    taking an out-of-scope struct parameter (``ep.unscoped_params`` — e.g. an
    ERC-4337 ``UserOperation``): the handler imports only the target contract, so
    such a type is not in scope and the emitted ``T memory _p0;`` local would fail
    ``forge build``. Skipping those entry points keeps the generated Handler.sol /
    Invariants.t.sol compilable. Applied identically by the handler and the suite
    so their driven set (and thus the wired selectors) stay in lock-step.
    """
    return [
        ep for ep in entry_points
        if ep.mutability not in ("view", "pure") and not ep.unscoped_params
    ]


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
    state_changing = _driven_entry_points(entry_points)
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
    handler_names = _unique_handler_names(state_changing)
    for ep, hname in zip(state_changing, handler_names, strict=True):
        lines.append("")
        lines += _handler_function(ep, hname)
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


def _sol_string(s: str) -> str:
    """Escape *s* for embedding as a double-quoted Solidity string literal.

    ``inv.id`` falls back to free-form artefact text (``name``/``property``); an
    unescaped ``"``/``\\`` or a newline would break the ``assertTrue(expr, "…")``
    label literal (a compile error). (#1801)
    """
    return (
        s.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", " ")
        .replace("\r", " ")
        .replace("\t", " ")
    )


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
        lines.append(
            f'        assertTrue({inv.expression}, "{_sol_string(inv.id)}");')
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
    constructor_params: tuple[str, ...] = (),
) -> str:
    """Emit ``Invariants.t.sol`` asserting the discovered invariants.

    The setUp deploys the target, wires the handler as the fuzz target, funds the
    shared actor set, and (when *entry_points* are given) restricts the fuzzer to
    the handler's state-changing selectors with ``targetSelector``. Each
    invariant that carries a Solidity expression is asserted; expressionless ones
    become clearly-marked stubs. When *constructor_params* are given the deploy
    passes type-default arguments under a TODO marker, since ``new C()`` fails to
    compile for a constructor that takes arguments. (#1801)
    """
    state_changing = _driven_entry_points(entry_points or [])
    # Unique handler bases so overloaded entry points wire distinct, unambiguous
    # selectors (matching :func:`generate_handler`). (#1801)
    handlers = _unique_handler_names(state_changing)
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
        *_deploy_target(target_contract, constructor_params),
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


def _ctor_default_value(t: str) -> str:
    """A **setUp-valid** default argument for a constructor parameter type. (#1819)

    The handler-context :func:`_default_value` returns ``actor`` for an
    ``address`` — a local that exists only inside a handler function, never in
    ``setUp()``. Emitting it in the deploy line produces ``new C(actor)`` in setUp
    → ``DeclarationError: Undeclared identifier: actor`` and the whole harness
    fails ``forge build``. In the setUp/deploy context ``address(this)`` is in
    scope, non-zero, and valid, so an ``address`` param uses it; every other type
    keeps its :func:`_default_value` default (uint→0, bool→false, and so on),
    none of which reference a handler-scoped identifier.
    """
    if t == "address":
        return "address(this)"
    return _default_value(t)


def _deploy_target(
    target_contract: str, constructor_params: tuple[str, ...],
) -> list[str]:
    """The ``target = new <C>(...)`` line(s) for setUp. (#1801)

    A constructor with parameters cannot be deployed as ``new C()`` (``Wrong
    argument count``). Emit type-default arguments so the suite still compiles,
    flagged with a TODO so the reviewer substitutes realistic values. The args
    use setUp-valid defaults (:func:`_ctor_default_value`) so setUp references
    only in-scope identifiers — in particular an ``address`` param becomes
    ``address(this)`` rather than the handler-scoped ``actor`` local. (#1819)
    """
    if not constructor_params:
        return [f"        target = new {target_contract}();"]
    args = ", ".join(_ctor_default_value(t) for t in constructor_params)
    return [
        f"        // TODO: {target_contract} has a {len(constructor_params)}-arg "
        "constructor — type-default arguments are used below; replace with "
        "realistic values.",
        f"        target = new {target_contract}({args});",
    ]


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
# Foundry's canonical stateful-invariant method label (a member of the
# test-results schema's valid methods). ``forge test`` over the generated
# ``invariant_*`` suite IS a property-fuzzing campaign — the same engine class
# as Echidna/Medusa, just Foundry's built-in one — so its runs/violations are
# tagged ``invariant-fuzz`` (not a bare "invariant", which is not a schema
# method and credits neither the fuzz nor the invariant coverage tier). (#1308)
_METHOD = "invariant-fuzz"
# Signatures that prove forge actually executed tests (vs failing at build/
# setup). Used to tell a real all-pass/any-fail run apart from a compile error,
# so a non-Foundry / non-compiling target is reported as "not run" rather than
# surfacing a build error as a phantom invariant violation.
_EXECUTED_RE = re.compile(r"Ran \d+ test|Suite result:|\[PASS\]|\[FAIL")


def _tests_executed(text: str) -> bool:
    """True when ``forge test`` output shows tests actually ran.

    A non-zero exit with no such marker (and no parsed ``[FAIL]`` invariant)
    means forge failed to build/setup the suite — a compile error, a missing
    dependency, or a target that is not a Foundry project — not that an
    invariant broke.
    """
    return _EXECUTED_RE.search(text) is not None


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
            "method": _METHOD,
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
    # A non-zero exit with no parsed invariant failure and no sign a test ran is
    # a build/setup failure (compile error, missing deps, not a Foundry project),
    # not an invariant breach. Report it as not-run (ran stays False, no testRun,
    # no violations) so the caller degrades cleanly instead of ingesting a
    # phantom high-severity "violation" from an unbuildable scaffold. (#1308)
    if proc.returncode != 0 and not failures and not _tests_executed(text):
        result["skippedReason"] = (
            "forge build/setup failed — invariant suite not executed")
        return result
    result["ran"] = True
    result["ok"] = proc.returncode == 0 and not failures
    result["violations"] = _to_violations(failures)
    result["testRuns"] = [{
        "method": _METHOD, "tool": "forge", "target": "Invariants",
        "property": "", "result": "pass" if result["ok"] else "fail",
        "counterexample": "", "duration": "", "coverage": "", "notes": "",
    }]
    return result


# -- file manifest -----------------------------------------------------------

_HANDLER_REL = "test/audit-core/Handler.sol"
_SUITE_REL = "test/audit-core/Invariants.t.sol"


def should_autorun_campaign(repo: Path, skip_tools: bool = False) -> bool:
    """True when a Foundry-native invariant campaign can run against the suite.

    Foundry ships its own stateful invariant fuzzer: ``forge test`` over the
    generated ``invariant_*`` suite is a real property-fuzzing campaign that
    needs only ``forge`` — none of Echidna/Medusa/Halmos. It is therefore the
    always-available *baseline* campaign whenever the target is a Foundry
    project, and the phase-5 result collector runs it automatically so a
    forge-only environment gets an executed campaign instead of a scaffold
    hand-off.

    The trigger is conjunctive so a non-Foundry / non-compiling target degrades
    cleanly rather than turning a clean scaffold hand-off into a noisy build
    error:
      - not ``skip_tools``;
      - ``forge`` on PATH;
      - the target is a Foundry project (``foundry.toml`` at the repo root) —
        the cheap up-front signal that ``forge test`` can compile and run;
      - the generated suite exists (``gen-invariants`` has run).
    (#1308)
    """
    repo = Path(repo)
    return bool(
        not skip_tools
        and which("forge")
        and (repo / "foundry.toml").is_file()
        and (repo / _SUITE_REL).is_file()
    )


def write_harness(
    repo: Path,
    target_contract: str,
    import_path: str,
    entry_points: list[EntryPoint],
    invariants: list[Invariant],
    constructor_params: tuple[str, ...] = (),
) -> dict:
    """Write ``Handler.sol`` and ``Invariants.t.sol`` under ``test/audit-core/``.

    Returns a manifest recording the target, the driven functions, the asserted
    invariants, and the generated file paths (relative to the repo).
    *constructor_params* (the target's constructor parameter types, when it takes
    any) are threaded into the deploy line so the suite compiles. (#1801)
    """
    repo = Path(repo)
    (repo / "test" / "audit-core").mkdir(parents=True, exist_ok=True)
    (repo / _HANDLER_REL).write_text(
        generate_handler(target_contract, import_path, entry_points))
    (repo / _SUITE_REL).write_text(
        generate_invariants(
            target_contract, import_path, invariants, entry_points,
            constructor_params=constructor_params))
    coverage = invariant_coverage(invariants)
    return {
        "contract": target_contract,
        # The functions actually driven — mirrors the handler's filter so the
        # manifest doesn't advertise entry points the suite skipped as
        # un-constructable (out-of-scope struct params). (#1963)
        "functions": [ep.name for ep in _driven_entry_points(entry_points)],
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
# Declaration kind + name, so the concrete-contract selection can prefer a plain
# ``contract`` over an interface/library/abstract contract. (#1801)
_DECL_KIND_RE = re.compile(
    r"\b(abstract\s+contract|contract|library|interface)\s+(\w+)")
# Source declarations of enums and user-defined value types, whose params need
# non-contract zero defaults. (#1801)
_ENUM_RE = re.compile(r"\benum\s+(\w+)")
_UDVT_RE = re.compile(r"\btype\s+(\w+)\s+is\b")
# Struct names declared in a source file (file-level or contract-nested). A
# struct param whose type is NOT declared in the target's own source is defined
# elsewhere and cannot be referenced from the generated handler (which imports
# only the target contract). (#1963)
_STRUCT_RE = re.compile(r"\bstruct\s+(\w+)")
_CONSTRUCTOR_RE = re.compile(r"\bconstructor\s*\(([^)]*)\)", re.DOTALL)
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


def _has_kw(mods: str, kw: str) -> bool:
    """Whole-token keyword test over a function's post-``)`` modifier text.

    A substring test misclassifies a state-changing function whose modifier
    contains a mutability keyword (``reviewGated``/``preview*`` → ``view``,
    ``publicSale`` → ``public``); matching a whole word avoids that. (#1801)
    """
    return re.search(rf"\b{kw}\b", mods) is not None


def _contract_body(source_text: str, name: str) -> str:
    """The brace-delimited body of contract *name*, else the whole source.

    Scopes function extraction to the chosen contract so an inline
    ``interface I{…} contract C is I{…}`` does not yield duplicate handlers.
    Best-effort brace matching (mirrors the module's other heuristics). (#1801)
    """
    m = re.search(
        rf"\b(?:abstract\s+contract|contract)\s+{re.escape(name)}\b", source_text)
    if not m:
        return source_text
    start = source_text.find("{", m.end())
    if start == -1:
        return source_text
    depth = 0
    for i in range(start, len(source_text)):
        c = source_text[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return source_text[start + 1:i]
    return source_text[start + 1:]


def _constructor_params(source_text: str, contract: str) -> tuple[str, ...]:
    """Parameter types of *contract*'s constructor (scoped to its body). (#1801)"""
    m = _CONSTRUCTOR_RE.search(_contract_body(source_text, contract))
    return _parse_types(m.group(1)) if m else ()


def extract_entry_points(
    source_text: str, contract: str | None = None,
) -> list[EntryPoint]:
    """Extract external/public state-changing functions as entry points.

    When *contract* is given, extraction is scoped to that contract's body (so an
    inline ``interface I{…} contract C is I{…}`` yields no duplicate handlers).
    Functions are deduplicated by full signature (name + parameter types), so an
    overload declared in both a base and the contract is emitted once while
    genuine overloads (different parameter types) are both kept and later given
    distinct handler names. (#1801)
    """
    scope = _contract_body(source_text, contract) if contract else source_text
    enums = set(_ENUM_RE.findall(source_text))
    udvts = set(_UDVT_RE.findall(source_text))
    # Structs declared anywhere in this file (file-level or nested) — a struct
    # param whose type is absent here is defined in another file and out of the
    # generated handler's scope. (#1963)
    structs = set(_STRUCT_RE.findall(source_text))
    eps: list[EntryPoint] = []
    seen: set[tuple[str, tuple[str, ...]]] = set()
    for m in _SRC_FUNC_RE.finditer(scope):
        name, params, mods = m.group(1), m.group(2), m.group(3)
        if not (_has_kw(mods, "external") or _has_kw(mods, "public")):
            continue
        if _has_kw(mods, "view"):
            mut = "view"
        elif _has_kw(mods, "pure"):
            mut = "pure"
        elif _has_kw(mods, "payable"):
            mut = "payable"
        else:
            mut = "nonpayable"
        types = _parse_types(params)
        key = (name, types)
        if key in seen:
            continue
        seen.add(key)
        rm = _RETURNS_RE.search(mods)
        returns = _parse_types(rm.group(1)) if rm else ()
        enum_p = tuple(i for i, t in enumerate(types) if t in enums)
        udvt_p = tuple(i for i, t in enumerate(types) if t in udvts)
        ref_idx = set(_ref_param_indices(params))
        # A struct-typed reference param (Capitalised, needs a zero-init local,
        # not an enum/udvt) whose type is not declared in this source is out of
        # the handler's scope. (#1963)
        unscoped_p = tuple(
            i for i, t in enumerate(types)
            if i in ref_idx and _needs_zeroinit_local(t) and _USER_TYPE_RE.match(t)
            and t not in structs and t not in enums and t not in udvts
        )
        eps.append(EntryPoint(
            name, types, mut, returns, tuple(sorted(ref_idx)),
            enum_p, udvt_p, unscoped_p))
    return eps


def _primary_contract(source_text: str, fallback: str) -> str:
    """Pick the first concrete, instantiable contract in the source.

    Prefers a plain ``contract`` over an ``interface`` / ``library`` /
    ``abstract contract`` — only a concrete contract can be ``new``-ed in the
    generated suite, so ``interface IVault{…} contract Vault is IVault{…}`` must
    resolve to ``Vault``, not ``IVault``. Falls back to the first declaration of
    any kind (then *fallback*) when no concrete contract is present. (#1801)
    """
    first: str | None = None
    for m in _DECL_KIND_RE.finditer(source_text):
        kind = m.group(1).split()[0]
        name = m.group(2)
        if first is None:
            first = name
        if kind == "contract":
            return name
    return first or fallback


_CHECKABLE_OP_RE = re.compile(r"==|!=|<=|>=|<|>|&&|\|\|")
# A real member access on the deployed ``target`` (``target.foo``), the only
# shape that compiles when promoted to an assertion — not just the word
# "target" appearing in prose. (#1801)
_TARGET_MEMBER_RE = re.compile(r"\btarget\s*\.\s*[A-Za-z_]")


def _looks_checkable(text: str) -> bool:
    """True when *text* is a Solidity boolean expression the suite can assert.

    Requires a comparison/logical operator **and** a real ``target.`` member
    access, so the promoted assertion is evaluable in the generated ``Invariants``
    scope — the same shape the library invariants emit and the only shape known
    to compile there. Free-form prose ("Only admin can upgrade the target") uses
    the word "target" but no member access, so it stays a reviewer stub rather
    than emitting an ``assertTrue(…)`` that would not compile. (#1801)
    """
    e = text.strip()
    return (
        bool(_CHECKABLE_OP_RE.search(e))
        and _TARGET_MEMBER_RE.search(e) is not None
    )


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


def _augment_with_derivation(
    invariants: list[Invariant], derivation: dict, contract: str,
) -> list[Invariant]:
    """Fold in the derivation engine's machine-checkable candidates for *contract*.

    Only machine-checkable candidates whose ``contract`` matches the deploy target
    are added (a per-contract ``target.`` expression is meaningless against another
    contract), and only when their expression/id is not already present — mirroring
    :func:`_augment_with_library`'s de-duplication. (#1986)
    """
    seen_expr = {i.expression.strip() for i in invariants if i.expression.strip()}
    seen_ids = {i.id for i in invariants}
    merged = list(invariants)
    for cand in derivation.get("candidateInvariants") or []:
        if not cand.get("machineCheckable") or cand.get("contract") != contract:
            continue
        expr = str(cand.get("expression") or "").strip()
        cid = str(cand.get("id") or "")
        if not expr or expr in seen_expr or cid in seen_ids:
            continue
        seen_expr.add(expr)
        seen_ids.add(cid)
        merged.append(Invariant(cid, expr, str(cand.get("description") or "")))
    return merged


def generate_from_repo(
    repo: Path,
    sources: list[tuple[str, str]],
    invariants_data: dict | None = None,
    target_name: str | None = None,
    seed_library: bool = True,
    derivation: dict | None = None,
) -> dict:
    """Pick a target, extract its entry points and invariants, write the suite.

    The target is the named contract if given, else the source with the most
    state-changing entry points. When *seed_library* is set, protocol-type
    invariant templates (ERC20, ERC4626, AMM, lending) detected from the target's
    source are appended to any artefact-supplied invariants, so the suite carries
    real assertions even without an ``invariants.json``. When *derivation* (an
    ``invariant-derivation.json`` dict from the taxonomy derivation engine, #1986)
    is supplied, its machine-checkable candidates for the chosen target contract
    are folded in too, so a declaratively-derived invariant becomes a runnable
    assertion. Returns the write manifest, or an empty manifest when no suitable
    target is found.
    """
    best: tuple[str, str, str, list[EntryPoint]] | None = None
    best_count = -1
    for path, text in sources:
        # Resolve the concrete contract first, then scope extraction to its body
        # so interface/base declarations don't inflate the count or duplicate
        # handlers. (#1801)
        contract = _primary_contract(text, Path(path).stem)
        if target_name and contract != target_name:
            continue
        eps = extract_entry_points(text, contract)
        state_changing = sum(
            1 for e in eps if e.mutability not in ("view", "pure"))
        if state_changing > best_count:
            best_count, best = state_changing, (path, contract, text, eps)

    if best is None or best_count <= 0:
        return {"contract": "", "functions": [], "invariants": [],
                "generatedFiles": [], "scaffoldPath": "", "status": "no-target"}

    path, contract, text, eps = best
    invariants = invariants_from_artefacts(invariants_data or {})
    if seed_library:
        invariants = _augment_with_library(invariants, text)
    if derivation:
        invariants = _augment_with_derivation(invariants, derivation, contract)
    ctor = _constructor_params(text, contract)
    return write_harness(
        repo, contract, path, eps, invariants, constructor_params=ctor)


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
