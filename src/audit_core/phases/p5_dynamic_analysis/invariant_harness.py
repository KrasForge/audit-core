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
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from audit_core.dyn_dedupe import dedupe_dynamic_results
from audit_core.runner import (
    audit_core_test_dir,
    audit_core_test_rel,
    log,
    run,
    which,
)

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
# Half of that quartet is denominated in *shares*, not assets: ERC-4626
# `mint(shares)` / `redeem(shares)` against `deposit(assets)` /
# `withdraw(assets)`. Adding both into one running total makes the total
# meaningless, so a share-denominated flow is converted to assets before it is
# accumulated (see :func:`_ghost_update`). (#2338)
_SHARE_DENOM_RE = re.compile(r"mint|redeem|burn", re.IGNORECASE)
# Getters that report the assets the protocol actually holds — the right-hand
# side of the ghost conservation invariant. First present wins. (#2338)
_ASSET_TOTAL_GETTERS = ("totalAssets", "totalUnderlying", "totalPooledEther")
# The ERC-4626 share->asset converter. Neutral (no fee, no rounding-up), and its
# round-down direction keeps the conservation bound conservative in both
# directions — see :func:`ghost_invariants`. (#2338)
_SHARE_CONVERTER = "convertToAssets"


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
    # The declared parameter names, aligned 1:1 with ``param_types`` (``""`` for
    # a nameless one). Last, so the existing positional constructions keep
    # working. This generator does not need them — it names its own locals
    # ``p{i}`` — but a *standalone* scaffold does: whether a ``uint256`` is an
    # amount to cap at the actor's balance or an id to fuzz freely is carried by
    # the name and nothing else, and a handler that bounds every uint the same
    # way reverts on most of the calls it makes. (#3717)
    param_names: tuple[str, ...] = field(default_factory=tuple)


def _is_fuzzable_uint(t: str) -> bool:
    return bool(_UINT_RE.match(t))


_INT_RE = re.compile(r"^int\d*$")


def _is_fuzzable_int(t: str) -> bool:
    r"""A signed-integer parameter, which must be fuzzed like an unsigned one.

    `_is_fuzzable_uint` matched only `uint\d*`, so an `intN` parameter fell
    through to `_default_value` and was pinned to the literal 0 forever — a
    perps/CLMM `modifyPosition(int256 delta, …)` was called with a no-op delta on
    every run, so no position was ever opened and every accounting invariant
    passed trivially, while the manifest advertised the function as driven.
    (#2300)
    """
    return bool(_INT_RE.match(t))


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


_GHOST_LOCAL = "_ghostAssets"


def _is_share_denominated(ep: EntryPoint) -> bool:
    """True when the entry point's amount argument is a *share* quantity. (#2338)

    ERC-4626 splits its quartet by unit: ``deposit``/``withdraw`` take assets,
    ``mint``/``redeem`` take shares. Outflow-vs-inflow is irrelevant here — only
    the unit is.
    """
    return bool(_SHARE_DENOM_RE.search(ep.name))


def _ghost_update(ep: EntryPoint, *, converter: str = "") -> tuple[list[str], str]:
    """``(pre-call lines, success-block statement)`` for a value-flow handler.

    Both are ``([], "")`` for an entry point that moves no measurable quantity.
    Outflow is tested before inflow: ``unstake`` contains ``stake`` (an inflow
    keyword), so an inflow-first check would misclassify a withdrawal.

    When the amount is share-denominated and *converter* names a share->asset
    getter the target exposes, the quantity is converted to assets **before** the
    call (the post-call rate reflects the very state change being measured) so
    one accumulator does not mix shares with assets. The conversion runs in its
    own ``try`` and bails out of the handler on failure, since a reverting view
    outside the call's ``try`` would surface as a spurious campaign revert. (#2338)
    """
    amount = _amount_arg(ep)
    if amount is None:
        return [], ""
    if _OUTFLOW_RE.search(ep.name):
        ghost = _GHOST_WITHDRAWALS
    elif _INFLOW_RE.search(ep.name):
        ghost = _GHOST_DEPOSITS
    else:
        return [], ""
    if _is_share_denominated(ep):
        if not converter:
            # Shares with no way to price them: accumulating the raw share count
            # into an asset total would corrupt it, so this flow stays untracked
            # (and :func:`ghost_invariants` withholds the conservation invariant
            # rather than assert over an incomplete total). (#2338)
            return [], ""
        return (
            [
                f"uint256 {_GHOST_LOCAL};",
                f"try target.{converter}({amount}) returns (uint256 _a) "
                f"{{ {_GHOST_LOCAL} = _a; }} catch {{ return; }}",
            ],
            f"{ghost} += {_GHOST_LOCAL};",
        )
    return [], f"{ghost} += {amount};"


def _nested_types(source_text: str, target_contract: str) -> frozenset[str]:
    """User types declared *inside* the target contract's body.

    A file-level struct/enum/UDVT is reachable through a global import, but one
    declared inside the contract must be written ``Target.Order`` /
    ``Target.Mode`` — the bare name is undeclared. Compilation-verified: a global
    import ALONE does not fix the nested case. (#2257)
    """
    if not source_text or not target_contract:
        return frozenset()
    body = _blank_sol(_contract_body(source_text, target_contract))
    names = {m.group(1) for m in _STRUCT_RE.finditer(body)}
    names |= {m.group(1) for m in _ENUM_RE.finditer(body)}
    names |= {m.group(1) for m in _UDVT_RE.finditer(body)}
    return frozenset(names)


_IMPORT_SYMBOLS_RE = re.compile(r"\bimport\s*\{([^}]*)\}")
#: `import "./CToken.sol";` — no brace list, so _IMPORT_SYMBOLS_RE never sees it.
_GLOBAL_IMPORT_RE = re.compile(r"""\bimport\s+["']([^"']+)["']\s*;""")


def _importable_names(source_text: str) -> frozenset[str]:
    """Symbols an ``import {A, B} from "..."`` makes referenceable bare.

    A test file that globally imports the target's file also sees these (a
    global import re-exports the file's global scope), so they must NOT be
    qualified with the target contract name.
    """
    names: set[str] = set()
    for m in _IMPORT_SYMBOLS_RE.finditer(source_text or ""):
        for part in m.group(1).split(","):
            part = part.strip()
            if part:
                names.add(part.split()[-1])  # handles `A as B`
    # A *global* import — `import "./CToken.sol";` — re-exports that file's whole
    # global scope, but only the named form was parsed, so every symbol arriving
    # this way looked un-importable and got qualified `Target.Type`. On a
    # Compound fork (which imports globally throughout) the handler emitted
    # `new Comptroller.CToken[](0)` for a top-level contract and the generated
    # suite failed to compile with "Identifier not found or not unique".
    #
    # The imported file is not read here (the generator works from one source
    # text), so take the conventional one-contract-per-file mapping: the path
    # stem. That is sound for the case this fixes — a contract named after its
    # file — and leaves the inherited-struct case above untouched, since a struct
    # is rarely named after the file that declares it.
    for m in _GLOBAL_IMPORT_RE.finditer(source_text or ""):
        stem = m.group(1).rsplit("/", 1)[-1]
        if stem.endswith(".sol"):
            stem = stem[:-4]
        if stem and stem[:1].isupper():
            names.add(stem)
    return frozenset(names)


def _inherited_types(
    source_text: str, target_contract: str, param_types: frozenset[str],
) -> frozenset[str]:
    """Param types that must be written ``Target.Type`` from outside.

    ``_nested_types`` only sees declarations inside the target's OWN body, so a
    struct declared in an inherited interface **in another file** was emitted
    bare. ``Caliber is … ICaliber`` writes ``Instruction[] calldata`` in its own
    signatures (in scope via inheritance), and the generator copied that token
    verbatim into the handler, where it is undeclared — ``Identifier not found``
    killed the whole generated suite.

    A type the target names in a signature but that is neither declared at file
    level here nor explicitly imported must come from the contract's own body or
    a base, and both are reachable as ``Target.Type``.
    """
    if not source_text or not target_contract:
        return frozenset()
    importable = _importable_names(source_text)
    # Every struct/enum/UDVT declared anywhere in this file. A file-level one is
    # reachable through the global import; a body-nested one is already handled
    # by `_nested_types`, and appears here too — harmless, since both routes
    # qualify it the same way.
    declared_here = {
        m.group(1)
        for rx in (_STRUCT_RE, _ENUM_RE, _UDVT_RE)
        for m in rx.finditer(source_text)
    }
    return frozenset(
        t for t in param_types
        if t and t[:1].isupper()
        and t not in importable
        and t not in declared_here
        and "." not in t  # already qualified, e.g. ISwapModule.SwapOrder
    )


def _qualify(t: str, target_contract: str, nested: frozenset[str]) -> str:
    """Qualify a contract-nested user type as ``Target.Type``. (#2257)

    Array suffixes are carried through: ``Instruction[]`` must become
    ``Target.Instruction[]``, not be left bare because the ``[]``-suffixed token
    is absent from *nested*.
    """
    base, suffix = t, ""
    while base.endswith("[]"):
        base, suffix = base[:-2], suffix + "[]"
    return (f"{target_contract}.{base}{suffix}") if base in nested else t


def _exposes_getter(source_text: str, target_contract: str, name: str) -> bool:
    """True when ``target.name()`` is callable on the *deploy target*. (#2338)

    Matches a real ``public``/``external`` function signature, or a ``public``
    state variable whose compiler-generated getter is callable — never a mere
    textual occurrence, so a NatSpec mention or an ``internal`` member does not
    produce an uncompilable ``target.name()``. Scoped to the target's own body,
    so a getter declared on a sibling contract or interface in the same file does
    not qualify.

    Sibling of ``invariant_library._has_getter``, which answers the same question
    for the *primary* contract; this one is parameterised by the contract the
    suite actually deploys.
    """
    if not source_text or not target_contract:
        return False
    src = _blank_sol(_contract_body(source_text, target_contract))
    esc = re.escape(name)
    if re.search(r"\bfunction\s+" + esc + r"\s*\([^;{]*\b(?:public|external)\b", src):
        return True
    return re.search(
        r"\bpublic\b[^;{}()]*\b" + esc + r"\b\s*(?:=|;)", src) is not None


def _share_converter(source_text: str, target_contract: str) -> str:
    """The target's share->asset converter, or ``""`` when it exposes none. (#2338)"""
    return (
        _SHARE_CONVERTER
        if _exposes_getter(source_text, target_contract, _SHARE_CONVERTER)
        else ""
    )


def _handler_function(
    ep: EntryPoint,
    hname: str | None = None,
    *,
    target_contract: str = "",
    nested: frozenset[str] = frozenset(),
    converter: str = "",
) -> list[str]:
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
        elif _is_fuzzable_int(t):
            # Signed input: bound symmetrically around zero so both directions
            # (open/close, long/short) are reachable. (#2300)
            sig.append(f"{t} p{i}")
            body.append(
                f"p{i} = {t}(bound(int256(p{i}), -int256({_MAX_UINT_BOUND}), "
                f"int256({_MAX_UINT_BOUND})));",
            )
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
            body.append(f"{_qualify(t, target_contract, nested)} memory _p{i};")
            args.append(f"_p{i}")
        else:
            args.append(_default_value(
                _qualify(t, target_contract, nested),
                enums={_qualify(e, target_contract, nested) for e in enum_types},
                udvts={_qualify(u, target_contract, nested) for u in udvt_types},
            ))
    # A value-flow handler bumps its ghost accumulator inside the success block,
    # so only committed deposits/withdrawals count toward the running total the
    # conservation invariants compare against. doc 5.3 §3.2 (#1142)
    # Any pre-call measurement (pricing a share amount in assets) is emitted
    # *before* the prank — `vm.prank` applies to the very next call, and a probe
    # placed after it would consume the prank and leave the driven call
    # unpranked. (#2338)
    ghost_pre, ghost = _ghost_update(ep, converter=converter)
    body += ghost_pre
    body.append("vm.prank(actor);")
    # Wrap the call in try/catch: under a `fail_on_revert = true` invariant
    # config a precondition revert (onlyOwner hit by a pranked actor,
    # withdraw > balance, …) would otherwise be ingested as a spurious
    # high-severity invariant violation. Mirrors the Halmos harness. (#1143)
    success = f" {ghost} " if ghost else ""
    # A `payable` entry point was called with no `{value: …}`, so no ETH ever
    # entered the target and every value-conservation / native-balance invariant
    # — including the library's own `router_no_leftover_native` — was trivially
    # satisfied, even though the suite funds the actors with `vm.deal`. Bound the
    # value to the actor's balance so the call is fundable. (#2302)
    value_call = ""
    if ep.mutability == "payable":
        sig.append("uint256 pValue")
        body.append("pValue = bound(pValue, 0, actor.balance);")
        value_call = "{value: pValue}"
    body.append(
        f"try target.{ep.name}{value_call}({', '.join(args)}) "
        f"{{{success}}} catch {{}}")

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


from audit_core.phases.p5_dynamic_analysis.harness_shim import (  # noqa: E402
    SHIM_FILENAME,
    invariant_base_import,
    needs_shim,
    shim_source,
    test_import,
)

_PRAGMA_RE = re.compile(r"pragma\s+solidity\s+([^;]+);")
_DEFAULT_PRAGMA = "^0.8.13"


def _compatible_pragma(source_text: str) -> str:
    """A pragma the generated file can share a compilation unit with the target.

    Both generated files hardcoded ``^0.8.13`` regardless of the target's own
    pragma, so a target pinned below that — ``pragma solidity 0.8.10;``, the
    Aave/Uniswap-style exact pin — gave an empty version constraint once
    Invariants.t.sol imported it: "Source file requires different compiler
    version". The campaign then never ran on any pre-0.8.13 target. Adopt the
    target's own constraint when it declares one. (#2298)
    """
    m = _PRAGMA_RE.search(_blank_sol(source_text or ""))
    if not m:
        return _DEFAULT_PRAGMA
    declared = " ".join(m.group(1).split())
    return declared or _DEFAULT_PRAGMA


def _type_imports(source_text: str, target_contract: str) -> list[str]:
    """Extra symbols Handler/Invariants must import from the target's file.

    `generate_handler` imported only the target contract, but `_default_value`
    and the zero-init-local branch emit bare `IOracle(address(0))`,
    `Order memory _p0;`, `Mode(0)` and `T.wrap(0)` — none of which are in scope,
    so any target with a struct, enum, UDVT or interface-typed parameter emitted
    a Handler.sol that fails to build and the campaign was skipped while the
    manifest reported a generated suite. The #1963 `unscoped_params` guard is
    inverted for this: it skips types *absent* from the file, whereas the
    breakage is types *present in the file yet not imported*. (#2257)
    """
    blanked = _blank_sol(source_text or "")
    names: list[str] = []
    for rx in (_DECL_KIND_RE, _ENUM_RE, _UDVT_RE, _STRUCT_RE):
        for m in rx.finditer(blanked):
            name = m.group(2) if rx is _DECL_KIND_RE else m.group(1)
            if name and name != target_contract and name not in names:
                names.append(name)
    return names


def generate_handler(
    target_contract: str, import_path: str, entry_points: list[EntryPoint],
    source_text: str = "",
) -> str:
    """Emit ``Handler.sol`` driving the state-changing entry points.

    Each handler function selects a pranked actor, bounds its uint inputs, and
    calls the target. View and pure entry points are skipped (they cannot break
    an invariant). Value-flow handlers (the deposit / withdraw families) bump a
    public ghost accumulator on success, so conservation invariants have a
    protocol-untracked running total to reference (doc 5.3 §3.2).

    The **structural families' accessors** (``heldTotal`` / ``ledgerTotal`` /
    ``maxListLen``) are emitted here too. They were not, so every family
    invariant called a handler member that did not exist and the suite could not
    build — the aggregate is what makes those properties *ground*, so without it
    the family is not merely unchecked, it is unbuildable. (#3304)
    """
    from audit_core.phases.p5_dynamic_analysis.invariant_families import (
        IERC20_LIKE,
        derive,
        fund_actors_accessor,
    )

    state_changing = _driven_entry_points(entry_points)
    facts, families = derive(source_text or "")
    accessors: list[str] = []
    seen_accessors: set[str] = set()
    for fam in families:
        for acc in fam.handler_accessors:
            key = acc.strip()
            if key and key not in seen_accessors:
                seen_accessors.add(key)
                accessors.append(acc)
    # `deal` is forge-std StdCheats; the pre-0.8 shim does not carry it, so a
    # target that needs the shim keeps the un-funded behaviour rather than a
    # suite that will not compile.
    if facts.token_accessor and not needs_shim(_compatible_pragma(source_text)):
        accessors.append(fund_actors_accessor(facts.token_accessor))
    needs_ierc20 = any("IERC20Like" in a for a in accessors)

    lines = [
        "// SPDX-License-Identifier: UNLICENSED",
        f"pragma solidity {_compatible_pragma(source_text)};",
        "",
        test_import(_compatible_pragma(source_text)),
        # A *global* import brings the target's structs / enums / UDVTs /
        # interfaces into scope alongside the contract itself, so the zero-value
        # expressions the handler emits for those parameter types resolve.
        # Named-only import left them undeclared and the build failed. (#2257)
        f'import {{{target_contract}}} from "{import_path}";',
        f'import "{import_path}";',
        "",
        *([IERC20_LIKE, ""] if needs_ierc20 else []),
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
        # Solidity <0.7 requires explicit constructor visibility; omitting it is
        # a hard SyntaxError, not a warning, so the generated handler could never
        # compile on a pre-0.7 target. (#3278)
        f"    constructor({target_contract} _target)"
        f"{' public' if needs_shim(_compatible_pragma(source_text)) else ''} {{",
        "        target = _target;",
        *[f"        actors.push(address({a}));" for a in _ACTORS],
        "    }",
    ]
    handler_names = _unique_handler_names(state_changing)
    # Types the handler must write as `Target.T`: those declared inside the
    # target's own body (#2257) plus those it inherits from a base declared in
    # another file — both are out of scope for a bare reference from the test.
    param_types = frozenset(
        t.removesuffix("[]").removesuffix("[]")
        for ep in state_changing for t in getattr(ep, "param_types", ()) or ()
    )
    nested = _nested_types(source_text, target_contract) | _inherited_types(
        source_text, target_contract, param_types)
    for ep, hname in zip(state_changing, handler_names, strict=True):
        lines.append("")
        lines += _handler_function(
            ep, hname,
            target_contract=target_contract,
            nested=nested,
            converter=_share_converter(source_text, target_contract),
        )
    for acc in accessors:
        lines.append("")
        lines.append(acc)
    lines.append("}")
    return "\n".join(lines) + "\n"


# -- invariant suite generation ----------------------------------------------


@dataclass(frozen=True)
class Invariant:
    """A discovered invariant to assert under the fuzzer."""

    id: str
    expression: str = ""   # a Solidity bool expression, e.g. "t.a() >= t.b()"
    description: str = ""


# ── the discharge gate: a degenerate candidate never reaches the fuzzer ──────
#
# `invariant_discharge` (#2014/#3310) already classifies every machine-checkable
# candidate as tautology (checks nothing), contradiction (vacuous) or contingent
# (a genuine property), and the artefact was published on the `audit://` resource
# map — but nothing consumed the verdict programmatically. Whether a tautology
# was filtered out therefore depended on the agent remembering to read the
# resource and act on it, which is the un-enforced hand-off #3369 closes. The
# recorded symptom is a few lines below in `write_harness`: a real run encoded a
# `balance <= supply` near-tautology and emitted six reverting stubs beside it.
# A fuzzed tautology is wasted campaign budget AND a false green, so the filter
# belongs in the code rather than in the operator's memory.

#: Verdicts that mean "this candidate decides nothing". Read off the verdict's
#: own ``degenerate`` flag rather than recomputed from the verdict string: #2314
#: already established that a tautology over unbounded reals whose expression
#: contains a subtraction IS a genuine uint256 underflow property, and
#: `invariant_discharge` encodes exactly that exception in ``degenerate``.
#: Re-deriving "drop every tautology" here would discard those.
DEGENERATE_VERDICTS = frozenset({"tautology", "contradiction"})

#: The verdict worth fuzzing first: satisfiable AND falsifiable, so its truth
#: depends on the transition semantics the campaign is there to explore.
CONTINGENT = "contingent"


@dataclass(frozen=True, slots=True)
class DischargeDecision:
    """What discharge said about one harness candidate, and what follows from it."""

    index: int              # position in the caller's candidate sequence
    id: str                 # the candidate's own id
    verdictId: str = ""     # the invariant-discharge.json verdict it matched
    verdict: str = ""       # tautology | contradiction | contingent | unparsed
    decision: str = "keep"  # keep | drop | prioritise
    reason: str = ""
    #: The typed model's fuzz-priority Score, normalised to [0, 1], for a
    #: ``prioritise`` decision only: it orders the contingent pool and nothing
    #: else. ``None`` when the model did not score it. (#3737)
    priority: float | None = None
    #: The provenance stamped beside *priority* (decision id, answer).
    provenance: tuple[tuple[str, Any], ...] = ()

    def to_dict(self) -> dict:
        out: dict[str, Any] = {
            "id": self.id, "verdictId": self.verdictId, "verdict": self.verdict,
            "decision": self.decision, "reason": self.reason,
        }
        # Only a scored decision carries the key, so a run without the model
        # writes the gate exactly as it did before the model existed.
        if self.priority is not None:
            out["jev"] = {"fuzzPriority": dict(self.provenance)}
        return out


@dataclass(frozen=True, slots=True)
class DischargeGate:
    """The discharge verdicts applied to a candidate pool.

    ``status == "skipped"`` is the graceful-degradation path and is NOT the same
    as a gate that ran and dropped nothing: with z3 absent `invariant_discharge`
    no-ops, so there is no verdict to enforce and the pool passes through
    unfiltered, exactly as it did before the gate existed.
    """

    decisions: tuple[DischargeDecision, ...] = ()
    status: str = "skipped"   # run | skipped
    skippedReason: str = ""

    @property
    def dropped(self) -> tuple[DischargeDecision, ...]:
        return tuple(d for d in self.decisions if d.decision == "drop")

    @property
    def prioritised(self) -> tuple[DischargeDecision, ...]:
        return tuple(d for d in self.decisions if d.decision == "prioritise")

    def order(self) -> tuple[int, ...]:
        """Surviving candidate indexes, contingent ones first, otherwise stable.

        Inside the contingent pool a model-scored candidate goes first, highest
        score first; without scores the pool keeps insertion order, as it
        always did. The drop set is decided above and never reads a score.
        (#3737)
        """
        kept = [d for d in self.decisions if d.decision != "drop"]
        return tuple(
            d.index for d in sorted(
                kept, key=lambda d: (
                    0 if d.decision == "prioritise" else 1,
                    0 if d.priority is not None else 1,
                    -(d.priority or 0.0),
                    d.index))
        )

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "skippedReason": self.skippedReason,
            "considered": len(self.decisions),
            "droppedCount": len(self.dropped),
            "prioritisedCount": len(self.prioritised),
            # Every decision, not only the drops: the doctor id-join reads this
            # list against invariant-discharge.json's verdict ids, and a list
            # holding only the drops would report every kept verdict as a dead
            # output. (#3369)
            "decisions": [d.to_dict() for d in self.decisions],
        }


def _norm_expression(expr: object) -> str:
    """An expression flattened for matching — whitespace is not meaning."""
    return " ".join(str(expr or "").split())


_GATE_NOT_RUN = (
    "invariant-discharge.json is absent or did not run, so no verdict exists to "
    "enforce and the candidate pool passes through unfiltered")


def gate_on_discharge(
    candidates: Sequence[tuple[str, str]],
    discharge: Mapping | None,
    *,
    contingent_priority: Mapping[str, tuple[float, dict]] | None = None,
) -> DischargeGate:
    """Apply ``invariant-discharge.json`` verdicts to ``(id, expression)`` pairs.

    Pure. The caller supplies its candidates as ``(id, expression)`` so the same
    gate serves the harness (:class:`Invariant` objects) and the 5B suite
    (consolidated-invariant mappings) without either learning the other's shape.

    Matching is on the **expression** first and the id second: discharge
    classified an expression, and the id an expression travels under differs
    between the derivation (`vault_share_price`) and the consolidated set
    (`INV-007`) even when the Solidity is byte-identical.

    A candidate discharge never saw is **kept**, with the reason recorded. Not
    classified is not the same as classified harmless, and silently dropping the
    unclassified would turn a coverage gap in the solver into a coverage gap in
    the campaign.

    *contingent_priority* maps a candidate id to ``(normalised score,
    provenance)`` from the typed model. It is read for a ``contingent``
    candidate only, after its verdict is decided, so it orders the pool and can
    never move a candidate across the tautology / contradiction line. (#3737)
    """
    verdicts = (discharge or {}).get("verdicts")
    ran = (
        isinstance(discharge, Mapping)
        and str(discharge.get("status") or "") == "run"
        and isinstance(verdicts, list)
    )
    if not ran:
        reason = str((discharge or {}).get("skippedReason") or "") or _GATE_NOT_RUN
        return DischargeGate(
            decisions=tuple(
                DischargeDecision(index=i, id=str(cid), decision="keep",
                                  reason="discharge did not run")
                for i, (cid, _expr) in enumerate(candidates)),
            status="skipped", skippedReason=reason)

    by_expression: dict[str, Mapping] = {}
    by_id: dict[str, Mapping] = {}
    for v in verdicts or ():
        if not isinstance(v, Mapping):
            continue
        key = _norm_expression(v.get("expression"))
        if key:
            by_expression.setdefault(key, v)
        vid = str(v.get("id") or "")
        if vid:
            by_id.setdefault(vid, v)

    decisions: list[DischargeDecision] = []
    for i, (cid, expr) in enumerate(candidates):
        cid = str(cid)
        verdict = by_expression.get(_norm_expression(expr)) or by_id.get(cid)
        if verdict is None:
            decisions.append(DischargeDecision(
                index=i, id=cid, decision="keep",
                reason="no discharge verdict for this candidate, so it was not "
                       "classified and is not filtered"))
            continue
        kind = str(verdict.get("verdict") or "")
        vid = str(verdict.get("id") or "")
        if bool(verdict.get("degenerate")):
            decisions.append(DischargeDecision(
                index=i, id=cid, verdictId=vid, verdict=kind, decision="drop",
                reason=f"discharge classified this {kind}, so it decides nothing: "
                       f"fuzzing it burns campaign budget and reports a false green"))
        elif kind == CONTINGENT:
            scored = (contingent_priority or {}).get(cid)
            decisions.append(DischargeDecision(
                index=i, id=cid, verdictId=vid, verdict=kind,
                decision="prioritise",
                reason="discharge classified this contingent: a genuine property "
                       "whose truth depends on the transition semantics",
                priority=scored[0] if scored else None,
                provenance=tuple(scored[1].items()) if scored else ()))
        else:
            note = str(verdict.get("note") or "")
            decisions.append(DischargeDecision(
                index=i, id=cid, verdictId=vid, verdict=kind, decision="keep",
                reason=note or f"discharge verdict {kind or 'unknown'} is not "
                               f"degenerate, so the candidate is kept"))
    return DischargeGate(decisions=tuple(decisions), status="run")


def apply_discharge_gate(
    invariants: Sequence[Invariant], discharge: Mapping | None,
    *, contingent_priority: Mapping[str, tuple[float, dict]] | None = None,
) -> tuple[list[Invariant], DischargeGate]:
    """The harness pool with the degenerate candidates removed, plus the gate."""
    gate = gate_on_discharge(
        [(inv.id, inv.expression) for inv in invariants], discharge,
        contingent_priority=contingent_priority)
    return [invariants[i] for i in gate.order()], gate


_TARGET_CALL_RE = re.compile(r"\b[A-Za-z_]\w*\s*\.\s*([A-Za-z_]\w*)\s*\(")

#: How many constrained functions' bodies go into one contingent state.
_MAX_CONSTRAINED_BODIES = 8


def _constrained_functions(repo: Path | None, expression: str) -> dict[str, str]:
    """Bodies of the target functions a property expression calls."""
    names = list(dict.fromkeys(_TARGET_CALL_RE.findall(expression or "")))
    if repo is None or not names:
        return {}
    from audit_core.jev_state import function_body
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    out: dict[str, str] = {}
    for _path, text in gather_sources(Path(repo)):
        for name in names:
            if name in out or f"function {name}" not in text:
                continue
            fn = function_body(text, name)
            if fn is not None:
                out[name] = fn["source"]
        if len(out) >= min(len(names), _MAX_CONSTRAINED_BODIES):
            break
    return dict(list(out.items())[:_MAX_CONSTRAINED_BODIES])


def score_contingent_pool(
    candidates: Sequence[tuple[str, str]], discharge: Mapping | None, *,
    repo: Path | None, output_dir: Path | None, consumer: str,
) -> dict[str, tuple[float, dict]]:
    """5.5: a fuzz-priority Score per ``contingent`` candidate. Shell. (#3737)

    The gate prioritised the contingent pool uniformly, so the harness worked
    through it in insertion order. One Score per contingent candidate, with its
    expression and the bodies of the functions it constrains in state, gives
    :func:`gate_on_discharge` an order for that pool. The z3 tautology and
    contradiction verdicts are proved, not judged: the model is never asked
    about a candidate outside the contingent pool, and its answer is read only
    after the verdict is fixed. Returns ``{}`` when the model did not run.
    """
    from audit_core.phases.p5_dynamic_analysis import jev_dynamic as jd

    gate = gate_on_discharge(candidates, discharge)
    pool = [d for d in gate.prioritised if d.id]
    if not pool:
        return {}
    with jd.session(output_dir) as js:
        if not js.enabled:
            log("5B", f"contingent pool kept its insertion order: {js.skippedReason}")
            return {}
        items = []
        for d in pool:
            expr = candidates[d.index][1]
            items.append(({
                "id": d.id, "expression": expr, "verdict": d.verdict,
                "constrainedFunctions": _constrained_functions(repo, expr),
            }, {"priority": jd.FUZZ_PRIORITY}))
        results = js.ask_many(items, consumers=[
            f"{consumer}[{d.id}].priority" for d in pool])
    out: dict[str, tuple[float, dict]] = {}
    for d, res in zip(pool, results, strict=True):
        ans = res.get("priority")
        if ans is not None:
            out[d.id] = (ans.normalized(), jd.stamp(
                ans, answer=jd.FUZZ_PRIORITY.levels[ans.level()]))
    return out

def ghost_invariants(
    entry_points: list[EntryPoint],
    source_text: str,
    target_contract: str,
    handler: str = "handler",
    instance: str = "target",
) -> list[Invariant]:
    """Conservation invariants over the handler's ghost accumulators. (#2338)

    The handler maintained ``ghost_sumDeposits`` / ``ghost_sumWithdrawals`` "so
    conservation invariants have something to compare against", but nothing ever
    read them: no generated invariant mentioned either accumulator, so the
    conservation check the scaffold advertised did not exist and a protocol that
    credits a depositor without receiving the assets — the exact bug the ghosts
    are for — passed the campaign clean.

    The emitted property is::

        ghost_sumDeposits() <= totalAssets() + ghost_sumWithdrawals()

    i.e. every unit the handler put in is still held by the protocol or came back
    out. Rounding works in the assertion's favour on both sides: an inflow priced
    with the round-*down* ``convertToAssets`` under-counts what the vault pulls,
    and an outflow priced the same way over-counts what it pays, so neither can
    push the bound below the truth.

    It is emitted only when the comparison is actually meaningful:

    - the target exposes an asset-total getter (:data:`_ASSET_TOTAL_GETTERS`);
    - at least one driven inflow is credited, so the left-hand side is not a
      vacuous ``0 <= …``;
    - **every** driven value-flow entry point is credited. One uncredited
      outflow (``withdrawAll()`` with no amount argument, or a share-denominated
      ``redeem`` on a target exposing no share converter) drains assets without
      raising the right-hand side, which would fail the assertion on a correct
      protocol. Withholding the invariant is the honest outcome there — a
      generated false alarm costs an auditor as much as a missed bug.
    """
    driven = _driven_entry_points(entry_points)
    converter = _share_converter(source_text, target_contract)
    inflows = 0
    for ep in driven:
        if not (_INFLOW_RE.search(ep.name) or _OUTFLOW_RE.search(ep.name)):
            continue
        _, stmt = _ghost_update(ep, converter=converter)
        if not stmt:
            return []  # an untracked value flow: the totals are incomplete
        if _GHOST_DEPOSITS in stmt:
            inflows += 1
    if not inflows:
        return []
    total = next(
        (g for g in _ASSET_TOTAL_GETTERS
         if _exposes_getter(source_text, target_contract, g)),
        "",
    )
    if not total:
        return []
    return [Invariant(
        "ghost_value_conservation",
        f"{handler}.{_GHOST_DEPOSITS}() <= {instance}.{total}() "
        f"+ {handler}.{_GHOST_WITHDRAWALS}()",
        "everything the handler deposited is still held by the protocol or was "
        "withdrawn. A credit granted without the assets arriving breaks it "
        "(a legitimate fee or donation sink that moves assets out of "
        f"{total}() will also trip it; triage the counterexample's trace)",
    )]


_TARGET_CALL_RE = re.compile(r"\btarget\s*\.\s*([A-Za-z_]\w*)\s*\(")

def _members_from_bases(source: str) -> frozenset[str]:
    """Getters the primary contract's declared bases plausibly supply. (#3301)

    The table itself now lives in `invariant_library` beside `_base_list`, so the
    p2-expression demotion check here and `invariant_derivation`'s `has_getter`
    facts answer the inherited-getter question the same way instead of one
    asking per member and the other per contract. (#3431) The import is deferred
    because `invariant_library` imports this module at load time.
    """
    from audit_core.phases.p5_dynamic_analysis.invariant_library import (
        inherited_members,
    )

    return inherited_members(source)


def _uncallable_members(
    expression: str, source_text: str, target_contract: str,
) -> list[str]:
    """Members an *expression* calls on ``target`` that the target does not expose.

    ``invariant_library`` validates its own templates against the target's real
    getters (`_has_getter` / `_callable_or_inherited`, #1803 / #2315), but a
    **p2-derived** invariant carries a hard-coded ``expression`` that was never
    checked against the target at all — ``_is_machine_checked`` accepted any
    non-empty string. So ``acc-3``'s ERC-4626 expression
    (``target.convertToAssets(target.totalSupply()) <= target.totalAssets()``)
    was emitted onto an ``ATokenYieldSource`` that implements none of those, and
    ``forge build`` failed with *Member "convertToAssets" not found*.

    Because the generated files land inside the target's own ``test`` tree, that
    broke the build for the **whole repository** — every other test in the
    workspace, not just this suite — and ``gen_invariants`` still reported
    ``encodableInvariants: 1``. The true figure was 0. (#3301)

    Empty *source_text* returns no complaints: with nothing to check against,
    refusing to encode would silently drop every derived property.
    """
    if not expression.strip() or not source_text or not target_contract:
        return []
    wanted = {m.group(1) for m in _TARGET_CALL_RE.finditer(expression)}
    if not wanted:
        return []
    inherited = _members_from_bases(source_text)
    # Demote only what is *provably* absent: missing from the target's own body
    # AND not supplied by a recognised base. The burden is deliberately on
    # proving absence — base sources are usually in another file, and demoting a
    # genuinely encodable property would trade one silent wrongness for another.
    return sorted(
        n for n in wanted
        if n not in inherited
        and not _exposes_getter(source_text, target_contract, n)
    )


def _demote_uncompilable(
    invariants: list[Invariant], source_text: str, target_contract: str,
) -> tuple[list[Invariant], list[dict]]:
    """Strip expressions that would not compile, keeping the prose. (#3301)

    Demoted invariants stay in the suite as non-asserting stubs, exactly as a
    prose-only invariant does, so the suite still builds and the machine-checked
    count tells the truth instead of counting a property that never compiled.
    """
    kept: list[Invariant] = []
    demoted: list[dict] = []
    for inv in invariants:
        missing = _uncallable_members(inv.expression, source_text, target_contract)
        if not missing:
            kept.append(inv)
            continue
        demoted.append({
            "id": inv.id,
            "missingMembers": missing,
            "expression": inv.expression,
            "reason": (
                f"{target_contract} does not expose {', '.join(missing)}; "
                f"encoding this would fail `forge build` for the whole repo, so "
                f"it is recorded as descriptive-only rather than machine-checked"
            ),
        })
        kept.append(replace(inv, expression=""))
    return kept, demoted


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
    # ASCII-only: Python's `\W` is unicode-aware, so a non-ASCII letter survived
    # into `function invariant_<name>()` — "ParserError: Invalid character in
    # identifier" — taking the whole suite out of the build. (#2299)
    ident = re.sub(r"[^0-9A-Za-z_]", "_", name).strip("_")
    if ident and ident[0].isdigit():
        ident = f"_{ident}"
    return ident or "unnamed"


def _sol_string(s: str) -> str:
    """Escape *s* for embedding as a double-quoted Solidity string literal.

    ``inv.id`` falls back to free-form artefact text (``name``/``property``); an
    unescaped ``"``/``\\`` or a newline would break the ``assertTrue(expr, "…")``
    label literal (a compile error). (#1801)
    """
    escaped = (
        s.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", " ")
        .replace("\r", " ")
        .replace("\t", " ")
    )
    # Solidity's plain double-quoted literal admits printable ASCII only; a
    # non-ASCII character there is a compile error (a `unicode"…"` literal would
    # be needed). Labels are diagnostics, so transliterate rather than fail.
    # (#2299)
    return "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in escaped)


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
        # An EMPTY body passes vacuously in forge and is counted as a tested
        # invariant, so a descriptive-only invariant showed up as a passing one.
        # `semi_automated_testing._INVARIANT_FN_TEMPLATE` already reverts for
        # exactly this reason; the two emitters disagreed, and the suite that is
        # actually executed was the vacuous one. (#2297)
        lines = [
            f"    function invariant_{ident}() public view {{",
            f"        // TODO: encode invariant: {desc or inv.id}",
            f'        revert("invariant {_sol_string(str(inv.id))} not '
            f'implemented - encode the expression above");',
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
    source_text: str = "",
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
        invariant_base_import(_compatible_pragma(source_text)),
        # A *global* import brings the target's structs / enums / UDVTs /
        # interfaces into scope alongside the contract itself, so the zero-value
        # expressions the handler emits for those parameter types resolve.
        # Named-only import left them undeclared and the build failed. (#2257)
        f'import {{{target_contract}}} from "{import_path}";',
        f'import "{import_path}";',
        'import {Handler} from "./Handler.sol";',
    ]
    # NB: do NOT import FuzzSelector — it is a struct nested inside StdInvariant,
    # not a file-level export, so `import {FuzzSelector} from ".../StdInvariant.sol"`
    # fails to compile ("Declaration FuzzSelector not found"). The generated
    # `contract Invariants is Test` inherits StdInvariant transitively (forge-std
    # Test ⊃ StdInvariant), so FuzzSelector / targetSelector resolve already. (#1116)
    lines = [
        "// SPDX-License-Identifier: UNLICENSED",
        f"pragma solidity {_compatible_pragma(source_text)};",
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
    # Mirrors `generate_handler`'s condition exactly: `fundActors` exists on the
    # handler only when the target names a token and the pre-0.8 shim is not in
    # play, and calling a member that does not exist is a compile error.
    from audit_core.phases.p5_dynamic_analysis.invariant_families import (
        extract_facts,
    )

    lines += _setup_wiring(
        handlers, deal_eth,
        fund_tokens=bool(
            extract_facts(source_text or "").token_accessor
            and not needs_shim(_compatible_pragma(source_text))
        ),
    )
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
        "constructor. Type-default arguments are used below; replace with "
        "realistic values.",
        f"        target = new {target_contract}({args});",
    ]


def _setup_wiring(
    handlers: list[str], deal_eth: str, *, fund_tokens: bool = False,
) -> list[str]:
    """Realistic fuzz setup: fund actors and restrict the fuzzed selectors.

    ``fund_tokens`` also gives every actor a balance of the target's own token
    plus an allowance. Without it the campaign is vacuous on any token-custody
    protocol — the actors hold nothing, every value path reverts and is swallowed,
    and 0 violations means "nothing was exercised", not "nothing is broken". The
    call is wrapped in try/catch so a token whose balance slot ``deal`` cannot
    find degrades to the old behaviour rather than failing setUp. (#3304)
    """
    lines = [f"        vm.deal(address({a}), {deal_eth});" for a in _ACTORS]
    if fund_tokens:
        lines.append("        try handler.fundActors() {} catch {}")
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

_FAIL_HEAD_RE = re.compile(r"\[FAIL[.:]?\s*(?:Reason:\s*)?(?P<reason>[^\]]*)\]")
#: The failing function's name on the SAME line as the bracket — how Foundry
#: prints a unit test, and how it prints an invariant that failed during
#: environment *setup*::
#:
#:     [FAIL: Reason: solvency] invariant_solvency() (runs: 1, calls: 1, …)
_NAME_SAME_LINE_RE = re.compile(r"^\s*(?P<name>\w+)\s*\(")
#: The name AFTER the shrunk counterexample block — how Foundry prints a genuine
#: stateful-invariant break::
#:
#:     [FAIL: INSOLVENT: held < owed: 47419… < 48703…]
#:             [Sequence] (original: 9, shrunk: 9)
#:                     sender=0x…28D7 addr=[…]0xF628… calldata=h_stake(uint256,uint256) args=[…]
#:      invariant_poolCoversStakerPrincipal() (runs: 1, calls: 1, reverts: 1)
#:
#: Matching only the same-line form was a silent, severity-inverting bug: setup
#: failures kept their name and parsed fine, so this module's OWN
#: ``revert("not implemented")`` stubs were captured — while every real property
#: violation, whose name sits past a multi-line ``[Sequence]`` block, matched
#: nothing and was dropped. A suite reporting two broken solvency invariants was
#: folded into ``test-results.json`` as ``violations: 0``, i.e. the one outcome
#: the phase exists to detect was the one it could not see.
_NAME_AFTER_SEQ_RE = re.compile(r"^[ \t]*(?P<name>\w+)\(\)\s*\(runs:", re.MULTILINE)
#: Retired: the path is a function of foundry.toml's `test` key now.
#: See runner.audit_core_test_rel. (#3313)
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
    """Extract failing invariants / tests from ``forge test`` output.

    Handles both shapes Foundry emits (see ``_NAME_SAME_LINE_RE`` /
    ``_NAME_AFTER_SEQ_RE``): the name on the bracket line, and the name trailing
    a shrunk ``[Sequence]`` counterexample. A ``[FAIL …]`` whose name cannot be
    located under either shape is skipped rather than recorded nameless — an
    unattributable failure cannot be triaged, and a blank ``property`` silently
    became an unnamed row in ``test-results.json``.
    """
    seen: set[str] = set()
    out: list[dict] = []
    heads = list(_FAIL_HEAD_RE.finditer(text))
    for i, m in enumerate(heads):
        # Search only up to the next [FAIL …] so a nameless failure cannot
        # steal the following failure's name.
        stop = heads[i + 1].start() if i + 1 < len(heads) else len(text)
        rest = text[m.end():stop]
        same = _NAME_SAME_LINE_RE.match(rest.split("\n", 1)[0])
        after = None if same else _NAME_AFTER_SEQ_RE.search(rest)
        name = same.group("name") if same else (after.group("name") if after else "")
        if not name or name in seen:
            continue
        seen.add(name)
        out.append({"name": name, "reason": m.group("reason").strip()})
    return out


#: The placeholder an audit-core scaffold emits for an invariant it could not
#: encode. Two forms, both of them a deliberate revert (an empty body would pass
#: vacuously and be counted as a *tested* invariant) and neither of them a
#: property violation:
#:
#: * ``revert("invariant_<id> not implemented …")`` — this module, for an
#:   invariant `gen_invariants` could not encode;
#: * ``revert("two-instance … invariant not bound - …")`` —
#:   ``two_instance_harness``, for an invariant it could not bind to real target
#:   state. That scaffold is written into ``test/audit-core/``, i.e. into the very
#:   glob this campaign fuzzes, so every un-wired two-instance run reported its
#:   own placeholder as a high-severity break and seeded an exploit candidate off
#:   it. Same defect as the 17 fabricated Highs the ``not implemented`` clause
#:   was added for. (#3370)
_UNIMPLEMENTED_RE = re.compile(r"not implemented|invariant not bound", re.IGNORECASE)


def _is_unimplemented(failure: dict) -> bool:
    """True when a parsed failure is our own unencoded-invariant placeholder."""
    return bool(_UNIMPLEMENTED_RE.search(failure.get("reason") or ""))


def _to_violations(failures: list[dict]) -> list[dict]:
    """Real property breaks only.

    Every parsed failure used to become a high-severity violation, so a suite of
    `revert("… not implemented")` stubs — which is what gen_invariants emits for
    any invariant it cannot encode — reported one fabricated High per stub. On a
    real target that was 17 "violations" against a true count of 0, each of which
    would have been triaged and could have reached a report. A stub is an
    UNENCODED invariant, not a broken one.
    """
    return [
        {
            "property": f["name"],
            "method": _METHOD,
            "tool": "forge",
            "counterexample": f["reason"],
            "severity": "high",
            # A regression property is named `reg_<findingId>_<family>` (the
            # Solidity identifier form of `reg-F-002-fam-solvency`), so a break
            # can be pointed back at the confirmed finding it regressed instead
            # of arriving as an anonymous high. That link is the whole value of
            # the regression net — without it a re-break reads as a new bug.
            # (#3304)
            "findingId": _regressed_finding_id(f["name"]),
        }
        for f in failures
        if not _is_unimplemented(f)
    ]


def triage_violations(
    violations: list[dict], *, repo: Path | None, output_dir: Path | None,
    raw_output: str = "", tool: str = "forge",
    extra_questions: object = None,
) -> None:
    """5.6: stamp ``triageClass`` on violation rows when the model runs. Shell.

    Every non-stub ``[FAIL]`` used to become a High with nothing checking the
    p5 doc's "confirmed a real breach, not a harness artifact"; a setUp
    mistake, an unreachable precondition, a wrong assertion and a fee sink
    (which ``ghost_invariants`` admits trips its own conservation property)
    all arrived downstream as the same High. The class sits beside the row as
    one more signal. The row count and ``severity`` are what the tool produced,
    and without the key nothing is added to any row. (#3750)
    """
    from audit_core.phases.p5_dynamic_analysis.jev_dynamic import triage_counterexamples

    skipped = triage_counterexamples(
        violations, repo=repo, output_dir=output_dir,
        consumer="p5_dynamic_analysis/test-results.json#violations",
        raw_output=raw_output, extra_questions=extra_questions)
    if skipped:
        log("5C", f"{tool} violations were not triaged: {skipped}")


#: `invariant_reg_F_002_fam_solvency` → `F-002`. Keyed on the id shape the
#: regression producer mints, so an ordinary invariant never matches.
_REGRESSION_NAME_RE = re.compile(r"^invariant_reg_([A-Za-z]+)_(\d+)_fam_")


def _regressed_finding_id(name: str) -> str:
    """The finding id a regression property was derived from, or ``""``."""
    m = _REGRESSION_NAME_RE.match(name)
    return f"{m.group(1)}-{m.group(2)}" if m else ""


def _to_unimplemented_runs(failures: list[dict]) -> list[dict]:
    """Stub failures, recorded as undecided runs so they stay visibly untested."""
    return [
        {
            "method": _METHOD, "tool": "forge", "target": "Invariants",
            "property": f["name"], "result": "unimplemented",
            "counterexample": "", "duration": "", "coverage": "",
            "notes": "invariant stub not encoded, not a violation",
        }
        for f in failures
        if _is_unimplemented(f)
    ]


def run_invariants(
    repo: Path, *, skip_tools: bool = False, timeout: int = 1800,
    output_dir: Path | None = None,
) -> dict:
    """Run the generated invariant suite with ``forge test`` and ingest failures.

    Skips gracefully when Foundry is absent; the parser is covered directly so a
    seeded violation is caught without the toolchain present.

    Every real violation is then classed by the typed model as a breach or a
    harness artefact (``triageClass``) when the key is set; *output_dir* is
    where that decision is recorded. The stub filter has already run, so a stub
    never reaches the model. (#3750)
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

    proc = run(["forge", "test", "--match-path", audit_core_test_rel(repo, "*")],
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
            "forge build/setup failed, invariant suite not executed")
        return result
    # The "tests actually ran" guard was applied only on a NON-ZERO exit, so a
    # `forge test` that exits 0 without executing anything — nothing matched
    # `test/audit-core/*` because the target's foundry.toml points `test` at a
    # different directory, or the suite was never written — was recorded as a
    # PASSING invariant-fuzz campaign. `_campaign_to_models` then folded it into
    # test-results.json and 5C's `collected_anything` became true, so the
    # artefact was not even marked degraded: a clean bill of health from a
    # campaign that ran zero tests. An empty run is "unknown", not "clean".
    # (#2261, #1279)
    if not failures and not _tests_executed(text):
        result["skippedReason"] = (
            "forge executed no tests (nothing matched the invariant suite path). "
            "The campaign was not run, and an absence of violations here is "
            "unverified, not a clean result")
        return result
    result["ran"] = True
    violations = _to_violations(failures)
    triage_violations(violations, repo=repo, output_dir=output_dir, raw_output=text)
    # `ok` keys on REAL violations: a suite whose only failures are unencoded
    # stubs has not broken any property, so it must not be reported as a failed
    # campaign either.
    result["ok"] = proc.returncode == 0 and not violations
    result["violations"] = violations
    result["testRuns"] = [{
        "method": _METHOD, "tool": "forge", "target": "Invariants",
        "property": "", "result": "pass" if result["ok"] else "fail",
        "counterexample": "", "duration": "", "coverage": "", "notes": "",
    }] + _to_unimplemented_runs(failures)
    return result


# -- file manifest -----------------------------------------------------------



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
        and (audit_core_test_dir(repo) / "Invariants.t.sol").is_file()
    )


def write_harness(
    repo: Path,
    target_contract: str,
    import_path: str,
    entry_points: list[EntryPoint],
    invariants: list[Invariant],
    constructor_params: tuple[str, ...] = (),
    source_text: str = "",
    seed_ghosts: bool = True,
    discharge: Mapping | None = None,
) -> dict:
    """Write ``Handler.sol`` and ``Invariants.t.sol`` under ``test/audit-core/``.

    Returns a manifest recording the target, the driven functions, the asserted
    invariants, and the generated file paths (relative to the repo).
    *constructor_params* (the target's constructor parameter types, when it takes
    any) are threaded into the deploy line so the suite compiles. (#1801)
    When *seed_ghosts* is set (and the target qualifies) the conservation
    invariant over the handler's ghost accumulators is appended, so the running
    totals the handler maintains are actually asserted against. (#2338)
    *discharge* is an ``invariant-discharge.json`` payload: a candidate it
    classified degenerate is dropped before anything is generated, and a
    contingent one is fuzzed first. Absent (or z3-less) discharge leaves the pool
    exactly as it was. (#3369)
    """
    repo = Path(repo)
    # The discharge verdict is enforced FIRST, on the pool as the caller handed
    # it over: dropping a tautology after the ghost fold and the compilability
    # demotion would still have paid for both, and the coverage split below would
    # count a property the campaign was never going to decide. (#3369)
    invariants, gate = apply_discharge_gate(list(invariants), discharge)
    # Fold the ghost conservation invariant in *before* the suite and the
    # coverage split are computed, so it is both asserted and reported like any
    # other invariant. (#2338)
    if seed_ghosts:
        seen_ids = {inv.id for inv in invariants}
        seen_exprs = {
            inv.expression.strip() for inv in invariants if inv.expression.strip()}
        invariants = list(invariants) + [
            g for g in ghost_invariants(entry_points, source_text, target_contract)
            if g.id not in seen_ids and g.expression.strip() not in seen_exprs
        ]
    # Demote any invariant whose expression calls a member the target does not
    # expose, *before* the suite and the coverage split are computed — otherwise
    # the generated file breaks `forge build` for the whole repo and the reported
    # machine-checked count is a property that never compiled. (#3301)
    invariants, demoted = _demote_uncompilable(
        list(invariants), source_text, target_contract,
    )
    harness_dir = audit_core_test_dir(repo)
    harness_dir.mkdir(parents=True, exist_ok=True)
    # A pre-0.8 target cannot compile forge-std, and these files land inside the
    # target's own `test` tree — so without the shim the generated suite breaks
    # `forge build` for the whole repository, not just itself. (#3278)
    pragma = _compatible_pragma(source_text)
    if needs_shim(pragma):
        (harness_dir / SHIM_FILENAME).write_text(shim_source(pragma))
    (harness_dir / "Handler.sol").write_text(
        generate_handler(
            target_contract, import_path, entry_points, source_text=source_text,
        ))
    (harness_dir / "Invariants.t.sol").write_text(
        generate_invariants(
            target_contract, import_path, invariants, entry_points,
            constructor_params=constructor_params, source_text=source_text))
    coverage = invariant_coverage(invariants)
    encodable = len(coverage["machineChecked"])
    derived = len(invariants)
    # A suite whose invariants are ALL prose-only stubs asserts nothing, yet
    # every downstream consumer saw `status: "generated"` and a populated
    # `invariants` list — so a campaign that checked zero properties was
    # indistinguishable from one that checked all of them. That is exactly the
    # shape a MISSING PROTOCOL FAMILY takes: no template matched the target, so
    # every derived property fell through to `revert("not implemented")`.
    # Surface it as a first-class signal rather than leaving the runtime reverts
    # as the only evidence. (#3268)
    # Flag when the encodable properties are a STRICT MINORITY, not only when
    # there are none. Requiring encodable == 0 let a single trivial property mask
    # a near-total gap: a real run derived 7 invariants, encoded 1 (an ERC20
    # balance<=supply near-tautology), emitted 6 reverting stubs — and still
    # reported familyGapSuspected=false, status "generated", which downstream
    # reads as a healthy campaign when the suite decides essentially nothing.
    # Half encoded is real coverage and stays unflagged; below half is not.
    family_gap = derived > 0 and encodable * 2 < derived
    return {
        "contract": target_contract,
        "encodableInvariants": encodable,
        "derivedInvariants": derived,
        "familyGapSuspected": family_gap,
        # Reframed from "a template is missing" to "the remainder is out of reach
        # of ANY generic generator". Under-coverage here is the expected steady
        # state, not a failure: of 480 labelled real bugs, 62% are S-class (need a
        # high-level semantic spec) and ~12% overall are reachable by a
        # consequence-observing family at all. Reading it as a defect trains the
        # reader to ignore it — and the one thing that must not be ignored is the
        # `encodable == 0` case, which really does assert nothing. (#3304)
        "familyGapReason": (
            f"only {encodable} of {derived} derived invariant(s) could be encoded as "
            f"a checkable assertion, so the generated suite asserts "
            f"{'NOTHING' if encodable == 0 else 'almost nothing'}. An absence of "
            f"violations from it is unverified, not clean. The remainder is not a "
            f"missing template: a property that needs a high-level semantic spec "
            f"is out of reach of any generic generator, and belongs to the review "
            f"lanes. What this suite CAN carry for those is a regression property "
            f"per confirmed finding (see regression_properties, #3304)."
        ) if family_gap else "",
        # What the suite is *for*, stated in the manifest so a reader is not left
        # to infer it from a coverage number. (#3304)
        "role": (
            "regression net + structural net: a property per confirmed finding, "
            "plus the structural families the target's own shape supports. NOT a "
            "discovery tool: generic invariant generation reaches ~12% of real "
            "bugs by construction."
        ),
        "coverageAgainstReachable": (
            f"{encodable} of {derived} derived properties are machine-checked. "
            f"State this against what a generic oracle can REACH, not against the "
            f"bug count: the remaining properties (and the S-class bugs they would "
            f"not have caught anyway) are the review lanes' job."
        ),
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
        # Properties that carried an expression but could not be encoded against
        # this target. Reported rather than dropped: silently demoting them would
        # make an un-encodable property indistinguishable from one that was never
        # derived, and the whole point of the coverage split is that the two are
        # different. (#3301)
        "demotedInvariants": demoted,
        # What the discharge verdicts decided about this pool, including the
        # candidates they left alone. A gate whose status is "skipped" says the
        # suite is unfiltered, which is the honest reading on a machine with no
        # z3. (#3369)
        "dischargeGate": gate.to_dict(),
        "generatedFiles": [
            audit_core_test_rel(repo, "Handler.sol"),
            audit_core_test_rel(repo, "Invariants.t.sol"),
        ],
        "scaffoldPath": audit_core_test_rel(repo, "Invariants.t.sol"),
        # The import path the suite was generated against. Emitted so a sibling
        # generator (the scenario seed suite, #3320) targets the same contract
        # by the same path instead of re-deriving it and risking a mismatch.
        "importPath": import_path,
        # `degraded` rather than `generated` when nothing is checkable: the files
        # exist, but the campaign they describe cannot decide any property.
        "status": "degraded" if family_gap else "generated",
    }


def _scaffold_key(contract: object) -> str:
    """Normalise a scaffold's ``contract`` for matching across producers.

    The two writers disagree on what that field holds: this module records the
    contract *name* (``Comptroller``) while the 5B orchestrator records the
    source *path* (``contracts/Comptroller.sol``). Matching either verbatim finds
    nothing, which is the second reason the family-gap verdict never survived —
    the first being that the rebuild replaced the list wholesale.
    """
    text = str(contract or "").strip()
    if not text:
        return ""
    stem = text.rsplit("/", 1)[-1]
    if stem.endswith(".sol"):
        stem = stem[:-4]
    return stem.casefold()


#: Keys `fold_into_test_workspace` adds and nothing else reproduces.
_GAP_KEYS = (
    "encodableInvariants", "derivedInvariants", "familyGapSuspected",
    "familyGapReason", "machineChecked", "descriptiveOnly",
)


def merge_workspace(existing: dict | None, rebuilt: dict) -> dict:
    """Carry a prior ``gen_invariants`` family-gap verdict onto a rebuilt workspace.

    Two producers write ``handlerScaffolds``: this module's
    :func:`fold_into_test_workspace` (which records the encodable/derived split
    and the gap verdict) and the 5B orchestrator (which does not). The p5 skill
    prescribes running ``gen_invariants`` and then ``test_workspace``, so the
    second replaced the first's scaffolds wholesale and the verdict vanished —
    ``grep -rl familyGapSuspected audit-output/`` returned nothing on a real run,
    while the skill instructs the agent to read exactly that key from exactly
    that file. The guardrail against a suite that asserts nothing could not fire.

    Merged by contract name, and only the gap keys are carried: everything else
    tracks the rebuild so a re-run still picks up new handlers and campaigns.
    (#3279)
    """
    if not existing:
        return rebuilt
    prior = {
        _scaffold_key(s.get("contract")): s
        for s in (existing.get("handlerScaffolds") or [])
        if isinstance(s, dict) and s.get("contract")
        and any(k in s for k in _GAP_KEYS)
    }
    if not prior:
        return rebuilt
    merged = dict(rebuilt)
    scaffolds = []
    for s in merged.get("handlerScaffolds") or []:
        if isinstance(s, dict) and _scaffold_key(s.get("contract")) in prior:
            s = dict(s)
            src = prior[_scaffold_key(s["contract"])]
            for k in _GAP_KEYS:
                if k in src:
                    s[k] = src[k]
            # A degraded manifest must not be relabelled "generated" by a rebuild
            # that knows nothing about encodability.
            if src.get("status") == "degraded":
                s["status"] = "degraded"
        scaffolds.append(s)
    merged["handlerScaffolds"] = scaffolds
    return merged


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
        # The encodable/derived split and the family-gap verdict, so a suite that
        # asserts nothing is visible in the artefact instead of only at runtime.
        # (#3268)
        "encodableInvariants": manifest.get("encodableInvariants", 0),
        "derivedInvariants": manifest.get("derivedInvariants", 0),
        "familyGapSuspected": manifest.get("familyGapSuspected", False),
        "familyGapReason": manifest.get("familyGapReason", ""),
        "scaffoldPath": manifest["scaffoldPath"],
        # Was hardcoded to "generated", which overwrote a degraded manifest's own
        # status — the workspace then advertised a healthy harness for a suite
        # that could not check anything.
        "status": manifest.get("status", "generated"),
    })
    data["handlerScaffolds"] = scaffolds
    harnesses = list(data.get("invariantHarnesses") or [])
    harnesses.extend(manifest["generatedFiles"])
    data["invariantHarnesses"] = harnesses
    return data


# -- artefact extraction + orchestration -------------------------------------

# The parameter list is captured with a *balanced* group so a function-type
# parameter (which contains its own parens) does not truncate the match. (#2296)
_SRC_FUNC_RE = re.compile(
    r"function\s+(\w+)\s*\((?P<params>(?:[^()]|\([^()]*\))*)\)([^{;]*)",
    re.DOTALL,
)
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


def _blank_sol(text: str) -> str:
    """Blank comments and string-literal contents, length-preserving.

    Every declaration scan in this module ran over raw source, which produced
    two whole classes of broken codegen:

    * ``_DECL_KIND_RE`` matched the word "contract" in NatSpec prose, so
      "This contract implements a simple vault" was parsed as a declaration named
      ``implements`` — which then became the import symbol, the state-variable
      type and the ``new`` expression in both generated files. ``implements`` is
      also a reserved keyword, so the suite could not even tokenise. (#2242)
    * ``_contract_body``'s depth counter walked raw characters, so a ``}`` inside
      a string literal (``revert("bad }")``) ended the body early — silently
      dropping every later function from the harness *and* from the manifest —
      and a ``{`` inside a comment extended it into the next contract, generating
      handlers for functions the target does not have. (#2258)

    Length-preserving, so offsets and line numbers stay valid against the
    original text.
    """
    out = list(text)
    i, n = 0, len(text)
    state = ""  # "", "//", "/*", '"', "'"
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if state == "":
            if c == "/" and nxt == "/":
                state = "//"
                out[i] = out[i + 1] = " "
                i += 2
                continue
            if c == "/" and nxt == "*":
                state = "/*"
                out[i] = out[i + 1] = " "
                i += 2
                continue
            if c in ('"', "'"):
                state = c
            i += 1
            continue
        if state == "//":
            if c == "\n":
                state = ""
            else:
                out[i] = " "
            i += 1
            continue
        if state == "/*":
            if c == "*" and nxt == "/":
                out[i] = out[i + 1] = " "
                state = ""
                i += 2
                continue
            if c != "\n":
                out[i] = " "
            i += 1
            continue
        # inside a string/char literal
        if c == "\\":
            out[i] = " "
            if i + 1 < n and text[i + 1] != "\n":
                out[i + 1] = " "
            i += 2
            continue
        if c == state:
            state = ""
        elif c != "\n":
            out[i] = " "
        i += 1
    return "".join(out)


def _split_top_level(decl: str, sep: str = ",") -> list[str]:
    r"""Split *decl* on *sep* at nesting depth 0.

    ``_parse_types`` split on a bare ``,``, and ``_SRC_FUNC_RE`` captured the
    parameter list with ``\(([^)]*)\)`` — so a function-type parameter, which
    carries its own parentheses, truncated the match and the handler emitted a
    call with fewer arguments than the function declares. (#2296)
    """
    parts: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in decl:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == sep and depth == 0:
            parts.append("".join(buf))
            buf = []
            continue
        buf.append(ch)
    parts.append("".join(buf))
    return [p for p in parts if p.strip()]


def _param_type(decl: str) -> str:
    """The type of one parameter declaration, keeping meaningful qualifiers.

    ``address payable to`` collapsed to ``address``, so the handler passed an
    ``address`` where Solidity 0.8 requires an explicit ``address payable`` —
    ``TypeError: Invalid implicit conversion``, and the build failed. Dotted
    types (``IFoo.Order``) are kept whole so the out-of-scope-struct guard can
    see them. (#2260, #2255)
    """
    toks = decl.strip().split()
    if not toks:
        return ""
    if toks[0].startswith("function"):
        # A function-type parameter: keep the whole declaration's head.
        return "function"
    if toks[0] == "address" and len(toks) > 1 and toks[1] == "payable":
        return "address payable"
    return toks[0]


def _param_name(decl: str) -> str:
    """The declared name of one parameter, or ``""`` for a nameless one. (#3717)"""
    toks = [
        t for t in decl.replace("\n", " ").split()
        if t not in _DATA_LOCATIONS and t != "payable"
    ]
    return toks[-1] if len(toks) > 1 and toks[-1].isidentifier() else ""


def _parse_names(decl: str) -> tuple[str, ...]:
    """Declared names per parameter, aligned 1:1 with :func:`_parse_types`."""
    return tuple(_param_name(p) for p in _split_top_level(decl) if p.strip())


def _parse_types(decl: str) -> tuple[str, ...]:
    """Extract the leading type token from each comma-separated declaration.

    Handles both parameter and return lists: ``uint256 assets, address to`` →
    ``("uint256", "address")``; ``bool`` → ``("bool",)``.
    """
    return tuple(_param_type(p) for p in _split_top_level(decl) if p.strip())


_DATA_LOCATIONS = ("memory", "calldata", "storage")


def _ref_param_indices(params_decl: str) -> tuple[int, ...]:
    """Indices of parameters carrying a data-location keyword (reference types).

    Aligns 1:1 with :func:`_parse_types` (both split on ``,`` and drop blanks).
    Matches the keyword as a whole token so a param named ``memoryBuffer`` is
    not misread as a reference type.
    """
    out: list[int] = []
    for i, p in enumerate(x for x in _split_top_level(params_decl) if x.strip()):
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
    scan = _blank_sol(source_text)
    start = scan.find("{", m.end())
    if start == -1:
        return source_text
    depth = 0
    for i in range(start, len(scan)):
        c = scan[i]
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
            enum_p, udvt_p, unscoped_p, _parse_names(params)))
    return eps


#: Solidity types a *standalone* handler can name without the target's source in
#: scope: the elementary ones. Everything else has to be mapped onto one of
#: these (an enum is ABI-encoded as ``uint8``, a contract/interface parameter as
#: ``address``) or the entry point is not drivable from a standalone file.
_ELEMENTARY_RE = re.compile(
    r"^(?:address|bool|string|bytes|uint\d*|int\d*|bytes(?:[1-9]|[12]\d|3[0-2]))$")
_ARRAY_SUFFIX_RE = re.compile(r"^(?P<base>.+?)(?P<suffix>(?:\[\d*\])+)$")


def _abi_type_from_source(
    declared: str, *, enums: set[str], udvts: set[str], is_ref: bool,
) -> str:
    """*declared* as a type a standalone interface can declare, or ``""``.

    ABI encoding is what actually reaches the target, so the mapping only has to
    preserve that: an ``enum`` is encoded as ``uint8`` and a contract/interface
    parameter as ``address``, and declaring them that way calls the real function
    correctly. A struct, a user-defined value type and a function type are not
    reconstructible without the target's own declarations, so those entry points
    are reported unreachable rather than emitted as code that will not compile.
    """
    base, suffix = declared.strip(), ""
    m = _ARRAY_SUFFIX_RE.match(base)
    if m:
        base, suffix = m.group("base").strip(), m.group("suffix")
    if base == "address payable":
        base = "address"
    if _ELEMENTARY_RE.match(base):
        return base + suffix
    if base in enums:
        return "uint8" + suffix
    if base in udvts or base == "function":
        return ""
    if is_ref:
        # Carries a data location and is not one of the elementary reference
        # types above: a struct or a fixed-size array of one.
        return ""
    return "address" + suffix if _USER_TYPE_RE.match(base) else ""


@dataclass(frozen=True)
class SourceSurface:
    """The externally drivable surface of one Solidity source file. (#3717)"""

    #: The concrete contract the surface was read from.
    contract: str = ""
    #: ABI-shaped ``{"type","name","stateMutability","inputs"}`` entries, so a
    #: consumer can treat a source-only target exactly like a recovered ABI.
    entries: list[dict] = field(default_factory=list)
    #: ``{"signature", "reason"}`` per entry point that exists on the contract
    #: but cannot be driven from a standalone handler. A named absence; an
    #: unnamed one reads as "tested".
    unreachable: list[dict] = field(default_factory=list)


def abi_entries_from_source(source_text: str, contract: str = "") -> SourceSurface:
    """The target's own external/public state-changing surface, ABI-shaped.

    5B.1 built its action space out of ``abiFingerprints`` — recovered *on-chain*
    ABIs — and an attack-surface entry carries no ABI, so on every source-only
    audit each handler scaffold was emitted with an empty function list and drove
    nothing. The source is right there; this reads it, reusing the same
    :func:`extract_entry_points` the 5B suite generator drives its handler from
    rather than adding a second parser. (#3717)
    """
    name = _primary_contract(source_text, contract or "")
    enums = set(_ENUM_RE.findall(source_text))
    udvts = set(_UDVT_RE.findall(source_text))
    entries: list[dict] = []
    unreachable: list[dict] = []
    for ep in _driven_entry_points(extract_entry_points(source_text, name or None)):
        sig = f"{ep.name}({', '.join(ep.param_types)})"
        ref = set(ep.ref_params)
        inputs: list[dict] = []
        blocked = ""
        for i, t in enumerate(ep.param_types):
            abi_type = _abi_type_from_source(
                t, enums=enums, udvts=udvts, is_ref=i in ref)
            if not abi_type:
                blocked = t
                break
            declared = ep.param_names[i] if i < len(ep.param_names) else ""
            inputs.append({"name": declared or f"arg{i}", "type": abi_type})
        if blocked:
            unreachable.append({
                "signature": sig,
                "reason": (
                    f"parameter of type '{blocked}' is not declarable in a "
                    f"standalone handler (a struct, user-defined value type or "
                    f"function type needs the target's own declarations), so "
                    f"driving it would emit code that does not compile"
                ),
            })
            continue
        entries.append({
            "type": "function", "name": ep.name,
            "stateMutability": ep.mutability, "inputs": inputs,
        })
    return SourceSurface(contract=name, entries=entries, unreachable=unreachable)


def _primary_contract(source_text: str, fallback: str) -> str:
    """Pick the first concrete, instantiable contract in the source.

    Prefers a plain ``contract`` over an ``interface`` / ``library`` /
    ``abstract contract`` — only a concrete contract can be ``new``-ed in the
    generated suite, so ``interface IVault{…} contract Vault is IVault{…}`` must
    resolve to ``Vault``, not ``IVault``. Falls back to the first declaration of
    any kind (then *fallback*) when no concrete contract is present. (#1801)
    """
    # Scan comment-blanked source: the NatSpec phrase "This contract implements
    # …" was otherwise parsed as a declaration named `implements`, which became
    # the import symbol, the state-variable type and the `new` expression — and
    # is a reserved keyword, so the suite could not even tokenise. (#2242)
    return _concrete_contracts(source_text)[0] if _concrete_contracts(source_text) \
        else (_declared_names(source_text)[0] if _declared_names(source_text) else fallback)


def _declared_names(source_text: str) -> list[str]:
    """Every declaration name in *source_text*, comment-safe. (#2242)"""
    return [m.group(2) for m in _DECL_KIND_RE.finditer(_blank_sol(source_text))]


def _concrete_contracts(source_text: str) -> list[str]:
    """Names of plain (instantiable) ``contract`` declarations. (#2242, #2256)"""
    return [
        m.group(2) for m in _DECL_KIND_RE.finditer(_blank_sol(source_text))
        if m.group(1).split()[0] == "contract"
    ]


#: The ``is`` clause of a contract declaration: `contract C is A, B(1) {`.
_INHERITS_RE = re.compile(
    r"\b(?:abstract\s+contract|contract)\s+\w+\s+is\s+([^{;]+)\{")
_BASE_NAME_RE = re.compile(r"\b([A-Za-z_]\w*)")


def _in_file_base_contracts(source_text: str) -> set[str]:
    """Names another declaration in the SAME file inherits from. (#3721)

    A base whose derived contract sits beside it re-exposes its whole external
    surface through that derived contract, so the derived one is the target
    worth driving.
    """
    bases: set[str] = set()
    for m in _INHERITS_RE.finditer(_blank_sol(source_text)):
        bases.update(_BASE_NAME_RE.findall(m.group(1)))
    return bases


def select_target_contract(
    sources: list[tuple[str, str]], target_name: str | None,
) -> tuple[str, str, str, list[EntryPoint]] | None:
    """Resolve (path, text, contract, entry points) for the target to drive.

    Returns the requested *target_name* wherever it is declared, else the
    busiest contract (most state-changing entry points) across *sources*,
    preferring one no sibling declaration in the same file inherits from.
    ``None`` when nothing qualifies.

    Each generator used to resolve a file to the ONE contract
    :func:`_primary_contract` returns and compare *target_name* against that,
    which made every contract but the file's first concrete declaration
    unreachable. On a FLATTENED source — one file holding `Context`, `ERC777`,
    `LockquidityToken`, … — the first concrete declaration is the vendored
    `Context` shim with zero entry points, so every in-scope file scored 0, the
    selector returned ``None``, and an explicitly requested `LockquidityToken`
    could never match: the tools reported "not declared anywhere in scope" for
    a contract declared in scope, and wrote no scaffold. Rank the file's
    contracts, do not resolve to one of them. (#3721)
    """
    best: tuple[str, str, str, list[EntryPoint]] | None = None
    best_key = (0, 0)
    for path, text in sources:
        candidates = _concrete_contracts(text) or _declared_names(text)
        if target_name:
            candidates = [c for c in candidates if c == target_name]
        bases = _in_file_base_contracts(text)
        for contract in candidates:
            eps = extract_entry_points(text, contract)
            state_changing = sum(
                1 for e in eps if e.mutability not in ("view", "pure"))
            key = (0 if contract in bases else 1, state_changing)
            if state_changing > 0 and key > best_key:
                best_key, best = key, (path, text, contract, eps)
    return best


_CHECKABLE_OP_RE = re.compile(r"==|!=|<=|>=|<|>|&&|\|\|")
# A real member access on the deployed ``target`` (``target.foo``), the only
# shape that compiles when promoted to an assertion — not just the word
# "target" appearing in prose. (#1801)
_TARGET_MEMBER_RE = re.compile(r"\btarget\s*\.\s*[A-Za-z_]")
# The character set a Solidity boolean expression may be built from. Anything
# outside it (sentence punctuation, section marks, prose commas) means the
# string is prose that merely *contains* an expression. (#2259, #2243)
_EXPR_ONLY_RE = re.compile(r"^[A-Za-z0-9_\s.,()\[\]+\-*/%<>=!&|^~'\"]+$")


#: Names that may appear as a bare call in a rebound expression: Solidity
#: builtins, casts, and the receivers a generated harness already binds. Kept in
#: step with ``invariant_suite._CALLABLE_WITHOUT_TARGET``.
_CALLABLE_WITHOUT_TARGET = frozenset({
    "address", "uint256", "uint128", "uint64", "uint32", "uint8", "int256",
    "bool", "bytes32", "bytes", "string", "keccak256", "sha256", "ecrecover",
    "abi", "require", "assert", "type", "IERC20", "IERC721", "IERC1155",
    "payable", "new", "target", "handler", "this",
})
_BARE_CALL_RE = re.compile(r"(?<![.\w])([A-Za-z_]\w*)\s*\(")


def _qualify_bare_calls(expr: str) -> str:
    """Qualify bare member calls in *expr* as calls through ``target``.

    p2 authors an invariant against the contract's own vocabulary
    (``totalTokensCommitted() <= address(this).balance``) because the threat
    model has to stay readable. The generated harness binds one receiver, so the
    assertion has to read ``target.totalTokensCommitted()``. Without this
    translation every protocol-notation expression failed ``_looks_checkable``
    and the formal lane got nothing to verify.

    Conservative: only a bare ``name(`` that is not a Solidity builtin, cast or
    already-bound receiver is qualified, and ``address(this)`` is rewritten to
    ``address(target)`` so the custody idiom survives. The caller re-gates the
    result, so a bad rewrite degrades to "not checkable" rather than to a
    ParserError that would take the whole suite down. (#3348)
    """
    if not expr:
        return expr
    out = re.sub(r"\baddress\s*\(\s*this\s*\)", "address(target)", expr)
    return _BARE_CALL_RE.sub(
        lambda m: (m.group(0) if m.group(1) in _CALLABLE_WITHOUT_TARGET
                   else f"target.{m.group(0)}"),
        out,
    )


def _looks_checkable(text: str) -> bool:
    """True when *text* is a Solidity boolean expression the suite can assert.

    Requires a comparison/logical operator **and** a real ``target.`` member
    access, so the promoted assertion is evaluable in the generated ``Invariants``
    scope — the same shape the library invariants emit and the only shape known
    to compile there. Free-form prose ("Only admin can upgrade the target") uses
    the word "target" but no member access, so it stays a reviewer stub rather
    than emitting an ``assertTrue(…)`` that would not compile. (#1801)
    """
    e = text.strip().rstrip(";").strip()
    if not e:
        return False
    if not _CHECKABLE_OP_RE.search(e) or _TARGET_MEMBER_RE.search(e) is None:
        return False
    # The operator and the `target.` access only had to appear *somewhere*, so
    # prose with an expression embedded in it — "At all times
    # target.totalAssets() >= target.totalDebt() must hold (see docs §4)." —
    # was emitted verbatim inside `assertTrue(...)`. One such entry is a
    # ParserError that takes the entire generated suite out of the run while
    # `invariant_coverage` still reports it machine-checked. Require the WHOLE
    # string to look like an expression. (#2259, #2243)
    if not _EXPR_ONLY_RE.match(e):
        return False
    # Balanced delimiters — an unbalanced tail is prose, not an expression.
    depth = 0
    for ch in e:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


#: The character set of a Solidity STATEMENT SEQUENCE: `_EXPR_ONLY_RE`'s set
#: plus the statement punctuation. Sentence punctuation (`:`, `?`, section
#: marks) still means prose.
_STMT_ONLY_RE = re.compile(r"^[A-Za-z0-9_\s.,;{}()\[\]+\-*/%<>=!&|^~'\"]+$")

#: What makes a statement sequence an assertion rather than a setup snippet.
_ASSERTION_CALL_RE = re.compile(
    r"\b(?:assert|assertEq|assertTrue|assertFalse|assertGe|assertGt|assertLe"
    r"|assertLt|assertNotEq|assertApproxEqAbs|assertApproxEqRel|require"
    r"|expectRevert)\s*\(")


def _is_statement_sequence(text: str) -> bool:
    """True when *text* is an authored Solidity statement sequence. (#3654)

    Not a boolean expression — that is `_looks_checkable`, and loosening THAT
    would put a statement sequence inside `assertTrue(...)` and reintroduce the
    ParserError that #2243 / #2259 fixed. This is the separate question a
    statement-lowering backend needs answered: did somebody write executable
    Solidity here, or is this prose?

    Requires a statement separator, a real `target.` member access, and an
    assertion call, so a description that merely contains a semicolon does not
    qualify.
    """
    e = (text or "").strip()
    if not e or ";" not in e:
        return False
    if _TARGET_MEMBER_RE.search(e) is None:
        return False
    if not _ASSERTION_CALL_RE.search(e):
        return False
    if not _STMT_ONLY_RE.match(e):
        return False
    depth = 0
    for ch in e:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


@dataclass(frozen=True, slots=True)
class P4Verdicts:
    """What Phase 4 already decided about the stated properties. (#3429)

    Nothing in the p2 to p5 path carried a p4 verdict, so a property the manual
    lane had hand-checked and recorded as NOT holding was re-submitted to a
    prover as a proof obligation. On the reported target that was ``INV_035``
    (``weights(0) * ibRatio() >= 1e36``), explicitly refuted as a "free mint"
    and bounded at under one base unit per leg per transaction: had the prover
    been reachable it would have burned budget re-deciding a decided question
    and produced a "violation" the audit already knew about.
    """

    #: ``(finding id, searchable text)`` for every recorded p4 finding.
    findings: tuple[tuple[str, str], ...] = ()
    #: Property names Phase 5 already proved, carried back by p4.
    proven: frozenset[str] = frozenset()

    def refuted_by(self, inv_id: str) -> str:
        """The p4 finding id that refutes *inv_id*, or ``""``.

        The link is the invariant's **id**, which p4 quotes verbatim when a
        finding is about a stated property. Matching on description would be
        fuzzy, and a wrong exclusion silently drops a real proof obligation — so
        this errs towards leaving a property in.
        """
        needle = (inv_id or "").strip()
        if not needle:
            return ""
        for finding_id, blob in self.findings:
            if needle in blob:
                return finding_id or "a p4 finding"
        return ""


def p4_verdicts(findings: dict | None, untested: dict | None) -> P4Verdicts:
    """Read the p4 verdicts out of findings.json / untested-invariants.json."""
    proven = {
        str(e["property"]).strip()
        for e in ((untested or {}).get("provenProperties") or [])
        if isinstance(e, dict) and str(e.get("property") or "").strip()
    }
    rows: list[tuple[str, str]] = []
    for f in ((findings or {}).get("findings") or []):
        if not isinstance(f, dict):
            continue
        rows.append((
            str(f.get("id") or ""),
            " ".join(str(f.get(k) or "")
                     for k in ("title", "description", "hypothesis")),
        ))
    return P4Verdicts(findings=tuple(rows), proven=frozenset(proven))


def invariants_from_artefacts(data: dict) -> list[Invariant]:
    """Map an invariants.json artefact to :class:`Invariant` objects."""
    invs: list[Invariant] = []
    # An artefact may carry an aggregate `invariants` list alongside the
    # categorised buckets — a shape this reader explicitly supports — so the same
    # entry appeared twice, was emitted as `invariant_x` and `invariant_x_2`
    # asserting byte-identical expressions, and inflated the coverage figures p8
    # reports. De-duplicate by id and by expression. (#2337)
    seen_ids: set[str] = set()
    seen_exprs: set[str] = set()
    buckets = list(_INV_CATEGORIES) + ["invariants"]
    for cat in buckets:
        for i, entry in enumerate(data.get(cat) or []):
            if isinstance(entry, str):
                if entry.strip() in seen_exprs:
                    continue
                seen_exprs.add(entry.strip())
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
                # Re-gate the expression itself. p2's `_looks_checkable` promotes
                # a description into `expression` on the much looser test "an
                # operator plus the bare word target", so free-form prose reached
                # this field and was asserted verbatim — a ParserError that kills
                # the whole suite while coverage still counts it. p5 asserts
                # nothing it has not itself judged compilable. (#2243)
                # p2 writes expressions in the protocol's OWN vocabulary — bare
                # member names, `commitmentsTotal <= address(this).balance` —
                # because the threat model has to stay readable by a human.
                # `_looks_checkable` demands a `target.` member access, so every
                # such expression was blanked here and the formal lane received
                # zero checkable properties even when p2 had authored them.
                # `invariant_suite` solved this with `rebind_expression`; the
                # same translation belongs on this path, which is the one the
                # Certora/Scribble/Halmos generators read. (#3313, #3348)
                # ...and keep a STATEMENT SEQUENCE rather than blanking it.
                # `_looks_checkable` requires the whole string to be one boolean
                # expression, and every expression p5 asks anyone to author is a
                # statement sequence (`vm.prank(x); target.f(); assertEq(...)`)
                # because that is the format `invariant_suite` consumes. So on a
                # real target 63 of 64 authored expressions were deleted here,
                # and `certora_prep` / `scribble_arm` / `halmos_check` all
                # reported "no machine-checkable expression was available" about
                # properties that HAD been written. The CVL lowering already
                # handles statement sequences (`_cvl_expression` ends in
                # `unwrap_assertions`, #3485); it was simply never reached.
                #
                # A backend that cannot express one says so for itself. Blanking
                # here made every backend say the wrong thing, and the wrong
                # thing was "nobody authored this" — which sends a reader to
                # redo work that is already done. (#3654)
                if str(expr).strip() and not _looks_checkable(str(expr)):
                    rebound = _qualify_bare_calls(str(expr))
                    if _looks_checkable(rebound):
                        expr = rebound
                    elif _is_statement_sequence(str(expr)):
                        pass
                    elif _is_statement_sequence(rebound):
                        expr = rebound
                    else:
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
                key_id = str(ident).strip()
                key_expr = str(expr).strip()
                if key_id in seen_ids or (key_expr and key_expr in seen_exprs):
                    continue
                seen_ids.add(key_id)
                if key_expr:
                    seen_exprs.add(key_expr)
                invs.append(Invariant(str(ident), str(expr), str(desc)))
    return invs


def _augment_with_library(
    invariants: list[Invariant], source_text: str,
) -> list[Invariant]:
    """Append protocol-type library invariants not already present.

    Deduplicated by both expression and id, so a library template that an
    artefact already supplied is not emitted twice.
    """
    from audit_core.phases.p5_dynamic_analysis.invariant_families import derive
    from audit_core.phases.p5_dynamic_analysis.invariant_library import (
        library_invariants,
    )

    seen_expr = {i.expression.strip() for i in invariants if i.expression.strip()}
    seen_ids = {i.id for i in invariants}
    merged = list(invariants)

    def _add(inv: Invariant) -> None:
        if inv.expression.strip() in seen_expr or inv.id in seen_ids:
            return
        seen_expr.add(inv.expression.strip())
        seen_ids.add(inv.id)
        merged.append(inv)

    for inv in library_invariants(source_text):
        _add(inv)

    # Structural families (#3306). Keyed on what the contract is *made of* — a
    # ledger mapping, a caller-growable list, an allowance to a caller-chosen
    # spender — rather than on which of 11 DeFi protocols it resembles. Measured
    # across 102 Code4rena targets, the shape-keyed library alone left 79% of
    # them with zero machine-checkable invariants; adding these takes that to
    # 19%. Authored once as SpecIR terms and lowered per backend.
    _, families = derive(source_text)
    for fam in families:
        if fam.expression:
            _add(Invariant(
                id=fam.id, expression=fam.expression, description=fam.description,
            ))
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
    # Idempotent: folding the same run twice (halmos_check then
    # formal_verify, or a re-run while tuning) must not duplicate a
    # violation or a proven property. (#2254, #2295)
    return dedupe_dynamic_results(data)
