"""
Phase 5B — Semi-Automated Testing

Tool-assisted test preparation with auditor triage:
  5B.1 — Invariant Handler Scaffolding  (fuzz-utils / slither-prop / chimera
                                         / proptest harnesses for Soroban)
  5B.2 — Fuzzing Campaign Orchestration  (echidna / medusa / foundry
                                          / cargo-fuzz / proptest for Soroban)
  5B.3 — Adversarial Mock Generation    (fee-on-transfer / rebasing / stale-oracle
                                         / mock SEP-41 / mock oracle for Soroban)
  5B.4 — Invariant Triage               (classify candidates → test-worthy / dup / n/a)
  5B.5 — Result Aggregation             (collect 5C test outputs)

Pass ``fingerprint={"framework": "soroban"}`` to activate Soroban paths.
→ writes ``test-workspace.json``
"""

from __future__ import annotations

import copy
import json
import re
import textwrap
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from audit_core.artifact_io import write_text
from audit_core.models import (
    AdversarialMock,
    FuzzCampaign,
    HandlerScaffold,
    SuiteWorkspace,
    TriagedInvariant,
)
from audit_core.phases.p4_manual_review.automated_review_prep import (
    _resolve_is_soroban,
)
from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    abi_entries_from_source,
    report_coverage_function,
)
from audit_core.runner import (
    CRYTIC_COMPILE,
    crytic_engine_flags,
    echidna_compile_flags,
    log,
    save_raw,
    which,
)

PHASE = "5B"


def _log(msg: str) -> None:
    log(PHASE, msg)


def _rs_source_files(repo: Path) -> list[Path]:
    """Return non-test ``.rs`` files, excluding ``target/``, ``tests/``, ``test/``.

    The filter is applied to each path *relative to the repo*. Matching against
    the absolute ``p.parts`` (callers pass a resolved repo) would skip every
    ``.rs`` file whenever the checkout itself lives under a ``/…/test/…`` or
    ``/build/tests/…`` ancestor, silently yielding empty scaffolds. (#1810)
    """
    result = []
    skip = {"target", "tests", "test"}
    for p in sorted(repo.rglob("*.rs")):
        try:
            rel_parts = p.relative_to(repo).parts
        except ValueError:
            rel_parts = p.parts
        if any(part in skip for part in rel_parts):
            continue
        result.append(p)
    return result


# ── Rust / proptest handler scaffold template ────────────────────────────

_HANDLER_TEMPLATE_RS = textwrap.dedent("""\
    // Auto-generated proptest handler scaffold for {crate_name}
    #[cfg(test)]
    mod proptest_handlers_{safe_name} {{
        use proptest::prelude::*;
        use soroban_sdk::{{testutils::{{Address as _, Ledger}}, Address, Env}};

    {handler_fns}
    {invariant_checks}
    }}
""")

_HANDLER_FN_TEMPLATE_RS = textwrap.dedent("""\
        proptest! {{
            #[test]
            fn prop_{fn_name}(amount in 1_i128..1_000_000_i128) {{
                // TODO: instantiate env and call {fn_name} with `amount`
            }}
        }}
""")

_INVARIANT_CHECK_TEMPLATE_RS = textwrap.dedent("""\
        #[test]
        fn invariant_{inv_name}() {{
            // {inv_description}
            // TODO: implement Soroban invariant assertion
            unimplemented!("invariant_{inv_name} not implemented");
        }}
""")



# ── 5B.1  Invariant Handler Scaffolding ─────────────────────────────────

_HANDLER_TEMPLATE = textwrap.dedent("""\
    // SPDX-License-Identifier: MIT
    // Auto-generated handler for {contract}, by audit-core 5B.1.
    //
    // Standalone by construction: it declares its own interface to the target
    // instead of importing the target's source, because this file is written
    // into the audit-output tree and no import path from there back into the
    // repo is guaranteed to resolve. Copy it into the project's test directory
    // and hand the constructor the deployed addresses.
    pragma solidity ^0.8.0;

    import "forge-std/Test.sol";

    {structs}interface {iface} {{
    {iface_fns}
    }}

    interface IERC20Like {{
        function balanceOf(address account) external view returns (uint256);
        function transfer(address to, uint256 amount) external returns (bool);
    }}

    contract Handler_{safe_name} is Test {{
        // ── Target ──
        // {contract}
        {iface} public target;
        // The ERC-20 the target holds or accounts in. It is the counterparty
        // for the donation move below. Left unset, that move records itself as
        // skipped rather than pretending to have run.
        IERC20Like public asset;
        address[] public actors;

        // ── Ghost Variables ──
        uint256 public ghost_sumDeposits;
        uint256 public ghost_sumWithdrawals;

        // ── Action-space accounting ──
        // A campaign whose calls almost all revert passes vacuously: it reports
        // no violation because it never reached the state that has one. These
        // counters are what let the suite report that instead of hiding it.
        uint256 public ghost_calls;
        uint256 public ghost_committed;
        uint256 public ghost_reverts;
        uint256 public ghost_skippedMoves;
        // The same two counts per handler function. Call `reportCoverage()` from
        // the suite's `afterInvariant()`: the catch in each action hides its
        // reverts from forge, and test-results reads them from that log.
        mapping(bytes4 => uint256) public ghost_called;
        mapping(bytes4 => uint256) public ghost_reverted;

        constructor(address target_, address asset_) {{
            target = {iface}(target_);
            asset = IERC20Like(asset_);
            actors.push(address(0xA11CE));
            actors.push(address(0xB0B));
            actors.push(address(0xCAFE));
        }}

        /// @notice Reverted calls per 10_000 driven calls. Near 10_000 means the
        /// campaign explored almost nothing, whatever its violation count says.
        function revertRateBps() public view returns (uint256) {{
            return ghost_calls == 0 ? 0 : (ghost_reverts * 10000) / ghost_calls;
        }}

        function _actor(uint256 seed) internal view returns (address) {{
            return actors[seed % actors.length];
        }}

        /// @dev Cap an amount at what the actor can actually move, so a call
        /// fails on the protocol's own logic rather than on an unfundable
        /// balance. Fund the actors in the suite's setUp for this to bite.
        function _capAmount(address actor_, uint256 x)
            internal view returns (uint256)
        {{
            if (address(asset) == address(0)) {{
                return x % 1e24;
            }}
            uint256 bal = asset.balanceOf(actor_);
            return bal == 0 ? 0 : x % (bal + 1);
        }}

    {handlers}
    {moves}
    {coverage_report}
    {invariant_checks}
    }}
""")

#: Parameter names that would shadow the handler's own state or helpers. A
#: parameter named ``actors`` shadowed the actor array the very next line
#: indexes, which is a compile error at best and the wrong array at worst, so a
#: colliding ABI name is suffixed rather than emitted verbatim.
_RESERVED_PARAM_NAMES = frozenset({
    "target", "asset", "actors", "actor", "actorSeed", "vm", "bound",
    "ghost_calls", "ghost_committed", "ghost_reverts", "ghost_skippedMoves",
    "ghost_sumDeposits", "ghost_sumWithdrawals",
    "ghost_called", "ghost_reverted",
})

#: A parameter that denominates *value*. Bounding one of these to what the actor
#: can actually move is the difference between a campaign that transacts and one
#: that reverts on the first `transferFrom`; a run on the reported target logged
#: a 92% revert rate, which is a suite exploring almost nothing. (#3717)
_AMOUNT_PARAM_RE = re.compile(
    r"amount|assets|shares|value|wad|qty|quantity|tokens|deposit|stake",
    re.IGNORECASE,
)

#: The unsolicited ERC-20 transfer *into* the target. It is not a function of
#: the target, so no ABI-derived action can ever reach it — and on the run this
#: was written for, two of the three real findings needed exactly this move
#: while a 13-action hand-built handler that lacked it searched 12,288 calls and
#: found nothing. A vault that prices shares off `balanceOf(address(this))` is
#: broken by a donation and by nothing else in its own ABI. (#3717)
_DONATE_ASSET_TEMPLATE = textwrap.dedent("""\
        /// @notice Adversarial move: donate the asset straight into the target,
        /// bypassing its accounting entry points entirely.
        function donateAsset(uint256 actorSeed, uint256 amount) external {{
            if (address(asset) == address(0)) {{
                ghost_skippedMoves++;
                return;
            }}
            address actor = _actor(actorSeed);
            amount = _capAmount(actor, amount);
            ghost_calls++;
            ghost_called[msg.sig]++;
            vm.prank(actor);
            try asset.transfer(address(target), amount) {{
                ghost_committed++;
            }} catch {{
                ghost_reverts++;
                ghost_reverted[msg.sig]++;
            }}
        }}
""")

_DONATE_ETH_TEMPLATE = textwrap.dedent("""\
        /// @notice Adversarial move: a bare ETH send into the target, which its
        /// receive/fallback accepts without any accounting entry point running.
        function donateEth(uint256 actorSeed, uint256 amount) external {{
            address actor = _actor(actorSeed);
            amount = amount % (actor.balance + 1);
            ghost_calls++;
            ghost_called[msg.sig]++;
            vm.prank(actor);
            (bool ok, ) = address(target).call{{value: amount}}("");
            if (ok) {{
                ghost_committed++;
            }} else {{
                ghost_reverts++;
                ghost_reverted[msg.sig]++;
            }}
        }}
""")

_INVARIANT_CHECK_TEMPLATE = textwrap.dedent("""\
        function invariant_{inv_name}() public view {{
            // {inv_description}
            // TODO: implement assertion
            revert("invariant_{inv_name} not implemented");
        }}
""")


def _extract_functions_from_abi(abi: list[dict]) -> list[dict]:
    """Extract external/public function entries from an ABI."""
    funcs = []
    for entry in abi:
        if not isinstance(entry, dict):
            continue
        if entry.get("type", "function") != "function":
            continue
        mutability = entry.get("mutability", "") or entry.get("stateMutability", "")
        if mutability in ("pure", "view"):
            continue
        funcs.append(entry)
    return funcs


def _build_fn_sig(fn: dict) -> str:
    """Build a human-readable function signature from ABI entry."""
    name = fn.get("name", "unknown")
    inputs = fn.get("inputs") or []
    params = ", ".join(
        f"{inp.get('type', '?')} {inp.get('name', '')}" for inp in inputs
    )
    return f"{name}({params})"


def _safe_ident(name: str) -> str:
    """Sanitise a string to a Solidity identifier."""
    return re.sub(r"[^a-zA-Z0-9_]", "_", name)


def _one_line(text: object) -> str:
    """Collapse a value onto a single line for a ``//`` comment.

    Descriptions and signatures are interpolated into single-line ``//`` comments
    in the generated harnesses/scaffolds; a raw newline in the value would
    comment out the code that follows on the same template line and break
    compilation. (#1810)
    """
    return " ".join(str(text).splitlines()).strip()


def _invariant_seed(inv: dict) -> str:
    """Best-effort identifier seed for an invariant.

    Uses the invariant ``id`` when present, else a 30-char prefix of its
    ``description``. Coerces to ``str`` and tolerates a null/missing description
    so a ``{"description": null}`` entry can't raise ``None[:30]`` and abort the
    phase (graceful degradation). (#1810)
    """
    ident = inv.get("id")
    if ident:
        return str(ident)
    desc = inv.get("description")
    return (str(desc) if desc else "")[:30]


def _uniquify(name: str, seen: set[str]) -> str:
    """Return *name*, or ``name_2``/``name_3``/… when already used.

    Duplicate invariant ids (or identical 30-char description prefixes) and
    same-named/name-less contracts would otherwise emit duplicate
    ``invariant_<name>()`` definitions or collide on the same scaffold filename.
    Records the chosen name in *seen*. (#1810)
    """
    candidate = name
    n = 2
    while candidate in seen:
        candidate = f"{name}_{n}"
        n += 1
    seen.add(candidate)
    return candidate


def _sol_param(inp: dict, index: int) -> str:
    """Render one ABI input as a Solidity parameter with a data location.

    Solidity requires a ``memory``/``calldata`` data location on every
    reference-type parameter — dynamic ``bytes``/``string``, any array, and
    ``tuple``/struct. Value types (``uint*``, ``int*``, ``address``, ``bool``,
    fixed ``bytesN``) take none. Emitting ``bytes data`` or ``uint256[] x``
    without a location makes the generated ``.t.sol`` fail to compile
    ("data location must be memory or calldata"); handlers are ``external`` so
    the natural choice is ``calldata``. For tuples the concrete struct name is
    recovered from ``internalType`` when present so the type is ``Order`` rather
    than the un-compilable bare ``tuple``. (#1120)
    """
    abi_type = (inp.get("type") or "uint256").strip()
    name = _safe_ident(inp.get("name", "") or f"arg{index}")
    # Decide the data location from the raw ABI type, before the tuple's struct
    # name is substituted in (a resolved "Order" no longer looks reference-typed).
    needs_loc = _needs_data_location(abi_type)

    if abi_type.startswith("tuple"):
        internal = inp.get("internalType", "") or ""
        m = re.match(r"struct\s+([\w.]+)", internal)
        if m:
            # preserve any array suffix, e.g. tuple[] → Order[]
            abi_type = m.group(1).split(".")[-1] + abi_type[len("tuple"):]

    if needs_loc:
        return f"{abi_type} calldata {name}"
    return f"{abi_type} {name}"


def _needs_data_location(abi_type: str) -> bool:
    """Whether a Solidity type needs a ``memory``/``calldata`` data location."""
    t = abi_type.strip()
    if t.endswith("]"):  # any array: uint256[], address[3], bytes32[] …
        return True
    if t in ("bytes", "string"):  # dynamic bytes/string (not fixed bytesN)
        return True
    return bool(t.startswith("tuple"))  # unresolved tuple/struct


def _tuple_struct_name(entry: dict) -> str:
    """The struct name for a tuple ABI entry, from ``internalType``. (#2286)"""
    m = re.match(r"struct\s+([\w.]+)", entry.get("internalType", "") or "")
    return m.group(1).split(".")[-1] if m else ""


def _collect_tuple_structs(
    inputs: list, into: dict[str, list[tuple[str, str]]] | None = None,
) -> dict[str, list[tuple[str, str]]]:
    """``{StructName: [(solidity type, member name), …]}`` for every tuple param.

    ``_sol_param`` rewrote a tuple to the bare struct name from ``internalType``
    and dropped the contract qualifier, but the generated Handler imports only
    forge-std — so the name was undeclared and the scaffold failed to compile
    with ``DeclarationError: Identifier not found or not unique``. The ABI
    carries the members under ``components``, so the struct can simply be
    *declared* in the handler, which also makes the scaffold standalone rather
    than dependent on an import path we do not know. Recurses into nested
    tuples. (#2286)
    """
    structs: dict[str, list[tuple[str, str]]] = {} if into is None else into
    for entry in inputs or []:
        if not isinstance(entry, dict):
            continue
        abi_type = (entry.get("type") or "").strip()
        if not abi_type.startswith("tuple"):
            continue
        name = _tuple_struct_name(entry)
        components = entry.get("components") or []
        _collect_tuple_structs(components, structs)
        if not name or name in structs:
            continue
        members: list[tuple[str, str]] = []
        for i, c in enumerate(components):
            if not isinstance(c, dict):
                continue
            ctype = (c.get("type") or "uint256").strip()
            if ctype.startswith("tuple"):
                nested = _tuple_struct_name(c)
                ctype = (nested + ctype[len("tuple"):]) if nested else ctype
            members.append((ctype, _safe_ident(c.get("name", "") or f"f{i}")))
        structs[name] = members
    return structs


def _struct_declarations(structs: dict[str, list[tuple[str, str]]]) -> str:
    """Solidity ``struct`` declarations for the handler's tuple params. (#2286)"""
    if not structs:
        return ""
    out = ["    // ── Struct types used by the handler parameters below ──",
           "    // Declared here (from the ABI's `components`) because the",
           "    // scaffold imports only forge-std, so the target's own struct",
           "    // definitions are not in scope. (#2286)"]
    for name in sorted(structs):
        members = structs[name]
        out.append(f"    struct {name} {{")
        out += [f"        {mtype} {mname};" for mtype, mname in members] or [
            "        uint256 _placeholder; // ABI carried no components"]
        out.append("    }")
    return "\n".join(out) + "\n"


def _indent(block: str, prefix: str = "    ") -> str:
    """Indent a generated member block into the contract body."""
    return textwrap.indent(block, prefix, lambda line: bool(line.strip()))


def _param_ident(inp: dict, index: int) -> str:
    """The handler's parameter name for one ABI input, collision-guarded."""
    name = _safe_ident(inp.get("name", "") or f"arg{index}")
    if not name or name in _RESERVED_PARAM_NAMES or name[0].isdigit():
        return f"{name or 'arg'}_p{index}"
    return name


def _iface_param(inp: dict, index: int) -> str:
    """One parameter of the target *interface* declaration: type + location.

    Name-less on purpose: the interface is a call shape, and an ABI parameter
    name is arbitrary enough to be a reserved word.
    """
    return _sol_param(inp, index).rsplit(" ", 1)[0]


def _handler_param(inp: dict, index: int) -> str:
    """One parameter of the handler's own function: type, location, safe name.

    The name has to come from :func:`_param_ident`, not from ``_sol_param``'s
    raw ABI name: the two disagreed for a parameter called ``target`` or
    ``actors``, so the declaration kept the colliding name while the body used
    the guarded one and the file did not compile at all. (#3717)
    """
    return f"{_iface_param(inp, index)} {_param_ident(inp, index)}"


def _call_arg(inp: dict, index: int) -> str:
    """The expression the handler passes for one parameter.

    An ``address`` argument is drawn from the shared actor set through its own
    fuzzed value rather than passed raw: an arbitrary fuzzed address is a
    counterparty with no balance, no approval and no position, so the call
    reverts or does nothing, while ``A transfers to B`` / ``A liquidates B``
    — the states multi-actor accounting bugs live in — are unreachable. The
    fuzzer still chooses *which* actor. (mirrors the 5B handler, #1144)
    """
    name = _param_ident(inp, index)
    if (inp.get("type") or "").strip() in ("address", "address payable"):
        return f"_actor(uint256(uint160({name})))"
    return name


def _prep_line(inp: dict, index: int) -> str:
    """The bounding statement for one parameter, or ``""``.

    Only ``uint256``/``uint`` is bounded: a narrower ``uintN`` is already
    bounded by its own width, and forge-std's ``bound`` returns ``uint256``,
    so assigning it back into a narrower type is an illegal implicit narrowing.
    """
    abi_type = (inp.get("type") or "").strip()
    if abi_type not in ("uint", "uint256"):
        return ""
    name = _param_ident(inp, index)
    if _AMOUNT_PARAM_RE.search(inp.get("name", "") or ""):
        return f"        {name} = _capAmount(actor, {name});"
    return f"        {name} = {name} % 1e24;"


def _handler_action(fn: dict, action_name: str) -> str:
    """One driving action: bound the inputs, prank an actor, call the target.

    The body used to be two comment lines and a ``// TODO``, so the generated
    handler declared an action space and drove none of it. Every campaign built
    on it searched nothing and reported zero violations, which reads as evidence
    of correctness. (#3717)
    """
    inputs = fn.get("inputs") or []
    params = "".join(f", {_handler_param(inp, i)}" for i, inp in enumerate(inputs))
    args = ", ".join(_call_arg(inp, i) for i, inp in enumerate(inputs))
    prep = [line for line in (_prep_line(inp, i) for i, inp in enumerate(inputs)) if line]
    value = ""
    if (fn.get("stateMutability") or fn.get("mutability") or "") == "payable":
        # A payable entry point called with no `{value: …}` never moves ETH, so
        # every native-balance property holds trivially. (#2302)
        params += ", uint256 msgValue"
        prep.append("        msgValue = msgValue % (actor.balance + 1);")
        value = "{value: msgValue}"
    lines = [
        f"// {_one_line(_build_fn_sig(fn))}",
        f"function {action_name}(uint256 actorSeed{params}) external {{",
        "    address actor = _actor(actorSeed);",
    ]
    lines += [line[4:] for line in prep]
    lines += [
        "    ghost_calls++;",
        "    ghost_called[msg.sig]++;",
        "    vm.prank(actor);",
        f"    try target.{fn.get('name', '')}{value}({args}) {{",
        "        ghost_committed++;",
        "    } catch {",
        "        ghost_reverts++;",
        "        ghost_reverted[msg.sig]++;",
        "    }",
        "}",
    ]
    return "\n".join(lines) + "\n"


@dataclass
class HandlerBuild:
    """A generated handler plus what it can and cannot reach. (#3717)"""

    code: str = ""
    #: Names of the handler functions actually wired — the action space.
    actions: list[str] = field(default_factory=list)
    #: Target signatures those actions drive.
    covered: list[str] = field(default_factory=list)
    #: ``{"signature", "reason"}`` for an entry point left undriven.
    unreachable: list[dict] = field(default_factory=list)
    #: Adversarial moves wired that are not functions of the target at all.
    moves: list[str] = field(default_factory=list)
    #: ``{"move", "reason"}`` for one deliberately not wired. A named absence.
    absentMoves: list[dict] = field(default_factory=list)


def build_handler_scaffold(
    contract_name: str,
    abi: list[dict],
    invariant_ids: list[dict],
    *,
    holds_erc20: bool = False,
    accepts_eth: bool = False,
    hook_bearing: bool = False,
    unreachable: list[dict] | None = None,
) -> HandlerBuild:
    """Emit a handler that drives *contract_name*, and report what it reaches.

    *holds_erc20* / *accepts_eth* / *hook_bearing* describe the target's shape
    and decide the moves that are **not** in its ABI: an unsolicited ERC-20
    transfer in, a bare ETH send, a re-entrant callback. Each one it does not
    wire is recorded with the reason, because an unnamed absence reads as
    tested. (#3717)
    """
    funcs = _extract_functions_from_abi(abi)
    structs: dict[str, list[tuple[str, str]]] = {}
    iface_fns: list[str] = []
    action_blocks: list[str] = []
    actions: list[str] = []
    covered: list[str] = []
    seen_actions: set[str] = set()
    seen_iface: set[tuple[str, str]] = set()

    for fn in funcs:
        name = str(fn.get("name", "") or "")
        if not name or not name.isidentifier():
            continue
        inputs = fn.get("inputs") or []
        _collect_tuple_structs(inputs, structs)
        iface_params = ", ".join(_iface_param(inp, i) for i, inp in enumerate(inputs))
        key = (name, iface_params)
        if key not in seen_iface:
            seen_iface.add(key)
            mutability = fn.get("stateMutability") or fn.get("mutability") or ""
            payable = " payable" if mutability == "payable" else ""
            iface_fns.append(
                f"    function {name}({iface_params}) external{payable};")
        # Overloads share a name, so the driving action is disambiguated while
        # the call keeps the real one — Solidity resolves it by argument type.
        action = _uniquify(f"handler_{_safe_ident(name)}", seen_actions)
        action_blocks.append(_handler_action(fn, action))
        actions.append(action)
        covered.append(_one_line(_build_fn_sig(fn)))

    moves: list[str] = []
    absent: list[dict] = []
    move_blocks: list[str] = []
    if holds_erc20:
        move_blocks.append(_DONATE_ASSET_TEMPLATE.format())
        moves.append("donateAsset")
        actions.append("donateAsset")
    else:
        absent.append({
            "move": "erc20-donation",
            "reason": (
                "the target's source shows no ERC-20 balance it holds or "
                "accounts in, so a donation has nothing to donate"
            ),
        })
    if accepts_eth:
        move_blocks.append(_DONATE_ETH_TEMPLATE.format())
        moves.append("donateEth")
        actions.append("donateEth")
    else:
        absent.append({
            "move": "native-eth-donation",
            "reason": (
                "the target declares no receive() and no payable fallback(), "
                "so a bare ETH send reverts and is not a reachable move"
            ),
        })
    absent.append({
        "move": "callback-reentry",
        "reason": (
            "a re-entrant callback needs a hostile token/receiver contract, "
            "which a standalone handler cannot declare; use the 5B.3 "
            "adversarial mocks and re-enter from there"
            + ("" if hook_bearing else
               " (no hook-bearing token standard was detected on this target)")
        ),
    })

    inv_blocks = []
    seen_inv: set[str] = set()
    for inv in invariant_ids:
        inv_id = _uniquify(_safe_ident(_invariant_seed(inv)), seen_inv)
        desc = _one_line(inv.get("description", ""))
        inv_blocks.append(
            _INVARIANT_CHECK_TEMPLATE.format(inv_name=inv_id, inv_description=desc)
        )

    safe_name = _safe_ident(contract_name)
    code = _HANDLER_TEMPLATE.format(
        contract=contract_name,
        safe_name=safe_name,
        iface=f"ITarget_{safe_name}",
        iface_fns="\n".join(iface_fns) if iface_fns
        else "    // (no state-changing entry point could be derived)",
        structs=_struct_declarations(structs),
        handlers=_indent("\n".join(action_blocks)),
        moves=_indent("\n".join(move_blocks)),
        coverage_report="\n".join(
            report_coverage_function(f"Handler_{safe_name}", actions)
        ) if actions else "",
        invariant_checks=_indent("\n".join(inv_blocks)),
    )
    return HandlerBuild(
        code=code, actions=actions, covered=covered,
        unreachable=list(unreachable or []), moves=moves, absentMoves=absent,
    )


def generate_handler_scaffold(
    contract_name: str,
    abi: list[dict],
    invariant_ids: list[dict],
) -> str:
    """The handler source for a single contract (see :func:`build_handler_scaffold`)."""
    return build_handler_scaffold(contract_name, abi, invariant_ids).code


#: Directories that hold *build output* or vendored code, never a contract of
#: the target. p1 walks `artifacts/` when it scores test coverage, so its
#: attack surface carries entries like ``artifacts/contracts/Token.sol`` — a
#: Hardhat output *directory* full of JSON, not a contract. Three of the ten
#: scaffolds on the reported run pointed at one. (#3717)
_NON_SOURCE_DIRS = frozenset({
    "artifacts", "artifacts-zk", "out", "forge-out", "cache", "build",
    "typechain", "typechain-types", "node_modules", ".git", "coverage",
})


def _solidity_sources(repo: Path) -> list[Path]:
    """The repo's own ``.sol`` files, excluding build output and vendored code.

    ``test``/``tests`` are deliberately NOT excluded: a target whose contracts
    live under ``test/`` is a real shape, and filtering on the path segment has
    silently zeroed whole phases before.
    """
    out: list[Path] = []
    for path in sorted(repo.rglob("*.sol")):
        try:
            parts = path.relative_to(repo).parts
        except ValueError:
            parts = path.parts
        if any(seg.lower() in _NON_SOURCE_DIRS for seg in parts[:-1]):
            continue
        out.append(path)
    return out


def resolve_target_source(
    repo: Path, target: str, sources: list[Path] | None = None,
) -> tuple[Path | None, str]:
    """Resolve an attack-surface target to a contract source, or say why not.

    An ``attackSurface`` entry's ``target`` is whatever p1 found worth attacking:
    usually a source path, sometimes a Hardhat build-output path, and sometimes
    not a file at all (``trust-boundaries`` — a surface, not a contract). 5B.1
    used the string verbatim as a contract name, so it emitted
    ``Handler_trust_boundaries.t.sol`` and ``Handler_artifacts_contracts_..._sol``
    for things that have no functions to drive, and the emptiness was
    indistinguishable from a contract whose ABI simply had not been recovered.
    Returns ``(path, "")`` or ``(None, reason)``. (#3717)
    """
    text = str(target or "").strip()
    if not text:
        return None, "the attack-surface entry names no target"
    if sources is None:
        sources = _solidity_sources(repo)

    parts = Path(text).parts
    build_dir = next(
        (seg for seg in parts[:-1] if seg.lower() in _NON_SOURCE_DIRS), "")
    if build_dir:
        return None, (
            f"'{text}' is under '{build_dir}/', which holds build output or "
            f"vendored code rather than a contract of the target"
        )

    if text.endswith(".sol"):
        candidate = repo / text
        if candidate.is_file():
            return candidate, ""
        by_path = [p for p in sources if p.as_posix().endswith("/" + text)]
        if by_path:
            return by_path[0], ""
        stem_matches = [p for p in sources if p.name == Path(text).name]
        if len(stem_matches) == 1:
            return stem_matches[0], ""
        return None, (
            f"'{text}' does not resolve to a Solidity source file in the repo"
            if not stem_matches else
            f"'{text}' is ambiguous: {len(stem_matches)} files share that name"
        )

    # A bare name: a contract declaration somewhere in the tree, or nothing.
    for path in sources:
        try:
            body = path.read_text(errors="replace")
        except OSError:
            continue
        if re.search(rf"\b(?:abstract\s+contract|contract)\s+{re.escape(text)}\b", body):
            return path, ""
    return None, (
        f"'{text}' is not a path to a Solidity file and no contract of that "
        f"name is declared in the repo, so it names no drivable surface"
    )


#: An ERC-20 *held* by the target: a member call of an ERC-20 method on some
#: other address. Evidence, not a naming convention — a contract that merely
#: declares `transfer`/`balanceOf` is a token, not a token holder.
#: A bare ``.transfer(x)`` is the *native* send (one argument) and says nothing
#: about an ERC-20 — ``payable(to).transfer(amount)`` and
#: ``msg.sender.transfer(amount)`` are the common shapes — so the ERC-20 form is
#: recognised by its second argument. The rest are ERC-20-only member names.
_HOLDS_ERC20_RE = re.compile(
    r"\.\s*(?:transferFrom|balanceOf|safeTransfer|safeTransferFrom)\s*\("
    r"|\.\s*transfer\s*\([^()]*,",
)
_ACCEPTS_ETH_RE = re.compile(
    r"\breceive\s*\(\s*\)\s*external\s+payable|\bfallback\s*\([^)]*\)[^{;]*\bpayable\b")
#: Token standards whose transfer runs a callback in the counterparty, which is
#: what makes re-entry a move rather than a theory.
_HOOK_ERCS = ("777", "1363", "1155", "721")


def _target_shape(source_text: str, fingerprint: dict | None = None) -> dict:
    """Which non-ABI adversarial moves this target admits. (#3717)"""
    ercs = " ".join(
        str(e) for e in ((fingerprint or {}).get("ercs")
                         or (fingerprint or {}).get("standards") or []))
    return {
        "holds_erc20": bool(_HOLDS_ERC20_RE.search(source_text)),
        "accepts_eth": bool(_ACCEPTS_ETH_RE.search(source_text)),
        "hook_bearing": any(n in ercs for n in _HOOK_ERCS),
    }


def _collect_invariants_for_contract(
    contract_name: str,
    invariants_json: dict,
) -> list[dict]:
    """Collect invariants from invariants.json relevant to *contract_name*.

    Filters by checking whether the contract name appears in the
    invariant's ``contract``, ``target``, ``scope``, ``description``,
    or ``property`` field.  Falls back to returning all invariants
    when none specifically mention the contract.
    """
    all_invs: list[dict] = []
    matched: list[dict] = []
    name_lower = contract_name.lower()

    for category in ("accounting", "authorization", "lifecycle", "economic"):
        for inv in invariants_json.get(category) or []:
            if not isinstance(inv, dict):
                continue
            all_invs.append(inv)
            # Check if this invariant mentions the target contract
            searchable = " ".join(
                str(inv.get(f, ""))
                for f in ("contract", "target", "scope", "description", "property", "id")
            ).lower()
            if name_lower in searchable:
                matched.append(inv)

    # If explicit matches found, use only those; otherwise return all
    # (protocol-wide invariants apply to every contract)
    return matched if matched else all_invs


def _build_rs_handler_scaffold(
    crate_name: str,
    fn_names: list[str],
    invariants: list[dict],
) -> str:
    """Build a proptest handler scaffold string for a Soroban crate."""
    safe_name = _safe_ident(crate_name)
    handler_blocks = [
        _HANDLER_FN_TEMPLATE_RS.format(fn_name=_safe_ident(fn), safe_name=safe_name)
        for fn in fn_names
    ]
    inv_blocks = []
    seen_inv: set[str] = set()
    for inv in invariants:
        inv_name = _uniquify(_safe_ident(_invariant_seed(inv)), seen_inv)
        inv_blocks.append(
            _INVARIANT_CHECK_TEMPLATE_RS.format(
                inv_name=inv_name,
                inv_description=_one_line(inv.get("description", "")),
            )
        )
    return _HANDLER_TEMPLATE_RS.format(
        crate_name=crate_name,
        safe_name=safe_name,
        handler_fns="\n".join(handler_blocks),
        invariant_checks="\n".join(inv_blocks),
    )


def run_handler_scaffolding(
    repo: Path,
    fingerprint: dict,
    invariants_json: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    attack_surface: dict | None = None,
    environment: dict | None = None,
    scope: dict | None = None,
) -> list[HandlerScaffold]:
    """5B.1 — Generate handler scaffolds from ABI + invariants.

    For Soroban repos, generates Rust proptest harnesses by scanning ``.rs``
    files for ``pub fn`` entries.  For EVM repos, generates Solidity handler
    scaffolds from the top-risk contracts on ``attack-surface.json``.  The
    framework is resolved from ``environment``/``scope`` (where it actually
    lives), falling back to ``fingerprint``.
    """
    is_soroban = _resolve_is_soroban(fingerprint, environment, scope)
    scaffolds: list[HandlerScaffold] = []

    if is_soroban:
        fn_re = re.compile(r"^\s*pub fn\s+(\w+)", re.MULTILINE)
        crates_seen: dict[str, list[str]] = {}  # crate_name → [fn_names]

        for rs in _rs_source_files(repo):
            try:
                text = rs.read_text(errors="replace")
            except OSError:
                continue
            parts = rs.parts
            crate_name = parts[-2] if len(parts) >= 2 else rs.stem
            fn_names = fn_re.findall(text)
            if fn_names:
                crates_seen.setdefault(crate_name, []).extend(fn_names)

        for crate_name, fn_names in crates_seen.items():
            invs = _collect_invariants_for_contract(crate_name, invariants_json)
            inv_descs = [inv.get("description", "") or inv.get("id", "") for inv in invs]
            scaffold_code = _build_rs_handler_scaffold(crate_name, fn_names, invs)
            filename = f"handler_{_safe_ident(crate_name)}_proptest.rs"

            if output_dir:
                scaffold_dir = output_dir / "handlers"
                scaffold_dir.mkdir(parents=True, exist_ok=True)
                scaffold_path = scaffold_dir / filename
                write_text(scaffold_path, scaffold_code)
                _log(f"wrote Rust proptest scaffold: {filename}")
                path_str = str(scaffold_path)
            else:
                path_str = filename

            scaffolds.append(HandlerScaffold(
                contract=crate_name,
                functions=fn_names[:20],  # cap to keep model concise
                invariants=inv_descs,
                scaffoldPath=path_str,
                status="generated",
            ))

        _log(f"generated {len(scaffolds)} Rust handler scaffolds (Soroban)")
        return scaffolds

    # topRiskContracts is produced by P1 onto ``attack-surface.json`` (under
    # ``attackSurface`` as AttackSurfaceEntry {target,priority,rationale}), not
    # the fingerprint — reading it off the fingerprint always came back empty,
    # so source-only/offline audits (no recovered on-chain ABI) got an empty
    # handlerScaffolds, cascading to empty 5B.1b harnesses and 5B.2 targets. (#1119)
    atk = attack_surface or {}
    top_risk = list(
        atk.get("attackSurface")
        or atk.get("topRiskContracts")
        or []
    )

    # Recovered on-chain ABIs (abiFingerprints) carry the function sets used to
    # build handlers; index them by contract name/address so attack-surface
    # entries — which hold only {target,priority,rationale} — can be enriched.
    abi_by_name: dict[str, list] = {}
    for abi_fp in fingerprint.get("abiFingerprints") or []:
        if isinstance(abi_fp, dict) and abi_fp.get("recoveredABI"):
            key = abi_fp.get("name") or abi_fp.get("address") or ""
            if key:
                abi_by_name[key] = abi_fp["recoveredABI"]

    # With no attack surface, fall back to the recovered ABIs themselves as the
    # contract set (on-chain-only audits).
    if not top_risk:
        for abi_fp in fingerprint.get("abiFingerprints") or []:
            if isinstance(abi_fp, dict) and abi_fp.get("recoveredABI"):
                top_risk.append(abi_fp)

    sources = _solidity_sources(repo)
    seen_names: set[str] = set()
    for contract in top_risk:
        if not isinstance(contract, dict):
            continue
        name = (
            contract.get("name", "")
            or contract.get("target", "")
            or contract.get("address", "")
            or "Unknown"
        )
        abi = (
            contract.get("abi")
            or contract.get("recoveredABI")
            or abi_by_name.get(name)
            or []
        )

        # No recovered ABI is the ORDINARY case (a source-only audit), and the
        # target's own source carries the same surface. Reading it is what makes
        # the handler drive anything at all. (#3717)
        unreachable: list[dict] = []
        shape = {"holds_erc20": False, "accepts_eth": False, "hook_bearing": False}
        reject = ""
        if not abi:
            path, reject = resolve_target_source(repo, name, sources)
            if path is not None:
                source_text = path.read_text(errors="replace")
                surface = abi_entries_from_source(source_text)
                abi = surface.entries
                unreachable = surface.unreachable
                shape = _target_shape(source_text, fingerprint)
                name = surface.contract or name
                reject = ""

        invs = _collect_invariants_for_contract(name, invariants_json)
        inv_descs = [inv.get("description", "") or inv.get("id", "") for inv in invs]

        # Disambiguate same-named (or name-less "Unknown") contracts so two of
        # them never collide on the same Handler_<name>.t.sol file — which would
        # silently overwrite the first scaffold on disk. (#1810)
        unique_name = _uniquify(name, seen_names)

        # A target with no drivable surface gets an honest empty result carrying
        # the reason, not a scaffold file that declares an action space of zero.
        if reject or not abi:
            scaffolds.append(HandlerScaffold(
                contract=unique_name,
                invariants=inv_descs,
                status="skipped",
                skippedReason=reject or (
                    f"'{unique_name}' resolves to a contract with no external "
                    f"state-changing function, so there is nothing to drive"
                ),
                unreachableEntrypoints=unreachable,
            ))
            _log(f"no drivable surface for {unique_name}: "
                 f"{reject or 'no state-changing entry point'}")
            continue

        build = build_handler_scaffold(
            unique_name, abi, invs,
            holds_erc20=bool(shape["holds_erc20"]),
            accepts_eth=bool(shape["accepts_eth"]),
            hook_bearing=bool(shape["hook_bearing"]),
            unreachable=unreachable,
        )
        safe_name = _safe_ident(unique_name)
        filename = f"Handler_{safe_name}.t.sol"

        if output_dir:
            scaffold_dir = output_dir / "handlers"
            scaffold_dir.mkdir(parents=True, exist_ok=True)
            scaffold_path = scaffold_dir / filename
            write_text(scaffold_path, build.code)
            _log(f"wrote handler scaffold: {filename} "
                 f"({len(build.actions)} actions)")
            path_str = str(scaffold_path)
        else:
            path_str = filename

        scaffolds.append(
            HandlerScaffold(
                contract=unique_name,
                functions=build.covered,
                invariants=inv_descs,
                scaffoldPath=path_str,
                status="generated",
                actions=build.actions,
                unreachableEntrypoints=build.unreachable,
                adversarialMoves=build.moves,
                absentAdversarialMoves=build.absentMoves,
            )
        )

    # Neither tool is integrated: the fuzz-utils branch logged "running
    # fuzz-utils for additional harness generation" but executed
    # `fuzz-utils --help` and saved the help screen to raw/, and the
    # slither-prop branch only logged. No additional harness was ever produced,
    # so both appeared wired while doing nothing. Record their presence honestly
    # instead of faking a run. (#2329)
    if not skip_tools:
        for tool in ("fuzz-utils", "slither-prop"):
            if which(tool):
                _log(
                    f"{tool} is installed but not integrated by audit-core. "
                    f"Run it by hand for additional harness/property generation"
                )

    _log(f"generated {len(scaffolds)} handler scaffolds")
    return scaffolds


# ── 5B.1b  Foundry Invariant Harness Generation ────────────────────────

_INVARIANT_HARNESS_TEMPLATE = textwrap.dedent("""\
    // SPDX-License-Identifier: MIT
    // Auto-generated Foundry invariant harness for {contract}
    pragma solidity ^0.8.0;

    import "forge-std/Test.sol";
    import "forge-std/StdInvariant.sol";

    contract InvariantTest_{safe_name} is StdInvariant, Test {{
        // ── Target ──
        // {contract}

        function setUp() public {{
            // TODO: deploy target contract and configure
            // targetContract(address(target));
    {target_selectors}
        }}

    {invariant_functions}
    }}
""")

_INVARIANT_FN_TEMPLATE = textwrap.dedent("""\
        function invariant_{inv_id}() public view {{
            // {description}
            // Category: {category}
            // Confidence: {confidence}
            // TODO: implement assertion
            // Failing placeholder: an empty body passes vacuously in forge and
            // would be counted as a tested invariant. Revert until implemented.
            revert("invariant_{inv_id} not implemented");
        }}
""")


def generate_invariant_harness(
    contract_name: str,
    invariants: list[dict],
    handler_selectors: list[str] | None = None,
) -> str:
    """Generate a Foundry ``InvariantTest`` contract for *contract_name*."""
    safe_name = _safe_ident(contract_name)

    # Build targetSelectors block. EVM handler scaffolds carry full function
    # signatures ("approve(address spender, uint256 amount)"); ``handler.X.selector``
    # needs the bare member name, so strip the parameter list before sanitising —
    # otherwise the selector references a nonexistent member. (#1125)
    selector_lines: list[str] = []
    if handler_selectors:
        for sel in handler_selectors[:20]:
            bare = sel.split("(", 1)[0].strip()
            safe_sel = _safe_ident(bare)
            selector_lines.append(
                f"            // targetSelector(FuzzSelector(address(handler), handler.{safe_sel}.selector));"
            )

    inv_blocks: list[str] = []
    seen_inv: set[str] = set()
    for inv in invariants:
        inv_id = _uniquify(_safe_ident(_invariant_seed(inv)), seen_inv)
        inv_blocks.append(_INVARIANT_FN_TEMPLATE.format(
            inv_id=inv_id,
            description=_one_line(inv.get("description", "")),
            category=_one_line(inv.get("category", "unknown")),
            confidence=_one_line(inv.get("confidence", "unknown")),
        ))

    return _INVARIANT_HARNESS_TEMPLATE.format(
        contract=contract_name,
        safe_name=safe_name,
        target_selectors="\n".join(selector_lines) if selector_lines else "            // (no selectors specified)",
        invariant_functions="\n".join(inv_blocks) if inv_blocks else "        // (no invariants specified)",
    )


def _harness_coverage(harness_paths: list[str], triaged: list) -> dict:
    """Whether the 5B.1b harnesses can decide any property. They cannot.

    ``_INVARIANT_FN_TEMPLATE`` has no assertion branch — every invariant it emits
    is ``revert("... not implemented")`` — so these files are scaffolds for a
    human to complete, not a campaign. ``invariantHarnesses`` counts files, and a
    healthy-looking count therefore described a suite asserting nothing: on a
    real engagement 11 harnesses, 173 invariants, **zero** assertions, reported
    as ``status: generated`` with ``totalViolations: 0``, which is
    indistinguishable from a clean run.

    Stated here rather than left to the reader because the p5 skill instructs the
    agent to read ``familyGapSuspected`` from this artefact, and nothing wrote
    it. (#3279)
    """
    count = len(harness_paths)
    if not count:
        return {}
    return {
        "harnessesGenerated": count,
        "assertingHarnesses": 0,
        "scaffoldOnlyHarnesses": count,
        "derivedInvariants": len(triaged or []),
        "encodableInvariants": 0,
        "familyGapSuspected": True,
        "familyGapReason": (
            f"all {count} generated harness(es) are scaffolds: the 5B.1b template "
            f"emits `revert(\"... not implemented\")` for every invariant and has "
            f"no assertion branch, so this suite cannot decide any property. An "
            f"absence of violations from it is UNVERIFIED, not clean. Complete "
            f"the assertions by hand, or run consolidate_invariants then "
            f"invariant_suite (5B), which emits a harness function only for a "
            f"property that actually asserts something."
        ),
        "status": "scaffold-only",
    }


def _action_coverage(scaffolds: list[HandlerScaffold]) -> dict:
    """What the generated handlers can drive, and what they cannot reach.

    ``handlerScaffolds`` counts *contracts*, and every one of them used to carry
    an empty action list: on the run this was written for, 10 scaffolds wired
    **0** actions between them, so any campaign built on them searched an empty
    action space and reported ``0 violations`` — which reads as evidence of
    correctness and is nothing of the kind. This is the number that
    distinguishes the two. (#3717)
    """
    if not scaffolds:
        return {}
    generated = [s for s in scaffolds if s.status != "skipped"]
    actions = sum(len(s.actions) for s in scaffolds)
    unreachable = [u for s in scaffolds for u in s.unreachableEntrypoints]
    moves = sorted({m for s in scaffolds for m in s.adversarialMoves})
    absent = {
        str(a.get("move", "")): str(a.get("reason", ""))
        for s in scaffolds for a in s.absentAdversarialMoves
        if str(a.get("move", "")) not in moves
    }
    out: dict = {
        "scaffolds": len(scaffolds),
        "drivableScaffolds": len(generated),
        "skippedScaffolds": len(scaffolds) - len(generated),
        "actionsWired": actions,
        "entrypointsCovered": sum(len(s.functions) for s in scaffolds),
        "entrypointsUnreachable": len(unreachable),
        "unreachableEntrypoints": unreachable[:50],
        "adversarialMovesWired": moves,
        "adversarialMovesAbsent": [
            {"move": m, "reason": r} for m, r in sorted(absent.items())],
        "limitations": [
            "the action space is derived from each target's OWN declarations: "
            "an entry point inherited from a base contract in another file is "
            "not in it",
            "the revert rate is a runtime number. The handler exposes "
            "ghost_calls/ghost_reverts/revertRateBps() for the campaign to "
            "report; a campaign that reverts on most calls passes vacuously "
            "however many actions it was given",
        ],
    }
    if not actions:
        out["actionSpaceEmpty"] = True
        out["actionSpaceEmptyReason"] = (
            f"none of the {len(scaffolds)} handler scaffold(s) wired a single "
            f"action, so a fuzzing campaign built on them drives nothing and an "
            f"absence of violations is UNVERIFIED, not clean"
        )
    return out


def mark_action_space_undecided(workspace: SuiteWorkspace) -> SuiteWorkspace:
    """Carry an empty action space into the closure ledger's channel. (#3717)

    Same channel as :func:`mark_family_gap_undecided`, and deliberately not a
    parallel one: ``decided``/``undecidedReason`` is what
    :func:`phase_closure.note_artifact_decision` reads at every artefact write.
    The two reasons are appended rather than overwritten — a suite can both
    assert nothing and drive nothing, and each is worth saying.
    """
    if not workspace.actionCoverage.get("actionSpaceEmpty"):
        return workspace
    reason = str(workspace.actionCoverage.get("actionSpaceEmptyReason") or "")
    workspace.decided = False
    workspace.undecidedReason = "; ".join(
        r for r in (workspace.undecidedReason, reason) if r)
    return workspace


def mark_family_gap_undecided(workspace: SuiteWorkspace) -> SuiteWorkspace:
    """Carry ``familyGapSuspected`` into the closure ledger's channel. (#3705)

    The signal was correct on every run that raised it and changed nothing,
    because it was a warning with no reader: the phase closed ``ran``, the
    campaign reported ``totalViolations: 0``, and a suite that asserts nothing
    is indistinguishable from a clean one.

    ``decided``/``undecidedReason`` is the channel
    :func:`phase_closure.note_artifact_decision` already reads at every artefact
    write, so setting them here is what makes the gap reach ``phase_status``
    and the Phase-8 coverage limitations. It is reported, never gating: the
    phase still CLOSES, it just no longer closes clean.
    """
    if workspace.harnessCoverage.get("familyGapSuspected"):
        workspace.decided = False
        workspace.undecidedReason = str(
            workspace.harnessCoverage.get("familyGapReason") or
            "the generated invariant harnesses are scaffolds and assert "
            "nothing, so an absence of violations is UNVERIFIED, not clean"
        )
    return workspace


def run_invariant_harness_generation(
    repo: Path,
    fingerprint: dict,
    invariants_json: dict,
    handler_scaffolds: list[HandlerScaffold],
    *,
    output_dir: Path | None = None,
    environment: dict | None = None,
    scope: dict | None = None,
) -> list[str]:
    """5B.1b — Generate Foundry invariant test harnesses.

    Reads invariants and handler scaffolds to produce ``InvariantTest``
    contracts with ``targetContracts`` and ``targetSelectors``.

    Returns a list of file paths to generated harnesses.
    """
    _log("generating Foundry invariant harnesses")

    if _resolve_is_soroban(fingerprint, environment, scope):
        _log("skipping: Soroban repos use proptest, not Foundry invariants")
        return []

    harness_paths: list[str] = []
    seen_contracts: set[str] = set()

    for scaffold in handler_scaffolds:
        contract_name = scaffold.contract
        if contract_name in seen_contracts:
            continue
        seen_contracts.add(contract_name)
        # A scaffold 5B.1 could not resolve to a contract (build output, or a
        # label like ``trust-boundaries``) has nothing to instantiate, so a
        # harness for it is a file that inflates the count and can never run.
        # (#3717)
        if scaffold.status == "skipped":
            _log(f"no invariant harness for {contract_name}: "
                 f"{scaffold.skippedReason or 'no drivable surface'}")
            continue

        invs = _collect_invariants_for_contract(contract_name, invariants_json)
        if not invs:
            continue

        handler_fns = scaffold.functions[:20]
        code = generate_invariant_harness(contract_name, invs, handler_fns)

        safe_name = _safe_ident(contract_name)
        filename = f"InvariantTest_{safe_name}.t.sol"

        if output_dir:
            harness_dir = output_dir / "invariant-harnesses"
            harness_dir.mkdir(parents=True, exist_ok=True)
            path = harness_dir / filename
            write_text(path, code)
            _log(f"wrote invariant harness: {filename}")
            harness_paths.append(str(path))
        else:
            harness_paths.append(filename)

    _log(f"generated {len(harness_paths)} invariant harnesses")
    return harness_paths


# ── 5B.2  Fuzzing Campaign Orchestration ────────────────────────────────

_DEFAULT_ECHIDNA_CONFIG = {
    "testMode": "property",
    "testLimit": 50000,
    "seqLen": 100,
    "deployer": "0x10000",
    # Multiple senders (docs want 3-5) so multi-user accounting bugs — where one
    # actor's action must be exploitable by another — are reachable. (#1129)
    "sender": ["0x20000", "0x30000", "0x40000", "0x50000"],
    "shrinkLimit": 5000,
}

#: `dict[str, Any]` explicitly: the inferred type of this literal is
#: `dict[str, dict[str, object]]`, which makes `cfg["fuzzing"]["testLimit"]`
#: an assignment into `object`. The nesting is heterogeneous by
#: construction -- it is a medusa config file.
_DEFAULT_MEDUSA_CONFIG: dict[str, Any] = {
    "fuzzing": {
        "testLimit": 50000,
        "callSequenceLength": 100,
        "corpusDirectory": "medusa-corpus",
    },
    # medusa compiles through crytic-compile and hands `args` to it verbatim.
    # The block is written unconditionally so a reader can see WHICH compiler
    # path the campaign takes; `configure_fuzz_campaigns` fills `args` when the
    # target is a Foundry project, where the framework backend skips the test
    # directory the harness lives in and `forge clean`s the sibling Foundry
    # campaign's cache out from under it. (#3433)
    "compilation": {
        "platform": "crytic-compile",
        "platformConfig": {"target": ".", "args": []},
    },
}

# Basenames of the tool configs 5B.2 writes into ``output_dir``. 5B.5's
# ``aggregate_results`` must not let the generic result scanner re-detect these
# (medusa.json in particular) as campaign result files and miscount them. (#1810)
_OWN_CONFIG_BASENAMES = frozenset({"echidna.yaml", "medusa.json"})


def _relative_to(path: Path, repo: Path) -> str:
    """*path* as a repo-relative POSIX string, or its absolute form. (#3433)

    The campaign command is run from the repo root, so a config path outside the
    tree (``--output-dir`` elsewhere) has to stay absolute rather than become a
    relative path that resolves to nothing.
    """
    try:
        return path.resolve().relative_to(Path(repo).resolve()).as_posix()
    except (OSError, ValueError):
        return str(path)


def _infer_campaign_config(
    fingerprint: dict, attack_surface: dict | None = None
) -> dict:
    """Infer fuzzing campaign configuration from protocol characteristics.

    ``compositionModel`` is a fingerprint field, but ``asyncBoundaries`` lives on
    ``attack-surface.json`` — reading it off the fingerprint left the deep-campaign
    config (seqLen 200 / testLimit 100k / time-advancement) permanently dormant. (#1127)
    """
    config: dict = {}
    composition = fingerprint.get("compositionModel", "")
    async_boundaries = (attack_surface or {}).get("asyncBoundaries") or []

    if composition == "multi-contract":
        config["allContracts"] = True

    if async_boundaries:
        config["seqLen"] = 200
        config["testLimit"] = 100000
        config["timeAdvancement"] = True
    else:
        config["seqLen"] = 100
        config["testLimit"] = 50000

    return config


def configure_fuzz_campaigns(
    repo: Path,
    fingerprint: dict,
    handler_scaffolds: list[HandlerScaffold],
    findings: dict | None = None,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    attack_surface: dict | None = None,
    environment: dict | None = None,
    scope: dict | None = None,
    suspicious_sites: dict | None = None,
) -> list[FuzzCampaign]:
    """5B.2 — Configure fuzzing campaigns based on protocol characteristics.

    *suspicious_sites* is an optional Phase 4 ``suspicious-sites.json`` payload —
    the "unconfirmed but worth fuzzing" set. Each site's file (or function)
    becomes a fuzz target so p5 actually exercises them, wiring the previously
    dead S4_2 → S5 edge. A no-op when absent/empty. (#1257)
    """
    campaigns: list[FuzzCampaign] = []
    inferred = _infer_campaign_config(fingerprint, attack_surface)
    targets = [s.contract for s in handler_scaffolds]

    # Extract fuzz-worthy targets from findings.json
    fuzz_targets: list[str] = []
    for item in (findings or {}).get("items") or (findings or {}).get("findings") or []:
        if isinstance(item, dict) and item.get("needsFuzz"):
            loc = item.get("file") or item.get("location") or item.get("contract") or ""
            if loc and loc not in targets:
                fuzz_targets.append(loc)
    if fuzz_targets:
        targets = targets + fuzz_targets
        _log(f"added {len(fuzz_targets)} fuzz targets from findings")

    # Add Phase 4 suspicious sites (suspicious-sites.json) as fuzz targets so
    # the auditor's unconfirmed-but-worth-fuzzing set is actually tested. Dedup
    # against everything already targeted (handlers + findings). (#1257)
    suspicious_targets: list[str] = []
    for site in (suspicious_sites or {}).get("sites") or []:
        if not isinstance(site, dict):
            continue
        loc = site.get("file") or site.get("function") or ""
        if loc and loc not in targets and loc not in suspicious_targets:
            suspicious_targets.append(loc)
    if suspicious_targets:
        targets = targets + suspicious_targets
        _log(f"added {len(suspicious_targets)} fuzz targets from suspicious sites")

    is_soroban = _resolve_is_soroban(fingerprint, environment, scope)

    if is_soroban:
        # cargo-fuzz campaign
        if not skip_tools and which("cargo-fuzz"):
            cargo_fuzz_cfg: dict = {"targets": targets, "testLimit": inferred.get("testLimit", 50000)}
            campaigns.append(FuzzCampaign(
                tool="cargo-fuzz",
                config=cargo_fuzz_cfg,
                targets=targets,
                status="configured",
                resultsPath="",
            ))
            _log("configured cargo-fuzz campaign")

        # proptest campaign (always available if proptest crate referenced)
        proptest_cfg: dict = {"cases": inferred.get("testLimit", 50000)}
        campaigns.append(FuzzCampaign(
            tool="proptest",
            config=proptest_cfg,
            targets=targets,
            status="configured",
            resultsPath="",
        ))
        _log(f"configured {len(campaigns)} Soroban fuzz campaigns")
        return campaigns

    # Both crytic engines need crytic-compile, which neither ships: on a stock
    # install it lives inside the slither-analyzer venv only, so `which(...)`
    # reports the engine ready and every campaign then dies at compile time
    # with nothing recorded. Configure the campaign either way (the config and
    # the command are still the deliverable) and name the missing piece. (#3433)
    crytic_missing = "" if which(CRYTIC_COMPILE) else (
        f"{CRYTIC_COMPILE} is not on PATH; echidna and medusa both shell out to "
        f"it and neither ships it. Install it (pipx install crytic-compile) or "
        f"expose the copy in the slither-analyzer venv, or this campaign will "
        f"not compile"
    )
    # echidna takes the arguments on its CLI (`--crytic-args` / `--solc-args`);
    # medusa hands `compilation.platformConfig.args` to crytic-compile verbatim,
    # so the same override reaches each engine by a different route. (#3433)
    echidna_flags = echidna_compile_flags(repo)
    medusa_args = crytic_engine_flags(repo)

    # Echidna campaign
    if not skip_tools and which("echidna"):
        echidna_cfg = {**_DEFAULT_ECHIDNA_CONFIG, **inferred}
        cfg_rel = ""
        if output_dir:
            cfg_path = output_dir / "echidna.yaml"
            cfg_path.parent.mkdir(parents=True, exist_ok=True)
            # Write as simple key-value (YAML-compatible)
            lines = [f"{k}: {json.dumps(v)}" for k, v in echidna_cfg.items()]
            write_text(cfg_path, "\n".join(lines) + "\n")
            cfg_rel = _relative_to(cfg_path, repo)
            _log(f"wrote echidna config: {cfg_path.name}")

        campaigns.append(
            FuzzCampaign(
                tool="echidna",
                config=echidna_cfg,
                targets=targets,
                status="configured",
                resultsPath="",
                command=[
                    "echidna", ".",
                    *(["--config", cfg_rel] if cfg_rel else []),
                    *echidna_flags,
                ],
                missingDependency=crytic_missing,
            )
        )

    # Medusa campaign
    if not skip_tools and which("medusa"):
        # deepcopy — a shallow ``{**_DEFAULT_MEDUSA_CONFIG}`` shares the nested
        # ``fuzzing`` dict, so writing seqLen/testLimit would mutate the module
        # default and let one audit's config bleed into the next in the
        # long-running MCP server. (#1810)
        medusa_cfg = copy.deepcopy(_DEFAULT_MEDUSA_CONFIG)
        medusa_cfg["fuzzing"]["callSequenceLength"] = inferred.get("seqLen", 100)
        medusa_cfg["fuzzing"]["testLimit"] = inferred.get("testLimit", 50000)
        if medusa_args:
            medusa_cfg["compilation"]["platformConfig"]["args"] = list(medusa_args)

        cfg_rel = ""
        if output_dir:
            cfg_path = output_dir / "medusa.json"
            cfg_path.parent.mkdir(parents=True, exist_ok=True)
            write_text(cfg_path, json.dumps(medusa_cfg, indent=2) + "\n")
            cfg_rel = _relative_to(cfg_path, repo)
            _log(f"wrote medusa config: {cfg_path.name}")

        campaigns.append(
            FuzzCampaign(
                tool="medusa",
                config=medusa_cfg,
                targets=targets,
                status="configured",
                resultsPath="",
                command=[
                    "medusa", "fuzz",
                    *(["--config", cfg_rel] if cfg_rel else []),
                ],
                missingDependency=crytic_missing,
            )
        )

    # Foundry invariant campaign (always available if forge is present)
    if not skip_tools and which("forge"):
        fuzz_runs = inferred.get("testLimit", 50000) // 50  # scale down
        foundry_cfg = {
            "fuzzRuns": max(fuzz_runs, 256),
            "depth": inferred.get("seqLen", 100),
            # docs warn against fail_on_revert=true (precondition reverts read as
            # false invariant breaks); maps to foundry.toml [invariant]. (#1129)
            "fail_on_revert": False,
        }
        campaigns.append(
            FuzzCampaign(
                tool="foundry",
                config=foundry_cfg,
                targets=targets,
                status="configured",
                resultsPath="",
            )
        )

    # No campaign could be configured. The placeholder used to claim
    # `status: "configured"` with no reason (the model had no such field) and
    # log "no fuzz tools on PATH" — untrue under `--skip-tools`, where every
    # branch above is gated on `not skip_tools and which(...)`. A reviewer
    # reconciling the phase-5 checklist saw a configured Foundry campaign with
    # no indication that tools had been deliberately skipped. (#2284)
    if not campaigns:
        reason = (
            "skipped (--skip-tools): no fuzzer was invoked or configured"
            if skip_tools else
            "no fuzz tool on PATH (echidna / medusa / forge)"
        )
        campaigns.append(
            FuzzCampaign(
                tool="foundry",
                config=inferred,
                targets=targets,
                status="not-configured",
                resultsPath="",
                skippedReason=reason,
            )
        )
        _log(f"no fuzz campaign configured: {reason}")

    _log(f"configured {len(campaigns)} fuzz campaigns")
    return campaigns


# ── 5B.3  Adversarial Mock Generation ───────────────────────────────────

_MOCK_TEMPLATES: dict[str, str] = {
    "fee-on-transfer": textwrap.dedent("""\
        // SPDX-License-Identifier: MIT
        pragma solidity ^0.8.0;

        import "forge-std/Test.sol";

        /// @notice ERC-20 that takes a fee on every transfer
        contract FeeOnTransferToken {{
            string public name = "FeeOnTransfer";
            string public symbol = "FOT";
            uint8 public decimals = 18;
            uint256 public totalSupply;
            uint256 public fee = 100; // 1% in basis points

            mapping(address => uint256) public balanceOf;
            mapping(address => mapping(address => uint256)) public allowance;

            constructor(uint256 _supply) {{
                totalSupply = _supply;
                balanceOf[msg.sender] = _supply;
            }}

            function transfer(address to, uint256 amount) external returns (bool) {{
                uint256 feeAmt = amount * fee / 10000;
                balanceOf[msg.sender] -= amount;
                balanceOf[to] += amount - feeAmt;
                return true;
            }}

            function transferFrom(address from, address to, uint256 amount) external returns (bool) {{
                allowance[from][msg.sender] -= amount;
                uint256 feeAmt = amount * fee / 10000;
                balanceOf[from] -= amount;
                balanceOf[to] += amount - feeAmt;
                return true;
            }}

            function approve(address spender, uint256 amount) external returns (bool) {{
                allowance[msg.sender][spender] = amount;
                return true;
            }}
        }}
    """),

    "rebasing": textwrap.dedent("""\
        // SPDX-License-Identifier: MIT
        pragma solidity ^0.8.0;

        /// @notice ERC-20 that rebases balances (e.g. stETH-style)
        /// The mock had no constructor and no mint, so totalShares /
        /// totalPooledEther stayed 0 forever: `transfer` divided by zero and
        /// reverted with Panic(0x12) on first use, and after a `rebase()` it
        /// moved 0 shares while returning true. The rebasing weirdness it exists
        /// to model was unreachable either way. It now mints 1:1 at deploy (and
        /// via `mint`), and `rebase` refuses to strand the supply. (#2285)
        contract RebasingToken {{
            string public name = "Rebasing";
            string public symbol = "REB";
            uint8 public decimals = 18;
            uint256 public totalShares;
            uint256 public totalPooledEther;

            mapping(address => uint256) public shares;
            mapping(address => mapping(address => uint256)) public allowance;

            constructor(uint256 _supply) {{
                mint(msg.sender, _supply);
            }}

            /// Mints 1 share per unit of pooled ether, so the initial rate is 1:1.
            function mint(address to, uint256 amount) public {{
                require(amount > 0, "RebasingToken: zero mint");
                uint256 newShares = totalPooledEther == 0
                    ? amount
                    : amount * totalShares / totalPooledEther;
                shares[to] += newShares;
                totalShares += newShares;
                totalPooledEther += amount;
            }}

            function totalSupply() external view returns (uint256) {{
                return totalPooledEther;
            }}

            function balanceOf(address account) public view returns (uint256) {{
                if (totalShares == 0) return 0;
                return shares[account] * totalPooledEther / totalShares;
            }}

            function transfer(address to, uint256 amount) external returns (bool) {{
                require(totalPooledEther > 0, "RebasingToken: not funded, mint first");
                uint256 sharesToTransfer = amount * totalShares / totalPooledEther;
                shares[msg.sender] -= sharesToTransfer;
                shares[to] += sharesToTransfer;
                return true;
            }}

            /// Rebase up or down. Refuses to zero the pool, which would make every
            /// later transfer divide by zero again.
            function rebase(uint256 newTotalPooled) external {{
                require(newTotalPooled > 0, "RebasingToken: pool cannot rebase to zero");
                require(totalShares > 0, "RebasingToken: nothing minted to rebase");
                totalPooledEther = newTotalPooled;
            }}

            function approve(address spender, uint256 amount) external returns (bool) {{
                allowance[msg.sender][spender] = amount;
                return true;
            }}
        }}
    """),

    "callback": textwrap.dedent("""\
        // SPDX-License-Identifier: MIT
        pragma solidity ^0.8.0;

        /// @notice ERC-777-style token that calls hooks on transfer
        contract CallbackToken {{
            string public name = "Callback";
            string public symbol = "CBK";
            uint8 public decimals = 18;
            uint256 public totalSupply;

            mapping(address => uint256) public balanceOf;
            mapping(address => mapping(address => uint256)) public allowance;

            constructor(uint256 _supply) {{
                totalSupply = _supply;
                balanceOf[msg.sender] = _supply;
            }}

            function transfer(address to, uint256 amount) external returns (bool) {{
                balanceOf[msg.sender] -= amount;
                // Re-entrancy vector: call before state update
                (bool ok,) = to.call(abi.encodeWithSignature("tokensReceived(address,uint256)", msg.sender, amount));
                balanceOf[to] += amount;
                return true;
            }}

            function approve(address spender, uint256 amount) external returns (bool) {{
                allowance[msg.sender][spender] = amount;
                return true;
            }}
        }}
    """),

    "weird-decimals": textwrap.dedent("""\
        // SPDX-License-Identifier: MIT
        pragma solidity ^0.8.0;

        /// @notice ERC-20 with non-standard decimals
        contract WeirdDecimalToken {{
            string public name = "WeirdDecimal";
            string public symbol = "WRD";
            uint8 public decimals;
            uint256 public totalSupply;

            mapping(address => uint256) public balanceOf;
            mapping(address => mapping(address => uint256)) public allowance;

            constructor(uint8 _decimals, uint256 _supply) {{
                decimals = _decimals;
                totalSupply = _supply;
                balanceOf[msg.sender] = _supply;
            }}

            function transfer(address to, uint256 amount) external returns (bool) {{
                balanceOf[msg.sender] -= amount;
                balanceOf[to] += amount;
                return true;
            }}

            function approve(address spender, uint256 amount) external returns (bool) {{
                allowance[msg.sender][spender] = amount;
                return true;
            }}
        }}
    """),

    "stale-oracle": textwrap.dedent("""\
        // SPDX-License-Identifier: MIT
        pragma solidity ^0.8.0;

        /// @notice Chainlink-style oracle that can return stale data
        contract StaleOracle {{
            int256 public price;
            uint256 public updatedAt;
            uint8 public decimals_ = 8;
            uint80 public roundId = 1;

            function setPrice(int256 _price) external {{
                price = _price;
                updatedAt = block.timestamp;
                roundId++;
            }}

            /// Report a price last updated *_staleness* seconds ago.
            /// `block.timestamp - _staleness` underflows (Panic 0x11) whenever
            /// the staleness exceeds the current timestamp, and Foundry's
            /// default block_timestamp is 1, so `stalePrice(2000e8, 2 hours)`
            /// reverted at the mock instead of exercising the protocol's
            /// staleness check (a reviewer could even read that revert as the
            /// protocol correctly rejecting a stale price). Clamp at 0, which is
            /// maximally stale. (#2289)
            function stalePrice(int256 _price, uint256 _staleness) external {{
                price = _price;
                updatedAt = _staleness >= block.timestamp
                    ? 0
                    : block.timestamp - _staleness;
                roundId++;
            }}

            function latestRoundData() external view returns (
                uint80, int256, uint256, uint256, uint80
            ) {{
                return (roundId, price, updatedAt, updatedAt, roundId);
            }}

            function decimals() external view returns (uint8) {{
                return decimals_;
            }}
        }}
    """),

    "reverting-recipient": textwrap.dedent("""\
        // SPDX-License-Identifier: MIT
        pragma solidity ^0.8.0;

        /// @notice Contract that reverts on ETH receive
        contract RevertingRecipient {{
            bool public shouldRevert = true;

            function setShouldRevert(bool _val) external {{
                shouldRevert = _val;
            }}

            receive() external payable {{
                if (shouldRevert) revert("RevertingRecipient: rejected");
            }}

            fallback() external payable {{
                if (shouldRevert) revert("RevertingRecipient: rejected");
            }}
        }}
    """),
}

# Map fingerprint signals to relevant mock types
_MOCK_TRIGGERS: list[tuple[str, list[str]]] = [
    # (mock_type, [fingerprint_dependency_types_or_keywords])
    ("fee-on-transfer", ["ERC-20", "ERC20", "token", "erc20"]),
    ("rebasing", ["ERC-20", "ERC20", "token", "erc20"]),
    ("callback", ["ERC-20", "ERC20", "token", "erc20", "ERC-777", "ERC777"]),
    ("weird-decimals", ["ERC-20", "ERC20", "token", "erc20"]),
    ("stale-oracle", ["oracle", "chainlink", "price-feed", "pricefeed"]),
    ("reverting-recipient", ["transfer", "ETH", "native"]),
]

# ── Soroban adversarial mock templates ──────────────────────────────────

_SOROBAN_MOCK_TEMPLATES: dict[str, str] = {
    "mock-sep41-token": textwrap.dedent("""\
        // Auto-generated: Mock SEP-41 token for Soroban adversarial testing
        use soroban_sdk::{contract, contractimpl, contracttype, symbol_short, Address, Env};

        #[contracttype]
        pub enum DataKey {{
            Balance(Address),
            Allowance(Address, Address),
            TotalSupply,
        }}

        #[contract]
        pub struct MockSep41Token;

        #[contractimpl]
        impl MockSep41Token {{
            /// `initialize` only wrote TotalSupply and never credited a balance,
            /// and nothing else created one, so `balance()` was 0 for every
            /// address and `transfer`'s `assert!(from_bal >= amount)` panicked
            /// for any non-zero amount. The adversarial fee-on-transfer path
            /// the mock exists to exercise was unreachable. Credit the admin.
            /// (#2328)
            pub fn initialize(env: Env, admin: Address, initial_supply: i128) {{
                env.storage().persistent().set(&DataKey::TotalSupply, &initial_supply);
                env.storage().persistent().set(&DataKey::Balance(admin), &initial_supply);
            }}

            /// Credit an address directly, for tests that need more than the
            /// initial supply in one place.
            pub fn mint(env: Env, to: Address, amount: i128) {{
                let total: i128 = env
                    .storage()
                    .persistent()
                    .get(&DataKey::TotalSupply)
                    .unwrap_or(0);
                env.storage().persistent().set(&DataKey::TotalSupply, &(total + amount));
                let bal: i128 = Self::balance(env.clone(), to.clone());
                env.storage().persistent().set(&DataKey::Balance(to), &(bal + amount));
            }}

            pub fn balance(env: Env, addr: Address) -> i128 {{
                env.storage().persistent().get(&DataKey::Balance(addr)).unwrap_or(0)
            }}

            pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {{
                from.require_auth();
                let from_bal: i128 = Self::balance(env.clone(), from.clone());
                assert!(from_bal >= amount, "insufficient balance");
                env.storage().persistent().set(&DataKey::Balance(from), &(from_bal - amount));
                let to_bal: i128 = Self::balance(env.clone(), to.clone());
                env.storage().persistent().set(&DataKey::Balance(to), &(to_bal + amount));
            }}

            /// Adversarial variant: transfer with configurable fee (SEP-41 fee-on-transfer)
            pub fn transfer_with_fee(env: Env, from: Address, to: Address, amount: i128, fee_bps: i128) {{
                from.require_auth();
                let fee = amount * fee_bps / 10_000;
                let net = amount - fee;
                let from_bal: i128 = Self::balance(env.clone(), from.clone());
                assert!(from_bal >= amount, "insufficient balance");
                env.storage().persistent().set(&DataKey::Balance(from), &(from_bal - amount));
                let to_bal: i128 = Self::balance(env.clone(), to.clone());
                env.storage().persistent().set(&DataKey::Balance(to), &(to_bal + net));
            }}
        }}
    """),

    "mock-soroban-oracle": textwrap.dedent("""\
        // Auto-generated: Mock oracle for Soroban adversarial testing
        use soroban_sdk::{{contract, contractimpl, contracttype, Address, Env}};

        #[contracttype]
        pub enum OracleKey {{
            Price(Address),
            LastUpdate,
        }}

        #[contract]
        pub struct MockSorobanOracle;

        #[contractimpl]
        impl MockSorobanOracle {{
            pub fn set_price(env: Env, admin: Address, asset: Address, price: i128) {{
                admin.require_auth();
                env.storage().persistent().set(&OracleKey::Price(asset), &price);
                env.storage().persistent().set(
                    &OracleKey::LastUpdate,
                    &env.ledger().timestamp(),
                );
            }}

            pub fn get_price(env: Env, asset: Address) -> i128 {{
                env.storage().persistent().get(&OracleKey::Price(asset)).unwrap_or(0)
            }}

            /// Adversarial: return stale price (simulate oracle outage)
            pub fn set_stale_price(env: Env, admin: Address, asset: Address, price: i128) {{
                admin.require_auth();
                env.storage().persistent().set(&OracleKey::Price(asset), &price);
                // Intentionally do not update LastUpdate timestamp
            }}
        }}
    """),
}

# Soroban mock trigger conditions
_SOROBAN_MOCK_TRIGGERS: list[tuple[str, list[str]]] = [
    ("mock-sep41-token", ["SEP-41", "SEP41", "sep41", "token"]),
    ("mock-soroban-oracle", ["oracle", "price", "pricefeed", "oracle-updater"]),
]


def _detect_soroban_relevant_mocks(fingerprint: dict) -> list[str]:
    """Determine which Soroban adversarial mocks are relevant."""
    relevant: list[str] = []
    dep_signals: set[str] = set()

    for dep in fingerprint.get("dependencies") or []:
        if isinstance(dep, dict):
            dep_signals.add(dep.get("type", "").lower())
            dep_signals.add(dep.get("name", "").lower())

    for erc in fingerprint.get("ercsDetected") or []:
        dep_signals.add(erc.lower())

    category = (fingerprint.get("category") or "").lower()
    dep_signals.add(category)

    for mock_type, keywords in _SOROBAN_MOCK_TRIGGERS:
        for kw in keywords:
            if kw.lower() in dep_signals:
                if mock_type not in relevant:
                    relevant.append(mock_type)
                break

    # Always include mock-sep41-token for Soroban (most contracts interact with tokens)
    if "mock-sep41-token" not in relevant:
        relevant.insert(0, "mock-sep41-token")

    return relevant


def _detect_relevant_mocks(
    fingerprint: dict, value_flow: dict | None = None,
) -> list[str]:
    """Which adversarial mocks the target's surface calls for.

    ``tokenSurface`` is a field of ``ValueFlow`` (``value-flow.json``), not
    ``Fingerprint`` — and ``run_semi_automated_testing`` never received
    value-flow at all, so the erc20s / feeOnTransfer / nativeEth branch was
    permanently dead. That mattered most for ``reverting-recipient``, which only
    triggers on transfer/ETH/native: dependency ``type`` values are
    oracle/dex/lending/proxy/… and ``ercsDetected`` values are ERC-20/ERC-721/…,
    so the push-payment DoS mock was never generated for any target. Same
    wrong-artefact class as #1119/#1127/#1114. The fingerprint is still read as
    a fallback for a caller that embeds the surface there. (#2287)
    """
    relevant: list[str] = []

    # Collect dependency types/names
    dep_signals: set[str] = set()
    for dep in fingerprint.get("dependencies") or []:
        if isinstance(dep, dict):
            dep_signals.add(dep.get("type", "").lower())
            dep_signals.add(dep.get("name", "").lower())

    # Check ERCs
    for erc in fingerprint.get("ercsDetected") or []:
        dep_signals.add(erc.lower())

    # Token surface: value-flow.json first, then the (legacy) embedded copy.
    token_surface = (value_flow or {}).get("tokenSurface")
    if not isinstance(token_surface, dict) or not token_surface:
        token_surface = fingerprint.get("tokenSurface") or {}
    if token_surface.get("erc20s"):
        dep_signals.add("erc20")
    if token_surface.get("feeOnTransfer"):
        dep_signals.add("erc20")
    if token_surface.get("nativeEth"):
        dep_signals.add("native")
    # A protocol that pushes ETH is the reverting-recipient mock's whole reason
    # to exist; `payable`/ETH-handling signals reach it here too. (#2287)
    if token_surface.get("nativeEth") or (value_flow or {}).get("ethHandling"):
        dep_signals.add("eth")

    for mock_type, keywords in _MOCK_TRIGGERS:
        for kw in keywords:
            if kw.lower() in dep_signals:
                if mock_type not in relevant:
                    relevant.append(mock_type)
                break

    return relevant


def _render_mock(template: str) -> str:
    """Collapse ``.format``-style escaped braces to the literal source braces.

    The mock templates were authored with ``{{``/``}}`` but are emitted verbatim
    (no ``.format()`` call), so without this every generated mock shipped with
    literal double braces and never compiled. ``replace`` is used rather than
    ``template.format()`` because some templates also contain single-brace source
    syntax (Rust ``use soroban_sdk::{...}`` imports) that ``.format()`` would
    choke on. (#1115)
    """
    return template.replace("{{", "{").replace("}}", "}")


def generate_adversarial_mocks(
    repo: Path,
    fingerprint: dict,
    *,
    output_dir: Path | None = None,
    environment: dict | None = None,
    scope: dict | None = None,
    value_flow: dict | None = None,
) -> list[AdversarialMock]:
    """5B.3 — Generate adversarial mock contracts based on fingerprint.

    The Soroban/EVM choice is resolved from ``environment``/``scope`` (where the
    framework actually lives), falling back to ``fingerprint``. *value_flow* is
    ``value-flow.json``, which is where ``tokenSurface`` actually lives — without
    it the reverting-recipient (push-payment DoS) mock can never fire. (#2287)
    """
    fp = fingerprint or {}
    is_soroban = _resolve_is_soroban(fingerprint, environment, scope)
    mocks: list[AdversarialMock] = []

    if is_soroban:
        relevant = _detect_soroban_relevant_mocks(fp)
        for mock_type in relevant:
            template = _SOROBAN_MOCK_TEMPLATES.get(mock_type, "")
            if not template:
                continue
            code = _render_mock(template)

            safe_type = _safe_ident(mock_type)
            filename = f"{safe_type}.rs"

            if output_dir:
                mock_dir = output_dir / "mocks"
                mock_dir.mkdir(parents=True, exist_ok=True)
                mock_path = mock_dir / filename
                write_text(mock_path, code)
                _log(f"wrote Soroban adversarial mock: {filename}")
                path_str = str(mock_path)
            else:
                path_str = filename

            wired_to: list[str] = []
            for dep in fp.get("dependencies") or []:
                if isinstance(dep, dict):
                    files = dep.get("files") or []
                    wired_to.extend(files[:3])

            mocks.append(
                AdversarialMock(
                    type=mock_type,
                    mockPath=path_str,
                    wiredTo=wired_to,
                    status="generated",
                )
            )

        _log(f"generated {len(mocks)} Soroban adversarial mocks")
        return mocks

    relevant = _detect_relevant_mocks(fp, value_flow)

    for mock_type in relevant:
        template = _MOCK_TEMPLATES.get(mock_type, "")
        if not template:
            continue
        code = _render_mock(template)

        safe_type = _safe_ident(mock_type)
        filename = f"Mock_{safe_type}.sol"

        if output_dir:
            mock_dir = output_dir / "mocks"
            mock_dir.mkdir(parents=True, exist_ok=True)
            mock_path = mock_dir / filename
            write_text(mock_path, code)
            _log(f"wrote adversarial mock: {filename}")
            path_str = str(mock_path)
        else:
            path_str = filename

        # Determine which protocol contracts this mock wires to
        wired_to = []
        for dep in fp.get("dependencies") or []:
            if isinstance(dep, dict):
                files = dep.get("files") or []
                wired_to.extend(files[:3])  # limit per dep

        mocks.append(
            AdversarialMock(
                type=mock_type,
                mockPath=path_str,
                wiredTo=wired_to,
                status="generated",
            )
        )

    _log(f"generated {len(mocks)} adversarial mocks")
    return mocks


# ── 5B.4  Invariant Triage ──────────────────────────────────────────────


def _assign_testing_lane(inv: dict) -> str:
    """Assign a 5C testing lane based on invariant characteristics."""
    category = (inv.get("category") or "").lower()
    confidence = (inv.get("confidence") or "").lower()

    # Accounting and solvency → foundry invariant tests
    if category in ("accounting", "solvency", "safety"):
        return "5C.3"

    # Authorization → adversarial harnesses (access control testing)
    if category in ("authorization", "access-control"):
        return "5C.8"

    # Economic invariants → deep stateful fuzzing (multi-step exploits)
    if category in ("economic", "mev", "incentive"):
        return "5C.5"

    # Complex state properties → deep fuzzing
    if category in ("lifecycle", "state-machine", "temporal"):
        return "5C.5"

    # High-confidence mathematical properties → formal verification
    if confidence == "high" and category in ("bound", "mathematical", "range"):
        return "5C.7"

    # Default to foundry invariant tests
    return "5C.3"


def triage_invariants(
    test_prep: dict,
    invariants_json: dict,
    threat_model: dict,
    *,
    repo: Path | None = None,
    output_dir: Path | None = None,
) -> list[TriagedInvariant]:
    """5B.4 — Classify all candidate invariants for testing.

    The verdict and the lane are the heuristics they always were. With the
    typed-decision model on, each test-worthy row also carries a
    test-worthiness probability, a lane Choice, and a paraphrase proposal
    (:func:`_jev_triage`); *repo* and *output_dir* are only read for that.
    """
    triaged: list[TriagedInvariant] = []
    seen_properties: set[str] = set()
    #: index into `triaged` -> what the model is asked with. Test-worthy rows
    #: only: an exact duplicate folds without a model call. (#3725)
    metas: dict[int, dict] = {}

    # 5A discovered invariants
    for inv in test_prep.get("discoveredInvariants") or []:
        if not isinstance(inv, dict):
            continue
        prop = inv.get("property", "")
        if not prop:
            continue
        norm = prop.strip().lower()
        if norm in seen_properties:
            triaged.append(
                TriagedInvariant(
                    property=prop,
                    source="5A-discovered",
                    verdict="duplicate",
                    assignedTo="",
                )
            )
            continue
        seen_properties.add(norm)
        metas[len(triaged)] = {
            "category": inv.get("category", ""), "origin": inv.get("source", ""),
            "contract": str(inv.get("contract") or "")}
        triaged.append(
            TriagedInvariant(
                property=prop,
                source="5A-discovered",
                verdict="test-worthy",
                assignedTo=_assign_testing_lane(inv),
            )
        )

    # invariants.json entries
    for category in ("accounting", "authorization", "lifecycle", "economic"):
        for inv in invariants_json.get(category) or []:
            if not isinstance(inv, dict):
                continue
            desc = inv.get("description", "") or inv.get("id", "")
            if not desc:
                continue
            norm = desc.strip().lower()
            if norm in seen_properties:
                triaged.append(
                    TriagedInvariant(
                        property=desc,
                        source="manual",
                        verdict="duplicate",
                        assignedTo="",
                    )
                )
                continue
            seen_properties.add(norm)
            metas[len(triaged)] = {
                "category": category, "origin": "p2 invariants.json",
                "contract": str(inv.get("contract") or "")}
            triaged.append(
                TriagedInvariant(
                    property=desc,
                    source="manual",
                    verdict="test-worthy",
                    assignedTo=_assign_testing_lane(
                        {"category": category, "confidence": "high"}
                    ),
                )
            )

    # Threat model hypotheses
    for hyp in threat_model.get("hypotheses") or []:
        if not isinstance(hyp, dict):
            continue
        prop = hyp.get("hypothesis", "")
        if not prop:
            continue
        norm = prop.strip().lower()
        if norm in seen_properties:
            continue
        seen_properties.add(norm)
        metas[len(triaged)] = {"category": "hypothesis", "origin": "threat model",
                               "contract": ""}
        triaged.append(
            TriagedInvariant(
                property=prop,
                source="phase4",
                verdict="test-worthy",
                assignedTo="5C.5",  # hypotheses → deep fuzzing
            )
        )

    _jev_triage(triaged, metas, repo=repo, output_dir=output_dir)

    _log(
        f"triaged {len(triaged)} invariants: "
        f"{sum(1 for t in triaged if t.verdict == 'test-worthy')} test-worthy, "
        f"{sum(1 for t in triaged if t.verdict == 'duplicate')} duplicate"
    )
    return triaged


# ── 5B.4 typed-decision pass (#3725, #3728) ─────────────────────────────────

#: The four 5C lanes `_assign_testing_lane` chooses between.
_TESTING_LANES: dict[str, str] = {
    "5C.3": "Foundry stateful invariant test: an accounting, solvency or "
            "safety predicate checked after every call",
    "5C.5": "deep stateful fuzzing: a multi-step, economic, lifecycle or "
            "temporal property that needs long call sequences",
    "5C.7": "formal verification: a bounded mathematical or range property "
            "a prover can decide",
    "5C.8": "adversarial harness: an authorization or access-control property "
            "tested by calling as an unprivileged actor",
}

_CHECKABLE = (
    "Is this sentence a checkable state predicate over the contract's state: "
    "a condition a test could assert after any call, using values the "
    "contract stores or exposes? A design goal, an assumption about the "
    "environment, or a description of an attack is not.")

_LANE = (
    "Which testing lane fits this invariant best? Choose by what it would "
    "take to falsify it, not by its category label.")

_PARAPHRASE = (
    "Does this invariant state the same property as one of the earlier "
    "invariants listed, in different words? Pick that invariant, or none.")

#: Earlier rows offered as paraphrase candidates. A Choice carries at most 255
#: labels; the nearest earlier rows are the likeliest restatements.
_MAX_PARAPHRASE_CANDIDATES = 60
_WORKSPACE = "p5_dynamic_analysis/test-workspace.json#triagedInvariants"


def _jev_triage(
    triaged: list[TriagedInvariant],
    metas: dict[int, dict],
    *,
    repo: Path | None,
    output_dir: Path | None,
) -> None:
    """Put the typed answers beside each test-worthy row, in place. (#3725, #3728)

    One request per row carries every question about it: is it a checkable
    state predicate (a probability beside the verdict, which is NOT changed),
    which lane (fills ``assignedTo`` only when confident, with the lookup kept
    as ``heuristicValue``), and which earlier row it paraphrases (a
    ``duplicateOf`` proposal: the row is kept, never deleted). Off: no-op.
    """
    from audit_core import jev
    from audit_core.jev import Choice, Noul
    from audit_core.phases.p5_dynamic_analysis import jev_p5

    if not jev.enabled() or not metas:
        return
    contracts = {m["contract"] for m in metas.values() if m.get("contract")}
    skeletons: dict[str, str] = {}
    if repo is not None and contracts:
        from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

        sources = gather_sources(Path(repo))
        skeletons = {c: jev_p5.contract_skeleton(sources, c) for c in contracts}

    order = sorted(metas)
    requests = []
    for pos, idx in enumerate(order):
        row, meta = triaged[idx], metas[idx]
        earlier = [
            j for j in order[:pos]
            if not (meta.get("contract") and metas[j].get("contract")
                    and metas[j]["contract"] != meta["contract"])
        ][-_MAX_PARAPHRASE_CANDIDATES:]
        qs: dict = {
            "testWorthy": Noul(_CHECKABLE, true="a checkable state predicate",
                               false="not a predicate a test can assert"),
            "lane": Choice.of(_LANE, _TESTING_LANES),
        }
        if earlier:
            options = {f"T{j}": triaged[j].property[:300] for j in earlier}
            options["none"] = "it states a property none of them states"
            qs["duplicateOf"] = Choice.of(_PARAPHRASE, options)
        state = {
            "invariant": row.property, "source": meta.get("origin", ""),
            "category": meta.get("category", ""),
        }
        if meta.get("contract"):
            state["contract"] = meta["contract"]
            state["contract_context"] = skeletons.get(meta["contract"], "")
        requests.append((state, qs, f"{_WORKSPACE}[{idx}]"))
    results = jev_p5.ask_rows(requests, output_dir=output_dir)

    for idx, res in zip(order, results, strict=True):
        if not res:
            continue
        row = triaged[idx]
        rec = dict(row.jev)
        a = res.get("testWorthy")
        if a is not None:
            rec["testWorthy"] = a.record(state=jev.noul_state(a),
                                         heuristicValue=row.verdict)
        lane = res.get("lane")
        if lane is not None:
            heuristic = row.assignedTo
            label = jev.choice_label(lane)
            if label in _TESTING_LANES:
                row.assignedTo = label
            rec["lane"] = lane.record(heuristicValue=heuristic)
        dup = res.get("duplicateOf")
        if dup is not None:
            label = jev.choice_label(dup)
            extra = {}
            if label.startswith("T") and label[1:].isdigit():
                extra["proposedProperty"] = triaged[int(label[1:])].property
            rec["duplicateOf"] = dup.record(**extra)
        row.jev = rec


# ── 5B.5  Result Aggregation ────────────────────────────────────────────


def _parse_coverage_pct(value: object) -> float | None:
    """Coerce a coverage value to a float percentage.

    Accepts plain numbers (``72``, ``72.5``) or strings that embed a number
    (``"72%"``, ``"72.5"``).  Returns ``None`` when no numeric coverage can be
    extracted, so callers can distinguish "no data" from a genuine ``0``.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        m = re.search(r"-?\d+(?:\.\d+)?", value)
        if m:
            return float(m.group())
    return None


def _is_percentage(key: object, pct: float) -> bool:
    """Whether a parsed coverage number should be read as a percentage.

    Guards against reading a raw line/statement *count* (e.g. ``"lines": 1523``)
    as ``1523%`` and poisoning ``coverageDelta``: a value only counts as a
    percentage when its key explicitly names one (``*Pct``/``*percent``) or the
    number falls in the ``0-100`` range. (#1810)
    """
    if isinstance(key, str) and re.search(r"(pct|percent)$", key.lower()):
        return True
    return 0.0 <= pct <= 100.0


def _baseline_coverage_pct(coverage: object) -> float | None:
    """Reduce a 5A baseline ``coverage`` dict to a single overall percentage.

    Prefers an explicit overall/total/lines-style key; otherwise averages the
    numeric metric values.  Only values that read as percentages are used (a
    ``*Pct``/``*percent`` key or a number ≤ 100) so a raw line count isn't
    mistaken for coverage.  Returns ``None`` when the dict carries no numeric
    coverage (the existing 5A parsers leave it empty unless a pre-formatted
    test-prep supplies it).
    """
    if not isinstance(coverage, dict) or not coverage:
        return None
    for preferred in ("overall", "total", "lines", "line", "statements"):
        for key, val in coverage.items():
            if isinstance(key, str) and key.lower() == preferred:
                pct = _parse_coverage_pct(val)
                if pct is not None and _is_percentage(key, pct):
                    return pct
    nums = [
        pct
        for key, val in coverage.items()
        if (pct := _parse_coverage_pct(val)) is not None
        and _is_percentage(key, pct)
    ]
    if nums:
        return sum(nums) / len(nums)
    return None


def _compute_coverage_delta(
    existing_suite: dict,
    run_coverages: list[float],
) -> dict:
    """Compute the coverage delta of 5C testing against the 5A baseline.

    ``before`` is the existing suite's overall coverage (5A); ``after`` is the
    highest coverage observed across the 5C campaign runs (coverage is
    cumulative, so the campaign reaching the most reflects the post-campaign
    state).  ``delta`` is ``after - before`` — the additional coverage 5C
    achieved beyond the existing suite.  Degrades to ``{}`` only when neither
    side reports any numeric coverage.
    """
    before = _baseline_coverage_pct((existing_suite or {}).get("coverage"))
    after = max(run_coverages) if run_coverages else None
    if before is None and after is None:
        return {}
    # 5C coverage is cumulative on top of the existing suite — the campaign does
    # not retract the baseline's coverage — so a narrow harness reporting less
    # than the baseline must not read as a regression. Floor ``after`` at the
    # baseline when both are known. (#1810)
    if before is not None and after is not None and after < before:
        after = before
    delta: dict = {}
    if before is not None:
        delta["before"] = round(before, 4)
    if after is not None:
        delta["after"] = round(after, 4)
    if before is not None and after is not None:
        delta["delta"] = round(after - before, 4)
    return delta


# Harness/test prefixes stripped from an invariant name before keying, so a
# fuzz-run function name (``invariant_total_supply``) reduces to the same token
# as the invariant prose it verifies (``total supply``). Longest first.
_INV_KEY_PREFIXES = (
    "invariant", "property", "testfuzz", "echidna", "medusa",
    "assert", "check", "test", "fuzz", "prop",
)
_INV_KEY_PREFIX_RE = re.compile(
    r"^(?:" + "|".join(_INV_KEY_PREFIXES) + r")[_\s-]+",
    re.IGNORECASE,
)


def _invariant_match_key(text: str) -> str:
    """Reduce an invariant name or prose to a stable match key.

    Matching tested-vs-untested invariants by exact prose never linked a fuzz
    harness's function name (``invariant_TotalSupply``) to the invariant
    description it verifies (``Total supply``), so every invariant looked
    untested (#1128). This lowercases, drops a single leading harness/test
    prefix, and removes all non-alphanumeric characters so both sides reduce
    to the same comparable token. Returns ``""`` for empty/blank input.
    """
    stripped = _INV_KEY_PREFIX_RE.sub("", (text or "").strip(), count=1)
    return re.sub(r"[^a-z0-9]", "", stripped.lower())


#: A Choice carries at most 255 labels; one is ``none``.
_MAX_RUN_CANDIDATES = 254

_RUN_MATCH = (
    "Which of the listed test or harness runs checks this invariant? The run "
    "names are function names (invariant_x, check_x, echidna_x); the "
    "invariant is prose. Pick the run that asserts this property, or none.")


def _jev_match_runs(
    untested: list[str], run_names: list[str], *, output_dir: Path | None,
) -> list[dict]:
    """Pair each key-unmatched invariant with a run by Choice. (#3779)

    ``_invariant_match_key`` pairs prose with a harness name only when both
    reduce to the same token, so any rename between the two left the
    invariant counted untested. One Choice per such invariant over the decided
    runs' names plus ``none``. A confident run name is a match; ``none`` or a
    low-confidence answer leaves the invariant untested. Every answer is
    returned as a row with its record, matched or not. Off, or with no run to
    choose from: ``[]``, and nothing is asked.
    """
    from audit_core import jev
    from audit_core.jev import Choice
    from audit_core.phases.p5_dynamic_analysis import jev_p5

    if not jev.enabled() or not untested or not run_names:
        return []
    if len(run_names) > _MAX_RUN_CANDIDATES:
        return []
    options: dict[str, str | None] = dict.fromkeys(run_names)
    options["none"] = "no listed run checks this invariant"
    question = {"run": Choice.of(_RUN_MATCH, options)}
    results = jev_p5.ask_rows(
        [({"invariant": text, "runs": run_names}, question,
          f"p5_dynamic_analysis/test-workspace.json#aggregatedResults.untestedInvariants[{i}]")
         for i, text in enumerate(untested)],
        output_dir=output_dir)
    out: list[dict] = []
    for text, res in zip(untested, results, strict=True):
        a = res.get("run") if res else None
        if a is None:
            continue
        label = jev.choice_label(a)
        matched = label in options and label != "none"
        out.append({"invariant": text, "run": label if matched else "",
                    "matched": matched, **a.record()})
    return out


def aggregate_results(
    output_dir: Path | None,
    test_prep: dict,
) -> dict:
    """5B.5 — Aggregate test results from all 5C test runs.

    Scans ``output_dir`` for test-results JSON files produced by
    Forge, Echidna, Medusa, or the generic schema.  Counts campaigns,
    violations, tested invariants, and computes coverage deltas against
    the existing suite from 5A.
    """
    from audit_core.phases.p5_dynamic_analysis.manual_dynamic_analysis import (
        collect_results_from_file,
        scan_result_files,
    )

    agg: dict = {
        "totalCampaigns": 0,
        "totalRuns": 0,
        "totalViolations": 0,
        "totalProven": 0,
        "coverageDelta": {},
        "testedInvariants": 0,
        "untestedInvariants": 0,
    }

    if not output_dir:
        return _finalise_agg(agg, test_prep)

    # Scan for test result files using the 5C scanner
    detected = scan_result_files(output_dir)
    # 5B.2 writes its own tool configs (medusa.json / echidna.yaml) into the same
    # output_dir; the generic result scanner can re-detect medusa.json as a
    # "medusa result file". Drop our own config basenames so a config is never
    # miscounted as a campaign result. (#1810)
    detected = [
        (path, fmt)
        for path, fmt in detected
        if Path(path).name not in _OWN_CONFIG_BASENAMES
    ]
    tested_keys: set[str] = set()
    #: The decided runs' own names, for the typed match below. (#3779)
    tested_names: list[str] = []
    run_coverages: list[float] = []

    for path, fmt in detected:
        runs, viols, proven = collect_results_from_file(path, fmt)
        # Count a campaign if the file yielded anything: formal-verification
        # results (Certora/Halmos) can carry proven properties with no test
        # runs, and gating solely on `runs` dropped their counts entirely.
        if runs or viols or proven:
            agg["totalCampaigns"] += 1
            agg["totalRuns"] += len(runs)
            agg["totalViolations"] += len(viols)
            agg["totalProven"] += len(proven)
            for r in runs:
                # An inconclusive (in-progress / budget-limited) run is not a
                # verdict, so its property must NOT count toward testedInvariants
                # or decrement untestedInvariants. Mirror the 5C tested-set
                # exclusion of `_INCONCLUSIVE` ("inconclusive"). (#1805)
                key = _invariant_match_key(r.property)
                if key and r.result != "inconclusive":
                    tested_keys.add(key)
                    if r.property not in tested_names:
                        tested_names.append(r.property)
                # The #1810 percentage guard was applied only inside
                # `_baseline_coverage_pct`, never on the run side, so a
                # `SuiteRun.coverage` string embedding a *count*
                # (`"1523 lines"`) became the `after` value and coverageDelta
                # read `{"before": 85.0, "after": 1523.0, "delta": 1438.0}` —
                # the report claimed the campaign added 1438 percentage points.
                # (#2288)
                raw_cov = getattr(r, "coverage", "") or ""
                pct = _parse_coverage_pct(raw_cov)
                if pct is not None and _is_percentage(raw_cov, pct):
                    run_coverages.append(pct)

    agg["testedInvariants"] = len(tested_keys)

    # Count untested from test_prep discovered invariants. Match by a stable
    # normalized key (not exact prose) so an invariant verified by a harness
    # whose function name differs from the prose is not miscounted as untested
    # (#1128). ``discoveredInvariants`` already carries every seeded source
    # (template + LLM), so all are considered here.
    discovered = test_prep.get("discoveredInvariants") or []
    untested_texts: list[str] = []
    for inv in discovered:
        if isinstance(inv, dict):
            text = inv.get("property", "") or ""
            key = _invariant_match_key(text)
            if key and key not in tested_keys:
                untested_texts.append(text)
    # The exact key stays first and needs no model call. What it misses (a
    # harness renamed away from the prose) is offered to the typed match, and
    # only a confident pairing leaves the count. (#3779)
    matches = _jev_match_runs(untested_texts, tested_names, output_dir=output_dir)
    agg["untestedInvariants"] = len(untested_texts) - sum(
        1 for m in matches if m["matched"])
    if matches:
        agg["jev"] = {"invariantRunMatches": matches}

    _log(
        f"aggregated {agg['totalCampaigns']} campaigns, "
        f"{agg['totalRuns']} runs, {agg['totalViolations']} violations, "
        f"{agg['totalProven']} proven"
    )
    return _finalise_agg(agg, test_prep, run_coverages)


def _finalise_agg(
    agg: dict,
    test_prep: dict,
    run_coverages: list[float] | None = None,
) -> dict:
    """Merge existing suite stats and the coverage delta into ``agg``.

    A 5A suite that never executed (``status`` other than "ok"/"errored" —
    ``--skip-tools``, no runner binary, unsupported framework, a compile failure
    or a timeout) carries 0/0 counts that are *unknown*, not a clean baseline.
    Carrying its status forward stops ``existingSuitePassed=0,
    existingSuiteFailed=0`` reading downstream as an established green
    baseline. (#2244)
    """
    existing = test_prep.get("existingSuiteResults") or {}
    agg["existingSuitePassed"] = existing.get("passed", 0)
    agg["existingSuiteFailed"] = existing.get("failed", 0)
    status = str(existing.get("status") or "ok")
    agg["existingSuiteStatus"] = status
    if status not in ("ok", "errored"):
        agg["existingSuiteSkippedReason"] = str(
            existing.get("skippedReason")
            or f"the project's own suite did not run ({status})")
    agg["coverageDelta"] = _compute_coverage_delta(existing, run_coverages or [])
    return agg


# ── Orchestrator ─────────────────────────────────────────────────────────


def run_semi_automated_testing(
    repo: Path,
    fingerprint: dict,
    test_prep: dict,
    invariants_json: dict,
    threat_model: dict,
    findings: dict | None = None,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    attack_surface: dict | None = None,
    environment: dict | None = None,
    scope: dict | None = None,
    suspicious_sites: dict | None = None,
    value_flow: dict | None = None,
) -> SuiteWorkspace:
    """Phase 5B orchestrator — run all semi-automated testing modules.

    ``framework`` (Soroban vs EVM) is resolved from ``environment``/``scope``;
    top-risk contracts and async boundaries come from ``attack_surface``.
    ``suspicious_sites`` (Phase 4 ``suspicious-sites.json``) feeds the 5B.2 fuzz
    campaigns as additional targets, wiring the S4_2 → S5 edge. (#1257)
    ``value_flow`` (``value-flow.json``) carries ``tokenSurface``, which selects
    the token/ETH adversarial mocks — it was never threaded in, so that whole
    branch was dead. (#2287)
    """
    _log("starting semi-automated testing")

    # 5B.1
    _log("── 5B.1 Invariant Handler Scaffolding ──")
    handler_scaffolds = run_handler_scaffolding(
        repo, fingerprint, invariants_json,
        output_dir=output_dir,
        skip_tools=skip_tools,
        attack_surface=attack_surface,
        environment=environment,
        scope=scope,
    )

    # 5B.1b
    _log("── 5B.1b Foundry Invariant Harness Generation ──")
    invariant_harnesses = run_invariant_harness_generation(
        repo, fingerprint, invariants_json, handler_scaffolds,
        output_dir=output_dir,
        environment=environment,
        scope=scope,
    )

    # 5B.2
    _log("── 5B.2 Fuzzing Campaign Orchestration ──")
    fuzz_campaigns = configure_fuzz_campaigns(
        repo, fingerprint, handler_scaffolds,
        findings=findings,
        output_dir=output_dir,
        skip_tools=skip_tools,
        attack_surface=attack_surface,
        environment=environment,
        scope=scope,
        suspicious_sites=suspicious_sites,
    )

    # 5B.3
    _log("── 5B.3 Adversarial Mock Generation ──")
    adversarial_mocks = generate_adversarial_mocks(
        repo, fingerprint,
        output_dir=output_dir,
        environment=environment,
        scope=scope,
        value_flow=value_flow,
    )

    # 5B.4
    _log("── 5B.4 Invariant Triage ──")
    triaged = triage_invariants(test_prep, invariants_json, threat_model,
                                repo=repo, output_dir=output_dir)

    # 5B.5
    _log("── 5B.5 Result Aggregation ──")
    aggregated = aggregate_results(output_dir, test_prep)

    workspace = SuiteWorkspace(
        handlerScaffolds=handler_scaffolds,
        fuzzCampaigns=fuzz_campaigns,
        adversarialMocks=adversarial_mocks,
        triagedInvariants=triaged,
        invariantHarnesses=invariant_harnesses,
        aggregatedResults=aggregated,
        harnessCoverage=_harness_coverage(invariant_harnesses, triaged),
        actionCoverage=_action_coverage(handler_scaffolds),
    )
    mark_family_gap_undecided(workspace)
    mark_action_space_undecided(workspace)

    if output_dir:
        save_raw(
            output_dir, "test-workspace-summary",
            json.dumps(workspace.to_dict(), indent=2),
        )

    _log("semi-automated testing complete")
    return workspace
