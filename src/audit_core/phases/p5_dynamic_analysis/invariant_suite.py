"""Phase 5B — compile the consolidated invariants into fuzz and formal harnesses.

The tool this replaces (``gen_invariants``) generated a property *stub* per
derived invariant and left the fixture as a ``// TODO``. Measured across ten
engagements it encoded **0 of 2705** properties: 346 functions on the reference
run, every one a ``revert("… not implemented")``, no ``targetContract``
registered, and 11 of 11 ``setUp()`` bodies unimplemented. A directory of
``InvariantTest_*.t.sol`` that asserts nothing reads as coverage at a glance,
which is worse than emitting nothing at all.

This module inverts both halves of that.

**Only real assertions are emitted.** An entry earns a harness function by
carrying a machine-checkable ``expression``; everything else is reported as
descriptive-only and no Solidity is written for it. When *nothing* is encodable
the module writes **no files at all** and says so — an empty p5 lane is an
honest one, and the alternative is a suite that passes vacuously.

**The fixture is an extension point, not a TODO.** Deployment wiring is the
expensive half (on the reference target: 8 contracts and 13 wiring calls, about
a thousand hand-written lines) and it is the half a generator cannot guess. So
the emitted contract is abstract over exactly one hook — ``_deployTarget()`` —
which an existing fixture satisfies in one line. Nothing reverts, nothing is
stubbed, and a suite that cannot be bound is never written.

Three engines are driven from the one set, so a property is stated once:

``foundry``   ``invariant_<id>()`` under ``StdInvariant`` — the stateful baseline.
``echidna``   ``echidna_<id>()`` returning bool — property fuzzing.
``halmos``    ``check_<id>()`` — symbolic proof over the same predicate.

Entries whose evidence is ``proven-violable`` get a fourth output: a regression
test naming the PoC that already demonstrates the violation. Those properties
are known false today, so they belong in a suite that must go green on the fix
branch rather than in a campaign hunting for new counterexamples.
"""

from __future__ import annotations

import contextlib
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from audit_core.models import InvariantSuite, InvariantSuiteFile
from audit_core.phases.p5_dynamic_analysis.harness_shim import (
    SHIM_FILENAME as TEST_SHIM_FILE,
)
from audit_core.phases.p5_dynamic_analysis.harness_shim import (
    invariant_base_import,
    needs_shim,
    shim_source,
    test_import,
)
from audit_core.phases.p5_dynamic_analysis.invariant_harness import _contract_body
from audit_core.runner import audit_core_test_dir

PHASE = "5B"

#: Solidity identifiers are the only thing an invariant id may become.
_IDENT_RE = re.compile(r"[^0-9a-zA-Z_]+")

#: An expression must call through ``target`` to be bindable to the fixture. One
#: that does not is not a property over the contract under test — it is prose
#: that happens to contain an operator, and emitting it produces a build error
#: inside the target's own test tree.
_TARGET_CALL_RE = re.compile(r"\b(?:target|handler)\s*\.")

#: Every receiver the emitted harness declares. An expression calling through
#: anything else (``token.allowance(target, spender)`` needs a ``token`` and a
#: ``spender`` the generator has no way to bind) would compile to "Undeclared
#: identifier" inside the target's own test tree, so it is skipped instead.
BOUND_RECEIVERS = frozenset({"target", "handler"})
_RECEIVER_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\.")


#: Notation Phase 2 writes that names something the fixture cannot supply. Each
#: maps to the reason a reader needs in order to act on the skip. Ordered most
#: to least specific so the reported reason is the useful one.
_UNSUPPORTED_NOTATION: tuple[tuple[str, str], ...] = (
    ("pre_", "references a pre-state snapshot (pre_X), which needs a "
             "before/after hook the stateless fixture does not provide"),
    ("count(", "counts emitted events; the fixture has no event-log oracle"),
    ("sumWhere(", "sums a filtered array; needs a handler-side accumulator"),
    ("sum(", "sums over an array argument, which is call-local, not state"),
    ("forall", "quantifies over a domain the fixture cannot enumerate"),
    ("exists", "quantifies over a domain the fixture cannot enumerate"),
)

#: A bare identifier, so a rebind can find the ones that name a target member.
_BARE_IDENT_RE = re.compile(r"(?<![.\w])([A-Za-z_]\w*)")
#: Words that look like identifiers but are Solidity syntax, never members.
_NOT_A_MEMBER = frozenset({
    "address", "uint", "uint256", "int", "int256", "bool", "bytes", "bytes32",
    "true", "false", "this", "msg", "block", "tx", "type", "new", "return",
    "if", "else", "for", "while", "require", "assert", "revert", "emit",
    "target", "handler", "keccak256", "abi", "IERC20", "IERC721",
})


def rebind_expression(expr: str, members: Sequence[str]) -> str:
    """Qualify bare references to *members* as calls through ``target``.

    Phase 2 writes invariants in protocol notation, against the contract's own
    vocabulary: ``state_lastValsetNonce > pre_state_lastValsetNonce``. The
    harness binds exactly one receiver, ``target``, so an expression that names
    a member bare cannot compile and was skipped — 32 expressions, 0 encodable,
    with a reason ("does not call through target") that reads as the author's
    mistake rather than a missing translation step.

    Rebinding belongs here rather than in Phase 2 because the threat model
    should stay readable by a human: ``state_lastValsetNonce`` is the name in
    the source, and ``target.state_lastValsetNonce()`` is an artefact of this
    harness. A public state variable's getter is a function, so a bare name
    becomes a call and a mapping index becomes an argument. (#3313)
    """
    known = {m for m in members if m and m not in _NOT_A_MEMBER}
    if not known:
        return expr

    # Mapping index first: `state_lastBatchNonces[t]` -> `target.state_…(t)`.
    def _index(m: re.Match[str]) -> str:
        return f"target.{m.group(1)}({m.group(2)})"

    out = re.sub(
        r"(?<![.\w])(" + "|".join(sorted(map(re.escape, known), key=len, reverse=True))
        + r")\s*\[([^\[\]]*)\]",
        lambda m: _index(m) if m.group(1) in known else m.group(0),
        expr,
    )

    # Then bare names, including ones already followed by a call.
    def _bare(m: re.Match[str]) -> str:
        name = m.group(1)
        if name not in known:
            return name
        rest = out[m.end():m.end() + 1]
        return f"target.{name}" if rest == "(" else f"target.{name}()"

    return _BARE_IDENT_RE.sub(_bare, out)


def unsupported_notation(expr: str) -> str:
    """Why *expr* cannot be encoded regardless of rebinding, or ``""``."""
    for token, reason in _UNSUPPORTED_NOTATION:
        if token in expr:
            return reason
    return ""


#: Calls that are legal in a rebound expression without naming a target member:
#: Solidity builtins, casts, and the interfaces the harness already imports.
_CALLABLE_WITHOUT_TARGET = frozenset({
    "address", "uint256", "uint128", "uint64", "uint32", "uint8", "int256",
    "bool", "bytes32", "bytes", "string", "keccak256", "sha256", "ecrecover",
    "abi", "require", "assert", "type", "IERC20", "IERC721", "IERC1155",
    "payable", "new",
})
_UNQUALIFIED_CALL_RE = re.compile(r"(?<![.\w])([A-Za-z_]\w*)\s*\(")


def unbindable_calls(expr: str, members: Sequence[str]) -> list[str]:
    """Calls in a rebound *expr* that no receiver can satisfy.

    A rebind that leaves ``makeCheckpoint(...)`` — a **private** helper — or an
    invented ``snapshot(...)`` in place produces an expression that binds
    ``target`` correctly and then fails to compile. Encoding that is worse than
    skipping it: the suite stops building, so every other property goes with it.
    Only members the target actually exposes, plus Solidity's own builtins and
    casts, may appear as a bare call. (#3313)
    """
    known = set(members) | _CALLABLE_WITHOUT_TARGET
    out: list[str] = []
    for m in _UNQUALIFIED_CALL_RE.finditer(expr):
        name = m.group(1)
        # A qualified call (`target.foo(`) is excluded by the lookbehind on `.`.
        if name in known or name in out:
            continue
        out.append(name)
    return out


@dataclass(frozen=True, slots=True)
class Property:
    """One consolidated invariant that is machine-checkable."""

    id: str
    fn: str
    expression: str
    description: str
    evidence: str
    witness: str = ""
    accessors: tuple[str, ...] = ()


def function_name(invariant_id: str, description: str) -> str:
    """A stable, unique Solidity identifier for an invariant."""
    base = _IDENT_RE.sub("_", invariant_id or "").strip("_")
    if not base:
        base = _IDENT_RE.sub("_", description[:40]).strip("_")
    if base and base[0].isdigit():
        base = f"inv_{base}"
    return base or "inv"


def encodable(
    entries: Sequence[Mapping], members: Sequence[str] = (),
) -> tuple[list[Property], list[dict]]:
    """Split consolidated entries into encodable properties and skipped ones.

    The skip list carries a reason per entry. Silence here is what let a lane
    that asserted nothing look like a lane that found nothing.

    *members* are the target contract's public members. When supplied, an
    expression written in the protocol's own vocabulary is rebound onto the
    harness receiver first (see :func:`rebind_expression`), so a translatable
    invariant is encoded instead of skipped. (#3313)
    """
    props: list[Property] = []
    skipped: list[dict] = []
    seen: set[str] = set()
    by_expression: dict[str, str] = {}
    for e in entries:
        if not isinstance(e, Mapping):
            continue
        inv_id = str(e.get("id") or "")
        desc = str(e.get("description") or "")
        expr = str(e.get("expression") or "").strip()
        if not expr:
            skipped.append({
                "id": inv_id, "reason": "descriptive only: no machine-checkable "
                                        "expression to assert",
                "evidence": str(e.get("evidence") or ""),
            })
            continue
        if not _TARGET_CALL_RE.search(expr):
            # Say WHY it cannot be encoded. "Does not call through target" reads
            # as an authoring mistake even when the expression is perfectly
            # well-formed protocol notation that simply needs translating, or
            # names something the fixture structurally cannot supply. (#3313)
            blocker = unsupported_notation(expr)
            if blocker:
                skipped.append({
                    "id": inv_id,
                    "reason": f"not encodable as written: {blocker}",
                    "evidence": str(e.get("evidence") or ""),
                })
                continue
            rebound = rebind_expression(expr, members)
            if _TARGET_CALL_RE.search(rebound):
                loose = unbindable_calls(rebound, members)
                if loose:
                    skipped.append({
                        "id": inv_id,
                        "reason": f"calls {', '.join(loose)}, which the target "
                                  f"does not expose publicly, so the rebound "
                                  f"expression would not compile",
                        "evidence": str(e.get("evidence") or ""),
                    })
                    continue
                expr = rebound
            else:
                skipped.append({
                    "id": inv_id,
                    "reason": "expression names no member of the target "
                              "contract, so it cannot bind to the fixture",
                    "evidence": str(e.get("evidence") or ""),
                })
                continue
        unbound = sorted(
            set(_RECEIVER_RE.findall(expr)) - BOUND_RECEIVERS - {"address"})
        if unbound:
            skipped.append({
                "id": inv_id,
                "reason": f"expression calls through {', '.join(unbound)}, which "
                          f"the harness cannot bind (only target/handler are "
                          f"declared)",
                "evidence": str(e.get("evidence") or ""),
            })
            continue
        # Dedup on the *expression*, not the id. 45 of one target's findings map
        # to the same solvency family, so keying on the id would emit 45
        # functions asserting one identical predicate — the same inflation that
        # made the old generator's 28 invariants read as 220. One assertion is
        # one property however many findings motivated it; the rest are recorded
        # as skipped, naming the entry that already covers them. (#3313)
        if expr in by_expression:
            skipped.append({
                "id": inv_id,
                "reason": f"same expression already asserted by "
                          f"{by_expression[expr]}",
                "evidence": str(e.get("evidence") or ""),
            })
            continue
        fn = function_name(inv_id, desc)
        if fn in seen:
            skipped.append({"id": inv_id, "reason": f"duplicate function name {fn}",
                            "evidence": str(e.get("evidence") or "")})
            continue
        seen.add(fn)
        by_expression[expr] = inv_id
        props.append(Property(
            id=inv_id, fn=fn, expression=expr, description=desc,
            evidence=str(e.get("evidence") or ""),
            witness=str(e.get("witness") or ""),
            accessors=tuple(
                a for a in (e.get("handlerAccessors") or []) if isinstance(a, str)),
        ))
    return props, skipped


def _doc(p: Property) -> str:
    text = " ".join(p.description.split())[:150]
    return f"    // [{p.evidence}] {p.id}: {text}"


def _import_line(path: str) -> str:
    """An import for the contract under test, or nothing when it is unresolved.

    Declaring ``{Type} internal target`` without importing ``{Type}`` produces
    ``Identifier not found or not unique`` — and the harness lands in the
    target's own ``test`` tree, so that error breaks every other test in the
    workspace, not just this suite (#3301).
    """
    return f'import "{path}";\n' if path else ""


#: The base the harness inherits when forge-std has no ``StdInvariant``. Named
#: distinctly so it can never collide with a hand-written shim already in the
#: tree, or with ``StdInvariant`` itself after a forge-std bump.
SHIM_CONTRACT = "AuditCoreStdInvariant"
SHIM_FILE = "AuditCoreStdInvariant.sol"


def render_std_invariant_shim(pragma: str) -> str:
    """A minimal ``StdInvariant`` for a forge-std that predates it.

    Without target registration Foundry's invariant engine has nothing to drive
    and the run dies with *"failed to set up invariant testing environment: No
    contracts to fuzz."* — so simply omitting ``StdInvariant`` produced a
    harness that compiled and could never run, which is the same class of
    failure as the stubs this tool replaced. This reproduces exactly the surface
    the engine staticcalls on a test contract and nothing else. (#3313)
    """
    return f"""// SPDX-License-Identifier: MIT
// Generated by audit-core.
pragma solidity {pragma};

/// @title Minimal StdInvariant for a forge-std that predates StdInvariant.sol.
/// @notice Bumping forge-std instead would drag in pragmas and cheatcodes an
/// @notice older solc tree cannot compile, so this reproduces only the surface
/// @notice Foundry's invariant engine staticcalls. Delete it the day
/// @notice lib/forge-std ships StdInvariant.
abstract contract {SHIM_CONTRACT} {{
    struct FuzzSelector {{ address addr; bytes4[] selectors; }}
    struct FuzzArtifactSelector {{ string artifact; bytes4[] selectors; }}
    struct FuzzInterface {{ address addr; string[] artifacts; }}

    address[] private _excludedContracts;
    address[] private _excludedSenders;
    address[] private _targetedContracts;
    address[] private _targetedSenders;
    string[] private _excludedArtifacts;
    string[] private _targetedArtifacts;
    FuzzSelector[] private _excludedSelectors;
    FuzzSelector[] private _targetedSelectors;
    FuzzArtifactSelector[] private _targetedArtifactSelectors;
    FuzzInterface[] private _targetedInterfaces;

    function excludeContract(address a) internal {{ _excludedContracts.push(a); }}
    function excludeSender(address a) internal {{ _excludedSenders.push(a); }}
    function excludeArtifact(string memory a) internal {{ _excludedArtifacts.push(a); }}
    function excludeSelector(FuzzSelector memory s) internal {{ _excludedSelectors.push(s); }}
    function targetContract(address a) internal {{ _targetedContracts.push(a); }}
    function targetSender(address a) internal {{ _targetedSenders.push(a); }}
    function targetArtifact(string memory a) internal {{ _targetedArtifacts.push(a); }}
    function targetSelector(FuzzSelector memory s) internal {{ _targetedSelectors.push(s); }}
    function targetArtifactSelector(FuzzArtifactSelector memory s) internal {{
        _targetedArtifactSelectors.push(s);
    }}
    function targetInterface(FuzzInterface memory i) internal {{
        _targetedInterfaces.push(i);
    }}

    function excludeContracts() public view returns (address[] memory) {{
        return _excludedContracts;
    }}
    function excludeSenders() public view returns (address[] memory) {{
        return _excludedSenders;
    }}
    function excludeArtifacts() public view returns (string[] memory) {{
        return _excludedArtifacts;
    }}
    function excludeSelectors() public view returns (FuzzSelector[] memory) {{
        return _excludedSelectors;
    }}
    function targetContracts() public view returns (address[] memory) {{
        return _targetedContracts;
    }}
    function targetSenders() public view returns (address[] memory) {{
        return _targetedSenders;
    }}
    function targetArtifacts() public view returns (string[] memory) {{
        return _targetedArtifacts;
    }}
    function targetSelectors() public view returns (FuzzSelector[] memory) {{
        return _targetedSelectors;
    }}
    function targetArtifactSelectors()
        public view returns (FuzzArtifactSelector[] memory)
    {{
        return _targetedArtifactSelectors;
    }}
    function targetInterfaces() public view returns (FuzzInterface[] memory) {{
        return _targetedInterfaces;
    }}
}}
"""


HANDLER_CONTRACT = "ConsolidatedHandler"
HANDLER_FILE = "ConsolidatedHandler.sol"


def render_handler(
    props: Sequence[Property], target_type: str, pragma: str,
    *, target_import: str = "",
) -> str:
    """The ghost-accessor handler a finding-derived expression asserts against.

    ``regression_properties`` instantiates a structural family against the
    target and hands back the accessor *implementations* it needs
    (``heldTotal()``, ``ledgerTotal()``, …). Emitting the expression without
    them produces "Undeclared identifier" in the target's own test tree, so the
    accessors ship with the property that needs them. (#3304, #3313)
    """
    bodies = "\n\n".join(sorted({a.rstrip() for p in props for a in p.accessors}))
    return f"""// SPDX-License-Identifier: MIT
// Generated by audit-core: ghost accessors for the finding-derived properties.
pragma solidity {pragma};

{_import_line(target_import)}
/// @notice Ghost accumulators the consolidated invariants assert over.
/// @dev Drive `actors` and `target` from your fixture; the accessors below are
///      generated from the confirmed findings and should not be hand-edited.
abstract contract {HANDLER_CONTRACT} {{
    {target_type} internal target;
    address[] internal actors;

{bodies}
}}
"""


def _handler_parts(props: Sequence[Property]) -> tuple[str, str, str, str]:
    """``(decl, hook, bind, import)`` for a harness whose properties need a handler."""
    if not any("handler." in p.expression for p in props):
        return "", "", "", ""
    return (
        f"    {HANDLER_CONTRACT} internal handler;\n",
        f"\n    function _deployHandler() internal virtual returns "
        f"({HANDLER_CONTRACT});\n",
        "        handler = _deployHandler();\n",
        f'import "./{HANDLER_FILE}";\n',
    )


def render_foundry(
    props: Sequence[Property], target_type: str, pragma: str,
    *, target_import: str = "", std_invariant: bool = True,
) -> str:
    """The stateful Foundry baseline, abstract over the fixture's deployment."""
    body = "\n\n".join(
        f"{_doc(p)}\n"
        f"    function invariant_{p.fn}() public {{\n"
        f"        assertTrue({p.expression}, \"{p.id}\");\n"
        f"    }}"
        for p in props
    )
    # Two independent reasons the real forge-std may be unusable, and they
    # compose. (1) A vendored copy predating StdInvariant has no such file.
    # (2) forge-std requires >=0.8, so on a pre-0.8 target NOTHING from it can
    # be imported — including Test.sol, which every one of these renderers used
    # to import unconditionally. That second case is why a fully-encoded suite
    # was silently discarded on a 0.6.12 target: 24 properties encoded, then
    # `{"status": "compile-failed", "files": 0}` and the file deleted. The
    # pre-0.8 shim in harness_shim already reproduces the slice of forge-std
    # these harnesses use, and carries StdInvariant itself. (#3278, #3348)
    if needs_shim(pragma):
        inherit = "Test"                       # the shim's Test carries StdInvariant
        std_import = ""
        test_import_line = f'{invariant_base_import(pragma)}\n'
    else:
        inherit = f"{'StdInvariant' if std_invariant else SHIM_CONTRACT}, Test"
        std_import = (
            'import "forge-std/StdInvariant.sol";\n' if std_invariant
            else f'import "./{SHIM_FILE}";\n'
        )
        test_import_line = 'import "forge-std/Test.sol";\n'
    register = "        targetContract(address(target));\n"
    handler_decl, handler_hook, handler_bind, handler_import = _handler_parts(props)
    return f"""// SPDX-License-Identifier: MIT
// Generated by audit-core from invariants-consolidated.json. Do not hand-edit:
// re-run `audit-core invariant-suite <repo>` after editing the invariants.
pragma solidity {pragma};

{test_import_line}{std_import}{handler_import}{_import_line(target_import)}
/// @notice Consolidated invariants, asserted against a fixture you already have.
/// @dev Bind it by implementing the one hook, e.g.
///        contract MyInvariants is ConsolidatedInvariants {{
///            function _deployTarget() internal override returns ({target_type}) {{
///                return _deployProtocol();   // your existing fixture
///            }}
///        }}
///      Deployment is deliberately NOT generated: it is the expensive half and
///      the half a generator cannot guess. Nothing here is stubbed, so a suite
///      that compiles is a suite that asserts.
abstract contract ConsolidatedInvariants is {inherit} {{
    {target_type} internal target;
{handler_decl}
    function _deployTarget() internal virtual returns ({target_type});
{handler_hook}
    function setUp() public virtual {{
        target = _deployTarget();
{handler_bind}{register}    }}

{body}
}}
"""


def render_echidna(
    props: Sequence[Property], target_type: str, pragma: str,
    *, target_import: str = "",
) -> str:
    """Property fuzzing: each predicate as an ``echidna_`` boolean."""
    handler_decl, handler_hook, handler_bind, handler_import = _handler_parts(props)
    body = "\n\n".join(
        f"{_doc(p)}\n"
        f"    function echidna_{p.fn}() public view returns (bool) {{\n"
        f"        return {p.expression};\n"
        f"    }}"
        for p in props
    )
    return f"""// SPDX-License-Identifier: MIT
// Generated by audit-core from invariants-consolidated.json.
pragma solidity {pragma};

{handler_import}{_import_line(target_import)}
/// @notice Echidna property contract over the consolidated invariants.
/// @dev Implement _deployTarget() in a subclass and point echidna at it.
abstract contract EchidnaConsolidated {{
    {target_type} internal target;
{handler_decl}
    function _deployTarget() internal virtual returns ({target_type});
{handler_hook}
    constructor() {{
        target = _deployTarget();
{handler_bind}    }}

{body}
}}
"""


def render_halmos(
    props: Sequence[Property], target_type: str, pragma: str,
    *, target_import: str = "",
) -> str:
    """Symbolic proof of the same predicates — the formal half of the lane."""
    handler_decl, handler_hook, handler_bind, handler_import = _handler_parts(props)
    body = "\n\n".join(
        f"{_doc(p)}\n"
        f"    function check_{p.fn}() public view {{\n"
        f"        assert({p.expression});\n"
        f"    }}"
        for p in props
    )
    return f"""// SPDX-License-Identifier: MIT
// Generated by audit-core from invariants-consolidated.json.
// Run: halmos --contract HalmosConsolidated
pragma solidity {pragma};

{test_import(pragma)}
{handler_import}{_import_line(target_import)}
/// @notice Halmos symbolic checks over the consolidated invariants.
abstract contract HalmosConsolidated is Test {{
    {target_type} internal target;
{handler_decl}
    function _deployTarget() internal virtual returns ({target_type});
{handler_hook}
    function setUp() public virtual {{
        target = _deployTarget();
{handler_bind}    }}

{body}
}}
"""


def render_regression(props: Sequence[Property], pragma: str) -> str:
    """Properties a PoC already proved false: a fix-branch gate, not a hunt."""
    handler_decl, handler_hook, handler_bind, handler_import = _handler_parts(props)
    body = "\n\n".join(
        f"{_doc(p)}\n"
        f"    /// @dev Demonstrated today by: {p.witness or 'see the finding'}\n"
        f"    function test_regression_{p.fn}() public {{\n"
        f"        assertTrue({p.expression}, \"{p.id} still violated\");\n"
        f"    }}"
        for p in props
    )
    return f"""// SPDX-License-Identifier: MIT
// Generated by audit-core: invariants a PoC already proved violable.
// These are EXPECTED TO FAIL on the audited commit. They are the gate the fix
// branch has to pass, not a campaign looking for something new.
pragma solidity {pragma};

{test_import(pragma)}
{handler_import}
abstract contract RegressionInvariants is Test {{
{handler_decl}{handler_hook}
    function setUp() public virtual {{
{handler_bind}    }}

{body}
}}
"""


#: Emitted file name per engine.
ENGINE_FILES: tuple[tuple[str, str], ...] = (
    ("foundry", "ConsolidatedInvariants.t.sol"),
    ("echidna", "EchidnaConsolidated.sol"),
    ("halmos", "HalmosConsolidated.t.sol"),
)


#: A Solidity type name, so an inferred one cannot smuggle in a path or prose.
_TYPE_RE = re.compile(r"^[A-Za-z_]\w*$")


def infer_target_type(entries: Sequence[Mapping], props: Sequence[Property]) -> str:
    """The Solidity type to declare ``target`` as, or ``""`` when unknowable.

    The expressions call members on ``target`` (``target.totalSupply()``), so
    declaring it ``address`` produces a contract that does not compile — and the
    harness lands inside the target's own ``test`` tree, where a build error
    takes down every other test in the workspace, not just this suite (#3301).
    The type is therefore inferred from the locus of the entries that actually
    got encoded, and when it cannot be inferred the caller writes nothing.
    """
    encoded_ids = {p.id for p in props}
    for e in entries:
        if str(e.get("id") or "") not in encoded_ids:
            continue
        locus = str(e.get("locus") or "").strip()
        # A locus may be a bare contract name or a `path.sol:line`; only the
        # former names a type.
        if _TYPE_RE.match(locus):
            return locus
    return ""


#: solc's own diagnostics, as opposed to forge's "Compiler run failed" banner.
_SOLC_ERROR_RE = re.compile(r"^Error \(\d+\)")

#: Where a Solidity type is declared, so the harness can import it.
_DECL_RE_TMPL = r"^\s*(?:abstract\s+contract|contract|interface|library)\s+{}\b"

#: Directories that never hold the contract under test.
_SKIP_DIRS = frozenset({"node_modules", "lib", "out", "artifacts", "cache",
                        "audit-output", ".git", "forge-out"})


def find_type_source(repo: Path, type_name: str) -> Path | None:
    """The ``.sol`` file declaring *type_name*, or ``None``."""
    if not type_name:
        return None
    pattern = re.compile(_DECL_RE_TMPL.format(re.escape(type_name)), re.MULTILINE)
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for name in filenames:
            if not name.endswith(".sol"):
                continue
            path = Path(dirpath) / name
            try:
                if pattern.search(path.read_text(encoding="utf-8", errors="replace")):
                    return path
            except OSError:
                continue
    return None


def relative_import(from_dir: Path, source: Path) -> str:
    """A relative import path from the test dir to the target's source file."""
    rel = os.path.relpath(source, from_dir).replace(os.sep, "/")
    return rel if rel.startswith(".") else f"./{rel}"


def has_std_invariant(repo: Path) -> bool:
    """Whether this repo's forge-std actually ships ``StdInvariant.sol``.

    A vendored forge-std that predates it has no such file, and the import fails
    the whole build. The reference target pins one that old on purpose: a modern
    forge-std drags in pragmas its solc-0.8.7 tree cannot compile.
    """
    return any(
        (repo / lib / "forge-std" / "src" / "StdInvariant.sol").is_file()
        for lib in ("lib", "node_modules")
    )


#: A member called on ``target``, in an expression or a ghost accessor.
_TARGET_MEMBER_RE = re.compile(r"\btarget\s*\.\s*([A-Za-z_]\w*)\s*\(")

#: How a contract declares something callable as ``target.<member>(…)``.
_MEMBER_DECL = (
    r"function\s+{name}\s*\(",
    r"\b(?:public|external)\s+[\w\[\]()\s]*?\b{name}\s*[;=]",
    r"mapping\s*\([^)]*\)\s*public\s+{name}\b",
)


#: A public/external declaration whose NAME is what an invariant would call.
_PUBLIC_MEMBER_RE = (
    re.compile(r"function\s+(\w+)\s*\([^)]*\)[^{;]*\b(?:public|external)\b"),
    re.compile(r"\bmapping\s*\([^;]*?\)\s*public\s+(?:constant\s+|immutable\s+)?(\w+)"),
    re.compile(
        r"^[ \t]*[A-Za-z_]\w*(?:\s*\[\s*\])?\s+public\s+"
        r"(?:constant\s+|immutable\s+)?(\w+)\s*[;=]",
        re.MULTILINE,
    ),
)


def public_members(repo: Path, contract: str) -> list[str]:
    """Public member names of *contract*, for rebinding protocol notation.

    Returns ``[]`` when the contract cannot be located, which leaves the
    rebinder a no-op and the previous skip behaviour intact. (#3313)
    """
    if not contract:
        return []
    source = find_type_source(repo, contract)
    if source is None:
        return []
    try:
        text = source.read_text(errors="replace")
    except OSError:
        return []
    body = _contract_body(text, contract) or text
    out: list[str] = []
    for rx in _PUBLIC_MEMBER_RE:
        for m in rx.finditer(body):
            name = m.group(1)
            if name not in out:
                out.append(name)
    return out


def find_member_owner(repo: Path, member: str) -> str:
    """The contract declaring *member*, or ``""``.

    The inverse of :func:`find_type_source`. A finding-derived property carries
    no locus — ``regression_properties`` instantiates a family against the
    concatenated repo source, so it never records which contract it bound to —
    and without one the harness has no type to declare ``target`` as. The
    information is recoverable: the accessors name the members, and exactly one
    contract declares them. (#3313)
    """
    if not member:
        return ""
    pattern = re.compile(
        "|".join(p.format(name=re.escape(member)) for p in _MEMBER_DECL))
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for name in sorted(filenames):
            if not name.endswith(".sol"):
                continue
            path = Path(dirpath) / name
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if not pattern.search(text):
                continue
            decl = re.search(
                r"^\s*(?:abstract\s+contract|contract)\s+(\w+)", text, re.MULTILINE)
            if decl:
                return decl.group(1)
    return ""


def infer_target_from_members(repo: Path, props: Sequence[Property]) -> str:
    """Type ``target`` from the members the encoded properties actually call.

    Picks the contract owning the most referenced members, so one stray member
    resolving elsewhere cannot outvote the rest.
    """
    members: list[str] = []
    for p in props:
        probe = p.expression + "\n" + "\n".join(p.accessors)
        members.extend(_TARGET_MEMBER_RE.findall(probe))
    owners: dict[str, int] = {}
    for member in dict.fromkeys(members):
        owner = find_member_owner(repo, member)
        if owner:
            owners[owner] = owners.get(owner, 0) + 1
    return max(owners, key=lambda k: owners[k]) if owners else ""


def build(
    consolidated: Mapping,
    *,
    target_type: str = "",
    pragma: str = "^0.8.0",
    target_import: str = "",
    std_invariant: bool = True,
    members: Sequence[str] = (),
) -> tuple[InvariantSuite, dict[str, str]]:
    """Pure core: consolidated invariants in, artefact + ``{filename: source}`` out.

    Returns no sources at all when nothing is encodable — the caller then writes
    no Solidity, which is the whole point.

    *members* are the target contract's public members, used to rebind protocol
    notation onto the harness receiver (see :func:`rebind_expression`).
    """
    raw = consolidated.get("invariants") if isinstance(consolidated, Mapping) else None
    entries = [e for e in raw if isinstance(e, Mapping)] if isinstance(raw, list) else []
    props, skipped = encodable(entries, members)

    if not props:
        return InvariantSuite(
            status="no-encodable-properties",
            consolidatedTotal=len(entries),
            encoded=0,
            skipped=skipped,
            files=[],
            notes=(
                f"none of {len(entries)} consolidated invariant(s) carries a "
                f"machine-checkable expression, so NO harness was written. "
                f"Emitting one function per property with an unimplemented body "
                f"would read as coverage while asserting nothing. Author "
                f"`expression` on the consolidated entries and re-run."
            ),
        ), {}

    target = target_type or infer_target_type(entries, props)
    if not target:
        return InvariantSuite(
            status="unbound-target",
            consolidatedTotal=len(entries),
            encoded=0,
            skipped=skipped + [
                {"id": p.id, "reason": "target type unknown", "evidence": p.evidence}
                for p in props
            ],
            files=[],
            notes=(
                f"{len(props)} property/properties are encodable but the Solidity "
                f"type of the contract under test could not be inferred, so NO "
                f"harness was written. Declaring `target` as `address` would not "
                f"compile against `target.<member>()`, and the harness lands in "
                f"the target's own test tree where a build error breaks every "
                f"other test in the workspace. Re-run with --target-type <Name>."
            ),
        ), {}

    sources: dict[str, str] = {
        "ConsolidatedInvariants.t.sol": render_foundry(
            props, target, pragma,
            target_import=target_import, std_invariant=std_invariant),
        "EchidnaConsolidated.sol": render_echidna(
            props, target, pragma, target_import=target_import),
        "HalmosConsolidated.t.sol": render_halmos(
            props, target, pragma, target_import=target_import),
    }
    if needs_shim(pragma):
        # The pre-0.8 shim supplies Test *and* StdInvariant, so the
        # StdInvariant-only shim would be a duplicate declaration.
        sources[TEST_SHIM_FILE] = shim_source(pragma)
    elif not std_invariant:
        sources[SHIM_FILE] = render_std_invariant_shim(pragma)
    if any("handler." in p.expression for p in props):
        sources[HANDLER_FILE] = render_handler(
            props, target, pragma, target_import=target_import)
    regression = [p for p in props if p.evidence == "proven-violable"]
    if regression:
        sources["RegressionInvariants.t.sol"] = render_regression(regression, pragma)

    files = [
        InvariantSuiteFile(
            path=name,
            engine=next((e for e, f in ENGINE_FILES if f == name), "regression"),
            properties=len(regression if name.startswith("Regression") else props),
        )
        for name in sources
    ]
    return InvariantSuite(
        status="generated",
        consolidatedTotal=len(entries),
        encoded=len(props),
        skipped=skipped,
        files=files,
        targetType=target,
        properties=[
            {"id": p.id, "function": p.fn, "evidence": p.evidence,
             "witness": p.witness} for p in props
        ],
        regressionProperties=len(regression),
        notes=(
            f"{len(props)} of {len(entries)} consolidated invariant(s) encoded "
            f"across fuzz (foundry, echidna) and formal (halmos) engines"
            + (f"; {len(regression)} are already proven violable and are emitted "
               f"as a fix-branch regression gate" if regression else "")
        ),
    ), sources


def verify_build(repo: Path) -> tuple[bool, str]:
    """Whether the target still builds, and the first error when it does not.

    ``("", "")`` skipped is not a thing here: an unavailable ``forge`` returns
    ``(True, "")`` because the alternative — refusing to emit — would make the
    tool useless on a Hardhat-only box. The compile check is a guard against
    *this* generator's output, not a build requirement for the target.
    """
    from audit_core.runner import run, which

    # No forge, or no Foundry project to build: the check cannot run, and a
    # `forge build` in a non-Foundry tree fails for reasons that have nothing
    # to do with the emitted harness. Reporting that as "your harness is
    # broken" would delete a perfectly good suite on a Hardhat-only target.
    if not which("forge") or not (repo / "foundry.toml").is_file():
        return True, ""
    proc = run(["forge", "build"], cwd=repo, timeout=900)
    if proc.returncode == 0:
        return True, ""
    text = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    # "Error: Compiler run failed:" is forge's banner and says nothing; solc's
    # "Error (8961): ..." is the one worth recording.
    first = next(
        (ln for ln in lines if _SOLC_ERROR_RE.match(ln)),
        next((ln for ln in lines if "Error" in ln), text[:200]),
    )
    return False, first[:300]


def run_invariant_suite(
    repo: Path,
    consolidated: Mapping,
    *,
    target_type: str = "",
    pragma: str = "^0.8.0",
    output_dir: Path | None = None,
    test_dir: Path | None = None,
    verify: bool = True,
) -> InvariantSuite:
    """Shell: build the suite, write it, and roll it back if it does not compile.

    The harness lands inside the target's own ``test`` tree, so emitting
    Solidity that does not build breaks **every** test in the workspace, not
    just this suite (#3301). Trusting the template is what produced exactly that
    twice: a ``target`` declared with no import for its type, and an import of
    ``forge-std/StdInvariant.sol`` against a vendored forge-std that predates
    the file. So the generator compiles what it wrote and removes it on failure
    rather than leaving a broken build behind. (#3313)
    """
    from audit_core.runner import log

    dest = test_dir or audit_core_test_dir(repo)

    # Resolve what the templates cannot guess: where the target type is
    # declared, and whether this repo's forge-std has StdInvariant at all.
    raw = consolidated.get("invariants") if isinstance(consolidated, Mapping) else None
    entries = [e for e in raw if isinstance(e, Mapping)] if isinstance(raw, list) else []
    props, _skipped = encodable(entries)
    # Locus first (a p2/p5 entry names its contract), then the members the
    # properties actually call — a finding-derived property has no locus.
    inferred = (target_type or infer_target_type(entries, props)
                or infer_target_from_members(repo, props))
    target_import = ""
    if inferred:
        source = find_type_source(repo, inferred)
        if source is not None:
            target_import = relative_import(dest, source)

    result, sources = build(
        consolidated, target_type=inferred, pragma=pragma,
        target_import=target_import, std_invariant=has_std_invariant(repo),
        members=public_members(repo, inferred),
    )
    if not sources:
        log(PHASE, "no encodable properties, so no harness was written")
        log(PHASE, result.notes)
        return result

    dest.mkdir(parents=True, exist_ok=True)
    written = []
    for name, text in sources.items():
        path = dest / name
        path.write_text(text, encoding="utf-8")
        written.append(path)
    result.testDir = str(dest)
    log(PHASE, f"wrote {len(sources)} harness file(s) to {dest}")

    if verify:
        ok, error = verify_build(repo)
        if not ok:
            for path in written:
                path.unlink(missing_ok=True)
            with contextlib.suppress(OSError):
                dest.rmdir()  # only succeeds when we created it and it is empty
            result.status = "compile-failed"
            result.verifiedProperties = 0
            result.testDir = ""
            result.files = []
            result.buildError = error
            # Encoding N properties and then shipping none is a LOSS, not a
            # status. It read as routine for exactly as long as the count lived
            # only in `encoded`, so state it in its own field and say the number
            # out loud in the note and the log. (#3348)
            result.lostProperties = result.encoded
            lost = (
                f"{result.encoded} property/properties encoded into real "
                f"assertions and were LOST. " if result.encoded else ""
            )
            result.notes = (
                f"{lost}The generated harness did not compile and was removed "
                f"rather than left in the target's test tree, where a build "
                f"error breaks every other test in the workspace. This is a "
                f"generator failure, not a verdict about the target: nothing "
                f"was checked. Build error: {error}"
            )
            log(PHASE, f"LOST {result.encoded} encoded property/properties: "
                       f"harness removed, did not compile: {error}")
            return result
        result.buildVerified = True

    log(PHASE, result.notes)
    return result
