"""
Phase 2.11 — State Machine Analysis

Extracts state machines from Solidity source code by:
  1. Discovering state enums and their members
  2. Locating state variables typed to those enums
  3. Extracting transitions (state assignments per function)
  4. Extracting guards (require / if conditions on state vars)
  5. Detecting modifier-based guards

Then assembles a transition graph and runs ten risk analyses:
  A1. Unguarded transitions (no require/if on current state)
  A2. Missing transitions (enum members with no outgoing edge)
  A3. Backward transitions (edges that go "up" in enum order)
  A4. Access-control gaps on state-changing functions
  A5. Temporal ordering issues (block.timestamp in guards)
  A6. Cross-contract state coupling (external calls in transition funcs)
  A7. Unreachable states (not reachable from the entry via the transition graph)
  A8. Unprivileged permanent lock (anyone can reach a terminal state — DoS)
  A9. Self-transitions (from-state == to-state — replayable step)
  A10. Lifecycle cycles (SCC of states — the lifecycle can loop / replay)

Reachability and cycle detection reuse the Phase-1.7.5 graph-analysis hub
(``bfs_reachable`` / ``tarjan_scc``) rather than re-deriving them from enum
ordinals or in-degree heuristics.

Outputs Mermaid stateDiagram-v2 for each machine.

→ writes ``state-machine-analysis.json``
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.models import (
    StateMachine,
    StateMachineReport,
    StateMachineRisk,
    StateMachineTransition,
)
from audit_core.phases.p1_fingerprinting.graph_analysis import (
    bfs_reachable,
    build_adjacency,
    tarjan_scc,
)
from audit_core.runner import log, save_raw

PHASE = "2.11"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── source collection (same filter as fingerprinting_questions) ────────────

_SOURCE_DIRS = ("src", "contracts", "solidity", "protocol")


def _collect_sol_files(repo: Path) -> list[Path]:
    """Collect *.sol files, excluding tests, deps, scripts."""
    all_sol = list(repo.rglob("*.sol"))
    dep_dirs = [repo / d for d in ("lib", "node_modules") if (repo / d).is_dir()]
    test_dirs = [repo / d for d in ("test", "tests") if (repo / d).is_dir()]

    out: list[Path] = []
    for f in all_sol:
        parts = f.relative_to(repo).parts
        if any(f.is_relative_to(d) for d in dep_dirs):
            continue
        if any(f.is_relative_to(d) for d in test_dirs):
            continue
        if any(p in ("test", "tests", "mock", "mocks") for p in parts):
            continue
        if f.name.endswith(".t.sol") or f.name.startswith("Test"):
            continue
        if "script" in parts or "scripts" in parts:
            continue
        out.append(f)
    return out


# ── compiled regex patterns ────────────────────────────────────────────────

# enum Status { Created, Active, Paused, Closed }
_RE_STATE_ENUM = re.compile(
    r"\benum\s+(\w+)\s*\{([^}]+)\}",
    re.MULTILINE,
)

# contract Foo { ...
_RE_CONTRACT = re.compile(
    r"\b(?:contract|abstract\s+contract|library)\s+(\w+)",
    re.MULTILINE,
)

# SomeEnum public status;  or  SomeEnum private _state;
_RE_STATE_VAR = re.compile(
    r"\b(\w+)\s+(?:public|private|internal)?\s*(\w+)\s*;",
    re.MULTILINE,
)

# function doThing(...) ... {  AND  constructor(...)  AND  receive()  AND  fallback()
_RE_FUNCTION = re.compile(
    r"\b(?:function\s+(\w+)|constructor|receive|fallback)\s*\(([^)]*)\)",
    re.MULTILINE,
)

# state = Status.Active  or  _state = Status.Active
_RE_STATE_ASSIGNMENT = re.compile(
    r"\b(\w+)\s*=\s*(\w+)\.(\w+)\s*;",
    re.MULTILINE,
)

# require(state == Status.Active, ...)  or  require(_state == Status.Paused)
_RE_STATE_GUARD = re.compile(
    r"require\s*\(\s*(\w+)\s*==\s*(\w+)\.(\w+)",
    re.MULTILINE,
)

# require(state != Status.Paused, ...) — negative guard
_RE_STATE_GUARD_NEG = re.compile(
    r"require\s*\(\s*(\w+)\s*!=\s*(\w+)\.(\w+)",
    re.MULTILINE,
)

# if (state == Status.Active)  or  if (_state != Status.Paused)
_RE_IF_STATE_CHECK = re.compile(
    r"\bif\s*\(\s*(\w+)\s*[!=]=\s*(\w+)\.(\w+)",
    re.MULTILINE,
)

# modifier onlyActive { require(state == Status.Active ...
_RE_MODIFIER_DEF = re.compile(
    r"\bmodifier\s+(\w+)\s*(?:\([^)]*\))?\s*\{",
    re.MULTILINE,
)

# Access control patterns.
# NOTE: pause guards (whenNotPaused / whenPaused) are deliberately excluded — a
# pause guard restricts *when* a function runs, not *who* may call it, so a
# permissionless-but-pausable setter must still surface its A4 no-access-control
# finding rather than being silently treated as "restricted". See #970.
_RE_ACCESS_MODIFIER = re.compile(
    r"\b(onlyOwner|onlyAdmin|onlyRole|onlyGovernance|onlyKeeper|onlyOperator|onlyGuardian|onlyMinter|auth)\b",
    re.MULTILINE,
)

# Deploy-time functions (constructor + initializers) run once at construction and
# are not externally-callable state transitions afterward (initializers are
# guarded by the `initializer` modifier), so A4 (no-access-control) does not
# apply to them. See #970.
_RE_INITIALIZER_FN = re.compile(
    r"^(?:initialize(?:V?\d+)?|__\w+_init(?:_unchained)?)$",
    re.IGNORECASE,
)


def _is_deploy_time_function(name: str) -> bool:
    """True for constructors and initializer functions (which A4 must skip)."""
    return name == "constructor" or bool(_RE_INITIALIZER_FN.match(name))

# External call in a function body
_RE_EXTERNAL_CALL = re.compile(
    r"\.\w+\s*\(",
    re.MULTILINE,
)

# block.timestamp usage
_RE_BLOCK_TIMESTAMP = re.compile(
    r"\bblock\.timestamp\b",
    re.MULTILINE,
)


# ── Pass 1: Enum discovery ─────────────────────────────────────────────────


def _discover_enums(
    files: list[Path], repo: Path,
) -> list[dict]:
    """Return list of {name, members, file, contract}."""
    enums: list[dict] = []
    for fpath in files:
        try:
            text = fpath.read_text(errors="replace")
        except OSError:
            continue

        rel = str(fpath.relative_to(repo))

        # Find enums — associate with last contract seen before enum position
        contracts_pos = [(m.start(), m.group(1)) for m in _RE_CONTRACT.finditer(text)]
        for m in _RE_STATE_ENUM.finditer(text):
            enum_name = m.group(1)
            body = m.group(2)
            members = [s.strip().split("//")[0].strip() for s in body.split(",") if s.strip()]
            members = [m2 for m2 in members if m2]  # remove blanks

            # Find enclosing contract
            enclosing = ""
            for cpos, cname in contracts_pos:
                if cpos < m.start():
                    enclosing = cname
                else:
                    break

            enums.append({
                "name": enum_name,
                "members": members,
                "file": rel,
                "contract": enclosing,
            })
    return enums


# ── Pass 2: State variable discovery ───────────────────────────────────────


def _discover_state_vars(
    files: list[Path], repo: Path, enum_names: set[str],
) -> list[dict]:
    """Return list of {varName, enumName, contract, file}."""
    state_vars: list[dict] = []
    for fpath in files:
        try:
            text = fpath.read_text(errors="replace")
        except OSError:
            continue
        rel = str(fpath.relative_to(repo))

        contracts_pos = [(m.start(), m.group(1)) for m in _RE_CONTRACT.finditer(text)]

        for m in _RE_STATE_VAR.finditer(text):
            type_name = m.group(1)
            var_name = m.group(2)
            if type_name in enum_names:
                enclosing = ""
                for cpos, cname in contracts_pos:
                    if cpos < m.start():
                        enclosing = cname
                    else:
                        break
                state_vars.append({
                    "varName": var_name,
                    "enumName": type_name,
                    "contract": enclosing,
                    "file": rel,
                })
    return state_vars


# ── Pass 3: Transition extraction ──────────────────────────────────────────


def _extract_transitions(
    files: list[Path], repo: Path, var_names: set[str], enum_names: set[str],
) -> list[dict]:
    """Return list of {varName, toState, function, file, line, hasAccessControl, hasExternalCall, hasTimestamp}."""
    transitions: list[dict] = []
    for fpath in files:
        try:
            text = fpath.read_text(errors="replace")
        except OSError:
            continue
        rel = str(fpath.relative_to(repo))

        # Build function ranges: [(start, end, name, header_text)]
        func_ranges: list[tuple[int, int, str, str]] = []
        func_matches = list(_RE_FUNCTION.finditer(text))
        for i, fm in enumerate(func_matches):
            start = fm.start()
            end = func_matches[i + 1].start() if i + 1 < len(func_matches) else len(text)
            # group(1) is None for constructor/receive/fallback
            fname = fm.group(1) or fm.group(0).split("(")[0].strip()
            # Grab lines from function start to next function
            header_end = min(fm.end() + 200, end)
            header_text = text[fm.start():header_end]
            func_ranges.append((start, end, fname, header_text))

        for m in _RE_STATE_ASSIGNMENT.finditer(text):
            var_name = m.group(1)
            type_name = m.group(2)
            member = m.group(3)
            # Only an actual state variable's assignment is a transition. A
            # local like `Status s = Status.Active;` matches the enum type but
            # is not a state var, and must not become a phantom transition. (#986)
            if var_name not in var_names:
                continue

            # Find enclosing function
            func_name = ""
            func_body = ""
            func_header = ""
            for fstart, fend, fname, fheader in func_ranges:
                if fstart <= m.start() < fend:
                    func_name = fname
                    func_body = text[fstart:fend]
                    func_header = fheader
                    break

            line_no = text[:m.start()].count("\n") + 1

            has_access = bool(_RE_ACCESS_MODIFIER.search(func_header)) if func_header else False
            has_ext_call = bool(_RE_EXTERNAL_CALL.search(func_body)) if func_body else False
            has_ts = bool(_RE_BLOCK_TIMESTAMP.search(func_body)) if func_body else False

            transitions.append({
                "varName": var_name,
                "enumName": type_name,
                "toState": member,
                "function": func_name,
                "funcHeader": func_header,
                "file": rel,
                "line": line_no,
                "hasAccessControl": has_access,
                "hasExternalCall": has_ext_call,
                "hasTimestamp": has_ts,
            })
    return transitions


# ── Pass 4: Guard extraction ───────────────────────────────────────────────


def _extract_guards(
    files: list[Path], repo: Path, var_names: set[str],
) -> list[dict]:
    """Return list of {varName, fromState, function, type, file, line}."""
    guards: list[dict] = []
    for fpath in files:
        try:
            text = fpath.read_text(errors="replace")
        except OSError:
            continue
        rel = str(fpath.relative_to(repo))

        func_matches = list(_RE_FUNCTION.finditer(text))
        func_ranges: list[tuple[int, int, str]] = []
        for i, fm in enumerate(func_matches):
            start = fm.start()
            end = func_matches[i + 1].start() if i + 1 < len(func_matches) else len(text)
            fname = fm.group(1) or fm.group(0).split("(")[0].strip()
            func_ranges.append((start, end, fname))

        for pattern, guard_type in [
            (_RE_STATE_GUARD, "require"),
            (_RE_STATE_GUARD_NEG, "require-neg"),
            (_RE_IF_STATE_CHECK, "if-check"),
        ]:
            # A negative guard (require(state != X)) excludes X — it does not
            # assert the current state IS X, so its member must not be used as
            # a from-state. (#984)
            negated = guard_type == "require-neg"
            for m in pattern.finditer(text):
                var_name = m.group(1)
                if var_name not in var_names:
                    continue
                member = m.group(3)
                func_name = ""
                for fstart, fend, fname in func_ranges:
                    if fstart <= m.start() < fend:
                        func_name = fname
                        break
                line_no = text[:m.start()].count("\n") + 1
                guards.append({
                    "varName": var_name,
                    "fromState": member,
                    "negated": negated,
                    "function": func_name,
                    "type": guard_type,
                    "file": rel,
                    "line": line_no,
                })
    return guards


# ── Pass 5: Modifier guard detection ──────────────────────────────────────


def _extract_modifier_guards(
    files: list[Path], repo: Path, var_names: set[str],
) -> dict[str, str]:
    """Return {modifier_name: required_state}."""
    modifier_guards: dict[str, str] = {}
    for fpath in files:
        try:
            text = fpath.read_text(errors="replace")
        except OSError:
            continue

        modifier_defs = list(_RE_MODIFIER_DEF.finditer(text))
        for i, md in enumerate(modifier_defs):
            mod_name = md.group(1)
            start = md.start()
            end = modifier_defs[i + 1].start() if i + 1 < len(modifier_defs) else min(start + 500, len(text))
            body = text[start:end]

            for gm in _RE_STATE_GUARD.finditer(body):
                if gm.group(1) in var_names:
                    modifier_guards[mod_name] = gm.group(3)
                    break
    return modifier_guards


# ── Graph assembly ─────────────────────────────────────────────────────────


def _transition_adjacency(
    transitions: list[StateMachineTransition],
    entry_state: str,
    *,
    wildcard_from_entry: bool,
) -> dict[str, list[str]]:
    """Directed adjacency over states, built with the graph hub.

    ``wildcard_from_entry`` controls how unguarded transitions (empty
    ``fromState``, which can fire from any state) are modelled:
    - True  → edge ``entry → toState`` (a sound reachability lower bound, since
      the entry is always reachable); used for the reachable-set computation.
    - False → the edge is dropped (its source is ambiguous); used for cycle
      detection so a wildcard can't fabricate a spurious loop through the entry.
    """
    if wildcard_from_entry:
        edges = [
            (t.fromState or entry_state, t.toState)
            for t in transitions
            if t.toState and (t.fromState or entry_state)
        ]
    else:
        edges = [
            (t.fromState, t.toState)
            for t in transitions
            if t.fromState and t.toState
        ]
    return build_adjacency(edges)


def _reachable_states(
    transitions: list[StateMachineTransition], entry_state: str,
) -> set[str]:
    """States reachable from *entry_state* through the transition graph."""
    if not entry_state:
        return set()
    adj = _transition_adjacency(
        transitions, entry_state, wildcard_from_entry=True,
    )
    reached, _ = bfs_reachable(adj, entry_state)
    return reached | {entry_state}


def _assemble_machines(
    enums: list[dict],
    state_vars: list[dict],
    transitions: list[dict],
    guards: list[dict],
    modifier_guards: dict[str, str],
) -> list[StateMachine]:
    """Build StateMachine objects from raw pass outputs."""
    # Index: enumName → enum info
    enum_index: dict[str, dict] = {}
    for e in enums:
        enum_index[e["name"]] = e

    # Index: varName → enum info
    var_to_enum: dict[str, dict] = {}
    for sv in state_vars:
        var_to_enum[sv["varName"]] = enum_index.get(sv["enumName"], {})

    # Index: function → guards
    func_guards: dict[str, list[dict]] = {}
    for g in guards:
        func_guards.setdefault(g["function"], []).append(g)

    # Group transitions by enum
    enum_transitions: dict[str, list[dict]] = {}
    for t in transitions:
        enum_transitions.setdefault(t["enumName"], []).append(t)

    machines: list[StateMachine] = []
    seen: set[tuple[str, str]] = set()

    # Build modifier usage index: scan raw transitions for modifier names in headers
    # We need raw file data for this, so we'll do a lightweight cross-ref here.
    # modifier_guards maps modifier_name → required_state

    for sv in state_vars:
        enum_name = sv["enumName"]
        contract = sv.get("contract", "")
        # Key machines on (contract, enum): a shared enum (e.g. `enum Phase`)
        # used by two contracts must not collapse into a single machine. (#985)
        key = (contract, enum_name)
        if key in seen:
            continue
        seen.add(key)

        e_info = enum_index.get(enum_name)
        if not e_info:
            continue

        members = e_info["members"]
        # Scope transitions to THIS contract's state variable (the assigned var
        # and its file), so two contracts sharing an enum don't merge their
        # transitions into one machine. (#985)
        sv_file = sv.get("file", "")
        raw_trans = [
            t for t in enum_transitions.get(enum_name, [])
            if t.get("varName") == sv["varName"]
            and (not sv_file or t.get("file") == sv_file)
        ]

        built_transitions: list[StateMachineTransition] = []
        for t in raw_trans:
            # Find guard (fromState) for this transition's function
            func_g = func_guards.get(t["function"], [])
            from_state = ""
            guard_str = ""
            for g in func_g:
                if g.get("negated"):
                    # Negative guard: record the != sense and leave fromState
                    # unset (it excludes a state, not asserts one). (#984)
                    guard_str = f'{g["type"]}({g["varName"]} != {g["fromState"]})'
                else:
                    from_state = g["fromState"]
                    guard_str = f'{g["type"]}({g["varName"]} == {from_state})'
                break

            # Check modifier guard — look for any known modifier name in the
            # transition's function header text (stored in raw transition)
            mod_guard = ""
            func_header = t.get("funcHeader", "")
            for mod_name, required_state in modifier_guards.items():
                if mod_name in func_header:
                    mod_guard = f"{mod_name}(requires {required_state})"
                    if not from_state:
                        from_state = required_state
                    break

            built_transitions.append(StateMachineTransition(
                fromState=from_state,
                toState=t["toState"],
                function=t["function"],
                guard=guard_str,
                modifierGuard=mod_guard,
                accessRole="restricted" if t.get("hasAccessControl") else "",
                file=t["file"],
                line=t["line"],
            ))

        # Determine entry state (first enum member by convention)
        entry_state = members[0] if members else ""

        # Terminal states: members that have incoming edges but NO outgoing edges
        from_states = {t.fromState for t in built_transitions if t.fromState}
        to_states = {t.toState for t in built_transitions}
        terminal = [
            m for m in members
            if m in to_states and m not in from_states and m != entry_state
        ]

        # Unreachable states: members not reachable from the entry through the
        # transition graph. True graph reachability (hub BFS) rather than the old
        # in-degree-0 heuristic — an island of mutually-linked states each has an
        # incoming edge yet none is reachable from the entry lifecycle, which the
        # heuristic silently passed as reachable.
        reachable_set = _reachable_states(built_transitions, entry_state)
        unreachable = [
            m for m in members if m != entry_state and m not in reachable_set
        ]

        machines.append(StateMachine(
            enumName=enum_name,
            enumMembers=members,
            stateVariable=sv["varName"],
            contract=sv.get("contract", e_info.get("contract", "")),
            file=sv.get("file", e_info.get("file", "")),
            transitions=built_transitions,
            entryState=entry_state,
            terminalStates=terminal,
            unreachableStates=unreachable,
        ))

    return machines


# ── Analysis passes ────────────────────────────────────────────────────────


def _analyze_unguarded_transitions(machines: list[StateMachine]) -> list[StateMachineRisk]:
    """A1: Transitions with no from-state guard."""
    risks: list[StateMachineRisk] = []
    for sm in machines:
        for t in sm.transitions:
            if not t.fromState and not t.guard and not t.modifierGuard:
                risks.append(StateMachineRisk(
                    category="unguarded-transition",
                    severity="medium",
                    contract=sm.contract,
                    function=t.function,
                    fromState="*",
                    toState=t.toState,
                    description=(
                        f"Function {t.function} sets state to {t.toState} "
                        f"without checking current state"
                    ),
                ))
    return risks


def _analyze_missing_transitions(machines: list[StateMachine]) -> list[StateMachineRisk]:
    """A2: Enum members with no outgoing transition edge."""
    risks: list[StateMachineRisk] = []
    for sm in machines:
        from_states = {t.fromState for t in sm.transitions if t.fromState}
        to_states = {t.toState for t in sm.transitions}
        all_active = from_states | to_states
        for member in sm.enumMembers:
            if member not in from_states and member in to_states:
                # Has incoming but no outgoing — could be terminal (OK) or dead-end (risk)
                # Only flag if it's NOT in terminalStates
                if member not in sm.terminalStates and member != sm.entryState:
                    risks.append(StateMachineRisk(
                        category="missing-outgoing-transition",
                        severity="low",
                        contract=sm.contract,
                        function="",
                        fromState=member,
                        toState="",
                        description=(
                            f"State {member} in {sm.enumName} has incoming transitions "
                            f"but no outgoing transitions — may be unintentional dead-end"
                        ),
                    ))
            if member not in all_active and member != sm.entryState:
                risks.append(StateMachineRisk(
                    category="unused-state",
                    severity="info",
                    contract=sm.contract,
                    function="",
                    fromState=member,
                    toState="",
                    description=(
                        f"State {member} in {sm.enumName} has no transitions "
                        f"(neither incoming nor outgoing)"
                    ),
                ))
    return risks


def _analyze_backward_transitions(machines: list[StateMachine]) -> list[StateMachineRisk]:
    """A3: Transitions that go backward in enum order (potential re-entry)."""
    risks: list[StateMachineRisk] = []
    for sm in machines:
        member_order = {m: i for i, m in enumerate(sm.enumMembers)}
        for t in sm.transitions:
            if t.fromState and t.toState:
                from_idx = member_order.get(t.fromState, -1)
                to_idx = member_order.get(t.toState, -1)
                if from_idx >= 0 and to_idx >= 0 and to_idx < from_idx:
                    risks.append(StateMachineRisk(
                        category="backward-transition",
                        severity="medium",
                        contract=sm.contract,
                        function=t.function,
                        fromState=t.fromState,
                        toState=t.toState,
                        description=(
                            f"Function {t.function} transitions backward from "
                            f"{t.fromState} (#{from_idx}) to {t.toState} (#{to_idx}) — "
                            f"may allow re-entry into earlier lifecycle phase"
                        ),
                    ))
    return risks


def _analyze_access_control(machines: list[StateMachine]) -> list[StateMachineRisk]:
    """A4: State-changing functions without access control."""
    risks: list[StateMachineRisk] = []
    for sm in machines:
        for t in sm.transitions:
            # Constructors/initializers run once at deploy — not an A4 target.
            if _is_deploy_time_function(t.function):
                continue
            if not t.accessRole:
                risks.append(StateMachineRisk(
                    category="no-access-control",
                    severity="high",
                    contract=sm.contract,
                    function=t.function,
                    fromState=t.fromState or "*",
                    toState=t.toState,
                    description=(
                        f"Function {t.function} changes state to {t.toState} "
                        f"without detected access control modifier"
                    ),
                ))
    return risks


def _analyze_temporal_ordering(
    machines: list[StateMachine], transitions_raw: list[dict],
) -> list[StateMachineRisk]:
    """A5: block.timestamp in transition functions (temporal manipulation risk)."""
    risks: list[StateMachineRisk] = []
    ts_funcs = {t["function"] for t in transitions_raw if t.get("hasTimestamp")}
    for sm in machines:
        for t in sm.transitions:
            if t.function in ts_funcs:
                risks.append(StateMachineRisk(
                    category="temporal-ordering",
                    severity="low",
                    contract=sm.contract,
                    function=t.function,
                    fromState=t.fromState or "*",
                    toState=t.toState,
                    description=(
                        f"Function {t.function} uses block.timestamp during "
                        f"state transition — timing manipulation risk"
                    ),
                ))
    return risks


def _analyze_cross_contract_coupling(
    machines: list[StateMachine], transitions_raw: list[dict],
) -> list[StateMachineRisk]:
    """A6: External calls in state-transition functions."""
    risks: list[StateMachineRisk] = []
    ext_funcs = {t["function"] for t in transitions_raw if t.get("hasExternalCall")}
    for sm in machines:
        for t in sm.transitions:
            if t.function in ext_funcs:
                risks.append(StateMachineRisk(
                    category="cross-contract-coupling",
                    severity="medium",
                    contract=sm.contract,
                    function=t.function,
                    fromState=t.fromState or "*",
                    toState=t.toState,
                    description=(
                        f"Function {t.function} makes external call(s) during "
                        f"state transition from {t.fromState or '*'} → {t.toState}"
                    ),
                ))
    return risks


def _analyze_unreachable_states(machines: list[StateMachine]) -> list[StateMachineRisk]:
    """A7: States that can never be entered yet have outgoing transitions.

    ``unreachableStates`` (members no transition targets) was computed but never
    surfaced. A member with outgoing edges but no incoming edge is a dead branch
    or a forgotten entry transition — you can leave the state but never arrive.
    Fully-unused states are already reported by A2 as ``unused-state``.
    """
    risks: list[StateMachineRisk] = []
    for sm in machines:
        from_states = {t.fromState for t in sm.transitions if t.fromState}
        for member in sm.unreachableStates:
            if member in from_states:
                risks.append(StateMachineRisk(
                    category="unreachable-state",
                    severity="medium",
                    contract=sm.contract,
                    function="",
                    fromState=member,
                    toState="",
                    description=(
                        f"State {member} in {sm.enumName} has outgoing transitions "
                        f"but no transition enters it — unreachable (missing entry "
                        f"path or dead branch)"
                    ),
                ))
    return risks


def _analyze_permanent_lock(machines: list[StateMachine]) -> list[StateMachineRisk]:
    """A8: A terminal (no-exit) state reachable without access control.

    When any caller can drive the machine into a terminal state — one with no
    outgoing transition — the lifecycle is permanently locked. That is a
    griefing / denial-of-service primitive (funds frozen, protocol halted), a
    strictly higher-impact call-out than the generic A4 no-access-control flag
    because the resulting state is irreversible.
    """
    risks: list[StateMachineRisk] = []
    for sm in machines:
        terminal = set(sm.terminalStates)
        if not terminal:
            continue
        for t in sm.transitions:
            if (
                t.toState in terminal
                and not t.accessRole
                and not _is_deploy_time_function(t.function)
            ):
                risks.append(StateMachineRisk(
                    category="unprivileged-permanent-lock",
                    severity="high",
                    contract=sm.contract,
                    function=t.function,
                    fromState=t.fromState or "*",
                    toState=t.toState,
                    description=(
                        f"Function {t.function} moves {sm.enumName} to terminal "
                        f"state {t.toState} without access control — any caller can "
                        f"permanently lock the machine (griefing / DoS)"
                    ),
                ))
    return risks


def _analyze_self_transitions(machines: list[StateMachine]) -> list[StateMachineRisk]:
    """A9: Transitions whose from-state equals their to-state.

    A function that "transitions" a state to itself is either a no-op or a
    re-executable action guarded only by the (unchanged) state — often a
    single-use step (initialize, claim, finalize) that can be replayed because
    it never advances the machine out of its own precondition.
    """
    risks: list[StateMachineRisk] = []
    for sm in machines:
        for t in sm.transitions:
            if t.fromState and t.toState and t.fromState == t.toState:
                risks.append(StateMachineRisk(
                    category="self-transition",
                    severity="low",
                    contract=sm.contract,
                    function=t.function,
                    fromState=t.fromState,
                    toState=t.toState,
                    description=(
                        f"Function {t.function} transitions {t.fromState} to itself "
                        f"— re-executable; verify it is idempotent and not a "
                        f"single-use action"
                    ),
                ))
    return risks


def _analyze_lifecycle_cycles(machines: list[StateMachine]) -> list[StateMachineRisk]:
    """A10: Strongly-connected sets of states — the lifecycle can loop.

    A cycle in the transition graph (e.g. ``Active ↔ Paused``) means the machine
    can re-enter an earlier phase indefinitely. Unlike A3, which flags a single
    "backward" edge by enum ordinal, this reports the whole cycle via the graph
    hub's SCC pass, so a multi-hop loop (``Active → Paused → Emergency → Active``)
    surfaces as one finding rather than a lone stray edge. Only explicit-source
    edges are used, so an unguarded wildcard transition cannot fabricate a loop.
    """
    risks: list[StateMachineRisk] = []
    for sm in machines:
        adj = _transition_adjacency(
            sm.transitions, sm.entryState, wildcard_from_entry=False,
        )
        for scc in tarjan_scc(adj):
            if len(scc) < 2:
                continue  # self-loops are A9's job
            risks.append(StateMachineRisk(
                category="lifecycle-cycle",
                severity="medium",
                contract=sm.contract,
                function="",
                fromState=scc[0],
                toState=scc[-1],
                description=(
                    f"States {' ↔ '.join(scc)} in {sm.enumName} form a transition "
                    f"cycle — the lifecycle can re-enter these phases repeatedly; "
                    f"verify no step assumed to run once can be replayed"
                ),
            ))
    return risks


# ── Mermaid diagram generation ─────────────────────────────────────────────


def _generate_mermaid(sm: StateMachine) -> str:
    """Generate a Mermaid stateDiagram-v2 for a single state machine."""
    lines = [
        "---",
        f"title: {sm.contract}.{sm.enumName}",
        "---",
        "stateDiagram-v2",
    ]

    if sm.entryState:
        lines.append(f"    [*] --> {sm.entryState}")

    seen_edges: set[str] = set()
    for t in sm.transitions:
        src = t.fromState or "[*]"
        dst = t.toState
        label = t.function
        if t.guard:
            label += f" [{t.guard}]"
        edge_key = f"{src}-->{dst}:{label}"
        if edge_key not in seen_edges:
            lines.append(f"    {src} --> {dst} : {label}")
            seen_edges.add(edge_key)

    for ts in sm.terminalStates:
        lines.append(f"    {ts} --> [*]")

    return "\n".join(lines)


# ── Graph-analysis enrichment ──────────────────────────────────────────────


def _enrich_from_graph(transitions_raw: list[dict], ga: dict) -> None:
    """Mark transitions whose functions appear in cross-contract call chains."""
    chains = ga.get("callGraph", {}).get("crossContractChains", [])
    if not chains:
        # Flat fallback for older artifacts
        chains = ga.get("crossContractChains", [])

    # Collect all function names that appear in cross-contract chains
    chain_funcs: set[str] = set()
    for chain in chains:
        for step in chain if isinstance(chain, list) else [chain]:
            if isinstance(step, dict):
                fn = step.get("function", "")
                if fn:
                    chain_funcs.add(fn)

    for t in transitions_raw:
        if t["function"] in chain_funcs:
            t["hasExternalCall"] = True


# ── Orchestrator ───────────────────────────────────────────────────────────


def run_state_machine_analysis(
    repo: Path,
    *,
    graph_analysis: dict | None = None,
    output_dir: Path | None = None,
) -> StateMachineReport:
    """Run the full state-machine extraction and analysis pipeline.

    Parameters
    ----------
    graph_analysis:
        Optional graph-analysis.json dict.  When supplied, cross-contract
        call chains are checked against state-transition functions to
        surface coupling risks.
    """
    _log("starting state machine analysis")

    files = _collect_sol_files(repo)
    _log(f"collected {len(files)} source files")

    if not files:
        _log("no source files found — returning empty report")
        return StateMachineReport(notes="No .sol source files found")

    # Pass 1: Enum discovery
    enums = _discover_enums(files, repo)
    _log(f"pass 1: discovered {len(enums)} state enums")

    if not enums:
        _log("no state enums found — returning empty report")
        return StateMachineReport(notes="No state enums found in source")

    enum_names = {e["name"] for e in enums}

    # Pass 2: State variable discovery
    state_vars = _discover_state_vars(files, repo, enum_names)
    _log(f"pass 2: discovered {len(state_vars)} state variables")

    var_names = {sv["varName"] for sv in state_vars}

    # Pass 3: Transition extraction
    transitions_raw = _extract_transitions(files, repo, var_names, enum_names)
    _log(f"pass 3: extracted {len(transitions_raw)} raw transitions")

    # Pass 4: Guard extraction
    guards = _extract_guards(files, repo, var_names)
    _log(f"pass 4: extracted {len(guards)} guards")

    # Pass 5: Modifier guard detection
    modifier_guards = _extract_modifier_guards(files, repo, var_names)
    _log(f"pass 5: detected {len(modifier_guards)} modifier guards")

    # Enrich transitions with graph-analysis cross-contract chains
    if graph_analysis:
        _enrich_from_graph(transitions_raw, graph_analysis)
        _log("enriched transitions from graph-analysis")

    # Graph assembly
    machines = _assemble_machines(enums, state_vars, transitions_raw, guards, modifier_guards)
    _log(f"assembled {len(machines)} state machines")

    # Analysis passes
    risks: list[StateMachineRisk] = []
    risks.extend(_analyze_unguarded_transitions(machines))
    risks.extend(_analyze_missing_transitions(machines))
    risks.extend(_analyze_backward_transitions(machines))
    risks.extend(_analyze_access_control(machines))
    risks.extend(_analyze_temporal_ordering(machines, transitions_raw))
    risks.extend(_analyze_cross_contract_coupling(machines, transitions_raw))
    risks.extend(_analyze_unreachable_states(machines))
    risks.extend(_analyze_permanent_lock(machines))
    risks.extend(_analyze_self_transitions(machines))
    risks.extend(_analyze_lifecycle_cycles(machines))
    _log(f"identified {len(risks)} risks across 10 analyses")

    # Mermaid diagrams
    diagrams = [_generate_mermaid(sm) for sm in machines]

    # Persist raw data
    raw_parts: list[str] = []
    for sm in machines:
        raw_parts.append(f"=== {sm.contract}.{sm.enumName} ===")
        raw_parts.append(f"Members: {', '.join(sm.enumMembers)}")
        raw_parts.append(f"Variable: {sm.stateVariable}")
        raw_parts.append(f"Entry: {sm.entryState}")
        raw_parts.append(f"Terminal: {', '.join(sm.terminalStates)}")
        raw_parts.append(f"Unreachable: {', '.join(sm.unreachableStates)}")
        raw_parts.append(f"Transitions: {len(sm.transitions)}")
        for t in sm.transitions:
            raw_parts.append(f"  {t.fromState or '*'} → {t.toState} via {t.function}")
        raw_parts.append("")
    raw_parts.append("=== Risks ===")
    for r in risks:
        raw_parts.append(f"  [{r.severity}] {r.category}: {r.description}")
    save_raw(output_dir, "state-machine-analysis", "\n".join(raw_parts))

    total_transitions = sum(len(sm.transitions) for sm in machines)
    report = StateMachineReport(
        machines=machines,
        risks=risks,
        diagrams=diagrams,
        totalEnumsFound=len(enums),
        totalTransitionsExtracted=total_transitions,
        notes=f"Extracted {len(machines)} machines with {total_transitions} transitions and {len(risks)} risks",
    )

    _log("done")
    return report


# ── Post-triage synthesis ──────────────────────────────────────────────────


def correlate_state_machine_risks_with_triage(
    state_machine: dict,
    triage: dict,
) -> list[dict]:
    """Cross-reference state machine risks with confirmed triage leads.

    For each ``StateMachineRisk`` with severity != "low", check whether any
    confirmed lead references the same contract (by name or file stem).  A
    risk with an adjacent confirmed lead means an unguarded / badly-guarded
    transition is concretely reachable via an already-flagged code path.

    Returns a list sorted by severity then match count, descending::

        {
            "category": str, "severity": str,
            "contract": str, "function": str,
            "fromState": str, "toState": str,
            "description": str,
            "matchingFindings": [{"detector": str, "file": str, "line": int}]
        }
    """
    risks: list[dict] = state_machine.get("risks", [])
    confirmed: list[dict] = triage.get("confirmedLeads", [])

    _SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

    results: list[dict] = []
    for risk in risks:
        if risk.get("severity", "low") == "low":
            continue

        contract = risk.get("contract", "").lower()
        function = risk.get("function", "").lower()

        matching: list[dict] = []
        for lead in confirmed:
            lead_file = lead.get("file", "").replace("\\", "/").lower()
            lead_text = " ".join([
                lead_file,
                lead.get("reason", ""),
                lead.get("detector", ""),
            ]).lower()

            # Match: contract name in file path, or function keyword in reason
            file_stem = lead_file.split("/")[-1].replace(".sol", "").replace(".rs", "")
            contract_match = contract and (
                contract in lead_file or file_stem == contract
            )
            func_tokens = {w for w in function.split() if len(w) > 3}
            func_match = func_tokens and any(t in lead_text for t in func_tokens)

            if contract_match or func_match:
                matching.append({
                    "detector": lead.get("detector", ""),
                    "file": lead.get("file", ""),
                    "line": lead.get("line", 0),
                })

        if matching:
            results.append({
                "category": risk.get("category", ""),
                "severity": risk.get("severity", ""),
                "contract": risk.get("contract", ""),
                "function": risk.get("function", ""),
                "fromState": risk.get("fromState", ""),
                "toState": risk.get("toState", ""),
                "description": risk.get("description", ""),
                "matchingFindings": matching,
            })

    results.sort(
        key=lambda e: (
            _SEVERITY_ORDER.get(e["severity"], 9),
            -len(e["matchingFindings"]),
        )
    )
    return results
