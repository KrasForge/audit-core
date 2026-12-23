"""
Phase 2.11 — State Machine Analysis

Extracts state machines from Solidity source code by:
  1. Discovering state enums and their members
  2. Locating state variables typed to those enums
  3. Extracting transitions (state assignments per function)
  4. Extracting guards (require / if conditions on state vars)
  5. Detecting modifier-based guards

Then assembles a transition graph and runs six risk analyses:
  A1. Unguarded transitions (no require/if on current state)
  A2. Unused states (enum members with no transitions at all; the dead-end half
      was unsatisfiable by construction — see `_analyze_missing_transitions`)
  A3. Backward transitions (edges that go "up" in enum order)
  A4. Access-control gaps on state-changing functions
  A5. Temporal ordering issues (block.timestamp in guards)
  A6. Cross-contract state coupling (external calls in transition funcs)

Outputs Mermaid stateDiagram-v2 for each machine.

→ writes ``state-machine-analysis.json``
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.kernel import strip_noncode
from audit_core.models import (
    EnumWithoutMachine,
    StateMachine,
    StateMachineReport,
    StateMachineRisk,
    StateMachineTransition,
)
from audit_core.runner import log, save_raw

PHASE = "2.11"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── source collection (same filter as fingerprinting_questions) ────────────

_SOURCE_DIRS = ("src", "contracts", "solidity", "protocol")


#: Directory names audit-core writes into. A source walk that reaches one of
#: them makes an earlier phase's output this phase's input: three of the six
#: machines produced on one target were attributed to
#: `audit-output/p1_fingerprinting/visualizations/flattened/…Swivel.flat.sol`,
#: a file audit-core had written itself. Every machine was double-counted, and
#: the flattened ones were labelled with the FIRST contract in the flattened
#: file, so a reader got Swivel's lifecycle under a token's name. The default
#: output tree now lives outside the repo (#3509), which removes the class; this
#: filter still covers an explicitly in-repo `--output-dir` and any run started
#: before the move. `build` is the generated-copy case from #3498.
_GENERATED_DIRS = frozenset({
    "audit-output", "flattened", "build", "out", "artifacts", "cache",
    "typechain", "typechain-types", "coverage", "broadcast",
})


def _collect_sol_files(repo: Path) -> list[Path]:
    """Collect *.sol files, excluding tests, deps, scripts and generated trees."""
    all_sol = list(repo.rglob("*.sol"))
    dep_dirs = [repo / d for d in ("lib", "node_modules") if (repo / d).is_dir()]
    test_dirs = [repo / d for d in ("test", "tests") if (repo / d).is_dir()]

    out: list[Path] = []
    for f in all_sol:
        parts = f.relative_to(repo).parts
        if any(p.lower() in _GENERATED_DIRS for p in parts[:-1]):
            continue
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
_RE_STRUCT = re.compile(r"\bstruct\s+(\w+)", re.MULTILINE)

_RE_CONTRACT = re.compile(
    r"\b(?:contract|abstract\s+contract|library)\s+(\w+)",
    re.MULTILINE,
)

#: The scope an enum is DECLARED in, which unlike a state variable's scope is
#: routinely an `interface`: every one of the seven enums on a nine-package
#: registry monorepo was declared in `interface IFoo { enum Status {…} }`, so
#: `_RE_CONTRACT` (contract/library only) attributed each of them to whatever
#: contract happened to be declared earlier in the file, or to nothing. That was
#: invisible while the enum's scope only fed a fallback; it becomes a reported
#: string the moment an unused enum is named in the artefact. (#3701)
_RE_TYPE_SCOPE = re.compile(
    r"\b(?:contract|abstract\s+contract|library|interface)\s+(\w+)",
    re.MULTILINE,
)

# SomeEnum public status;  or  SomeEnum private _state;  or
# SomeEnum public status = SomeEnum.Created;  (inline initializer — group(3))
_RE_STATE_VAR = re.compile(
    r"\b(\w+)\s+(?:public|private|internal)?\s*(\w+)\s*(=\s*[^;]+)?;",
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

#: The declared state mutability in a function header. A `view`/`pure` function
#: writes nothing, so it cannot be a state transition and cannot be an unguarded
#: one. (#3509)
_RE_VIEW_MUTABILITY = re.compile(r"\b(view|pure)\b")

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

# Member call `recv.method(` in a function body. The receiver (group 1) is
# optional so a cast/chained call like `IERC20(addr).transfer(` (preceded by
# `)`) still matches with an empty receiver.
_RE_MEMBER_CALL = re.compile(
    r"(\w+)?\s*\.\s*\w+\s*\(",
    re.MULTILINE,
)

# Solidity builtin / value-type namespaces whose member calls are NOT external
# cross-contract calls (`abi.encode`, `string.concat`, `bytes.concat`,
# `msg.*`, `block.*`, `tx.*`, `type(...)`). A member call on one of these — or
# on a PascalCase receiver (a library or value-type helper such as
# `SafeMath.add` / `Library.func` / `Math.max`) — must not raise A6.
_BUILTIN_CALL_NS = frozenset({
    "abi", "bytes", "string", "msg", "block", "tx", "type", "this", "super",
    "address",
})


def _has_external_call(body: str) -> bool:
    """Heuristic: does a function body contain a genuine cross-contract call?

    A member call ``recv.method(...)`` counts as external unless the receiver is
    a Solidity builtin namespace (``abi``/``bytes``/``string``/``msg``/``block``/
    ``tx``/``type``/…) or a PascalCase identifier — libraries and value-type
    helpers (``SafeMath.add``, ``Library.func``, ``Math.max``) are same-file /
    internal, not external. A call on a lowercase instance variable
    (``oracle.requestData()``) or a cast (``IERC20(addr).transfer()``) still
    counts.
    """
    for m in _RE_MEMBER_CALL.finditer(body):
        recv = m.group(1)
        if recv is None:
            # `).method(` — cast/chained call on an expression → external.
            return True
        if recv in _BUILTIN_CALL_NS:
            continue
        if recv[:1].isupper():
            # PascalCase receiver → library / value-type static call, not external.
            continue
        return True
    return False

# block.timestamp usage
_RE_BLOCK_TIMESTAMP = re.compile(
    r"\bblock\.timestamp\b",
    re.MULTILINE,
)

# Comments (used to clean an enum body before splitting on commas — a comma
# inside a `//` line comment or a `/* … */` block comment must not be read as a
# member separator, else it invents phantom members).
_RE_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_RE_LINE_COMMENT = re.compile(r"//[^\n]*")

# A bare Solidity identifier — an enum member is always exactly one of these, so
# any split fragment that isn't one (comment residue, embedded whitespace) is
# dropped rather than recorded as a member.
_RE_IDENTIFIER = re.compile(r"[A-Za-z_$][\w$]*")


def _strip_comments(s: str) -> str:
    """Remove `/* … */` and `// …` comments from a snippet (block first)."""
    return _RE_LINE_COMMENT.sub("", _RE_BLOCK_COMMENT.sub("", s))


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

        # Comments blanked first, offsets preserved — same class as the fix in
        # `_discover_state_vars`. `contract\s+(\w+)` matched the NatSpec
        # "@param owner The contract address that owns the record", so
        # `IIssuersRegistry.IssuerType` was recorded as declared in a contract
        # named `address`. (#3701)
        text = _code_only(text)

        # Find enums — associate with the last type scope seen before the enum
        # position (an enum is usually declared in an `interface`).
        contracts_pos = [
            (m.start(), m.group(1)) for m in _RE_TYPE_SCOPE.finditer(text)
        ]
        for m in _RE_STATE_ENUM.finditer(text):
            enum_name = m.group(1)
            # Strip comments before splitting on commas so a comma inside a
            # `//`/`/* */` comment can't be mistaken for a member separator.
            body = _strip_comments(m.group(2))
            members = [
                s.strip() for s in body.split(",") if s.strip()
            ]
            # An enum member is a bare identifier; drop anything else (comment
            # residue, stray tokens) rather than record a phantom member.
            members = [m2 for m2 in members if _RE_IDENTIFIER.fullmatch(m2)]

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


def _code_only(source_text: str) -> str:
    """Source with comment text blanked, offsets and line numbers preserved."""
    return strip_noncode(source_text, strings=False)


def _struct_body_spans(text: str) -> list[tuple[int, int]]:
    """Brace-enclosed spans of every ``struct`` declaration.

    A struct field is a member of a value record, not contract state:
    ``struct MintLocalVars { Error err; MathError mathErr; ... }`` declares
    working variables for one call, and treating them as state variables invents
    a state machine per struct occurrence.
    """
    spans: list[tuple[int, int]] = []
    for m in _RE_STRUCT.finditer(text):
        brace = text.find("{", m.end() - 1)
        if brace == -1:
            continue
        body_start = brace + 1
        spans.append((body_start, body_start + len(_modifier_body(text, body_start))))
    return spans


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
        # Comments blanked first (offsets preserved, so line numbers survive):
        # `_RE_CONTRACT` reads `contract\s+(\w+)`, which matched the NatSpec
        # "@param seizerToken The contract seizing the collateral" and attributed
        # every following declaration to a contract named `seizing`. Same class
        # as the fork-delta fix in #2854.
        text = _code_only(text)

        contracts_pos = [(m.start(), m.group(1)) for m in _RE_CONTRACT.finditer(text)]
        struct_bodies = _struct_body_spans(text)

        # Function spans — an enum-typed declaration inside a function body is a
        # local (`Status s = Status.Active;`, or the bare `MathError mathErr;`),
        # not a contract state variable.
        # True function BODY spans (brace-enclosed), not [func.start, next_func.start):
        # the latter also covers code declared *between* a function's closing brace
        # and the next function, so an initialized state var declared after a
        # function would be misclassified as a local and dropped. Bodyless
        # (interface/abstract) declarations contribute no span.
        func_bodies: list[tuple[int, int]] = []
        for fm in _RE_FUNCTION.finditer(text):
            brace = text.find("{", fm.end())
            semi = text.find(";", fm.end())
            if brace == -1 or (semi != -1 and semi < brace):
                continue
            body_start = brace + 1
            body_end = body_start + len(_modifier_body(text, body_start))
            func_bodies.append((body_start, body_end))

        for m in _RE_STATE_VAR.finditer(text):
            type_name = m.group(1)
            var_name = m.group(2)
            if type_name in enum_names:
                # Locals were skipped only when *initialized*, so Compound's
                # `Error err; MathError mathErr;` — declared bare inside a
                # function or a `*LocalVars` struct — were discovered as state
                # variables. That produced 55 phantom "state machines" over the
                # error-code enums, every one with zero transitions (the
                # transition pass correctly rejects the same locals), and 318
                # false `unused-state` risks: one per enum member per phantom.
                # A local is a local whether or not it has an initializer, and a
                # struct field is not contract state. (#3279 follow-up)
                if any(s <= m.start() < e for s, e in func_bodies):
                    continue
                if any(s <= m.start() < e for s, e in struct_bodies):
                    continue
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


def _func_header(text: str, fm: re.Match[str], end: int) -> str:
    """Return a function's header — signature plus attribute/modifier list.

    The header used to be "match start + 200 characters", capped only at the
    *next function* match. `_RE_FUNCTION` never matches `modifier`, so anything
    declared between two functions bled into the header: a
    `modifier onlyOwner() { require(msg.sender == owner ...` following a
    permissionless function landed inside it, `_RE_ACCESS_MODIFIER` matched the
    modifier *definition*, and the function was recorded as access-controlled —
    silently suppressing its high-severity A4 no-access-control finding. The
    attribute list always sits between the parameter `)` and the body `{` (or
    the `;` of a bodyless interface/abstract declaration), so those are the
    sound bounds. Source with neither degrades to the old bounded window rather
    than swallowing the rest of the file. (#2495)
    """
    brace = text.find("{", fm.end())
    semi = text.find(";", fm.end())
    if brace != -1 and (semi == -1 or brace < semi):
        header_end = brace
    elif semi != -1:
        header_end = semi
    else:
        header_end = fm.end() + 200
    return text[fm.start():min(header_end, end)]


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

        contracts_pos = [(m.start(), m.group(1)) for m in _RE_CONTRACT.finditer(text)]

        # Build function ranges: [(start, end, name, header_text)]
        func_ranges: list[tuple[int, int, str, str]] = []
        func_matches = list(_RE_FUNCTION.finditer(text))
        for i, fm in enumerate(func_matches):
            start = fm.start()
            end = func_matches[i + 1].start() if i + 1 < len(func_matches) else len(text)
            # group(1) is None for constructor/receive/fallback
            fname = fm.group(1) or fm.group(0).split("(")[0].strip()
            # Header = signature + attribute list, bounded at the body brace.
            func_ranges.append((start, end, fname, _func_header(text, fm, end)))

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

            # Enclosing contract — used to scope graph-enrichment so a
            # same-named function in another contract isn't cross-marked.
            enclosing = ""
            for cpos, cname in contracts_pos:
                if cpos < m.start():
                    enclosing = cname
                else:
                    break

            has_access = bool(_RE_ACCESS_MODIFIER.search(func_header)) if func_header else False
            # A `view`/`pure` function writes nothing, so it cannot be a
            # transition however the assignment was matched. (#3509)
            mutability = ""
            if func_header:
                mut = _RE_VIEW_MUTABILITY.search(func_header)
                mutability = mut.group(1) if mut else ""
            has_ext_call = _has_external_call(func_body) if func_body else False
            has_ts = bool(_RE_BLOCK_TIMESTAMP.search(func_body)) if func_body else False

            transitions.append({
                "varName": var_name,
                "enumName": type_name,
                "toState": member,
                "function": func_name,
                "funcHeader": func_header,
                "contract": enclosing,
                "file": rel,
                "line": line_no,
                "hasAccessControl": has_access,
                "mutability": mutability,
                "hasExternalCall": has_ext_call,
                "hasTimestamp": has_ts,
            })
    return transitions


# ── Pass 4: Guard extraction ───────────────────────────────────────────────


def _extract_guards(
    files: list[Path], repo: Path, var_names: set[str],
) -> list[dict]:
    """Return list of {varName, fromState, function, contract, type, file, line}."""
    guards: list[dict] = []
    for fpath in files:
        try:
            text = fpath.read_text(errors="replace")
        except OSError:
            continue
        rel = str(fpath.relative_to(repo))

        contracts_pos = [(m.start(), m.group(1)) for m in _RE_CONTRACT.finditer(text)]

        func_matches = list(_RE_FUNCTION.finditer(text))
        func_ranges: list[tuple[int, int, str]] = []
        for i, fm in enumerate(func_matches):
            start = fm.start()
            end = func_matches[i + 1].start() if i + 1 < len(func_matches) else len(text)
            fname = fm.group(1) or fm.group(0).split("(")[0].strip()
            func_ranges.append((start, end, fname))

        # Modifier bodies are carved out of those ranges. `_RE_FUNCTION` never
        # matches `modifier`, so a modifier declared *after* a function extended
        # that function's range and its `require(state == X)` was booked to the
        # (unrelated) preceding function — suppressing that function's
        # unguarded-transition finding and drawing a phantom guarded edge, purely
        # as a function of declaration order. A modifier's own state guard is
        # already extracted by `_extract_modifier_guards`. (#2524)
        mod_spans: list[tuple[int, int]] = []
        for md in _RE_MODIFIER_DEF.finditer(text):
            body_start = md.end()
            body = _modifier_body(text, body_start)
            mod_spans.append((md.start(), body_start + len(body)))

        for pattern, guard_type in [
            (_RE_STATE_GUARD, "require"),
            (_RE_STATE_GUARD_NEG, "require-neg"),
            (_RE_IF_STATE_CHECK, "if-check"),
        ]:
            for m in pattern.finditer(text):
                var_name = m.group(1)
                if var_name not in var_names:
                    continue
                if any(s <= m.start() < e for s, e in mod_spans):
                    continue  # modifier-body guard — not this function's (#2524)
                member = m.group(3)
                # A negative check (`state != X`) excludes X — it does not
                # assert the current state IS X, so its member must not be used
                # as a from-state. `require-neg` is always negated; an if-check
                # matches both `==` and `!=`, so read the actual operator from
                # the match text rather than assuming positive. (#984)
                if guard_type == "require-neg":
                    negated = True
                elif guard_type == "if-check":
                    negated = "!=" in m.group(0)
                else:
                    negated = False
                func_name = ""
                for fstart, fend, fname in func_ranges:
                    if fstart <= m.start() < fend:
                        func_name = fname
                        break
                line_no = text[:m.start()].count("\n") + 1

                # Enclosing contract — a guard is only ever this contract's, so
                # record it (as `_extract_transitions` does) and let assembly
                # key on it instead of the bare function name. (#2496)
                enclosing = ""
                for cpos, cname in contracts_pos:
                    if cpos < m.start():
                        enclosing = cname
                    else:
                        break

                guards.append({
                    "varName": var_name,
                    "fromState": member,
                    "negated": negated,
                    "function": func_name,
                    "contract": enclosing,
                    "type": guard_type,
                    "file": rel,
                    "line": line_no,
                })
    return guards


# ── Pass 5: Modifier guard detection ──────────────────────────────────────


def _modifier_body(text: str, body_start: int) -> str:
    """Return a modifier's body — from just after its opening ``{`` (at
    ``body_start``) to the matching closing ``}`` — by brace-counting.

    Bounding the guard scan to the modifier's own braces stops it from bleeding
    past ``}``/``_;`` into a following function body, which would attribute that
    function's `require(state == X)` to the (unrelated) access modifier and
    invent a phantom state guard. On unbalanced braces (malformed source) it
    degrades to the remainder of the text rather than raising.
    """
    depth = 1
    i = body_start
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[body_start:i]
        i += 1
    return text[body_start:i]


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

        # _RE_MODIFIER_DEF ends at the opening `{`, so md.end() is the first
        # char of the body; brace-match from there rather than scanning a fixed
        # window that could overrun into the next function.
        for md in _RE_MODIFIER_DEF.finditer(text):
            mod_name = md.group(1)
            body = _modifier_body(text, md.end())

            for gm in _RE_STATE_GUARD.finditer(body):
                if gm.group(1) in var_names:
                    modifier_guards[mod_name] = gm.group(3)
                    break
    return modifier_guards


# ── Graph assembly ─────────────────────────────────────────────────────────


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

    # Index: (contract, file, function) → guards. Keying on the bare function
    # name made guards global across every contract and file, so a guard in one
    # contract was attached to a same-named function in an unrelated one —
    # inventing a fromState that isn't even a member of that machine's enum and
    # suppressing its unguarded-transition finding. (#2496)
    func_guards: dict[tuple[str, str, str], list[dict]] = {}
    for g in guards:
        guard_key = (g.get("contract", ""), g.get("file", ""), g["function"])
        func_guards.setdefault(guard_key, []).append(g)

    # Group transitions by enum
    enum_transitions: dict[str, list[dict]] = {}
    for t in transitions:
        enum_transitions.setdefault(t["enumName"], []).append(t)

    machines: list[StateMachine] = []
    seen: set[tuple[str, str, str, str]] = set()

    # Build modifier usage index: scan raw transitions for modifier names in headers
    # We need raw file data for this, so we'll do a lightweight cross-ref here.
    # modifier_guards maps modifier_name → required_state

    for sv in state_vars:
        enum_name = sv["enumName"]
        contract = sv.get("contract", "")
        # Key machines on (file, contract, enum, variable): a shared enum (e.g.
        # `enum Phase`) used by two contracts must not collapse into a single
        # machine (#985), and neither must two state variables of the SAME enum
        # inside one contract (`Status buyerState; Status sellerState;`) — the
        # old (contract, enum) key dropped every variable after the first, and
        # with it that variable's whole machine and all of its risks. (#2494)
        key = (sv.get("file", ""), contract, enum_name, sv["varName"])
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
            # Find guard (fromState) for this transition's own contract+file+
            # function — never another contract's same-named function. (#2496)
            func_g = func_guards.get(
                (t.get("contract", ""), t.get("file", ""), t["function"]), [],
            )
            from_state = ""
            guard_str = ""
            for g in func_g:
                # A guard whose state isn't a member of THIS enum belongs to a
                # different machine; it can never be this one's fromState. (#2496)
                if g["fromState"] not in members:
                    continue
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
                # Word-boundary match: a bare substring test let a modifier name
                # that merely appears inside a longer identifier (or, before
                # #2495 bounded the header, inside the following declaration)
                # invent a phantom modifierGuard. (#2495)
                if re.search(rf"\b{re.escape(mod_name)}\b", func_header):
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
                mutability=str(t.get("mutability") or ""),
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

        # Unreachable states: members not reachable from the entry state over the
        # transition graph (#2017). This is the graph.dl `reachable` closure (#2016)
        # — stronger than the previous "never a toState" heuristic, which missed a
        # state whose only incoming edge comes from another unreachable state. An
        # unguarded transition can fire from any state, so its target is modelled
        # as reachable directly from the entry.
        from audit_core.phases.p2_threat_modeling.statemachine_datalog import (
            analyze_states,
        )
        _edges = [
            (t.fromState, t.toState) if t.fromState else (entry_state, t.toState)
            for t in built_transitions
        ]
        # `.unreachable` is an immutable tuple (#2550); StateMachine declares a
        # list, so materialise one rather than storing the value object's field.
        unreachable = list(analyze_states(members, _edges, entry_state).unreachable)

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
    """A2: Enum members with no transitions at all (``unused-state``).

    The unused decision is the ``statemachine.dl`` negation rule (``st_unused``,
    #2017) — "has no transitions at all" as negation-as-failure over the
    transition edges, rather than hand-rolled set arithmetic.

    There is deliberately no ``missing-outgoing-transition`` risk. It used to be
    emitted for a dead end that was "not declared terminal", but
    ``_assemble_machines`` derives ``terminalStates`` from exactly the same
    dead-end condition (``m in to_states and m not in from_states and m != entry``,
    which is ``st_dead_end`` restricted to declared members), so
    ``deadEnds ∩ members ⊆ terminalStates ∪ {entryState}`` and the branch was
    unsatisfiable — dead code that only ever looked like coverage. (#2549)
    Solidity carries no "this state is final" declaration, so the intentional
    terminal state (``Closed``) and the accidental dead end are indistinguishable
    here; guessing from the member's *name* would emit a low-severity false alarm
    on every ordinary terminal state, so the signal is withheld instead. Re-add
    it only alongside a real declaration signal (an annotation or a spec).
    """
    from audit_core.phases.p2_threat_modeling.statemachine_datalog import (
        analyze_states,
    )

    risks: list[StateMachineRisk] = []
    for sm in machines:
        # Include unguarded transitions (fromState "") so their target still counts
        # as "has incoming" — matching the prior to_states set. "" is not a declared
        # state, so it never becomes an unused finding itself.
        edges = [(t.fromState, t.toState) for t in sm.transitions]
        derived = analyze_states(sm.enumMembers, edges, sm.entryState)
        for member in sm.enumMembers:
            if member in derived.unused and member != sm.entryState:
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
                            f"{t.fromState} (#{from_idx}) to {t.toState} (#{to_idx}), "
                            f"which may allow re-entry into earlier lifecycle phase"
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
            # A function that writes nothing cannot be a transition, so it
            # cannot be an unguarded one. Two shapes reach here: an entry guard
            # promoted from a non-enum lifecycle (it READS the state variable),
            # and a `view`/`pure` declaration. On an 835-nSLOC target four of
            # eighteen emitted risks were this, at severity high. (#3509)
            if t.kind == "precondition" or t.mutability in ("view", "pure"):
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
    # Key on (contract, function) so two same-named functions in different
    # contracts — even within the SAME .sol file — don't cross-attribute a
    # timestamp flag ((file, function) collides for two contracts in one file).
    ts_funcs = {
        (t.get("contract", ""), t["function"])
        for t in transitions_raw if t.get("hasTimestamp")
    }
    for sm in machines:
        for t in sm.transitions:
            if (sm.contract, t.function) in ts_funcs:
                risks.append(StateMachineRisk(
                    category="temporal-ordering",
                    severity="low",
                    contract=sm.contract,
                    function=t.function,
                    fromState=t.fromState or "*",
                    toState=t.toState,
                    description=(
                        f"Function {t.function} uses block.timestamp during "
                        f"state transition: timing manipulation risk"
                    ),
                ))
    return risks


def _analyze_cross_contract_coupling(
    machines: list[StateMachine], transitions_raw: list[dict],
) -> list[StateMachineRisk]:
    """A6: External calls in state-transition functions."""
    risks: list[StateMachineRisk] = []
    # Key on (contract, function) so two same-named functions in different
    # contracts — even within the SAME .sol file — don't cross-attribute an
    # external-call flag.
    ext_funcs = {
        (t.get("contract", ""), t["function"])
        for t in transitions_raw if t.get("hasExternalCall")
    }
    for sm in machines:
        for t in sm.transitions:
            if (sm.contract, t.function) in ext_funcs:
                risks.append(StateMachineRisk(
                    category="cross-contract-coupling",
                    severity="medium",
                    contract=sm.contract,
                    function=t.function,
                    fromState=t.fromState or "*",
                    toState=t.toState,
                    description=(
                        f"Function {t.function} makes external call(s) during "
                        f"state transition from {t.fromState or '*'} to {t.toState}"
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

    # Collect chain steps as (contract, function) pairs where the contract is
    # known, plus a set of function names from steps that carried no contract.
    chain_pairs: set[tuple[str, str]] = set()
    chain_funcs_anon: set[str] = set()
    chain_funcs_all: set[str] = set()
    for chain in chains:
        for step in chain if isinstance(chain, list) else [chain]:
            if isinstance(step, dict):
                fn = step.get("function", "")
                if not fn:
                    continue
                chain_funcs_all.add(fn)
                ct = step.get("contract", "")
                if ct:
                    chain_pairs.add((ct, fn))
                else:
                    chain_funcs_anon.add(fn)

    for t in transitions_raw:
        fn = t.get("function", "")
        if not fn:
            continue
        ct = t.get("contract", "")
        if ct:
            # Scope by (contract, function) so a same-named function in another
            # contract isn't cross-marked; still honor chain steps that carried
            # no contract of their own.
            if (ct, fn) in chain_pairs or fn in chain_funcs_anon:
                t["hasExternalCall"] = True
        elif fn in chain_funcs_all:
            # Transition without a known contract → fall back to function name.
            t["hasExternalCall"] = True


# ── Accounting for enums that produced no machine ──────────────────────────


#: Where an enum TYPE is used, in the shapes this file can recognise. Only used
#: to explain an enum that produced no machine; it decides nothing.
_RE_ENUM_STRUCT_FIELD = r"\b{e}\s+(?:public|private|internal)?\s*\w+\s*;"
_RE_ENUM_MAPPING_VALUE = r"\bmapping\s*\([^)]*=>\s*{e}\s*\)"
_RE_ENUM_MAPPING_KEY = r"\bmapping\s*\(\s*{e}\s*=>"
_RE_ENUM_ARRAY = r"\b{e}\s*\[\s*\]"


def _classify_enum_usage(
    enum_name: str, files: list[Path], repo: Path,
) -> list[str]:
    """Where an enum type is used, for an enum that yielded no machine.

    Deliberately descriptive, never a decision: it reports the declaration
    shapes the extractor CAN see, so a reader can tell "the enum holds no
    contract state" apart from "the extractor could not see the state".
    """
    kinds: set[str] = set()
    word = re.compile(rf"\b{re.escape(enum_name)}\b")
    for fpath in files:
        try:
            text = _code_only(fpath.read_text(errors="replace"))
        except OSError:
            continue
        if not word.search(text):
            continue

        e = re.escape(enum_name)
        if re.search(_RE_ENUM_MAPPING_VALUE.format(e=e), text):
            kinds.add("mapping-value")
        if re.search(_RE_ENUM_MAPPING_KEY.format(e=e), text):
            kinds.add("mapping-key")
        if re.search(_RE_ENUM_ARRAY.format(e=e), text):
            kinds.add("array")

        field_re = re.compile(_RE_ENUM_STRUCT_FIELD.format(e=e))
        for s, en in _struct_body_spans(text):
            if field_re.search(text[s:en]):
                kinds.add("struct-field")
                break

        for fm in _RE_FUNCTION.finditer(text):
            if word.search(fm.group(2) or ""):
                kinds.add("function-parameter")
            brace = text.find("{", fm.end())
            semi = text.find(";", fm.end())
            # `returns (Status status)` sits between the parameter `)` and the
            # body brace, alongside the attribute list.
            header_end = brace if brace != -1 and (semi == -1 or brace < semi) else semi
            if header_end != -1 and word.search(text[fm.end():header_end]):
                kinds.add("function-return")
            if brace == -1 or (semi != -1 and semi < brace):
                continue
            body = _modifier_body(text, brace + 1)
            if re.search(rf"\b{e}\s+(?:memory\s+|storage\s+|calldata\s+)?\w+\s*[=;]",
                         body):
                kinds.add("local-variable")

    return sorted(kinds)


def _explain_enums_without_machines(
    enums: list[dict],
    machines: list[StateMachine],
    files: list[Path],
    repo: Path,
) -> tuple[list[EnumWithoutMachine], list[str]]:
    """Per-enum reason for every discovered enum that produced no machine. (#3701)

    A run that reports ``totalEnumsFound: 7`` next to ``machines: 0`` and says
    nothing else is indistinguishable from a crash. It was not a crash: machine
    assembly iterates the *state variables*, so an enum whose state is held in a
    struct field or a mapping value contributes nothing and was dropped without
    a word. On a registry-shaped monorepo that is EVERY enum in the target, and
    the two machines the artefact did carry came from the one contract with a
    non-enum shape, which reads as if the other eight packages have no
    lifecycle at all.

    This records the gap; it does not close it. Widening the extractor to track
    enum state inside a mapped struct is a real change and a bigger one than it
    looks (the struct is declared in the interface file, while the writes are in
    the implementation, so the file-scoping rule that keeps two contracts'
    machines apart (#985) would have to move too). Until that happens the
    limitation is stated rather than silent.
    """
    built = {m.enumName for m in machines}
    unbuilt: list[EnumWithoutMachine] = []
    for e in enums:
        if e["name"] in built:
            continue
        usage = _classify_enum_usage(e["name"], files, repo)
        if {"struct-field", "mapping-value", "mapping-key", "array"} & set(usage):
            reason = (
                f"No contract-level state variable of type {e['name']} was "
                f"declared. Its state is held in a struct field, a mapping or "
                f"an array, and extraction tracks only a top-level "
                f"`{e['name']} varName;` declaration. No transitions were "
                f"collected, so no machine was built."
            )
        elif usage:
            reason = (
                f"No contract-level state variable of type {e['name']} was "
                f"declared. The enum is used only as a function parameter, a "
                f"return value or a local variable, so it holds no contract "
                f"state and has no machine."
            )
        else:
            reason = (
                f"The enum {e['name']} is declared but no use of the type was "
                f"found in the collected sources."
            )
        unbuilt.append(EnumWithoutMachine(
            enum=e["name"],
            declaredIn=e.get("contract", ""),
            file=e.get("file", ""),
            members=list(e.get("members", [])),
            usage=usage,
            reason=reason,
        ))

    limitations: list[str] = []
    if unbuilt:
        held = sorted(
            u.enum for u in unbuilt
            if {"struct-field", "mapping-value", "mapping-key", "array"}
            & set(u.usage)
        )
        limitations.append(
            f"{len(unbuilt)} of {len(enums)} discovered enum(s) produced no "
            f"state machine. See `enumsWithoutMachines` for the reason per "
            f"enum."
        )
        if held:
            limitations.append(
                f"Enum-typed state held in a struct field, a mapping or an "
                f"array is NOT extracted: {', '.join(held)}. A lifecycle "
                f"encoded that way is absent from this artefact. Review it by "
                f"hand."
            )
    return unbuilt, limitations


# ── Orchestrator ───────────────────────────────────────────────────────────


# ── typed-model signals (#3868) ────────────────────────────────────────────
#
# Three signals this module declines to guess: whether a dead end is a
# terminal by design (#2549), whether a backward transition is intended, and
# whether a transition is access-controlled beyond what guard extraction saw.
# With the model on, one request per machine asks all three. The answers sit
# beside the risks as `modelSignal` and order them; the set of risks is the
# same with or without the key.


def jev_state_machine_signals(
    machines: list[StateMachine], risks: list[StateMachineRisk],
    repo: Path, output_dir: Path | None,
) -> list[StateMachineRisk]:
    """*risks* annotated and reordered by typed answers. Unchanged with the model off."""
    from audit_core import jev
    from audit_core.jev import Noul
    from audit_core.jev_questions import bodies, contract_skeleton, terminal_state_question

    if not jev.enabled() or not machines:
        return risks
    reqs: list[tuple] = []
    plans: list[tuple[StateMachine, dict[str, object]]] = []
    for m, sm in enumerate(machines):
        fns = sorted({t.function for t in sm.transitions if t.function})
        qs: dict = {}
        plan: dict[str, object] = {}
        for k, dead_end in enumerate(sm.terminalStates):
            qs[f"term_{k}"] = terminal_state_question(sm.enumName or sm.stateVariable, dead_end)
            plan[f"term_{k}"] = dead_end
        for i, r in enumerate(risks):
            if r.contract != sm.contract or r.function not in fns:
                continue
            if r.category == "backward-transition":
                qs[f"back_{i}"] = Noul(
                    f"In {sm.contract}, {r.function} moves {sm.enumName or 'the state'} "
                    f"back from {r.fromState} to {r.toState}. Is this reversal intended "
                    f"by design?")
                plan[f"back_{i}"] = r
            elif r.category == "no-access-control":
                qs[f"acl_{i}"] = Noul(
                    f"Is the transition to {r.toState} in {r.function} restricted to a "
                    f"privileged or specific caller (by a modifier, a role, or an "
                    f"inline msg.sender check)?")
                plan[f"acl_{i}"] = r
        if not qs:
            continue
        state: dict = {
            "machine": {"enum": sm.enumName, "members": sm.enumMembers,
                        "stateVariable": sm.stateVariable, "contract": sm.contract,
                        "terminalStates": sm.terminalStates},
            "contract": contract_skeleton(repo, sm.contract),
            "functions": bodies(repo, [f"{sm.contract}.{f}" for f in fns]),
        }
        reqs.append((state, qs, f"p2_threat_modeling/state-machine-analysis.json#machines[{m}]"))
        plans.append((sm, plan))
    benign: dict[int, float] = {}
    for (sm, plan), res in zip(plans, jev.ask_many(reqs, output_dir=output_dir, phase="p2"),
                               strict=True):
        if not res:
            continue
        for key, target in plan.items():
            a = res.get(key)
            if a is None:
                continue
            st = jev.noul_state(a)
            if key.startswith("term_"):
                sm.jev.setdefault("terminal", {})[str(target)] = a.record(state=st)
                continue
            signal = "intendedReversal" if key.startswith("back_") else "accessControlled"
            assert isinstance(target, StateMachineRisk)
            target.jev["modelSignal"] = a.record(state=st, signal=signal)
            benign[id(target)] = a.probability
    if not benign:
        return risks
    # The likely-benign risks sink; unsignalled ones keep their place ahead
    # of them, and nothing is removed.
    return sorted(risks, key=lambda r: benign.get(id(r), 0.0))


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
        _log("no source files found, returning empty report")
        return StateMachineReport(notes="No .sol source files found")

    # Pass 1: Enum discovery
    enums = _discover_enums(files, repo)
    _log(f"pass 1: discovered {len(enums)} state enums")

    # A lifecycle need not be spelled with an enum. Extract the non-enum shapes
    # in parallel, so an enum-less contract with a textbook lifecycle is no
    # longer reported as having no machine at all. (#3309)
    non_enum = _extract_non_enum_lifecycles(files, repo)

    if not enums:
        from audit_core.phases.p2_threat_modeling.lifecycle_shapes import (
            lifecycle_report,
        )

        shapes_only = lifecycle_report(non_enum, enums_found=0)
        promoted = _machines_from_shapes(shapes_only["nonEnumLifecycles"])
        _log(shapes_only["summary"]["note"])
        if promoted:
            _log(f"promoted {len(promoted)} non-enum lifecycle(s) into machines")
        return StateMachineReport(
            machines=promoted,
            risks=jev_state_machine_signals(promoted, [
                *_analyze_unguarded_transitions(promoted),
                *_analyze_missing_transitions(promoted),
                *_analyze_access_control(promoted),
            ], repo, output_dir),
            diagrams=[_generate_mermaid(sm) for sm in promoted],
            totalTransitionsExtracted=sum(len(m.transitions) for m in promoted),
            nonEnumLifecycles=shapes_only["nonEnumLifecycles"],
            shapesSearched=shapes_only["shapesSearched"],
            notes=shapes_only["summary"]["note"],
        )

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

    # A contract can encode one lifecycle with an enum and another with a
    # boolean flag; both are machines, and the non-enum ones used to reach no
    # consumer at all. (#3411)
    promoted = _machines_from_shapes(
        [s.to_dict() if hasattr(s, "to_dict") else s for s in non_enum])
    if promoted:
        machines = [*machines, *promoted]
        _log(f"promoted {len(promoted)} non-enum lifecycle(s) into machines")

    # Analysis passes
    risks: list[StateMachineRisk] = []
    risks.extend(_analyze_unguarded_transitions(machines))
    risks.extend(_analyze_missing_transitions(machines))
    risks.extend(_analyze_backward_transitions(machines))
    risks.extend(_analyze_access_control(machines))
    risks.extend(_analyze_temporal_ordering(machines, transitions_raw))
    risks.extend(_analyze_cross_contract_coupling(machines, transitions_raw))
    _log(f"identified {len(risks)} risks across 6 analyses")
    risks = jev_state_machine_signals(machines, risks, repo, output_dir)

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
            raw_parts.append(f"  {t.fromState or '*'} to {t.toState} via {t.function}")
        raw_parts.append("")
    raw_parts.append("=== Risks ===")
    for r in risks:
        raw_parts.append(f"  [{r.severity}] {r.category}: {r.description}")
    save_raw(output_dir, "state-machine-analysis", "\n".join(raw_parts))

    total_transitions = sum(len(sm.transitions) for sm in machines)
    from audit_core.phases.p2_threat_modeling.lifecycle_shapes import (
        lifecycle_report,
    )

    shapes = lifecycle_report(non_enum, enums_found=len(enums))
    # Every enum that reached no machine, with the reason. (#3701)
    unbuilt, limitations = _explain_enums_without_machines(
        enums, machines, files, repo)
    if unbuilt:
        _log(f"{len(unbuilt)} of {len(enums)} enum(s) produced no machine")
    report = StateMachineReport(
        machines=machines,
        risks=risks,
        diagrams=diagrams,
        totalEnumsFound=len(enums),
        totalTransitionsExtracted=total_transitions,
        nonEnumLifecycles=shapes["nonEnumLifecycles"],
        shapesSearched=shapes["shapesSearched"],
        enumsWithoutMachines=unbuilt,
        coverageLimitations=limitations,
        notes=(
            f"Extracted {len(machines)} machines with {total_transitions} "
            f"transitions and {len(risks)} risks; {shapes['summary']['note']}"
            + (f"; {len(unbuilt)} enum(s) produced no machine" if unbuilt else "")
        ),
    )

    _log("done")
    return report


# ── Post-triage synthesis ──────────────────────────────────────────────────


def correlate_state_machine_risks_with_triage(
    state_machine: dict,
    triage: dict,
) -> list[dict]:
    """Cross-reference state machine risks with confirmed triage leads.

    Standalone post-triage synthesis helper (not wired into the extraction
    pipeline; callable by downstream synthesis over the persisted artifacts).

    For each ``StateMachineRisk`` above the low/info tier, check whether any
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
        # Keep only medium and above: drop both "low" AND "info" (the latter is
        # even weaker than low, so it must not slip through the filter).
        if risk.get("severity", "low") in ("low", "info"):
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


def _machines_from_shapes(shapes: list) -> list[StateMachine]:
    """Promote detected non-enum lifecycles into real ``machines``. (#3411)

    ``nonEnumLifecycles`` was a side field: even the lifecycles this pipeline did
    detect reached no consumer, so `design_model_check` got nothing from
    ``actions_from_state_machine`` / ``state_vars_from_state_machine`` and fell
    back entirely to attack-surface function names — which carry no guards and no
    effects, giving 32 actions all with ``guard: "TRUE"``. A detected lifecycle
    that reaches no consumer is equivalent to not detecting it.

    The states are the shape's own two (or, for ``boolean-set``, its product),
    the entry guards become guarded transitions into the closing state, and the
    completing writes become the transitions that take it there.
    """
    machines: list[StateMachine] = []
    for s in shapes:
        if not isinstance(s, dict):
            continue
        states = [str(x) for x in (s.get("states") or []) if str(x)]
        if len(states) < 2 or not s.get("stateVariable"):
            continue
        entry, terminal = states[0], states[-1]
        # The header's own access modifier and state mutability, so the A4 pass
        # is not deciding "no access control" from a field that is always
        # empty. Four `external onlyGov` functions were reported as unguarded at
        # severity high because of exactly that. (#3571)
        guards = dict(s.get("functionGuards") or {})
        mutabilities = dict(s.get("functionMutability") or {})
        transitions = [
            StateMachineTransition(
                fromState=entry, toState=terminal, function=str(fn),
                guard=f"{s['stateVariable']} is {entry}", file=str(s.get("file") or ""),
                modifierGuard=guards.get(str(fn), ""),
                accessRole=guards.get(str(fn), ""),
                mutability=mutabilities.get(str(fn), ""),
            )
            for fn in (s.get("completingWrites") or []) if str(fn)
        ]
        # A shape with a guard but no recorded completing write is still a
        # machine — it is a machine with no exit, which is exactly the shape
        # worth reporting.
        # An entry guard READS the state variable; it is a precondition on the
        # edge, not the edge. Marking it as such is what keeps the A4
        # no-access-control pass off `view` functions: on one target `balancesOf`
        # and `validOrderHash` -- both `view`, both writing nothing -- were
        # reported as unguarded state transitions at severity high, four of the
        # eighteen risks emitted. (#3509)
        transitions += [
            StateMachineTransition(
                fromState="", toState=entry, function=str(fn),
                guard=f"requires {s['stateVariable']}", file=str(s.get("file") or ""),
                kind="precondition",
            )
            for fn in (s.get("entryGuards") or [])
            if str(fn) and str(fn) not in {t.function for t in transitions}
        ]
        # Qualify the key with its contract: `sentinel-field:lastObserved`
        # appeared TWICE on the Mochi run, for `SushiswapV2CSSR` and
        # `UniswapV2CSSR`, so two contracts' lifecycles were indistinguishable in
        # the results table and in every downstream verdict keyed by it. (#3572)
        _c = str(s.get("contract") or "")
        machines.append(StateMachine(
            enumName=(f"{s.get('shape', '')}:{_c}.{s['stateVariable']}" if _c
                      else f"{s.get('shape', '')}:{s['stateVariable']}"),
            enumMembers=states,
            stateVariable=str(s["stateVariable"]),
            contract=str(s.get("contract") or ""),
            file=str(s.get("file") or ""),
            transitions=transitions,
            entryState=entry,
            terminalStates=[terminal],
            shape=str(s.get("shape") or ""),
        ))
    return machines


def _extract_non_enum_lifecycles(files: list, repo: Path) -> list:
    """Lifecycles encoded without an enum, across the collected sources. (#3309)"""
    from audit_core.phases.p2_threat_modeling.lifecycle_shapes import (
        find_lifecycle_shapes,
    )

    out: list = []
    for f in files:
        try:
            text = Path(f).read_text(errors="replace")
        except OSError:
            continue
        try:
            rel = str(Path(f).relative_to(repo))
        except ValueError:
            rel = str(f)
        out.extend(find_lifecycle_shapes(text, rel))
    return out
