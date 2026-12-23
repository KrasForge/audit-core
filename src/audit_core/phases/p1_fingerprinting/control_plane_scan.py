"""
Phase 1.2.2 — Pass 2: Control-Plane Scan

Identifies privileged actors, access-control modifiers, setter functions,
pause/emergency mechanisms, initializers, and timelocks → actors.json
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from audit_core import jev
from audit_core.models import Actor, Actors
from audit_core.runner import log, run, save_raw, which
from audit_core.slither_multiroot import sweep_slither

PHASE = "1.2.2"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── pattern definitions ────────────────────────────────────────────────────

# Modifier → actor name mapping
MODIFIER_ACTORS: dict[str, str] = {
    "onlyOwner": "owner",
    "onlyAdmin": "admin",
    "onlyRole": "role-based",
    "onlyGovernor": "governor",
    "onlyGovernance": "governance",
    "onlyKeeper": "keeper",
    "onlyOperator": "operator",
    "onlyRelayer": "relayer",
    "onlyGuardian": "guardian",
    "onlyMinter": "minter",
    "onlyPauser": "pauser",
    "onlyManager": "manager",
    "onlyVault": "vault",
    "onlyStrategy": "strategy",
    "onlyBridge": "bridge",
    "whenNotPaused": "_pauser",  # indicates pause system exists
}

MODIFIER_PATTERN = re.compile(
    r"\b(" + "|".join(re.escape(m) for m in MODIFIER_ACTORS) + r")\b"
)

# Setter functions (configuration surface)
SETTER_PATTERN = re.compile(
    r"function\s+(set[A-Z]\w*|update[A-Z]\w*|change[A-Z]\w*)\s*\(",
    re.MULTILINE,
)

# Inline access control inside a function body (used when a setter carries no
# recognised modifier but still guards itself with an explicit sender/role check).
# `msg.sender` was required to be the FIRST operand, so the equally common
# reversed spelling (`require(owner == msg.sender)`, `if (owner != msg.sender)`)
# read as unguarded and the function was reported as an unprotected setter.
# Both orders are accepted. (#2780)
_INLINE_AUTH_PATTERN = re.compile(
    r"require\s*\(\s*msg\.sender\s*[=!]=|"
    r"require\s*\(\s*[\w.\[\]]+\s*[=!]=\s*msg\.sender\b|"
    r"if\s*\(\s*msg\.sender\s*[=!]=|"
    r"if\s*\(\s*[\w.\[\]]+\s*[=!]=\s*msg\.sender\b|"
    r"msg\.sender\s*==\s*(?:owner|admin|_owner)\b|"
    r"(?:owner|admin|_owner)\s*==\s*msg\.sender\b|"
    r"\b_checkRole\b|\b_checkOwner\b|\bhasRole\s*\(|\b_authorizeUpgrade\b|"
    r"\bonlyRole\b|\b_onlyRole\b",
)

# An access check written as an internal helper CALL in the body rather than as
# a modifier on the header. GMX-v1 and its forks state the idiom explicitly —
# "we have this validation as a function instead of a modifier to reduce
# contract size" — so `function setPriceFeed(...) external { _onlyGov(); ... }`
# carries no modifier and no inline `msg.sender` comparison of its own, and read
# as a permissionless setter. On a GMX fork that is most of the configuration
# surface, and Phase 2 spent whole review lanes on the false "anyone to setX"
# boundaries that came out of it.
#
# Resolution is by CALLEE BODY, not by name: guessing that anything spelled
# `_onlyX` authorizes would suppress a real finding on a target that happens to
# name a helper that way. A callee qualifies only when it is declared in the
# same file, is `internal`/`private`, is `view`/`pure`, and inspects
# `msg.sender`. The call site must be a STATEMENT (its result discarded) —
# a `view` call whose return value is thrown away can do exactly one thing,
# which is revert, so the pair "statement call + view + reads msg.sender" is a
# caller check by construction. `_validate(cond, code)`, the generic assertion
# helper in the same contracts, never reads `msg.sender` and so never qualifies.
# (#3777)
_AUTH_HELPER_VIS_RE = re.compile(r"\b(?:internal|private)\b")
_AUTH_HELPER_VIEW_RE = re.compile(r"\b(?:view|pure)\b")
#: A call standing alone as a statement: at the start of the body or right after
#: `;`/`{`/`}`. `emit E(...)`, `return f(...)` and `x = f(...)` do not match,
#: because the captured word must sit immediately before the `(`.
_STATEMENT_CALL_RE = re.compile(r"(?:^|[;{}])\s*(\w+)\s*\(", re.MULTILINE)


def evm_auth_check_helpers(text: str) -> set[str]:
    """Names of same-file ``internal``/``private`` ``view``/``pure`` functions
    whose body inspects ``msg.sender``. Pure. (#3777)

    These are access-check helpers: called as a statement they can only revert.
    Same-file resolution only — a helper inherited from a base contract in
    another file is still invisible here.
    """
    helpers: set[str] = set()
    for m in _EXT_FUNC_RE.finditer(text or ""):
        name, header = m.group(1), m.group(3)
        if not _AUTH_HELPER_VIS_RE.search(header):
            continue
        if not _AUTH_HELPER_VIEW_RE.search(header):
            continue
        body = _function_body_from(text, m.start())
        if body and "msg.sender" in body:
            helpers.add(name)
    return helpers


def calls_auth_check_helper(body: str, helpers: set[str]) -> bool:
    """True when ``body`` invokes one of ``helpers`` as a statement. Pure. (#3777)"""
    if not helpers:
        return False
    return any(m.group(1) in helpers for m in _STATEMENT_CALL_RE.finditer(body))


# Initializers
INIT_PATTERN = re.compile(
    r"function\s+(initialize|__\w+_init(?:_unchained)?)\s*\(", re.MULTILINE
)

# Pause/emergency mechanisms. The pause branch is `\w*pause\w*` (not the bare
# word `pause`) so `pauseAll`, `pauseVault`, `unpause`, and `setPaused` all yield
# a token that *contains* "pause"; pause presence is then tested by substring,
# not exact-token equality.
EMERGENCY_PATTERN = re.compile(
    r"\b(\w*pause\w*|emergency\w*|rescue\w*|sweep\w*|recover\w*)\b", re.IGNORECASE
)

# Timelock indicators
# The bare word `delay` (case-insensitively) matched any contract with a
# `delay` variable, parameter or comment — fabricating a `timelock` actor and a
# timelock trust boundary on protocols that have neither. Only timelock-specific
# spellings count; a generic `delay` must be qualified. (#2785)
TIMELOCK_PATTERN = re.compile(
    r"\b(timelock|TimelockController|queueTransaction|executeTransaction"
    r"|MINIMUM_DELAY|MAXIMUM_DELAY|MIN_DELAY|MAX_DELAY|GRACE_PERIOD"
    r"|timelockDelay|delayBlocks|delaySeconds|executionDelay|timeLock)\b",
    re.IGNORECASE,
)

# Role-based access control (OZ AccessControl / custom). Accept any ordering /
# combination of visibility (public/private/internal) and `constant` before the
# role identifier, e.g. `bytes32 private constant X_ROLE =` or
# `bytes32 constant public X_ROLE =`.
ROLE_DEF_PATTERN = re.compile(
    r"bytes32\s+(?:(?:public|private|internal)\s+|constant\s+)*(\w*ROLE\w*)\s*=",
    re.MULTILINE,
)

# Grant/revoke role calls
ROLE_MGMT_PATTERN = re.compile(
    r"\b(grantRole|revokeRole|renounceRole|_grantRole|_revokeRole)\b"
)

# Reentrancy guard detection
REENTRANCY_GUARD_PATTERN = re.compile(
    r"\b(nonReentrant|ReentrancyGuard|_locked|reentrancyGuardEntered)\b"
)

# Immutable variable detection
IMMUTABLE_PATTERN = re.compile(
    r"\b(immutable)\b\s+(\w+)", re.MULTILINE
)

# CREATE2 / factory / metamorphic detection
# Case-sensitive alternation missed OpenZeppelin's `Create2.deploy(...)` /
# `Create2.computeAddress(...)` — by far the most common way Solidity does
# deterministic deployment — so the metamorphic/factory surface went
# unreported. (#2989)
CREATE2_PATTERN = re.compile(
    r"\b(create2|selfdestruct)\b|\bCreate2\s*\.|new\s+\w+\{[^}]*salt",
    re.MULTILINE | re.IGNORECASE,
)

# Transient storage (EIP-1153)
TRANSIENT_STORAGE_PATTERN = re.compile(
    r"\b(tstore|tload|transient)\b", re.IGNORECASE
)

# Role setup in constructor/initializer — detect _grantRole/_setupRole/transferOwnership
ROLE_SETUP_PATTERN = re.compile(
    r"\b(_grantRole|_setupRole|grantRole|transferOwnership)\s*\(",
    re.MULTILINE,
)

# DEFAULT_ADMIN_ROLE reference
DEFAULT_ADMIN_ROLE_PATTERN = re.compile(
    r"\bDEFAULT_ADMIN_ROLE\b", re.MULTILINE
)

# Timelock bypass: delay settable to 0 or MINIMUM_DELAY = 0
TIMELOCK_ZERO_DELAY_PATTERN = re.compile(
    r"MINIMUM_DELAY\s*=\s*0\b|setDelay\s*\(|updateDelay\s*\(",
    re.MULTILINE,
)

# ecrecover usage
ECRECOVER_PATTERN = re.compile(
    r"\becrecover\s*\(", re.MULTILINE
)

# Zero-address check after ecrecover
ECRECOVER_ZERO_CHECK_PATTERN = re.compile(
    r"!=\s*address\s*\(\s*0[x0]*\s*\)|==\s*address\s*\(\s*0[x0]*\s*\)"
    r"|recovered\s*!=\s*address\s*\(|signer\s*!=\s*address\s*\("
    r"|ECDSA\.recover|SignatureChecker",
    re.MULTILINE,
)

# Function header — capture the function name and the text between the parameter
# list and the body opener (visibility + modifiers + returns). We then scan that
# header for EVERY recognized access modifier, not just the first: the old
# single-capture pattern used a non-greedy reach to the first MODIFIER_ACTORS
# token, so `function f() external whenNotPaused onlyOwner {…}` captured only
# `whenNotPaused` (→ the skipped `_pauser` actor) and the real `onlyOwner`
# privilege was dropped — the guarded function vanished from the access-control
# map. (#917)
FUNC_HEADER_PATTERN = re.compile(
    r"function\s+(\w+)\s*\([^)]*\)([^{;]*)[{;]",
    re.MULTILINE | re.DOTALL,
)

#: Signature *recovery*, which `EMERGENCY_PATTERN`'s `recover\w*` branch cannot
#: tell apart from fund *rescue*. `ECDSA.recover`, `tryRecover`, and any
#: `recover…Signature` / `recoverSigner` helper are cryptography, not a
#: privileged drain path. (#3306)
_SIG_RECOVERY_RE = re.compile(
    r"ecrecover|tryrecover|recover\w*(?:signature|signer|address)|"
    r"^recover(?:ed|ing|s)?$",
    re.IGNORECASE,
)


def _declared_powers(scope_actor: dict) -> list[str]:
    """What a scope-declared actor says it can do.

    Only ``powers`` used to be read, but ``capability`` / ``capabilities`` is
    what a hand-written scope.json actually says — every questionnaire and
    example phrases an actor as "what it can do". Every declared capability was
    therefore dropped, actors.json recorded ``powers: []`` for all of them, and
    the Phase-2 privilege matrix came out EMPTY for a contract that is itself a
    weighted multisig. A privilege matrix is how a reader sees who can move
    value, so an empty one is a silent loss of the phase's main output. (#3313)
    """
    for key in ("powers", "capabilities"):
        value = scope_actor.get(key)
        if value:
            return [str(x) for x in value]
    single = scope_actor.get("capability")
    return [str(single)] if single else []


def _rescue_function_names(scan_results: list[_FileScanResult]) -> list[str]:
    """Declared, state-changing emergency fund-movement functions.

    ``EMERGENCY_PATTERN`` runs over the whole file — comments, locals, and
    ``internal pure`` helpers included — which is right for "does this contract
    have a pause concept" and wrong for "who can move funds in an emergency".
    Taking it literally invented an ``_rescuer`` actor holding *emergency fund
    movement* on a contract with no admin whatsoever: the ``recover\\w*`` branch
    matched the ``internal pure`` ECDSA helpers ``recoverFulfillSignature`` /
    ``recoverCancelSignature`` plus the bare words ``recovered`` / ``recovering``
    / ``recovers`` in prose. That fabricated actor then propagated into the
    privilege matrix, a trust boundary, and a p2 attack tree. (#3306)
    """
    declared = {fn for r in scan_results for fn in r.state_changing_functions}
    # A name is not a permission. #3306 filtered out `internal pure` ECDSA
    # helpers and prose words, then took every surviving name as evidence of
    # privilege — and "declared and state-changing" is not "restricted". On a
    # staking contract the permissionless delegator function `recoverUnstaking`
    # (no modifier, operates only on `msg.sender`'s own record) minted an
    # `_rescuer` actor holding "emergency fund movement", plus a matching trust
    # boundary, while the SAME artefact correctly listed it under the
    # `delegator` actor's powers. p2 then inherits the phantom principal into
    # the privilege matrix with an attack tree beneath it.
    #
    # The evidence needed was already on the record this reads:
    # `guarded_functions` is populated and used twenty lines later to attribute
    # the pause power. Names are compared case-insensitively because
    # `emergency_functions` is lowercased at collection and the guard lists keep
    # source case. (#3631, #3306)
    guarded = {
        fn.lower()
        for r in scan_results
        for pairs in (r.guarded_functions, r.role_guarded_functions,
                      r.custom_guarded_functions)
        for fn, _how in pairs
    }
    guarded |= {fn.lower() for r in scan_results
                for fn in getattr(r, "inline_auth_functions", ())}
    return sorted({
        fn for r in scan_results for fn in r.emergency_functions
        if "pause" not in fn
        # Fail OPEN when no declaration evidence was collected at all: with
        # nothing parsed we cannot tell a real drain path from a comment word,
        # and silently dropping a genuine admin fund-drain surface is the worse
        # error for a fingerprinting artefact. Filter only when we actually know
        # what the file declares. (#3306)
        and (not declared or fn in declared)
        and not _SIG_RECOVERY_RE.search(fn)
        # ...and likewise fail OPEN when the file yielded no guard evidence at
        # all: a parse that found nothing must not silence a genuine admin
        # drain path. When guards WERE found, an unguarded name is not one.
        and (not guarded or fn in guarded)
    })
_MODIFIER_TOKEN_PATTERN = re.compile(
    r"\b(?:" + "|".join(re.escape(m) for m in MODIFIER_ACTORS) + r")\b"
)

# Function guarded by a *project-specific* `onlyX` modifier that isn't in
# MODIFIER_ACTORS (e.g. `onlyController`, `onlyManager2`). The token must sit
# after the parameter list and before the body/`;`, so a parameter merely named
# `onlyFoo` doesn't count. Used so such functions aren't falsely reported as
# unprotected setters. (#1778)
FUNC_WITH_ONLY_MOD_PATTERN = re.compile(
    r"function\s+(\w+)\s*\([^)]*\)[^{;]*?\bonly[A-Z]\w*\b[^{;]*[{;]",
    re.MULTILINE | re.DOTALL,
)

# Function guarded by onlyRole(<ROLE>) — capture the specific role argument so
# powers attribute to that role, not a generic "role-based" bucket. (#941)
FUNC_WITH_ROLE_PATTERN = re.compile(
    r"function\s+(\w+)\s*\([^)]*\)[^{;]*?onlyRole\s*\(\s*(\w+)\s*\)",
    re.MULTILINE | re.DOTALL,
)

# Project-specific role modifiers. A *declared* ``modifier onlyX() { … }`` whose
# name is not in the generic MODIFIER_ACTORS map is a bespoke access role — the
# THORChain/Vader family (`onlyDAO`, `onlyPOOLS`, `onlyFACTORY`), and countless
# others (`onlyController`, `onlyVaultManager`, …). Without recognising these,
# a protocol whose entire authorization model is hand-rolled `onlyX` modifiers
# reported ``actors: []`` / ``authModel: "none detected"`` — which then starved
# the downstream privilege matrix and the Phase-2 adversary-hypothesis lens.
# We only treat a modifier as a role when it is actually DECLARED in-source, so
# a parameter or variable merely named ``onlyFoo`` never fabricates an actor.
CUSTOM_MODIFIER_DECL_PATTERN = re.compile(
    r"\bmodifier\s+(only[A-Z]\w*)\s*(?:\([^)]*\))?\s*\{", re.MULTILINE
)
# A function header carrying an ``onlyX`` modifier token, capturing BOTH the
# function name and the modifier (unlike FUNC_WITH_ONLY_MOD_PATTERN, which
# captures only the function name for the unprotected-setter exclusion).
FUNC_WITH_NAMED_ONLY_MOD_PATTERN = re.compile(
    r"function\s+(\w+)\s*\([^)]*\)[^{;]*?\b(only[A-Z]\w*)\b[^{;]*[{;]",
    re.MULTILINE | re.DOTALL,
)


def _modifier_to_actor(mod: str) -> str:
    """``onlyDAO`` → ``dao``; ``onlyPOOLS`` → ``pools``; ``onlyVaultManager`` →
    ``vaultmanager``. Strips the ``only`` prefix and lowercases, matching the
    ``owner``/``admin`` convention used for the built-in modifier actors."""
    name = mod[4:] if mod.startswith("only") else mod
    return name.lower()

# EVM upgrade authority — UUPS/proxy implementation-change surface. (#942)
EVM_UPGRADE_PATTERN = re.compile(
    r"\b(?:upgradeTo|upgradeToAndCall|_authorizeUpgrade|_upgradeToAndCall"
    r"|UUPSUpgradeable)\b",
)
_UPGRADE_FUNC_RE = re.compile(r"upgradeto|_authorizeupgrade", re.IGNORECASE)


#: `internal` / `private` visibility on a function header — not reachable by an
#: external caller, so never an "anyone can call this" finding. (#2793)
_NON_EXTERNAL_VISIBILITY_RE = re.compile(r"\b(?:internal|private)\b")
_CONTRACT_DECL_RE = re.compile(
    r"\b(?:abstract\s+)?(?:contract|library|interface)\s+(\w+)")


def _enclosing_contract(text: str, pos: int) -> str:
    """Name of the contract/library/interface containing offset *pos*. (#2993)"""
    name = ""
    for m in _CONTRACT_DECL_RE.finditer(text, 0, pos):
        name = m.group(1)
    return name


def _contract_of_function(text: str, func_name: str) -> str:
    """The contract declaring *func_name*, for the guard index. (#2993)"""
    m = re.search(rf"\bfunction\s+{re.escape(func_name)}\s*\(", text)
    return _enclosing_contract(text, m.start()) if m else ""


def _role_to_actor(role_const: str) -> str:
    """``MINTER_ROLE`` → ``minter``; ``DEFAULT_ADMIN_ROLE`` → ``default-admin``.

    A leading underscore (``_MINTER_ROLE``, the common private-constant
    spelling) used to survive the ``_``→``-`` substitution and produce the
    malformed actor name ``-minter``, which then failed every downstream
    name match. (#2991)
    """
    return (
        role_const.replace("_ROLE", "").replace("_", "-").lower().strip("-")
        or role_const.lower().strip("-_")
    )


# ── per-file scan result ───────────────────────────────────────────────────

@dataclass  # mutable builder: per-file accumulator filled in _scan_file (#3226)
class _FileScanResult:
    path: str = ""
    modifiers_found: list[str] = field(default_factory=list)
    setters: list[str] = field(default_factory=list)
    initializers: list[str] = field(default_factory=list)
    emergency_functions: list[str] = field(default_factory=list)
    #: Declared, non-view/pure function names (lowercased). (#3306)
    state_changing_functions: list[str] = field(default_factory=list)
    timelock_present: bool = False
    roles_defined: list[str] = field(default_factory=list)
    role_mgmt_present: bool = False
    guarded_functions: list[tuple[str, str]] = field(default_factory=list)  # (func, modifier)
    reentrancy_guards: list[str] = field(default_factory=list)
    immutables: list[str] = field(default_factory=list)
    create2_present: bool = False
    selfdestruct_present: bool = False
    transient_storage: bool = False
    role_setup_in_init: bool = False
    default_admin_role_assigned: bool = False
    timelock_bypass_risks: list[str] = field(default_factory=list)
    ecrecover_used: bool = False
    ecrecover_zero_checked: bool = False
    ecrecover_unchecked: bool = False
    unprotected_setters: list[str] = field(default_factory=list)
    role_guarded_functions: list[tuple[str, str]] = field(default_factory=list)  # (func, ROLE)
    upgrade_present: bool = False
    custom_modifiers: list[str] = field(default_factory=list)  # declared onlyX (not in MODIFIER_ACTORS)
    custom_guarded_functions: list[tuple[str, str]] = field(default_factory=list)  # (func, onlyX)
    #: Functions whose BODY carries an authorization check (`require(msg.sender
    #: == owner)`, `hasRole(...)`, `_checkOwner()`) rather than a header
    #: modifier. A guard is a guard wherever it is written, and the rescue
    #: filter has to see it or it re-invents the false positive one spelling
    #: over. (#3631)
    inline_auth_functions: list[str] = field(default_factory=list)


#: A real function DECLARATION, as opposed to `Address.functionCall(...)`. (#2789)
_FUNC_DECL_KEYWORD_RE = re.compile(
    r"\bfunction\s+\w+\s*\(|\b(?:constructor|receive|fallback)\s*\(")


def _enclosing_function_body(text: str, pos: int) -> str:
    """Return the body text of the function enclosing character offset *pos*.

    Used to scope a guard search to the function actually containing a call,
    rather than the whole file. Falls back to a ±window slice when no function
    boundary is found.
    """
    # A raw backward substring search also matched OpenZeppelin's ubiquitous
    # `Address.functionCall` / `functionStaticCall` / `functionDelegateCall`
    # helpers, so the "enclosing function" was a call expression and the guard
    # search ran over the wrong text. Require a real declaration: `function`
    # as a whole word followed by a name and `(`. (#2789)
    start = -1
    for m in _FUNC_DECL_KEYWORD_RE.finditer(text, 0, pos):
        start = m.start()
    if start == -1:
        return text[max(0, pos - 400):pos + 400]
    brace = text.find("{", start)
    if brace == -1 or brace > pos:
        return text[start:pos + 400]
    depth, i = 0, brace
    while i < len(text):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[brace:i + 1]
        i += 1
    return text[brace:]


def _function_body_from(text: str, func_start: int) -> str:
    """Return the ``{ ... }`` body of the function that *starts* at ``func_start``
    (the offset of its ``function`` keyword). Empty string for a bodyless
    declaration (interface / abstract)."""
    semi = text.find(";", func_start)
    brace = text.find("{", func_start)
    if brace == -1 or (semi != -1 and semi < brace):
        return ""  # declaration, no body
    depth, i = 0, brace
    while i < len(text):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[brace:i + 1]
        i += 1
    return text[brace:]


# ── EVM missing-auth pass (#3561) ───────────────────────────────────────────
#
# `missingAuthFunctions` was Soroban-only, so an EVM run emitted the dataclass
# default `[]` — the same value a genuinely clean contract emits, and the value
# `trust_boundaries` / `threat_outputs` read as "every state-changing function is
# guarded". On the Mochi target that hid `MochiVaultFactory.deployVault`, whose
# CREATE2 output is exactly what `MinterV0.isVault` accepts as USDM mint
# authority: the protocol's mint-authority granting path, reported as absent.
#
# The obvious EVM candidate gate — "external function that mutates state" — is
# useless: it flags every `deposit`, `withdraw` and `swap` a protocol has. The
# class that matters is narrower and it is what all three missed functions share:
# an unguarded external function that **grants authority or assigns value to an
# address the CALLER chose**. `deployVault` writes an `isVault` authority
# mapping; `vest(address)` and `addReward(address)` credit a caller-named
# recipient. That gate is sink-anchored, so the deliberately-safe shape (a
# `deposit()` crediting `msg.sender`) stays quiet.

#: A function header with its name, params and modifier region, up to the body.
_EXT_FUNC_RE = re.compile(
    r"function\s+(\w+)\s*\(([^)]*)\)([^{;]*)[{;]", re.MULTILINE | re.DOTALL)

#: An `address`-typed parameter the caller supplies. `address payable` too.
_ADDR_PARAM_RE = re.compile(r"\baddress\b(?:\s+payable\b)?[^,)]*?\b(\w+)\s*(?:,|$)")

#: State that names an authority rather than a balance: `isVault`, `isMinter`,
#: `authorized`, `whitelisted`, `operators`, plus the OZ/role granting calls.
_AUTHORITY_WRITE_RE = re.compile(
    r"\b(?:is|has)[A-Z]\w*\s*\[[^\]]*\]\s*=|"
    r"\b(?:authoriz|whitelist|allowlist|operator|minter|admin|owner|guardian)\w*"
    r"\s*\[[^\]]*\]\s*=|"
    r"\b(?:grantRole|_grantRole|_setupRole|transferOwnership|_transferOwnership|"
    r"setMinter|addMinter|addOperator)\s*\(",
    re.IGNORECASE)

#: Value assigned or moved to a named recipient.
#
# The verb list used to hold only the *entry* half — `mint`/`_mint` but no
# `burn`, `redeem` or `withdraw` — which made the pass see a vault's deposits
# and not its exits. On TCGVaultStakingVault, `deposit(assets, receiver)` was
# flagged because its body calls `super.mint(shares, receiver)`, while the
# mirror-image `withdraw(assets, receiver, owner)` was silent because its body
# delegates to `super.redeem(...)` and no verb here matched. Both are unguarded,
# both hand value to a caller-chosen `receiver`, so the pass reported one shape
# and hid its twin — and the exit side is exactly where allowance/ownership
# confusion lives (`burnFrom`, `withdrawFrom`, `redeem(shares, to, owner)`).
# The sibling `_VALUE_MOVE_RE` in `pause_coverage_scan` was symmetric all along.
# (#3561)
_VALUE_MOVE_RE = re.compile(
    r"\b(?:safeTransfer|transfer|transferFrom|safeTransferFrom|mint|_mint|"
    r"burn|_burn|redeem|withdraw|_withdraw|"
    r"sendValue)\s*\(|\.call\s*\{")


def _guarded_header(header: str) -> bool:
    """True when a function header carries any access-control modifier."""
    return bool(
        _MODIFIER_TOKEN_PATTERN.search(header)
        or re.search(r"\bonly[A-Z]\w*\b", header)
        or re.search(r"\b(?:initializer|reinitializer)\b", header)
    )


def evm_missing_auth_functions(text: str) -> list[str]:
    """External/public functions that grant authority or assign value to a
    caller-supplied address, with no access-control guard. Pure. (#3561)

    Sink-anchored deliberately: "mutates state" would flag every deposit and
    swap in the protocol, which is how a detector earns being ignored. The
    anchor is the *caller-chosen recipient* — the shape shared by every function
    this pass exists to catch.
    """
    found: list[str] = []
    for m in _EXT_FUNC_RE.finditer(text or ""):
        name, params, header = m.group(1), m.group(2), m.group(3)
        if _NON_EXTERNAL_VISIBILITY_RE.search(header):
            continue
        if re.search(r"\b(?:view|pure)\b", header) or _guarded_header(header):
            continue
        body = _function_body_from(text, m.start())
        if not body or _INLINE_AUTH_PATTERN.search(body):
            continue
        grants_authority = bool(_AUTHORITY_WRITE_RE.search(body))
        # A caller-named recipient: an `address` parameter that the body then
        # writes state with or moves value to. `msg.sender` as the recipient is
        # the safe shape and never matches, since it is not a parameter.
        addr_params = [
            g for g in _ADDR_PARAM_RE.findall(params or "") if g not in ("payable",)
        ]
        names_recipient = any(
            re.search(rf"\b{re.escape(p)}\b", body)
            and (re.search(rf"\[\s*{re.escape(p)}\s*\]\s*[-+]?=", body)
                 or re.search(rf"\(\s*{re.escape(p)}\s*[,)]", body)
                 and _VALUE_MOVE_RE.search(body))
            for p in addr_params
        )
        if (grants_authority or names_recipient) and name not in found:
            found.append(name)
    return found


# ── What the actor extractor cannot see (#3698) ─────────────────────────────
#
# Every discovery path in `_build_actors` keys off a NAME: an access-control
# modifier, a `*_ROLE` constant, an upgrade/timelock/pause keyword. A protocol
# whose authorization is written some other way is therefore invisible to it,
# and `actors.json` said nothing about that — `coverageLimitation` was `""`
# whenever a source file had been read, which downstream reads as "the actor
# model is complete".
#
# The ERC-4337 EntryPoint is the case that exposed it: an ownerless, adminless
# singleton whose five mutually-distrusting roles are established by an in-body
# `msg.sender` comparison (`require(msg.sender == address(this))`) or by
# calldata field position (`userOp.sender` is the account,
# `paymasterAndData[0:20]` the paymaster, `initCode[0:20]` the factory,
# `beneficiary` a bare parameter). The scan found exactly one actor — `owner`,
# from the `BasePaymaster` reference base class the target ships for
# integrators — and declared no limitation, so Phase 2 modelled a principal-
# agent attack by an owner the audited contract does not have.
#
# Teaching the extractor those shapes is a design change with its own
# precision question. Saying that it cannot see them is not: the disclosure
# below is emitted whenever the EVM path runs, because it is unconditionally
# true of a name-driven extractor, and it is quantified with the functions that
# actually do authorize by sender comparison so a reader can go look.

#: A direct `msg.sender` comparison in a function body, in either operand
#: order. Deliberately narrower than `_INLINE_AUTH_PATTERN`, which also matches
#: `hasRole(` / `_checkRole` — those ARE discovered, as role actors.
_SENDER_COMPARE_RE = re.compile(
    r"msg\.sender\s*[=!]=|[=!]=\s*msg\.sender\b")


def evm_sender_compare_functions(text: str) -> list[str]:
    """Functions that authorize by comparing ``msg.sender`` in their body and
    carry no access-control modifier. Pure. (#3698)

    These are real privilege boundaries that `_build_actors` cannot represent,
    because it discovers actors from modifier and role NAMES. Counting them is
    a disclosure, not a finding: nothing here is reported as a vulnerability.
    """
    found: list[str] = []
    for m in _EXT_FUNC_RE.finditer(text or ""):
        name, header = m.group(1), m.group(3)
        if _guarded_header(header):
            continue
        body = _function_body_from(text, m.start())
        if not body or not _SENDER_COMPARE_RE.search(body):
            continue
        if name not in found:
            found.append(name)
    return found


#: Emitted on every EVM control-plane scan. `actors` is a list of what the
#: extractor could NAME, and an empty or modifier-only list is UNKNOWN rather
#: than "there are no other actors". (#3698)
ACTOR_DISCOVERY_LIMITATION = (
    "actors are discovered by name: access-control modifiers, *_ROLE "
    "constants, and upgrade/timelock/pause keywords. A role established by an "
    "in-body msg.sender comparison, or by calldata field position (a "
    "caller-supplied address the protocol treats as a role), is NOT modelled. "
    "A short or modifier-only actor list is UNKNOWN, not 'the protocol has no "
    "other actors'. Check the actor list against the protocol's own role "
    "vocabulary before Phase 2 consumes it."
)


#: The Soroban half of the same disclosure. That path discovers actors from
#: `require_auth` call sites, `is_/only_/check_/assert_` admin-check NAMES and
#: upgrade/pause keywords, and it set `coverageLimitation` nowhere at all — not
#: even for the "no source file was read" case the EVM path already covered.
#: Same defect, second copy. (#3698)
SOROBAN_ACTOR_DISCOVERY_LIMITATION = (
    "actors are discovered by name: require_auth call sites, admin-check "
    "helpers (is_*/only_*/check_*/assert_*), and upgrade/pause keywords. A "
    "role established by an inline address comparison, or carried in a "
    "caller-supplied argument, is NOT modelled. A short actor list is "
    "UNKNOWN, not 'the contract has no other actors'."
)


def _actor_coverage_limitation(
    source_files_read: int,
    sender_compare_fns: list[str],
    actors: list[Actor],
) -> str:
    """The honest coverage note for ``actors.json``. Pure. (#3698)"""
    parts: list[str] = []
    if not source_files_read:
        parts.append(
            "missingAuthFunctions was not computed: no in-scope source file "
            "was read. Empty is UNKNOWN, not clean"
        )
    parts.append(ACTOR_DISCOVERY_LIMITATION)
    if sender_compare_fns:
        shown = ", ".join(sorted(sender_compare_fns)[:8])
        more = "" if len(sender_compare_fns) <= 8 else ", …"
        parts.append(
            f"{len(sender_compare_fns)} function(s) authorize by a direct "
            f"msg.sender comparison with no modifier and so appear under no "
            f"actor: {shown}{more}."
        )
    named = [a.name for a in actors]
    if named and all(a.type != "scope-defined" for a in actors):
        parts.append(
            f"No actor came from scope.json; every one of {named} was inferred "
            f"from source. An actor found only in a base or reference contract "
            f"may not be a role of the in-scope system at all."
        )
    return " ".join(parts)


def _strip_cfg_test_modules(text: str) -> str:
    """Remove ``#[cfg(test)] mod <name> { ... }`` blocks by brace-matching the
    body, so non-test code *after* an inline test module is preserved rather than
    deleted to EOF by a greedy ``.*`` (#943)."""
    pattern = re.compile(r"#\[cfg\(test\)\]\s*mod\s+\w+\s*\{")
    out: list[str] = []
    pos = 0
    for m in pattern.finditer(text):
        if m.start() < pos:
            continue  # inside a span already removed
        out.append(text[pos:m.start()])
        depth, i = 0, m.end() - 1  # i at the opening '{'
        while i < len(text):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    i += 1
                    break
            i += 1
        pos = i
    out.append(text[pos:])
    return "".join(out)


# ── source scanning ────────────────────────────────────────────────────────

def _scan_file(path: Path, rel: str) -> _FileScanResult:
    """Scan a single Solidity file for control-plane patterns."""
    result = _FileScanResult(path=rel)
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return result

    # Modifiers used
    for m in MODIFIER_PATTERN.finditer(text):
        mod = m.group(1)
        if mod not in result.modifiers_found:
            result.modifiers_found.append(mod)

    # Setters (the configuration surface). Each is surfaced downstream: a guarded
    # setter is credited to its actor via guarded_functions, an unguarded one is
    # reported as an unprotected-setter boundary (below). The aggregate list is a
    # recorded scan signal (asserted by tests). (#1778)
    for m in SETTER_PATTERN.finditer(text):
        result.setters.append(m.group(1))

    # Initializers
    for m in INIT_PATTERN.finditer(text):
        result.initializers.append(m.group(1))

    # Emergency/pause
    for m in EMERGENCY_PATTERN.finditer(text):
        token = m.group(1).lower()
        if token not in result.emergency_functions:
            result.emergency_functions.append(token)

    # State-changing *declared* function names, so the fund-movement claim below
    # can be scoped to real privileged entry points. EMERGENCY_PATTERN runs over
    # the whole file — comments, locals, `internal pure` helpers — which is fine
    # for "does this contract have a pause concept" but not for "who can move
    # funds in an emergency". (#3306)
    for fm in FUNC_HEADER_PATTERN.finditer(text):
        tail = fm.group(2) or ""
        if re.search(r"\b(view|pure)\b", tail):
            continue
        result.state_changing_functions.append(fm.group(1).lower())
        # An in-body authorization check guards just as well as a modifier, and
        # the rescue filter needs both or it calls a hand-rolled
        # `require(msg.sender == owner)` unguarded. (#3631)
        body = _function_body_from(text, fm.start())
        if body and _INLINE_AUTH_PATTERN.search(body):
            result.inline_auth_functions.append(fm.group(1))

    # Timelock
    if TIMELOCK_PATTERN.search(text):
        result.timelock_present = True

    # Role definitions
    for m in ROLE_DEF_PATTERN.finditer(text):
        result.roles_defined.append(m.group(1))

    # Role management
    if ROLE_MGMT_PATTERN.search(text):
        result.role_mgmt_present = True

    # Guarded functions (function name → modifier). Capture ALL access modifiers
    # in the header so a real modifier isn't lost behind a leading whenNotPaused.
    for m in FUNC_HEADER_PATTERN.finditer(text):
        fname = m.group(1)
        header = m.group(2)
        seen_mods: set[str] = set()
        for mm in _MODIFIER_TOKEN_PATTERN.finditer(header):
            mod = mm.group(0)
            if mod not in seen_mods:
                seen_mods.add(mod)
                result.guarded_functions.append((fname, mod))

    # Role-specific guarded functions: onlyRole(<ROLE>) → (func, ROLE) (#941)
    for m in FUNC_WITH_ROLE_PATTERN.finditer(text):
        result.role_guarded_functions.append((m.group(1), m.group(2)))

    # Project-specific onlyX modifiers: the declared modifiers and the functions
    # that carry them, so a bespoke auth model (onlyDAO/onlyPOOLS/…) becomes
    # actors instead of vanishing. Only names NOT already covered by the generic
    # MODIFIER_ACTORS map are recorded here.
    for m in CUSTOM_MODIFIER_DECL_PATTERN.finditer(text):
        mod = m.group(1)
        if mod not in MODIFIER_ACTORS and mod not in result.custom_modifiers:
            result.custom_modifiers.append(mod)
    for m in FUNC_WITH_NAMED_ONLY_MOD_PATTERN.finditer(text):
        fname, mod = m.group(1), m.group(2)
        if mod not in MODIFIER_ACTORS:
            result.custom_guarded_functions.append((fname, mod))

    # EVM upgrade authority present? (#942)
    if EVM_UPGRADE_PATTERN.search(text):
        result.upgrade_present = True

    # Unprotected setters: a set*/update*/change* function with a body but no
    # access-control guard — no recognised access-control modifier, no
    # project-specific onlyX modifier, and no inline sender/role check. These
    # are the missing-access-control class and must be surfaced, not attributed
    # to whatever privileged actor happens to share the file. (#899)
    #
    # A `whenNotPaused`-only setter is NOT protected: whenNotPaused maps to the
    # synthetic `_pauser` actor (a pause-state gate, not access control), so it
    # is excluded from the guarded set here — otherwise an anyone-callable setter
    # that merely carries `whenNotPaused` would be silently dropped. (#1778)
    # Keyed by (function, enclosing contract) so a guard in one contract cannot
    # silence a same-named permissionless setter in another. (#2993)
    guarded_names = {
        (f, _contract_of_function(text, f))
        for f, mod in result.guarded_functions
        if MODIFIER_ACTORS.get(mod) != "_pauser"
    }
    # Project-specific onlyX modifiers (not in MODIFIER_ACTORS) still guard the
    # function; don't flag those as unprotected. (#1778)
    only_guarded = {
        (m.group(1), _enclosing_contract(text, m.start()))
        for m in FUNC_WITH_ONLY_MOD_PATTERN.finditer(text)
    }
    auth_helpers = evm_auth_check_helpers(text)
    for m in SETTER_PATTERN.finditer(text):
        name = m.group(1)
        # `guarded_names` / `only_guarded` are collected across the WHOLE file
        # with no contract scoping, so a genuinely permissionless setter was
        # skipped whenever any other contract in the same file happened to guard
        # a function of that name. Require the guard to sit in the same contract
        # as the setter. (#2993)
        contract_here = _enclosing_contract(text, m.start())
        if (
            (name, contract_here) in guarded_names
            or (name, contract_here) in only_guarded
            or name in result.unprotected_setters
        ):
            continue
        # An `internal` / `private` setter cannot be reached by any external
        # caller, so reporting it as "anyone → X — unprotected setter" is a false
        # positive that crowds out the real ones. (#2793)
        header = text[m.start():text.find("{", m.start()) + 1] if "{" in text[m.start():] else ""
        if _NON_EXTERNAL_VISIBILITY_RE.search(header):
            continue
        body = _function_body_from(text, m.start())
        if not body or _INLINE_AUTH_PATTERN.search(body):
            continue
        # …or an access check invoked as an internal helper call. (#3777)
        if calls_auth_check_helper(body, auth_helpers):
            continue
        result.unprotected_setters.append(name)

    # Reentrancy guards
    for m in REENTRANCY_GUARD_PATTERN.finditer(text):
        token = m.group(1)
        if token not in result.reentrancy_guards:
            result.reentrancy_guards.append(token)

    # Immutable variables
    for m in IMMUTABLE_PATTERN.finditer(text):
        var_name = m.group(2)
        if var_name not in result.immutables:
            result.immutables.append(var_name)

    # CREATE2 / factory / metamorphic — one pass sets both create2_present and
    # selfdestruct_present from every match.
    for m2 in CREATE2_PATTERN.finditer(text):
        t = (m2.group(1) or "").lower()
        if t == "selfdestruct":
            result.selfdestruct_present = True
        elif t in ("create2", "") or "salt" in (m2.group(0) or ""):
            result.create2_present = True

    # Transient storage (EIP-1153)
    if TRANSIENT_STORAGE_PATTERN.search(text):
        result.transient_storage = True

    # Role setup in constructor/initializer
    if ROLE_SETUP_PATTERN.search(text):
        result.role_setup_in_init = True
    if DEFAULT_ADMIN_ROLE_PATTERN.search(text):
        result.default_admin_role_assigned = True

    # Timelock bypass risks
    for m in TIMELOCK_ZERO_DELAY_PATTERN.finditer(text):
        token = m.group(0).strip()
        if token not in result.timelock_bypass_risks:
            result.timelock_bypass_risks.append(token)

    # ecrecover zero-address check — scope the guard to the function containing
    # each ecrecover call, so an unrelated `!= address(0)` elsewhere or an
    # ECDSA.recover mention in another function does not suppress a genuinely
    # unchecked ecrecover. (#901)
    for em in ECRECOVER_PATTERN.finditer(text):
        result.ecrecover_used = True
        body = _enclosing_function_body(text, em.start())
        if ECRECOVER_ZERO_CHECK_PATTERN.search(body):
            result.ecrecover_zero_checked = True
        else:
            result.ecrecover_unchecked = True

    return result


def _scan_all_files(
    source_files: list[Path], repo: Path
) -> list[_FileScanResult]:
    """Scan all source files and return results."""
    results = []
    for f in source_files:
        rel = str(f.relative_to(repo))
        results.append(_scan_file(f, rel))
    return results


# ── actor assembly ──────────────────────────────────────────────────────────

def _build_actors(
    scan_results: list[_FileScanResult], scope_actors: list[dict]
) -> list[Actor]:
    """
    Assemble the actor list from scan results, merging powers per actor.
    """
    actor_map: dict[str, Actor] = {}

    # Seed from scope.json actors
    for sa in scope_actors:
        if not isinstance(sa, dict):
            continue
        # `sa.get("name", "")` still returns None when the key is present-but-null
        # → `.lower()` would crash; coerce with `or ""`. (#1778)
        name = (sa.get("name") or "").lower()
        if name:
            actor_map[name] = Actor(
                name=name,
                trustLevel=sa.get("trustLevel", ""),
                # `list(None)` raises when the key is PRESENT with a JSON null —
                # a shape a hand-written scope.json really produces, and one the
                # sibling `name` field was already hardened against. (#2796)
                powers=_declared_powers(sa),
                type="scope-defined",
            )

    # Discover actors from modifiers
    for res in scan_results:
        for mod in res.modifiers_found:
            actor_name = MODIFIER_ACTORS.get(mod, "")
            if not actor_name or actor_name == "_pauser":
                continue
            if actor_name not in actor_map:
                actor_map[actor_name] = Actor(
                    name=actor_name, instant=True, type="modifier-discovered"
                )

        # Discover actors from role definitions
        for role in res.roles_defined:
            # Convert KEEPER_ROLE → keeper, ADMIN_ROLE → admin
            name = role.replace("_ROLE", "").replace("_", "-").lower()
            if name and name not in actor_map:
                actor_map[name] = Actor(
                    name=name, instant=True, type="role-discovered"
                )

    # Discover actors from project-specific onlyX modifiers (declared in-source).
    # A bespoke `modifier onlyDAO()` → the `dao` actor, with each function it
    # guards attributed as a power. Gate on the declared set so a stray `onlyFoo`
    # token that is not a real modifier never fabricates an actor.
    declared_custom = {
        mod for res in scan_results for mod in res.custom_modifiers
    }
    if declared_custom:
        for res in scan_results:
            for func_name, mod in res.custom_guarded_functions:
                if mod not in declared_custom:
                    continue
                actor_name = _modifier_to_actor(mod)
                if not actor_name:
                    continue
                if actor_name not in actor_map:
                    actor_map[actor_name] = Actor(
                        name=actor_name, instant=True,
                        type="modifier-discovered",
                    )
                power = f"{func_name} ({res.path})"
                if power not in actor_map[actor_name].powers:
                    actor_map[actor_name].powers.append(power)
                actor_map[actor_name].enforcedBy[power] = mod
        # Seed an actor for every declared custom modifier even if no function
        # could be tied to it, so the role is still visible in the actor map.
        for mod in sorted(declared_custom):
            actor_name = _modifier_to_actor(mod)
            if actor_name and actor_name not in actor_map:
                actor_map[actor_name] = Actor(
                    name=actor_name, instant=True, type="modifier-discovered",
                )

    # Role-specific attribution: onlyRole(MINTER_ROLE) → the minter actor, not a
    # generic "role-based" bucket. Handle these first so the generic onlyRole
    # attribution below can skip them. (#941)
    role_handled: set[tuple[str, str]] = set()
    for res in scan_results:
        for func_name, role_const in res.role_guarded_functions:
            actor_name = _role_to_actor(role_const)
            if not actor_name:
                continue
            if actor_name not in actor_map:
                actor_map[actor_name] = Actor(
                    name=actor_name, instant=True, type="role-discovered"
                )
            power = f"{func_name} ({res.path})"
            if power not in actor_map[actor_name].powers:
                actor_map[actor_name].powers.append(power)
            actor_map[actor_name].enforcedBy[power] = f"onlyRole({role_const})"
            role_handled.add((func_name, res.path))

    # Assign powers from guarded functions
    for res in scan_results:
        for func_name, mod in res.guarded_functions:
            # onlyRole functions attributed to a specific role are already done.
            if mod == "onlyRole" and (func_name, res.path) in role_handled:
                continue
            actor_name = MODIFIER_ACTORS.get(mod, "")
            if actor_name and actor_name != "_pauser" and actor_name in actor_map:
                power = f"{func_name} ({res.path})"
                if power not in actor_map[actor_name].powers:
                    actor_map[actor_name].powers.append(power)
                actor_map[actor_name].enforcedBy[power] = mod

        # NOTE: setters are NOT bulk-attributed to a file's first modifier actor
        # (#899) — a guarded setter is already credited via guarded_functions
        # above, and a modifier-less setter is surfaced as an unprotected-setter
        # boundary in _detect_trust_boundaries, not silently owned by a
        # privileged actor that merely shares the file.

    # EVM upgrade authority: attribute the implementation-upgrade power to the
    # actor guarding the upgrade hook, or a generic upgrader if unguarded. (#942)
    for res in scan_results:
        if not res.upgrade_present:
            continue
        upgrade_actor = ""
        for func_name, mod in res.guarded_functions:
            if _UPGRADE_FUNC_RE.search(func_name):
                a = MODIFIER_ACTORS.get(mod, "")
                if a and a != "_pauser":
                    upgrade_actor = a
                    break
        if not upgrade_actor:
            upgrade_actor = "upgrader"
        if upgrade_actor not in actor_map:
            actor_map[upgrade_actor] = Actor(
                name=upgrade_actor, instant=True, type="upgrade-discovered"
            )
        power = f"upgrade implementation ({res.path})"
        if power not in actor_map[upgrade_actor].powers:
            actor_map[upgrade_actor].powers.append(power)

    # Mark timelock presence
    has_timelock = any(r.timelock_present for r in scan_results)
    if has_timelock and "timelock" not in actor_map:
        actor_map["timelock"] = Actor(
            name="timelock",
            timelocked=True,
            instant=False,
            type="timelock-discovered",
        )

    # Mark pause capability. Emergency tokens contain (not equal) "pause" —
    # e.g. "pauseall", "setpaused" — so test by substring. (#1778)
    has_pause = any(
        "pause" in fn for r in scan_results for fn in r.emergency_functions
    )
    # `EMERGENCY_PATTERN` deliberately collects `emergency*` / `rescue*` /
    # `sweep*` / `recover*` alongside pause, but every consumer only tested for
    # "pause" — so an admin fund-drain surface (`emergencyWithdraw`,
    # `rescueTokens`, `sweepTokens`) was recorded per-file and then dropped: no
    # actor gained the power and no trust boundary named it. (#2996)
    rescue_fns = _rescue_function_names(scan_results)
    if rescue_fns:
        holder = next(
            (a for n, a in actor_map.items()
             if n not in ("_pauser",) and a.type != "scope-defined"),
            None,
        ) or actor_map.get("_rescuer")
        if holder is None:
            holder = Actor(name="_rescuer", type="emergency-discovered")
            actor_map["_rescuer"] = holder
        power = (
            "emergency fund movement: " + ", ".join(rescue_fns[:8])
            + ("…" if len(rescue_fns) > 8 else "")
        )
        if power not in holder.powers:
            holder.powers.append(power)

    if has_pause:
        # Find whoever has the pause power from guarded functions
        pause_assigned = False
        for res in scan_results:
            for func_name, mod in res.guarded_functions:
                if "pause" in func_name.lower():
                    actor_name = MODIFIER_ACTORS.get(mod, "")
                    if actor_name and actor_name != "_pauser" and actor_name in actor_map:
                        power = f"pause/unpause ({res.path})"
                        if power not in actor_map[actor_name].powers:
                            actor_map[actor_name].powers.append(power)
                        pause_assigned = True
        if not pause_assigned:
            # The power used to be appended to `next(iter(actor_map.values()))`
            # — the first actor in dict INSERTION order, which is whatever the
            # filesystem walk happened to yield first and may be an untrusted or
            # entirely unrelated actor. Attributing an emergency capability to
            # the wrong party is worse than recording it as unattributed, so it
            # goes to a dedicated `_pauser` actor instead. (#2801)
            pauser = actor_map.get("_pauser")
            if pauser is None:
                pauser = Actor(name="_pauser", type="pause-discovered")
                actor_map["_pauser"] = pauser
            power = (
                "pause/unpause (pause mechanism present; no guarded pause "
                "function found, so the holder is unattributed)"
            )
            if power not in pauser.powers:
                pauser.powers.append(power)

    return sorted(actor_map.values(), key=lambda a: a.name)


# ── auth model detection ───────────────────────────────────────────────────

def _detect_auth_model(scan_results: list[_FileScanResult]) -> str:
    """Determine the overall authorization model."""
    has_roles = any(r.roles_defined for r in scan_results)
    has_role_mgmt = any(r.role_mgmt_present for r in scan_results)
    has_ownable = any("onlyOwner" in r.modifiers_found for r in scan_results)
    has_timelock = any(r.timelock_present for r in scan_results)
    custom_mods = sorted({m for r in scan_results for m in r.custom_modifiers})

    parts = []
    if has_roles or has_role_mgmt:
        parts.append("AccessControl (role-based)")
    if has_ownable:
        parts.append("Ownable")
    if has_timelock:
        parts.append("Timelocked")
    # A hand-rolled onlyX modifier set is a real authorization model — surface
    # it rather than reporting "none detected" on a role-gated protocol.
    if custom_mods:
        shown = ", ".join(custom_mods[:8]) + ("…" if len(custom_mods) > 8 else "")
        parts.append(f"custom role modifiers ({shown})")
    if not parts:
        parts.append("none detected")

    return " + ".join(parts)


# ── trust boundary detection ───────────────────────────────────────────────

def _detect_trust_boundaries(
    scan_results: list[_FileScanResult], actors: list[Actor]
) -> list[str]:
    """Identify trust boundaries from actor powers and patterns."""
    boundaries: list[str] = []

    actor_names = {a.name for a in actors}

    if "owner" in actor_names or "admin" in actor_names:
        boundaries.append("admin to protocol (privileged configuration)")
    if "keeper" in actor_names or "operator" in actor_names:
        boundaries.append("keeper/operator to protocol (automated operations)")
    if any("onlyRole" in r.modifiers_found for r in scan_results):
        boundaries.append("role-gated to protocol (role-based access)")

    # Unprotected setters — the missing-access-control class (#899).
    for res in scan_results:
        for s in res.unprotected_setters:
            boundaries.append(
                f"anyone to {s} ({res.path}): unprotected setter, "
                f"no access-control modifier"
            )

    # Emergency tokens contain (not equal) "pause" — test by substring. (#1778)
    has_pause = any(
        "pause" in fn for r in scan_results for fn in r.emergency_functions
    )
    if has_pause:
        boundaries.append("emergency to protocol (pause/unpause)")

    has_init = any(r.initializers for r in scan_results)
    if has_init:
        boundaries.append("deployer to protocol (initialization)")

    has_timelock = any(r.timelock_present for r in scan_results)
    if has_timelock:
        boundaries.append("timelock to protocol (delayed execution)")

    # EVM upgrade authority (#942).
    if any(r.upgrade_present for r in scan_results):
        boundaries.append("upgrader to protocol (implementation upgrade)")

    has_create2 = any(r.create2_present for r in scan_results)
    if has_create2:
        boundaries.append("factory to child contracts (CREATE2 deterministic deployment)")

    # Additional per-file risk signals — collected by _scan_file but previously
    # never surfaced downstream. (#1778)
    if any(r.selfdestruct_present for r in scan_results):
        boundaries.append(
            "selfdestruct to contract (self-destruct present: fund-loss / metamorphic risk)"
        )
    if any(r.transient_storage for r in scan_results):
        boundaries.append(
            "transient storage to contract (EIP-1153 tstore/tload: transient cross-call state)"
        )
    if any(r.reentrancy_guards for r in scan_results):
        boundaries.append(
            "reentrancy guard to contract (nonReentrant / ReentrancyGuard present)"
        )
    if any(r.immutables for r in scan_results):
        n_immutable = sum(len(r.immutables) for r in scan_results)
        boundaries.append(
            f"immutable config to contract ({n_immutable} immutable variable(s) fixed at construction)"
        )

    # Role misconfiguration (2.6): roles managed but DEFAULT_ADMIN_ROLE not assigned
    has_role_mgmt = any(r.role_mgmt_present or r.role_setup_in_init for r in scan_results)
    has_default_admin = any(r.default_admin_role_assigned for r in scan_results)
    if has_role_mgmt and not has_default_admin:
        boundaries.append("role misconfiguration: DEFAULT_ADMIN_ROLE not explicitly assigned")

    # Timelock bypass (2.7): timelock present but delay can be set to 0
    has_timelock_bypass = any(r.timelock_bypass_risks for r in scan_results)
    if has_timelock and has_timelock_bypass:
        bypass_details = [risk for r in scan_results for risk in r.timelock_bypass_risks]
        boundaries.append(f"timelock bypass risk: delay may be set to 0 ({', '.join(bypass_details)})")

    # ecrecover zero-address (2.8): flag when any ecrecover call's own function
    # lacks an address(0) guard (per-call scoped, not file-global). (#901)
    if any(r.ecrecover_unchecked for r in scan_results):
        boundaries.append("signature to ecrecover without address(0) check")

    # Emergency fund-movement surface: collected by EMERGENCY_PATTERN but never
    # surfaced by any consumer, so an admin drain path was invisible. (#2996)
    rescue_fns = _rescue_function_names(scan_results)
    if rescue_fns:
        shown = ", ".join(rescue_fns[:6]) + ("…" if len(rescue_fns) > 6 else "")
        boundaries.append(
            f"privileged to emergency fund movement ({shown})")

    return boundaries


# ── optional tool runners ──────────────────────────────────────────────────

def _run_slither_printer(repo: Path, printer: str) -> str | None:
    """Run ``slither --print <printer>`` over EVERY Solidity project root.

    This used to be one ``slither .`` with ``cwd=repo``. On the staged
    multi-project target that reported it — 26 explorer-export trees under
    ``contracts/``, no build manifest anywhere — crytic-compile found no build
    system at the repo root, so the raw sidecar this phase saved read
    ``. analyzed (0 contracts)`` in full: not one contract's modifiers or
    ``msg.sender`` conditions were ever printed, on both printers, and nothing
    in ``actors.json`` said so. :func:`sweep_slither` runs the printer once per
    project root and falls back to per-file inside a root that compiles nothing,
    which is the only unit a manifest-less tree has. (#3774)
    """
    if not which("slither"):
        _log(f"slither not found, skipping {printer}")
        return None
    _log(f"slither --print {printer} (per project root)")
    sweep = sweep_slither(repo, ["--print", printer, "--no-fail"])
    if sweep.coverageLimitation:
        _log(f"{printer}: {sweep.coverageLimitation}")
    text = sweep.text()
    if sweep.coverageLimitation:
        text = f"=== coverage: {sweep.coverageLimitation} ===\n{text}"
    return text


def _run_surya_describe(repo: Path, source_root: Path) -> str | None:
    """Run surya describe on source contracts.

    The file list used to come from a raw ``source_root.rglob("*.sol")``, which
    bypasses every exclusion the phase already computed — so surya described
    tests, mocks, scripts and vendored `lib`/`node_modules` contracts, and their
    functions landed in the control-plane picture as if they were the target's.
    Reuse the already-filtered set. (#2999)
    """
    if not which("surya"):
        _log("surya not found, skipping")
        return None
    sol_files = _collect_source_files(repo, source_root)
    if not sol_files:
        return None
    _log("surya describe")
    r = run(
        ["surya", "describe"] + [str(f) for f in sol_files[:100]],  # cap file count
        cwd=repo,
        timeout=120,
    )
    return r.stdout or ""


# ── source root helper (reused from surface_scan) ──────────────────────────

_SOURCE_DIRS = ("src", "contracts", "solidity", "protocol")

#: Directory names that are never target source, matched at ANY depth. (#2806)
_EXCLUDED_SOURCE_DIRS = frozenset({
    "lib", "libs", "node_modules", "test", "tests", "mock", "mocks",
    "script", "scripts", "out", "cache", "artifacts", "forge-std",
})


def _find_source_root(repo: Path) -> Path:
    for d in _SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.sol")):
            return candidate
    return repo


def _find_source_root_rs(repo: Path) -> Path:
    """Locate the main Rust/Soroban source directory."""
    for d in _SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.rs")):
            return candidate
    # Soroban workspaces may have contracts/* layout
    for sub in ("contracts", "crates"):
        candidate = repo / sub
        if candidate.is_dir() and any(candidate.rglob("*.rs")):
            return candidate
    return repo


def _collect_source_files(repo: Path, source_root: Path) -> list[Path]:
    """Collect source .sol files, excluding tests and deps.

    Walks with ``os.walk(followlinks=False)`` and prunes excluded directories
    *before* descending, so a symlink cycle can't make the walk recurse
    unboundedly and a large ``lib``/``node_modules`` tree isn't traversed at all.
    The per-file filters below are unchanged, so the returned set matches the
    previous ``rglob`` behaviour for well-formed trees. (#1778)
    """
    # The walk always started at `repo`, so the `src`/`contracts`/… root
    # `_find_source_root` discovered was accepted and ignored — a repo with a
    # sibling `examples/` or a second contract tree was scanned whole. (#3002)
    root = source_root if source_root and Path(source_root).is_dir() else repo
    root = Path(root)

    source_files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        cur = Path(dirpath)
        # Prune dependency and test dirs at ANY depth. They used to be pruned
        # only at the repo root, so in a monorepo (`packages/*/node_modules`,
        # `packages/*/lib`) the whole dependency tree was walked AND scanned:
        # vendored contracts became actors and trust boundaries of the target.
        # (#2806)
        dirnames[:] = sorted(
            d for d in dirnames if d not in _EXCLUDED_SOURCE_DIRS)
        for fname in sorted(filenames):
            if not fname.endswith(".sol"):
                continue
            f = cur / fname
            parts = f.relative_to(root).parts
            if any(p in _EXCLUDED_SOURCE_DIRS for p in parts[:-1]):
                continue
            if f.name.endswith(".t.sol") or f.name.startswith("Test"):
                continue
            source_files.append(f)
    # `os.walk`/`os.scandir` order is filesystem-dependent and never sorted, and
    # that order feeds `actor_map` insertion order — so actors.json and
    # trustBoundaries came out in a different order on different machines and
    # every re-run produced a spurious artefact diff. (#3004)
    return sorted(source_files)


def _collect_rs_source_files(repo: Path) -> list[Path]:
    """Collect source .rs files, excluding tests, deps, and build artefacts.

    Walks with ``os.walk(followlinks=False)`` and prunes ``target`` and
    test/mock/examples dirs before descending, so a symlink cycle can't make the
    walk recurse unboundedly and a large ``target`` tree isn't traversed. The
    per-file filters are unchanged. (#1778)
    """
    excluded_dirs = ("target", "test", "tests", "mock", "mocks", "examples")
    source_files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
        cur = Path(dirpath)
        dirnames[:] = sorted(d for d in dirnames if d not in excluded_dirs)
        for fname in sorted(filenames):
            if not fname.endswith(".rs"):
                continue
            f = cur / fname
            parts = f.relative_to(repo).parts
            if "target" in parts:
                continue
            if any(p in ("test", "tests", "mock", "mocks", "examples") for p in parts):
                continue
            if f.name.startswith("test_") or f.name == "tests.rs":
                continue
            # Skip test modules inside src/ (inline #[cfg(test)] handled at scan time)
            source_files.append(f)
    return source_files


# ── Soroban / Rust control-plane patterns ──────────────────────────────────

# Soroban authorization primitives
SOROBAN_AUTH_PATTERN = re.compile(
    r"\b(require_auth|require_auth_for_args)\b",
)

# Generic Rust access-control patterns
RUST_ADMIN_CHECK_PATTERN = re.compile(
    r"\b(is_admin|is_owner|only_admin|only_owner|check_admin|check_owner"
    r"|assert_admin|assert_owner|has_role|check_role)\b",
)

# Soroban storage modifiers (persistent / temporary / instance)
SOROBAN_STORAGE_PATTERN = re.compile(
    r"\benv\.(storage)\(\)\.(persistent|temporary|instance)\(\)",
)

# Soroban initialisation (commonly `fn initialize(`)
SOROBAN_INIT_PATTERN = re.compile(
    r"fn\s+(initialize|init|setup)\s*\(",
    re.MULTILINE,
)

# Soroban setter functions (set_*, update_*, change_*)
SOROBAN_SETTER_PATTERN = re.compile(
    r"fn\s+(set_\w+|update_\w+|change_\w+)\s*\(",
    re.MULTILINE,
)

# Soroban pause / emergency patterns
SOROBAN_EMERGENCY_PATTERN = re.compile(
    r"\b(pause|unpause|emergency|is_paused|set_paused)\b",
    re.IGNORECASE,
)

# Soroban upgrade (Wasm update)
SOROBAN_UPGRADE_PATTERN = re.compile(
    r"\b(update_current_contract_wasm|deployer\(\)\.update_current_contract_wasm)\b",
)

# Soroban contract invocation (cross-contract calls)
SOROBAN_INVOKE_PATTERN = re.compile(
    r"\.invoke\s*\(|env\.invoke_contract\b",
)

# Soroban token trait and standard SEP-41
SOROBAN_TOKEN_PATTERN = re.compile(
    r"\b(StellarAssetClient|TokenClient|token::|SEP-?0?41)\b",
)

# Soroban Address type usage (privilege boundaries)
SOROBAN_ADDRESS_PATTERN = re.compile(r"\bAddress\b")

# Panic / unwrap in privileged paths (Rust-specific risk)
# The trailing `\b` sat after a NON-word character (`!`, `)`, `(`), so it only
# matched when the next character was a word character — which never happens
# after `panic!(`, `.unwrap()` or `.expect(`. The pattern could not match
# anything, so `panics_in_code` was 0 for every Soroban target. (#2811)
SOROBAN_PANIC_PATTERN = re.compile(
    r"\bpanic!\s*\(|\.unwrap\s*\(\s*\)|\.expect\s*\(",
)


@dataclass  # mutable builder: per-file accumulator filled in _scan_rs_file (#3226)
class _RsFileScanResult:
    path: str = ""
    auth_calls: list[str] = field(default_factory=list)
    admin_checks: list[str] = field(default_factory=list)
    setters: list[str] = field(default_factory=list)
    initializers: list[str] = field(default_factory=list)
    emergency_functions: list[str] = field(default_factory=list)
    upgrade_present: bool = False
    cross_contract_calls: int = 0
    token_interactions: bool = False
    panics_in_code: int = 0
    storage_types_used: list[str] = field(default_factory=list)
    address_params: int = 0


def _scan_rs_file(path: Path, rel: str) -> _RsFileScanResult:
    """Scan a single Rust/Soroban file for control-plane patterns."""
    result = _RsFileScanResult(path=rel)
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return result

    # Strip #[cfg(test)] modules (brace-matched, so code after them survives).
    text = _strip_cfg_test_modules(text)

    for m in SOROBAN_AUTH_PATTERN.finditer(text):
        result.auth_calls.append(m.group(1))

    for m in RUST_ADMIN_CHECK_PATTERN.finditer(text):
        if m.group(1) not in result.admin_checks:
            result.admin_checks.append(m.group(1))

    for m in SOROBAN_SETTER_PATTERN.finditer(text):
        result.setters.append(m.group(1))

    for m in SOROBAN_INIT_PATTERN.finditer(text):
        result.initializers.append(m.group(1))

    for m in SOROBAN_EMERGENCY_PATTERN.finditer(text):
        token = m.group(1).lower()
        if token not in result.emergency_functions:
            result.emergency_functions.append(token)

    if SOROBAN_UPGRADE_PATTERN.search(text):
        result.upgrade_present = True

    result.cross_contract_calls = len(SOROBAN_INVOKE_PATTERN.findall(text))

    if SOROBAN_TOKEN_PATTERN.search(text):
        result.token_interactions = True

    result.panics_in_code = len(SOROBAN_PANIC_PATTERN.findall(text))

    for m in SOROBAN_STORAGE_PATTERN.finditer(text):
        st = m.group(2)
        if st not in result.storage_types_used:
            result.storage_types_used.append(st)

    result.address_params = len(SOROBAN_ADDRESS_PATTERN.findall(text))

    return result


def _build_soroban_actors(
    scan_results: list[_RsFileScanResult], scope_actors: list[dict],
) -> list[Actor]:
    """Assemble actor list from Soroban scan results."""
    actor_map: dict[str, Actor] = {}

    for sa in scope_actors:
        if not isinstance(sa, dict):
            continue
        # Coerce a present-but-null name to "" so `.lower()` can't crash. (#1778)
        name = (sa.get("name") or "").lower()
        if name:
            actor_map[name] = Actor(
                name=name,
                trustLevel=sa.get("trustLevel", ""),
                # `list(None)` raises when the key is PRESENT with a JSON null —
                # a shape a hand-written scope.json really produces, and one the
                # sibling `name` field was already hardened against. (#2796)
                powers=_declared_powers(sa),
                type="scope-defined",
            )

    # Discover actors from auth patterns
    for res in scan_results:
        if res.auth_calls:
            if "contract-caller" not in actor_map:
                actor_map["contract-caller"] = Actor(
                    name="contract-caller",
                    instant=True,
                    type="auth-discovered",
                )
            for func in res.setters:
                power = f"{func} ({res.path})"
                if power not in actor_map["contract-caller"].powers:
                    actor_map["contract-caller"].powers.append(power)

        for check in res.admin_checks:
            role = check.replace("is_", "").replace("only_", "").replace("check_", "").replace("assert_", "")
            if role and role not in actor_map:
                actor_map[role] = Actor(
                    name=role, instant=True, type="admin-check-discovered",
                )
            if role in actor_map:
                for func in res.setters:
                    power = f"{func} ({res.path})"
                    if power not in actor_map[role].powers:
                        actor_map[role].powers.append(power)

    # Upgrade capability actor
    has_upgrade = any(r.upgrade_present for r in scan_results)
    if has_upgrade:
        if "upgrader" not in actor_map:
            actor_map["upgrader"] = Actor(
                name="upgrader", instant=True, type="upgrade-discovered",
            )
        for res in scan_results:
            if res.upgrade_present:
                power = f"update_current_contract_wasm ({res.path})"
                if power not in actor_map["upgrader"].powers:
                    actor_map["upgrader"].powers.append(power)

    # Pause capability
    # `"pause" in <list>` is EXACT membership, but SOROBAN_EMERGENCY_PATTERN
    # records tokens like `set_paused` / `unpause` / `is_paused` — the bare
    # token "pause" is rarely one of them, so pause was reported absent on
    # contracts that plainly have it. Test by substring, like the EVM branch
    # already does. (#2816)
    has_pause = any(
        "pause" in fn for res in scan_results for fn in res.emergency_functions)
    if has_pause:
        if "pauser" not in actor_map:
            actor_map["pauser"] = Actor(
                name="pauser", instant=True, type="emergency-discovered",
            )

    return sorted(actor_map.values(), key=lambda a: a.name)


def _detect_soroban_auth_model(scan_results: list[_RsFileScanResult]) -> str:
    """Determine the overall authorization model for Soroban contracts."""
    has_auth = any(r.auth_calls for r in scan_results)
    has_admin = any(r.admin_checks for r in scan_results)
    has_upgrade = any(r.upgrade_present for r in scan_results)

    parts: list[str] = []
    if has_auth:
        parts.append("Soroban require_auth")
    if has_admin:
        parts.append("admin-checked")
    if has_upgrade:
        parts.append("upgradeable")
    if not parts:
        parts.append("none detected")
    return " + ".join(parts)


def _detect_soroban_trust_boundaries(
    scan_results: list[_RsFileScanResult], actors: list[Actor],
) -> list[str]:
    """Identify trust boundaries from Soroban scan results."""
    boundaries: list[str] = []
    actor_names = {a.name for a in actors}

    if "admin" in actor_names or "owner" in actor_names:
        boundaries.append("admin to contract (privileged configuration)")

    has_auth = any(r.auth_calls for r in scan_results)
    if has_auth:
        boundaries.append("caller to contract (require_auth boundary)")

    has_init = any(r.initializers for r in scan_results)
    if has_init:
        boundaries.append("deployer to contract (initialization)")

    has_upgrade = any(r.upgrade_present for r in scan_results)
    if has_upgrade:
        boundaries.append("upgrader to contract (WASM code replacement)")

    has_cross = any(r.cross_contract_calls > 0 for r in scan_results)
    if has_cross:
        boundaries.append("contract to external contract (cross-contract invocations)")

    has_panic = any(r.panics_in_code > 0 for r in scan_results)
    if has_panic:
        total_panics = sum(r.panics_in_code for r in scan_results)
        boundaries.append(f"panic/unwrap risk: {total_panics} instances (DoS vector)")

    has_pause = any(   # substring, not exact membership (#2816)
        "pause" in fn for r in scan_results for fn in r.emergency_functions)
    if has_pause:
        boundaries.append("emergency to contract (pause/unpause)")

    return boundaries


# ── orchestration ───────────────────────────────────────────────────────────

def run_control_plane_scan(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    environment: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> Actors:
    """
    Execute Pass 2 Control-Plane Scan and return populated Actors.
    """
    # Detect Soroban with the same source precedence and substring test as
    # dependency_scan (scope.target.framework → fingerprint.framework), with
    # environment.framework kept as a fallback. Substring so a framework of e.g.
    # "soroban-sdk" still routes down the Soroban path. (#1778)
    framework = ((scope.get("target") or {}).get("framework") or "").lower()
    if not framework:
        framework = (fingerprint.get("framework") or "").lower()
    if not framework:
        framework = (environment.get("framework") or "").lower()
    is_soroban = "soroban" in framework

    if is_soroban:
        return _run_soroban_control_plane_scan(repo, scope, output_dir=output_dir)

    source_root = _find_source_root(repo)
    _log(f"source root: {source_root.relative_to(repo)}")

    # Collect source files, respecting inScope/outOfScope
    source_files = _collect_source_files(repo, source_root)
    in_scope: list[str] = scope.get("inScope", [])
    out_scope: list[str] = scope.get("outOfScope", [])
    if in_scope:
        source_files = [
            f for f in source_files
            if any(s in str(f.relative_to(repo)) for s in in_scope)
        ]
    if out_scope:
        source_files = [
            f for f in source_files
            if not any(s in str(f.relative_to(repo)) for s in out_scope)
        ]

    _log(f"scanning {len(source_files)} source files")

    # Scan all files
    scan_results = _scan_all_files(source_files, repo)

    # Build actors from scan + scope.json seed
    scope_actors = scope.get("actors", [])
    actors = _build_actors(scan_results, scope_actors)

    # Detect auth model
    auth_model = _detect_auth_model(scan_results)

    # Detect trust boundaries
    trust_boundaries = _detect_trust_boundaries(scan_results, actors)

    _log(f"actors discovered: {[a.name for a in actors]}")
    _log(f"auth model: {auth_model}")
    _log(f"trust boundaries: {len(trust_boundaries)}")

    # Optional tool runs (enrichment — does not change core results)
    if not skip_tools:
        save_raw(output_dir, "slither-vars-and-auth",
                 _run_slither_printer(repo, "vars-and-auth"))
        save_raw(output_dir, "slither-modifiers",
                 _run_slither_printer(repo, "modifiers"))
        save_raw(output_dir, "surya-describe", _run_surya_describe(repo, source_root))

    # #3561: this used to fall through to the dataclass default, so every EVM
    # target reported a definite `missingAuthFunctions: []` that downstream reads
    # as "every state-changing function is guarded".
    missing_auth: list[str] = []
    sender_compare: list[str] = []
    for f in source_files:
        try:
            text = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for fn in evm_missing_auth_functions(text):
            if fn not in missing_auth:
                missing_auth.append(fn)
        # Disclosure only — see `_actor_coverage_limitation`. (#3698)
        for fn in evm_sender_compare_functions(text):
            if fn not in sender_compare:
                sender_compare.append(fn)
    limitation = _actor_coverage_limitation(len(source_files), sender_compare, actors)
    _log(f"missing-auth functions: {len(missing_auth)}")
    _log(
        f"{len(sender_compare)} function(s) authorize by msg.sender comparison "
        f"and are not modelled as actors"
    )

    result = Actors(
        actors=actors,
        trustBoundaries=trust_boundaries,
        authModel=auth_model,
        missingAuthFunctions=missing_auth,
        coverageLimitation=limitation,
    )
    if jev.enabled():
        _apply_jev(repo, result, scan_results, source_files, output_dir)
    return result


def _apply_jev(
    repo: Path,
    result: Actors,
    scan_results: list[_FileScanResult],
    source_files: list[Path],
    output_dir: Path | None,
) -> None:
    """The typed-model passes over the control plane. Runs only with the key.

    Which actor holds each power (#3831), each actor's trust level (#3835),
    and how reachable each listed unguarded function is (#3840). Each keeps
    the table's value beside the answer; none drops an actor's power or a
    listed function.
    """
    from audit_core.phases.p1_fingerprinting import jev_p1

    notes: list[str] = []
    result.actors, note = jev_p1.assign_powers(
        repo, result.actors, source_files, _rescue_function_names(scan_results),
        output_dir=output_dir)
    notes.append(note)
    # After the powers settle, so the trust question sees the final powers.
    jev_p1.assign_trust_levels(repo, result.actors, source_files, output_dir=output_dir)

    # Each listed unguarded function keeps its place; the probability that an
    # unprivileged caller reaches its state write sits beside it. (#3840)
    candidates: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    for f in source_files:
        try:
            text = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for fn in evm_missing_auth_functions(text):
            if fn in result.missingAuthFunctions and fn not in seen:
                seen.add(fn)
                candidates.append(("missingAuthFunctions", fn, str(f.relative_to(repo))))
    for res in scan_results:
        for s in res.unprotected_setters:
            candidates.append(("unprotectedSetters", s, res.path))
    ranked = jev_p1.rank_unguarded(repo, candidates, output_dir=output_dir)
    if ranked:
        result.jev.update(ranked)
    if notes := [n for n in notes if n]:
        result.coverageLimitation = "; ".join([result.coverageLimitation, *notes]
                                              if result.coverageLimitation else notes)


def _run_soroban_control_plane_scan(
    repo: Path,
    scope: dict,
    *,
    output_dir: Path | None = None,
) -> Actors:
    """Execute control-plane scan for Soroban/Rust projects."""
    source_root = _find_source_root_rs(repo)
    _log(f"soroban source root: {source_root.relative_to(repo)}")

    source_files = _collect_rs_source_files(repo)
    in_scope: list[str] = scope.get("inScope", [])
    out_scope: list[str] = scope.get("outOfScope", [])
    if in_scope:
        source_files = [
            f for f in source_files
            if any(s in str(f.relative_to(repo)) for s in in_scope)
        ]
    if out_scope:
        source_files = [
            f for f in source_files
            if not any(s in str(f.relative_to(repo)) for s in out_scope)
        ]

    _log(f"scanning {len(source_files)} Rust source files")

    scan_results = [
        _scan_rs_file(f, str(f.relative_to(repo))) for f in source_files
    ]

    scope_actors = scope.get("actors", [])
    actors = _build_soroban_actors(scan_results, scope_actors)
    auth_model = _detect_soroban_auth_model(scan_results)
    trust_boundaries = _detect_soroban_trust_boundaries(scan_results, actors)

    # #[contractimpl] functions that mutate state / move value without a
    # require_auth call — feeds the Phase 2 missing-require_auth trust boundary
    # (which additionally gates on authModel mentioning require_auth). (#1268)
    #
    # `_scan_rs_file` strips `#[cfg(test)] mod … { … }` before analysing, but
    # this list re-read every file RAW — so a test module's helper functions
    # reappeared as production functions missing `require_auth`, seeding a
    # Phase-2 trust boundary from test code. Strip the same blocks here. (#3007)
    from audit_core.pack_api import PackUnavailable, pack_module
    missing_auth: list[str] = []
    limitation = ""
    try:
        source_file = pack_module("soroban", "detectors").SourceFile
        _sb = pack_module("soroban", "source")
    except PackUnavailable as exc:
        limitation = f"missing require_auth functions NOT MEASURED: {exc}"
        _log(limitation)
    else:
        sb_sources = []
        for f in source_files:
            try:
                sb_sources.append(source_file(
                    str(f.relative_to(repo)),
                    _strip_cfg_test_modules(f.read_text(errors="replace")),
                ))
            except OSError:
                continue
        missing_auth = _sb.missing_auth_functions(sb_sources)
        _log(f"missing require_auth functions: {missing_auth}")

    _log(f"actors discovered: {[a.name for a in actors]}")
    _log(f"auth model: {auth_model}")
    _log(f"trust boundaries: {len(trust_boundaries)}")

    # Save raw scan summary
    lines = [
        "=== Soroban Control-Plane Scan ===",
        f"Files scanned: {len(source_files)}",
        f"Auth calls: {sum(len(r.auth_calls) for r in scan_results)}",
        f"Admin checks: {sum(len(r.admin_checks) for r in scan_results)}",
        f"Setters: {sum(len(r.setters) for r in scan_results)}",
        f"Initializers: {sum(len(r.initializers) for r in scan_results)}",
        f"Upgrade present: {any(r.upgrade_present for r in scan_results)}",
        f"Cross-contract calls: {sum(r.cross_contract_calls for r in scan_results)}",
        f"Panics: {sum(r.panics_in_code for r in scan_results)}",
    ]
    save_raw(output_dir, "soroban-control-plane", "\n".join(lines))

    soroban_limitation = SOROBAN_ACTOR_DISCOVERY_LIMITATION
    if not source_files:
        soroban_limitation = (
            "missingAuthFunctions was not computed: no in-scope Rust source "
            "file was read. Empty is UNKNOWN, not clean. "
        ) + soroban_limitation
    if limitation:
        soroban_limitation = f"{limitation}. {soroban_limitation}"

    return Actors(
        actors=actors,
        trustBoundaries=trust_boundaries,
        authModel=auth_model,
        missingAuthFunctions=missing_auth,
        coverageLimitation=soroban_limitation,
    )
