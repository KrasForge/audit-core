"""
Phase 1.2.2 — Pass 2: Control-Plane Scan

Identifies privileged actors, access-control modifiers, setter functions,
pause/emergency mechanisms, initializers, and timelocks → actors.json
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from audit_core.models import Actor, Actors
from audit_core.runner import log, run, save_raw, which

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

# Initializers
INIT_PATTERN = re.compile(
    r"function\s+(initialize|__\w+_init(?:_unchained)?)\s*\(", re.MULTILINE
)

# Pause/emergency mechanisms
EMERGENCY_PATTERN = re.compile(
    r"\b(pause|unpause|emergency\w*|rescue\w*|sweep\w*|recover\w*)\b", re.IGNORECASE
)

# Timelock indicators
TIMELOCK_PATTERN = re.compile(
    r"\b(timelock|TimelockController|delay|queueTransaction|executeTransaction"
    r"|MINIMUM_DELAY|MAXIMUM_DELAY|eta\b|timeLock)\b",
    re.IGNORECASE,
)

# Role-based access control (OZ AccessControl / custom)
ROLE_DEF_PATTERN = re.compile(
    r"bytes32\s+(?:public\s+)?(?:constant\s+)?(\w*ROLE\w*)\s*=", re.MULTILINE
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
CREATE2_PATTERN = re.compile(
    r"\b(CREATE2|create2|SELFDESTRUCT|selfdestruct)\b|new\s+\w+\{[^}]*salt",
    re.MULTILINE,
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

# Function with modifier — capture function name + modifiers on same/next line
FUNC_WITH_MOD_PATTERN = re.compile(
    r"function\s+(\w+)\s*\([^)]*\)\s*(?:external|public|internal|private)?"
    r"[^{;]*?(\b(?:" + "|".join(re.escape(m) for m in MODIFIER_ACTORS) + r")\b)"
    r"[^{;]*[{;]",
    re.MULTILINE | re.DOTALL,
)


# ── per-file scan result ───────────────────────────────────────────────────

@dataclass
class _FileScanResult:
    path: str = ""
    modifiers_found: list[str] = field(default_factory=list)
    setters: list[str] = field(default_factory=list)
    initializers: list[str] = field(default_factory=list)
    emergency_functions: list[str] = field(default_factory=list)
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

    # Setters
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

    # Timelock
    if TIMELOCK_PATTERN.search(text):
        result.timelock_present = True

    # Role definitions
    for m in ROLE_DEF_PATTERN.finditer(text):
        result.roles_defined.append(m.group(1))

    # Role management
    if ROLE_MGMT_PATTERN.search(text):
        result.role_mgmt_present = True

    # Guarded functions (function name → modifier)
    for m in FUNC_WITH_MOD_PATTERN.finditer(text):
        result.guarded_functions.append((m.group(1), m.group(2)))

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

    # CREATE2 / factory / metamorphic
    c2_match = CREATE2_PATTERN.search(text)
    if c2_match:
        token = (c2_match.group(1) or "").lower()
        if token in ("create2", ""):
            result.create2_present = True
        if token == "selfdestruct":
            result.selfdestruct_present = True
        else:
            result.create2_present = True
    # Full scan for both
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

    # ecrecover zero-address check
    if ECRECOVER_PATTERN.search(text):
        result.ecrecover_used = True
        if ECRECOVER_ZERO_CHECK_PATTERN.search(text):
            result.ecrecover_zero_checked = True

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
        name = sa.get("name", "").lower()
        if name:
            actor_map[name] = Actor(
                name=name,
                trustLevel=sa.get("trustLevel", ""),
                powers=list(sa.get("powers", [])),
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

    # Assign powers from guarded functions
    for res in scan_results:
        for func_name, mod in res.guarded_functions:
            actor_name = MODIFIER_ACTORS.get(mod, "")
            if actor_name and actor_name != "_pauser" and actor_name in actor_map:
                power = f"{func_name} ({res.path})"
                if power not in actor_map[actor_name].powers:
                    actor_map[actor_name].powers.append(power)

        # Assign setter powers to actors with modifiers in same file
        if res.setters and res.modifiers_found:
            # Attribute setters to the first non-pauser modifier actor
            for mod in res.modifiers_found:
                actor_name = MODIFIER_ACTORS.get(mod, "")
                if actor_name and actor_name != "_pauser" and actor_name in actor_map:
                    for s in res.setters:
                        power = f"{s} ({res.path})"
                        if power not in actor_map[actor_name].powers:
                            actor_map[actor_name].powers.append(power)
                    break

    # Mark timelock presence
    has_timelock = any(r.timelock_present for r in scan_results)
    if has_timelock and "timelock" not in actor_map:
        actor_map["timelock"] = Actor(
            name="timelock",
            timelocked=True,
            instant=False,
            type="timelock-discovered",
        )

    # Mark pause capability
    has_pause = any("pause" in r.emergency_functions for r in scan_results)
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
        if not pause_assigned and actor_map:
            # Assign to first discovered privileged actor
            first = next(iter(actor_map.values()))
            first.powers.append("pause/unpause")

    return sorted(actor_map.values(), key=lambda a: a.name)


# ── auth model detection ───────────────────────────────────────────────────

def _detect_auth_model(scan_results: list[_FileScanResult]) -> str:
    """Determine the overall authorization model."""
    has_roles = any(r.roles_defined for r in scan_results)
    has_role_mgmt = any(r.role_mgmt_present for r in scan_results)
    has_ownable = any("onlyOwner" in r.modifiers_found for r in scan_results)
    has_timelock = any(r.timelock_present for r in scan_results)

    parts = []
    if has_roles or has_role_mgmt:
        parts.append("AccessControl (role-based)")
    if has_ownable:
        parts.append("Ownable")
    if has_timelock:
        parts.append("Timelocked")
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
        boundaries.append("admin → protocol (privileged configuration)")
    if "keeper" in actor_names or "operator" in actor_names:
        boundaries.append("keeper/operator → protocol (automated operations)")
    if any("onlyRole" in r.modifiers_found for r in scan_results):
        boundaries.append("role-gated → protocol (role-based access)")

    has_pause = any("pause" in r.emergency_functions for r in scan_results)
    if has_pause:
        boundaries.append("emergency → protocol (pause/unpause)")

    has_init = any(r.initializers for r in scan_results)
    if has_init:
        boundaries.append("deployer → protocol (initialization)")

    has_timelock = any(r.timelock_present for r in scan_results)
    if has_timelock:
        boundaries.append("timelock → protocol (delayed execution)")

    has_create2 = any(r.create2_present for r in scan_results)
    if has_create2:
        boundaries.append("factory → child contracts (CREATE2 deterministic deployment)")

    # Role misconfiguration (2.6): roles managed but DEFAULT_ADMIN_ROLE not assigned
    has_role_mgmt = any(r.role_mgmt_present or r.role_setup_in_init for r in scan_results)
    has_default_admin = any(r.default_admin_role_assigned for r in scan_results)
    if has_role_mgmt and not has_default_admin:
        boundaries.append("role misconfiguration → DEFAULT_ADMIN_ROLE not explicitly assigned")

    # Timelock bypass (2.7): timelock present but delay can be set to 0
    has_timelock_bypass = any(r.timelock_bypass_risks for r in scan_results)
    if has_timelock and has_timelock_bypass:
        bypass_details = [risk for r in scan_results for risk in r.timelock_bypass_risks]
        boundaries.append(f"timelock bypass risk → delay may be set to 0 ({', '.join(bypass_details)})")

    # ecrecover zero-address (2.8): ecrecover used without zero check
    has_ecrecover = any(r.ecrecover_used for r in scan_results)
    has_zero_check = any(r.ecrecover_zero_checked for r in scan_results)
    if has_ecrecover and not has_zero_check:
        boundaries.append("signature → ecrecover without address(0) check")

    return boundaries


# ── optional tool runners ──────────────────────────────────────────────────

def _run_slither_vars_and_auth(repo: Path) -> str | None:
    """Run slither --print vars-and-auth."""
    if not which("slither"):
        _log("slither not found — skipping vars-and-auth")
        return None
    _log("slither --print vars-and-auth")
    r = run(
        ["slither", ".", "--print", "vars-and-auth", "--no-fail"],
        cwd=repo,
        timeout=300,
    )
    return (r.stdout or "") + "\n" + (r.stderr or "")


def _run_slither_modifiers(repo: Path) -> str | None:
    """Run slither --print modifiers."""
    if not which("slither"):
        return None
    _log("slither --print modifiers")
    r = run(
        ["slither", ".", "--print", "modifiers", "--no-fail"],
        cwd=repo,
        timeout=300,
    )
    return (r.stdout or "") + "\n" + (r.stderr or "")


def _run_surya_describe(repo: Path, source_root: Path) -> str | None:
    """Run surya describe on source contracts."""
    if not which("surya"):
        _log("surya not found — skipping")
        return None
    sol_files = list(source_root.rglob("*.sol"))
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


def _find_source_root(repo: Path) -> Path:
    for d in _SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.sol")):
            return candidate
    return repo


def _collect_source_files(repo: Path, source_root: Path) -> list[Path]:
    """Collect source .sol files, excluding tests and deps."""
    all_sol = list(repo.rglob("*.sol"))
    dep_dirs = [repo / d for d in ("lib", "node_modules") if (repo / d).is_dir()]
    test_dirs = [repo / d for d in ("test", "tests") if (repo / d).is_dir()]

    source_files = []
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
        source_files.append(f)
    return source_files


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
        save_raw(output_dir, "slither-vars-and-auth", _run_slither_vars_and_auth(repo))
        save_raw(output_dir, "slither-modifiers", _run_slither_modifiers(repo))
        save_raw(output_dir, "surya-describe", _run_surya_describe(repo, source_root))

    return Actors(
        actors=actors,
        trustBoundaries=trust_boundaries,
        authModel=auth_model,
    )
