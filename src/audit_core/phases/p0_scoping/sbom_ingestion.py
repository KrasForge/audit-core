"""
Phase 0.7 — SBOM & Lockfile Ingestion

Replaces the hand-typed dependency list with lockfile ingestion: parse the
lockfile(s), resolve remappings to learn what the compiler *actually* pulls in,
record pinned versions, and flag everything unpinned. Emits ``sbom.json``.

Offline-first: parses files already in the repo (package.json, lockfiles,
remappings.txt, foundry.toml, .gitmodules). External tools (npm ls, osv-scanner)
are optional; their absence degrades gracefully to the static parse.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import NamedTuple

from audit_core.models import (
    AdvisoryMatch,
    DependencyPin,
    Remapping,
    Sbom,
    UnpinnedDep,
)
from audit_core.runner import log

PHASE = "0.7"

# A small offline slice of the official solc known-bugs list, keyed by the
# exact compiler version. Cross-referenced when the pragma/foundry pin resolves.
# (Distilled from soljson bugs.json — high-impact entries only.)
#
# NOTE: PUSH0 is deliberately NOT an entry here. It is not a single-version bug
# but a *range* default (solc >= 0.8.20 emits PUSH0), so it is handled with
# target-chain awareness in run_sbom — see _emits_push0_by_default().
_SOLC_KNOWN_BUGS: dict[str, list[str]] = {
    "0.8.13": ["Head-overflow bug in calldata tuple ABI-reencoding "
               "(fixed in 0.8.16)"],
    "0.8.14": ["ABI-reencoding of calldata head-overflow (fixed in 0.8.16)"],
    "0.8.15": ["ABI-reencoding calldata head-overflow; "
               "inline-assembly memory side-effect stripping (fixed 0.8.16)"],
}


# ── PUSH0 / evmVersion range logic ──────────────────────────────────────────
#
# solc >= 0.8.20 changed the default evmVersion to shanghai (later cancun),
# which emits the PUSH0 opcode. PUSH0 reverts on chains that have not shipped
# the Shanghai upgrade, so a >= 0.8.20 build is unsafe unless it pins
# evmVersion=paris (or earlier) or every target chain supports PUSH0.
_PUSH0_MIN_SOLC: tuple[int, int, int] = (0, 8, 20)

# evmVersions at/after "shanghai" emit PUSH0; these earlier ones do not, so an
# explicit pin to any of them mitigates the hazard.
_PRE_PUSH0_EVM_VERSIONS: frozenset[str] = frozenset({
    "homestead", "tangerinewhistle", "spuriousdragon", "byzantium",
    "constantinople", "petersburg", "istanbul", "berlin", "london", "paris",
})


class _Advisory(NamedTuple):
    """One offline dependency advisory; ``ranges`` are half-open [lo, fixed)."""

    id: str
    summary: str
    severity: str
    ranges: tuple[tuple[str, str], ...]


# Real, well-known OpenZeppelin Contracts advisories (they also cover the
# ``*-upgradeable`` package). A pin to e.g. 4.9.3 surfaces GHSA-9vx6.
_OZ_ADVISORIES: list[_Advisory] = [
    _Advisory(
        id="GHSA-9vx6-7xxf-x967",
        summary=("Multicall + ERC2771Context: duplicated subcall execution "
                 "lets a relayed call spoof _msgSender()"),
        severity="high",
        ranges=(("3.4.0", "4.9.4"), ("5.0.0", "5.0.1")),
    ),
    _Advisory(
        id="GHSA-wprv-93r4-jj2p",
        summary=("GovernorVotesQuorumFraction: a quorum-numerator update can "
                 "retroactively flip the outcome of past proposals"),
        severity="medium",
        ranges=(("4.3.0", "4.7.2"),),
    ),
]

# A small offline slice of dependency advisories, matched by semver-range
# containment against *resolved* pins — the same shape osv-scanner / npm-audit
# report. Deliberately tiny and high-signal (mirrors _SOLC_KNOWN_BUGS); wiring
# a live osv-scanner remains optional and degrades gracefully to this slice.
_DEPENDENCY_ADVISORIES: dict[str, list[_Advisory]] = {
    "@openzeppelin/contracts": _OZ_ADVISORIES,
    "@openzeppelin/contracts-upgradeable": _OZ_ADVISORIES,
}

# The advisory slice is keyed on npm package names, but the dominant Foundry
# install path vendors a dependency as a git submodule under ``lib/`` whose pin
# name is the *git repo* name, not the npm name (``openzeppelin-contracts`` vs
# ``@openzeppelin/contracts``). Map the known git-dir names back to the npm key
# so submodule pins aren't a blind spot for the cross-reference.
_ADVISORY_NAME_ALIASES: dict[str, str] = {
    "openzeppelin-contracts": "@openzeppelin/contracts",
    "openzeppelin-contracts-upgradeable": "@openzeppelin/contracts-upgradeable",
}


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── lockfile discovery ──────────────────────────────────────────────────────

_LOCKFILES = (
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "soldeer.lock",
    "bun.lockb",
)


def find_lockfiles(repo: Path) -> list[str]:
    found = [name for name in _LOCKFILES if (repo / name).is_file()]
    if (repo / ".gitmodules").is_file():
        found.append(".gitmodules")
    return found


# ── remapping resolution ────────────────────────────────────────────────────

def parse_remappings(repo: Path) -> list[Remapping]:
    """Read remappings.txt and foundry.toml remappings — prefix → concrete path."""
    entries: dict[str, str] = {}

    rt = repo / "remappings.txt"
    if rt.is_file():
        for line in rt.read_text(errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            prefix, _, target = line.partition("=")
            entries[prefix.strip()] = target.strip()

    ft = repo / "foundry.toml"
    if ft.is_file():
        text = ft.read_text(errors="replace")
        m = re.search(r"remappings\s*=\s*\[(.*?)\]", text, re.DOTALL)
        if m:
            for raw in re.findall(r'["\']([^"\']+)["\']', m.group(1)):
                if "=" in raw:
                    prefix, _, target = raw.partition("=")
                    entries.setdefault(prefix.strip(), target.strip())

    remaps: list[Remapping] = []
    for prefix, target in sorted(entries.items()):
        remaps.append(Remapping(
            prefix=prefix,
            target=target,
            resolvesToSubmodule=target.startswith("lib/"),
        ))
    return remaps


# ── npm/js dependencies ─────────────────────────────────────────────────────

# A version spec floats (is not a single concrete pin) when it carries any
# range grammar: caret/tilde prefixes, a comparator (>, <), a hyphen or ``||``
# set, or an ``x``/``*`` wildcard *segment*. The wildcard must be a whole
# version segment (start or after ``.``, up to the next ``.`` or end) so that a
# literal ``x`` inside a pre-release tag (``1.0.0-x.7``) is not misread.
_RANGE_RE = re.compile(
    r"^[\^~]"                     # caret / tilde range
    r"|(?:^|\.)[xX*](?=\.|$)"     # x / * wildcard occupying a whole segment
    r"|\s-\s"                     # hyphen range (1.0.0 - 2.0.0)
    r"|\|\|"                      # or-range (1 || 2)
    r"|[<>]"                      # comparator range (>=4.0.0)
)

# npm dist-tags resolve to whatever the registry currently points them at, so
# they float across publishes exactly like a range. ``latest``/``*`` keep the
# historical "wildcard" reason; the rest are labelled "dist-tag".
_NPM_DIST_TAGS: frozenset[str] = frozenset({
    "next", "beta", "alpha", "canary", "rc", "nightly", "experimental",
    "stable", "dev", "edge",
})


def _unpinned_reason(spec: str) -> str | None:
    """Classify *why* a version spec floats, or ``None`` when it's an exact pin.

    Mirrors npm's range grammar so the ``UnpinnedDep.reason`` label is accurate:
    a caret spec is "caret-range", a comparator such as ``>=4.0.0`` is
    "comparator-range", etc. — previously every non-tilde, non-wildcard spec was
    mislabelled "caret-range".
    """
    s = spec.strip()
    if s in ("*", "latest"):
        return "wildcard"
    if s.lower() in _NPM_DIST_TAGS:
        return "dist-tag"
    # npm treats an incomplete numeric version as a range, not an exact pin:
    # "1" == >=1.0.0 <2.0.0 and "1.2" == >=1.2.0 <1.3.0. These carry none of the
    # explicit range grammar below, so without this check they'd be silently
    # recorded as concrete pins and escape the unpinned flag (inconsistent with
    # "1.2.x", which is flagged). A full major.minor.patch (two dots) is a pin.
    core = s.lstrip("=vV")
    if re.fullmatch(r"\d+(?:\.\d+)?", core):
        return "partial-range"
    if not _RANGE_RE.search(s):
        return None
    if s.startswith("^"):
        return "caret-range"
    if s.startswith("~"):
        return "tilde-range"
    if s.startswith((">", "<")):
        return "comparator-range"
    if "||" in s:
        return "or-range"
    if re.search(r"\s-\s", s):
        return "hyphen-range"
    if re.search(r"(?:^|\.)[xX*](?=\.|$)", s):
        return "x-range"
    return "range"


def parse_package_json(repo: Path) -> tuple[list[DependencyPin], list[UnpinnedDep]]:
    """Direct JS deps from package.json + range detection (unpinned)."""
    pkg = repo / "package.json"
    if not pkg.is_file():
        return [], []
    try:
        data = json.loads(pkg.read_text(errors="replace"))
    except (json.JSONDecodeError, OSError):
        return [], []
    if not isinstance(data, dict):
        # A non-object top level (null, list, scalar) is not a valid manifest;
        # degrade to "no direct deps" rather than crashing run_sbom.
        return [], []

    direct: list[DependencyPin] = []
    unpinned: list[UnpinnedDep] = []
    for section in ("dependencies", "devDependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue  # a non-object dependency section is malformed — skip it
        for name, spec in deps.items():
            spec = str(spec)
            direct.append(DependencyPin(
                name=name, version=spec, source="npm"))
            reason = _unpinned_reason(spec)
            if reason is not None:
                unpinned.append(UnpinnedDep(
                    name=name, declared=spec, reason=reason, source="npm"))
    return direct, unpinned


def _resolve_lock_versions(repo: Path, direct: list[DependencyPin]) -> None:
    """Best-effort: replace declared ranges with the locked exact version."""
    lock = repo / "package-lock.json"
    if not lock.is_file():
        return
    try:
        data = json.loads(lock.read_text(errors="replace"))
    except (json.JSONDecodeError, OSError):
        return
    if not isinstance(data, dict):
        return  # a non-object lockfile is malformed — leave declared pins as-is
    packages = data.get("packages")
    if not isinstance(packages, dict):
        packages = {}
    deps_map = data.get("dependencies")
    if not isinstance(deps_map, dict):
        deps_map = {}
    for pin in direct:
        node = packages.get(f"node_modules/{pin.name}")
        dep = deps_map.get(pin.name)
        if isinstance(node, dict) and node.get("version"):
            pin.version = node["version"]
            pin.integrity = node.get("integrity", "")
            pin.source = "npm-locked"
        elif isinstance(dep, dict) and dep.get("version"):
            pin.version = dep["version"]
            pin.integrity = dep.get("integrity", "")
            pin.source = "npm-locked"


# ── foundry submodules ──────────────────────────────────────────────────────

def parse_submodules(
    repo: Path, *, output_dir: Path | None = None,
) -> tuple[list[DependencyPin], list[UnpinnedDep]]:
    """Foundry lib/ pins from .gitmodules + git submodule status.

    When ``output_dir`` is given, the raw ``git submodule status`` output is
    persisted under ``<output_dir>/raw/`` for provenance (it is otherwise only
    consumed to extract the pinned SHAs and then discarded).
    """
    gm = repo / ".gitmodules"
    if not gm.is_file():
        return [], []

    # Parse .gitmodules for path + optional branch (branch => unpinned).
    text = gm.read_text(errors="replace")
    branches: dict[str, str] = {}
    paths: list[str] = []
    cur_path = ""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("path"):
            cur_path = line.partition("=")[2].strip()
            paths.append(cur_path)
        elif line.startswith("branch") and cur_path:
            branches[cur_path] = line.partition("=")[2].strip()

    # git submodule status gives the pinned commit SHA per path.
    shas: dict[str, str] = {}
    from audit_core.runner import run, save_raw, which

    if which("git"):
        r = run(["git", "submodule", "status"], cwd=repo)
        save_raw(output_dir, "submodule-status", r.stdout)
        if r.returncode == 0:
            for line in r.stdout.splitlines():
                parts = line.strip().lstrip("-+U").split()
                if len(parts) >= 2:
                    shas[parts[1]] = parts[0]

    pins: list[DependencyPin] = []
    unpinned: list[UnpinnedDep] = []
    for path in paths:
        sha = shas.get(path, "")
        pins.append(DependencyPin(
            name=Path(path).name, version=sha, source="submodule",
            resolvedPath=path))
        if path in branches:
            unpinned.append(UnpinnedDep(
                name=Path(path).name, declared=branches[path],
                reason="branch-submodule", source="submodule"))
    return pins, unpinned


# ── compiler pin ────────────────────────────────────────────────────────────

def detect_compiler(repo: Path) -> tuple[str, bool]:
    """Resolve the pinned solc version from foundry.toml or pragmas.

    Returns (version, pinned). ``pinned`` is False when only a caret range
    (``^0.8.0``) is found — the build can float across patch releases.
    """
    ft = repo / "foundry.toml"
    if ft.is_file():
        m = re.search(r'solc(?:_version)?\s*=\s*["\']([^"\']+)["\']',
                      ft.read_text(errors="replace"))
        if m:
            v = m.group(1)
            return v, not v.startswith(("^", "~", ">", "<"))

    # Fall back to scanning pragmas across the source.
    exact: set[str] = set()
    ranged = False
    for d in ("src", "contracts", "solidity", "protocol"):
        src = repo / d
        if not src.is_dir():
            continue
        for f in src.rglob("*.sol"):
            try:
                text = f.read_text(errors="replace")
            except OSError:
                continue
            for m in re.finditer(r"pragma\s+solidity\s+([^;]+);", text):
                spec = m.group(1).strip()
                if spec.startswith("="):
                    exact.add(spec.lstrip("="))
                elif re.match(r"^\d", spec):
                    exact.add(spec)
                else:
                    ranged = True
    if len(exact) == 1 and not ranged:
        return next(iter(exact)), True
    if exact:
        return ", ".join(sorted(exact)), False
    return "", False


# ── advisory cross-reference ─────────────────────────────────────────────────

def _parse_semver(spec: str) -> tuple[int, int, int] | None:
    """Extract the first ``major.minor.patch`` from a (possibly ranged) spec."""
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", spec)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def _emits_push0_by_default(version: str) -> bool:
    """True when a pinned solc version (>= 0.8.20) emits PUSH0 by default."""
    parsed = _parse_semver(version)
    return parsed is not None and parsed >= _PUSH0_MIN_SOLC


def _detect_evm_version(repo: Path) -> str:
    """Return the evm_version pinned in foundry.toml (lowercased), else ''."""
    ft = repo / "foundry.toml"
    if not ft.is_file():
        return ""
    m = re.search(r'evm_version\s*=\s*["\']([^"\']+)["\']',
                  ft.read_text(errors="replace"))
    return m.group(1).strip().lower() if m else ""


def _classify_targets(scope: dict | None) -> tuple[list[str], bool]:
    """Split scope target chains by PUSH0 (Shanghai) support.

    Returns ``(pre_shanghai_names, all_known_support_push0)``. The second value
    is True only when scope names at least one chain and *every* resolvable
    chain already ships the Shanghai PUSH0 opcode — in which case a >= 0.8.20
    build is safe and PUSH0 need not be flagged.
    """
    if not scope:
        return [], False
    from audit_core import chains

    pre: list[str] = []
    resolved_any = False
    all_support = True
    for entry in scope.get("chains", []) or []:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or "").strip()
        key = name or entry.get("chainId") or None
        if not key:
            continue
        # chains.resolve accepts only str | int; a malformed chainId (float,
        # list, bool) would raise inside it — skip such entries gracefully.
        if not isinstance(key, (str, int)) or isinstance(key, bool):
            continue
        profile = chains.resolve(key)
        if profile is None:
            all_support = False  # unknown chain — cannot confirm PUSH0 support
            continue
        resolved_any = True
        if "push0" in profile.eips:
            continue
        all_support = False
        if profile.name not in pre:
            pre.append(profile.name)
    return pre, (resolved_any and all_support)


def _version_in_range(
    version: tuple[int, int, int], introduced: str, fixed: str,
) -> bool:
    """True when ``introduced <= version < fixed`` (half-open range)."""
    lo = _parse_semver(introduced)
    hi = _parse_semver(fixed)
    return lo is not None and hi is not None and lo <= version < hi


# An exact pin is a single concrete ``major.minor.patch`` (optionally with a
# pre-release/build suffix) — no range operators. Advisories match only these
# resolved pins, never a floating range's lower bound.
_EXACT_PIN_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")


def _is_exact_pin(version: str) -> bool:
    """True when ``version`` is a single concrete semver, not a floating range."""
    return bool(_EXACT_PIN_RE.match(version.strip()))


def _read_vendored_manifest(repo: Path, resolved_path: str) -> tuple[str, str]:
    """Recover ``(npm-name, version)`` from a vendored dep's own package.json.

    Foundry submodules pin a commit SHA, not a semver, and use the git-repo
    directory name rather than the npm package name — both of which the offline
    advisory slice needs. The checked-out ``package.json`` carries the real npm
    name/version; read them best-effort (missing/malformed → ``("", "")``).
    """
    manifest = repo / resolved_path / "package.json"
    if not manifest.is_file():
        return "", ""
    try:
        data = json.loads(manifest.read_text(errors="replace"))
    except (json.JSONDecodeError, OSError):
        return "", ""
    if not isinstance(data, dict):
        return "", ""
    name = data.get("name")
    version = data.get("version")
    return (name if isinstance(name, str) else "",
            version if isinstance(version, str) else "")


def _resolve_advisory_target(
    pin: DependencyPin, repo: Path | None,
) -> tuple[str | None, str]:
    """Map a pin to ``(advisory-key or None, version-for-matching)``.

    npm pins carry the package name + semver directly. Vendored/submodule pins
    carry the git-dir name + a commit SHA, so their advisory key and release
    version are recovered from the checked-out package.json (with a small
    dir-name alias map as a fallback) — closing the Foundry-submodule blind spot.
    """
    name = _ADVISORY_NAME_ALIASES.get(pin.name, pin.name)
    version = pin.version
    if (repo is not None and pin.resolvedPath
            and (name not in _DEPENDENCY_ADVISORIES
                 or not _is_exact_pin(version))):
        v_name, v_version = _read_vendored_manifest(repo, pin.resolvedPath)
        if v_name:
            name = _ADVISORY_NAME_ALIASES.get(v_name, v_name)
        if v_version and not _is_exact_pin(version):
            version = v_version
    key = name if name in _DEPENDENCY_ADVISORIES else None
    return key, version


def _match_dependency_advisories(
    deps: list[DependencyPin], repo: Path | None = None,
) -> list[AdvisoryMatch]:
    """Range-match *resolved* dependency pins against the offline advisory slice.

    Only concrete pins are matched — a floating range's lower bound is never
    treated as the installed version (``^4.7.0`` is not reported as 4.7.0). npm
    dir names and commit-SHA submodule versions are resolved to their real npm
    name/semver via each dep's package.json, so vendored deps aren't a blind
    spot; anything still non-semver (unresolved SHA) is skipped, degrading
    gracefully.
    """
    matches: list[AdvisoryMatch] = []
    seen: set[tuple[str, str, str]] = set()
    for pin in deps:
        key, version_str = _resolve_advisory_target(pin, repo)
        if key is None:
            continue
        if not _is_exact_pin(version_str):
            continue  # advisories match resolved pins, not floating ranges
        version = _parse_semver(version_str)
        if version is None:
            continue
        for adv in _DEPENDENCY_ADVISORIES[key]:
            if not any(_version_in_range(version, lo, hi)
                       for lo, hi in adv.ranges):
                continue
            dedup = (pin.name, version_str, adv.id)
            if dedup in seen:
                continue
            seen.add(dedup)
            matches.append(AdvisoryMatch(
                dependency=pin.name, version=version_str,
                advisory=f"{adv.id}: {adv.summary}",
                severity=adv.severity,
                note="offline dependency-advisory slice"))
    return matches


# ── orchestrator ────────────────────────────────────────────────────────────

def run_sbom(
    repo: Path,
    scope: dict | None = None,
    provenance: dict | None = None,
    *,
    output_dir: Path | None = None,
) -> Sbom:
    """Build sbom.json — pinned-version manifest + unpinned/advisory flags."""
    _log("starting SBOM / lockfile ingestion")
    sbom = Sbom()

    sbom.lockfiles = find_lockfiles(repo)
    if not sbom.lockfiles:
        sbom.unpinned.append(UnpinnedDep(
            name="(repository)", declared="",
            reason="no-lockfile", source="repo"))
        sbom.notes = ("No lockfile present — dependencies float and the build "
                      "is non-reproducible.")

    sbom.remappings = parse_remappings(repo)

    direct, npm_unpinned = parse_package_json(repo)
    _resolve_lock_versions(repo, direct)
    sbom.directDependencies = direct
    sbom.unpinned.extend(npm_unpinned)

    sub_pins, sub_unpinned = parse_submodules(repo, output_dir=output_dir)
    sbom.submodules = sub_pins
    sbom.unpinned.extend(sub_unpinned)

    sbom.compiler, sbom.compilerPinned = detect_compiler(repo)
    if sbom.compiler and not sbom.compilerPinned:
        sbom.unpinned.append(UnpinnedDep(
            name="solc", declared=sbom.compiler,
            reason="unpinned-compiler", source="pragma"))
    # Cross-reference the exact compiler version against the known-bugs list.
    for version, bugs in _SOLC_KNOWN_BUGS.items():
        if sbom.compilerPinned and sbom.compiler == version:
            sbom.compilerKnownBugs.extend(bugs)
            for bug in bugs:
                sbom.advisoriesMatched.append(AdvisoryMatch(
                    dependency="solc", version=version,
                    advisory=bug, severity="medium",
                    note="solc known-bugs list"))

    # PUSH0 is a *range* hazard, not a single version: solc >= 0.8.20 emits the
    # PUSH0 opcode by default (evmVersion shanghai/cancun), which reverts on
    # chains lacking the Shanghai upgrade. Flag unless the build pins a
    # pre-Shanghai evmVersion or every scoped target chain supports PUSH0.
    if sbom.compilerPinned and _emits_push0_by_default(sbom.compiler):
        mitigated = _detect_evm_version(repo) in _PRE_PUSH0_EVM_VERSIONS
        pre_shanghai, all_targets_safe = _classify_targets(scope)
        if not mitigated and not all_targets_safe:
            if pre_shanghai:
                severity = "medium"
                note = ("scoped target chain(s) without the Shanghai PUSH0 "
                        "opcode: " + ", ".join(pre_shanghai))
            else:
                severity = "low"
                note = ("target chain unconfirmed — verify PUSH0 support or "
                        "pin evmVersion=paris")
            advisory = (
                f"PUSH0 emitted by default (solc {sbom.compiler} >= 0.8.20) — "
                "breaks chains without the Shanghai opcode (set evmVersion=paris)"
            )
            sbom.compilerKnownBugs.append(advisory)
            sbom.advisoriesMatched.append(AdvisoryMatch(
                dependency="solc", version=sbom.compiler,
                advisory=advisory, severity=severity, note=note))

    # Cross-reference resolved dependency pins (npm + submodules) against the
    # offline advisory slice — osv-scanner / npm-audit style range matching.
    sbom.advisoriesMatched.extend(_match_dependency_advisories(
        [*sbom.directDependencies, *sbom.transitiveDependencies,
         *sbom.submodules], repo=repo))

    _log(
        f"lockfiles={len(sbom.lockfiles)}, remappings={len(sbom.remappings)}, "
        f"direct={len(sbom.directDependencies)}, "
        f"submodules={len(sbom.submodules)}, unpinned={len(sbom.unpinned)}, "
        f"compiler={sbom.compiler or 'n/a'}"
    )
    return sbom
