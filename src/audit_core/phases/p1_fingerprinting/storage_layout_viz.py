"""
Phase 1.7.2 — Storage Layout Visualization

Runs storage-layout tools against Solidity contracts to produce storage
maps that reveal slot assignments, gap arrays, and upgrade-safety status.

→ populates ``visualizations.json  storageMaps[]``
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

from audit_core.keccak import keccak256
from audit_core.models import (
    StorageLayoutDiffReport,
    StorageMapEntry,
    StorageSlotDiff,
    Visualizations,
)
from audit_core.runner import log, run, save_raw, which
from audit_core.slither_multiroot import sweep_slither

PHASE = "1.7.2"

_SOURCE_DIRS = ("src", "contracts", "solidity", "protocol")


def _log(msg: str) -> None:
    log(PHASE, msg)


# The orchestrator rebuilds the artifact from scratch and the CLI/MCP entry
# points write it over ``p1_fingerprinting/visualizations.json`` wholesale, so
# any field not copied back is erased: copying only the graphs+notes silently
# destroyed the ``flattenedFiles`` inventory written by 1.7.1 (and any cfgs /
# dfgs / decompilations), which render and p3 ``viz_arch_extraction`` then read
# as "nothing was flattened" rather than "not produced here". (#2913)
#
# The list of fields to carry back is DERIVED from the dataclass now, not
# hand-maintained here: the hand-written one omitted ``storageSlotMap``. (#3504)
from audit_core.artifact_io import write_text  # noqa: E402
from audit_core.phases.p1_fingerprinting._viz_merge import (  # noqa: E402
    merge_visualizations,
)


def _preserve_existing(
    result: Visualizations,
    existing_viz: dict | None,
    *,
    producer: str = "storage_layout_viz",
) -> Visualizations:
    """Carry every field this producer did not populate over from *existing_viz*.

    Delegates to the shared merge. The hand-maintained ``_PRESERVED_VIZ_FIELDS``
    list above omitted ``storageSlotMap``, so `storage_slot_map` — which calls
    this — reset the ``storageMaps`` count 1.7.2 had just written, and the
    correct content of the artefact became a function of tool ORDER. A list
    derived from the dataclass cannot have that failure. (#3504)
    """
    return merge_visualizations(existing_viz, result, producer=producer)


# ── helpers ─────────────────────────────────────────────────────────────────

def _within(path: Path, repo: Path) -> bool:
    """Whether *path* resolves to a location inside *repo*."""
    try:
        path.resolve().relative_to(repo.resolve())
    except (ValueError, OSError):
        return False
    return True


def _find_source_root(repo: Path, environment: dict | None = None) -> Path:
    """Locate the main Solidity source directory."""
    if environment:
        env_root = environment.get("sourceRoot") or ""
        if env_root:
            candidate = repo / env_root
            # ``repo / "/work/monorepo/protocol"`` *is* the absolute path, i.e.
            # a root outside the checkout; every later ``relative_to(repo)`` on
            # a file found under it then raised ValueError and aborted the
            # whole phase. Accept the configured root only when it really lives
            # under the target tree, the way ``_sol_path_to_names`` contains its
            # reads, and otherwise fall through to auto-detection. (#3163)
            if candidate.is_dir() and _within(candidate, repo):
                return candidate
    for d in _SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.sol")):
            return candidate
    return repo


def _upgrade_claim(value: object) -> bool | None:
    """What one ``upgradeModel`` string claims: yes / explicitly-no / nothing."""
    model = str(value or "").strip().lower()
    if not model:
        return None
    return model != "none"


def _upgrade_signal(fingerprint: dict, scope: dict | None = None) -> bool | None:
    """Tri-state upgradeability: True, False, or ``None`` for "not determined".

    Two things were wrong with reading ``fingerprint["upgradeModel"]`` alone.

    The field's only p1 writer is ``surface_scan`` (1.2), and the phase-order
    gate is phase-granular, so it does not sequence 1.2 before this tool
    (1.7.2). On a run where 1.7.2 went first the field was ``""`` — not because
    the target is immutable, but because nothing had written it yet — and the
    caller reported that as ``notApplicable``. On a nine-package beacon-proxy
    monorepo that silently dropped the storage baseline, which is the one
    mechanical upgrade-safety check p9 can make. (#3697)

    The ordered input was there the whole time: ``scope.json`` is a **p0**
    artefact, so the gate does guarantee it, and #3412 already put the
    tri-state on it — ``upgradeModel`` plus ``upgradeSurface`` of ``detected``
    / ``none-found`` / ``unknown``. Read both. Either one naming a surface wins,
    because "none found" is the weaker claim and this module's own reason
    string already says to take a baseline anyway. ``None`` is returned only
    when neither artefact has said anything, and that is "could not run", not
    "does not apply".
    """
    claims = [_upgrade_claim((fingerprint or {}).get("upgradeModel")),
              _upgrade_claim((scope or {}).get("upgradeModel"))]
    if any(claim is True for claim in claims):
        return True
    surface = str((scope or {}).get("upgradeSurface") or "").strip().lower()
    if any(claim is False for claim in claims) or surface == "none-found":
        return False
    return None


def _is_upgradeable(fingerprint: dict, scope: dict | None = None) -> bool:
    """Whether the target uses an upgradeable proxy pattern.

    "Not determined" collapses to False here, which is right for rendering —
    the layout view just omits the upgrade annotation. A caller that must not
    confuse it with "immutable" reads :func:`_upgrade_signal` instead.
    """
    return _upgrade_signal(fingerprint, scope) is True


def _scope_contracts(scope: dict) -> list[str]:
    """Extract target contract names from scope.json.

    The in-scope contract paths live in the top-level ``inScope`` list;
    ``TargetRepo`` has no ``contracts`` field. The remaining lookups are
    defensive fallbacks for non-standard scope shapes.
    """
    contracts = scope.get("inScope") or []
    if not contracts:
        contracts = scope.get("target", {}).get("contracts", [])
    if not contracts:
        contracts = scope.get("scope", {}).get("contracts", [])
    if not contracts:
        contracts = scope.get("contracts", [])
    return contracts


def _detect_framework(scope: dict, environment: dict) -> str:
    """Detect build framework (foundry / hardhat)."""
    fw = (environment.get("framework") or "").lower()
    if fw:
        return fw
    fw = (scope.get("target", {}).get("framework") or "").lower()
    return fw


def _contract_names_from_files(source_root: Path, repo: Path) -> list[str]:
    """Extract contract-style names from .sol filenames in source root."""
    names: list[str] = []
    for sol in source_root.rglob("*.sol"):
        # A source root that is not under *repo* (an absolute or symlinked
        # ``sourceRoot``) made ``relative_to`` raise and took the whole phase
        # down with it. The filter below only needs the path components, so
        # degrade to the absolute ones rather than aborting. (#3163)
        try:
            parts = sol.relative_to(repo).parts
        except ValueError:
            parts = sol.parts
        # Skip test/script/dep files
        if any(p in ("test", "tests", "mock", "mocks", "script", "scripts",
                      "lib", "node_modules") for p in parts):
            continue
        if sol.name.endswith(".t.sol") or sol.name.startswith("Test"):
            continue
        names.append(sol.stem)
    return names


# ``inScope`` holds source-file *paths*; the storage tools want contract
# *names*. Parse each declared contract out of a .sol file (anchored,
# linear-time — no ReDoS), falling back to the filename stem.
#
# Only ``contract`` / ``abstract contract`` is a storage target: an
# ``interface`` or a ``library`` has no storage, so ``sol2uml storage`` can
# never draw one — yet every such name cost a 120 s subprocess here and
# another under hardhat, so a 50-file scope declaring ~3 types per file spent
# hours generating diagrams that cannot exist. Declarations inside a block
# comment were quoted too, launching runs for a contract the compiler never
# sees. (#3164)
_SOL_CONTRACT_DECL_RE = re.compile(
    r"^\s*(?:abstract\s+)?contract\s+([A-Za-z_$][\w$]*)",
    re.MULTILINE,
)
# Any type declaration — used only to tell "parsed, and this file declares no
# storage-bearing contract" (name nothing) from "parsed nothing at all" (fall
# back to the filename stem).
_SOL_ANY_DECL_RE = re.compile(
    r"^\s*(?:abstract\s+)?(?:contract|library|interface)\s+([A-Za-z_$][\w$]*)",
    re.MULTILINE,
)
_SOL_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)


def _strip_sol_comments(text: str) -> str:
    """Solidity source with ``/* … */`` and ``// …`` comments removed."""
    without_block = _SOL_BLOCK_COMMENT_RE.sub(
        lambda m: "\n" * m.group(0).count("\n"), text,
    )
    return "\n".join(line.split("//")[0] for line in without_block.splitlines())


def _sol_path_to_names(entry: str, repo: Path) -> list[str]:
    """Resolve a scope entry that is a .sol path to the contract name(s) it
    declares, falling back to the filename stem. Reads are contained under
    *repo* so a traversal path in scope.json can't escape the target tree.
    """
    stem = Path(entry).stem
    fallback = [stem] if stem else []
    try:
        candidate = (repo / entry).resolve()
        candidate.relative_to(repo.resolve())  # contain under repo
    except (ValueError, OSError):
        return fallback
    if not candidate.is_file():
        return fallback
    try:
        text = candidate.read_text(errors="replace")
    except OSError:
        return fallback
    code = _strip_sol_comments(text)
    names = _SOL_CONTRACT_DECL_RE.findall(code)
    if names:
        return names
    # The file parsed but declares only interfaces/libraries: there is no
    # storage to diagram, so name nothing rather than guessing the stem and
    # paying a subprocess per non-target. Only a file we could not read
    # anything out of falls back. (#3164)
    if _SOL_ANY_DECL_RE.search(code):
        return []
    return fallback


def _scope_contract_names(scope: dict, repo: Path) -> list[str]:
    """Map scope entries to contract names for the storage tools.

    ``_scope_contracts`` returns the raw ``inScope`` list, which is source-file
    paths (``contracts/Vault.sol``); ``sol2uml storage -c <name>`` /
    ``hardhat storage-layout --contract <name>`` expect contract *names*.
    Resolve each ``.sol`` path to the contract name(s) it declares (filename
    stem as fallback) and pass bare names through unchanged, de-duplicated in
    first-seen order.
    """
    names: list[str] = []
    seen: set[str] = set()
    for raw_entry in _scope_contracts(scope):
        entry = str(raw_entry)
        if entry.endswith(".sol") or "/" in entry or "\\" in entry:
            resolved = _sol_path_to_names(entry, repo)
        else:
            resolved = [entry] if entry else []
        for name in resolved:
            if name and name not in seen:
                seen.add(name)
                names.append(name)
    return names


# ── tool runners ────────────────────────────────────────────────────────────

#: A storage diagram carrying only the header/legend and no slot rows. sol2uml
#: renders the SEQUENTIAL slot layout, so a contract holding all of its state in
#: ERC-7201 namespaced storage (``$.slot := <namespace>``) draws nothing — the
#: run "succeeds" and the artefact is vacuous.
_EMPTY_STORAGE_SVG_BYTES = 4096


def _looks_empty(svg: Path) -> bool:
    """True when the diagram has no slot rows — a vacuous baseline."""
    try:
        text = svg.read_text(errors="replace")
    except OSError:
        return True
    # Every real slot row renders a `slot` index cell; the legend contributes one
    # literal "slot" header. More than the header means actual rows exist.
    return text.count(">slot") <= 1 and svg.stat().st_size < _EMPTY_STORAGE_SVG_BYTES


def _flattened_for(contract: str, output_dir: Path) -> Path | None:
    """The phase's own flattened source for *contract*, if it produced one.

    `sol2uml storage` resolves inherited contracts by parsing the files it is
    given; it does NOT apply the project's import remappings, so a target whose
    bases arrive through `@openzeppelin/...` fails outright with
    "Failed to find inherited contract". The flattened source this phase already
    writes has every base inlined, which resolves it.
    """
    flat_dir = output_dir / "flattened"
    if not flat_dir.is_dir():
        return None
    for candidate in sorted(flat_dir.glob("*.flat.sol")):
        if candidate.name.rsplit(".flat.sol", 1)[0].endswith(contract):
            return candidate
    return None


#: ERC-7201 namespace declaration: the canonical
#: ``keccak256(abi.encode(uint256(keccak256("<id>")) - 1)) & ~bytes32(uint256(0xff))``
#: constant, and the ``@custom:storage-location erc7201:<id>`` annotation.
_ERC7201_ANNOTATION_RE = re.compile(
    r"@custom:storage-location\s+erc7201:([\w.\-]+)")
_ERC7201_SLOT_RE = re.compile(
    r"(\w+)\s*=\s*\n?\s*(0x[0-9a-fA-F]{64})\s*;")


def erc7201_namespaces(repo: Path, sources: list[Path]) -> list[dict]:
    """Every ERC-7201 namespace declared in *sources*, with its computed slot.

    `sol2uml storage` renders the SEQUENTIAL slot layout. A contract that keeps
    all of its state in namespaced storage therefore draws an empty diagram —
    the run succeeds and maps nothing. For an upgradeable target that is exactly
    the layout an upgrade baseline needs, so it is derived here instead.

    Each entry carries the declared id, the constant the source pins, and the
    slot recomputed from the id. A MISMATCH between the two is reported rather
    than corrected: a hand-written constant that does not equal
    ``keccak256(abi.encode(uint256(keccak256(id)) - 1)) & ~0xff`` puts the
    namespace somewhere other than where the annotation claims, which is a
    collision risk an upgrade review must see.
    """
    out: list[dict] = []
    for path in sources:
        try:
            text = path.read_text(errors="replace")
        except OSError:
            continue
        declared = _ERC7201_ANNOTATION_RE.findall(text)
        if not declared:
            continue
        constants = {
            m.group(1): m.group(2).lower()
            for m in _ERC7201_SLOT_RE.finditer(text)
        }
        for ns in declared:
            # ``erc7201_slot`` (below) is the module's canonical implementation,
            # over the dependency-free ``audit_core.keccak``. Deriving the slot a
            # second time here — as this function first did, behind an optional
            # pycryptodome/eth-hash import that fell back to an empty digest —
            # made every namespace report ``expectedSlot: ""`` wherever neither
            # package happened to be installed, so the mismatch check silently
            # compared nothing and always passed.
            expected = f"0x{erc7201_slot(ns):064x}"
            pinned = next(
                (v for k, v in constants.items()
                 if "storagelocation" in k.lower() or "slot" in k.lower()), "")
            entry = {
                "namespace": ns,
                "file": str(path),
                "expectedSlot": expected,
                "declaredSlot": pinned,
            }
            if pinned and expected != pinned:
                entry["mismatch"] = (
                    "the pinned constant does not equal the ERC-7201 slot for "
                    "this namespace id: the struct lives somewhere other than "
                    "the annotation claims")
            out.append(entry)
    return out


def run_sol2uml_storage(
    repo: Path,
    source_root: Path,
    output_dir: Path,
    contract_names: list[str],
) -> list[StorageMapEntry]:
    """Run ``sol2uml storage`` per contract to generate storage layout SVGs.

    Two failure modes are recorded rather than silently dropped, because both
    previously produced a NON-ZERO storage-map count for a target whose real
    layout was never mapped — which reads as success:

    * the run errors on the contract that matters (unresolved inherited base)
      while a trivial sibling with no storage succeeds;
    * the run succeeds but the diagram is empty, because the contract keeps its
      state in ERC-7201 namespaced storage that a sequential renderer cannot see.
    """
    if not which("sol2uml"):
        _log("sol2uml not found, skipping storage diagrams")
        return []

    entries: list[StorageMapEntry] = []
    targets = contract_names or _contract_names_from_files(source_root, repo)
    failed: list[str] = []
    vacuous: list[str] = []

    for name in targets:
        out_file = output_dir / f"sol2uml-storage-{name}.svg"
        sources: list[Path] = [source_root]
        flat = _flattened_for(name, output_dir)
        if flat is not None:
            # Prefer the flattened source: it is the only input for which an
            # inherited base behind an import remapping resolves.
            sources.insert(0, flat)

        result = None
        for src in sources:
            result = run(
                ["sol2uml", "storage", str(src), "-c", name, "-o", str(out_file)],
                cwd=repo,
                timeout=120,
            )
            if out_file.exists() and out_file.stat().st_size > 0:
                break
        save_raw(output_dir, f"sol2uml-storage-{name}",
                 (result.stdout + result.stderr) if result else "")

        if not (out_file.exists() and out_file.stat().st_size > 0):
            failed.append(name)
            continue
        if _looks_empty(out_file):
            # Emitted, but it maps nothing. Recording it as a baseline would
            # assert the contract has no storage, which for an ERC-7201 target
            # is false — its state is simply at a namespaced slot.
            vacuous.append(name)
            continue
        entries.append(StorageMapEntry(
            tool="sol2uml",
            contract=name,
            format="svg",
            path=str(out_file.relative_to(output_dir)),
        ))
        _log(f"sol2uml storage diagram for {name}")

    if failed:
        _log(f"sol2uml storage FAILED for {', '.join(sorted(failed))}, so "
             "there is no upgrade baseline for these contracts")
    if vacuous:
        _log(f"sol2uml storage produced an EMPTY diagram for "
             f"{', '.join(sorted(vacuous))}: sequential layout is empty; if the "
             "contract uses ERC-7201 namespaced storage the real layout is not "
             "captured here and must be mapped separately")
    if not entries:
        _log("sol2uml storage produced no usable diagrams")
    return entries


def run_hardhat_storage_layout(
    repo: Path,
    output_dir: Path,
    contract_names: list[str],
    *,
    source_root: Path | None = None,
) -> list[StorageMapEntry]:
    """Run ``npx hardhat storage-layout`` per contract."""
    if not which("npx"):
        _log("npx not found, skipping hardhat storage-layout")
        return []

    # Check if hardhat.config exists
    has_config = any(
        (repo / name).exists()
        for name in ("hardhat.config.ts", "hardhat.config.js", "hardhat.config.cjs")
    )
    if not has_config:
        _log("no hardhat config found, skipping hardhat storage-layout")
        return []

    entries: list[StorageMapEntry] = []
    # An empty scope means "audit everything", not "audit nothing": without a
    # fallback the loop below never ran, so a hardhat target whose scope.json
    # lists no contracts silently produced zero storage layouts even though
    # every contract could be enumerated from disk. Mirrors the auto-detect
    # ``run_sol2uml_storage`` has always had. (#3165)
    targets = contract_names or _contract_names_from_files(
        source_root or repo, repo,
    )

    for name in targets:
        out_file = output_dir / f"hardhat-storage-{name}.json"
        result = run(
            ["npx", "hardhat", "storage-layout", "--contract", name],
            cwd=repo,
            timeout=120,
        )
        save_raw(output_dir, f"hardhat-storage-{name}",
                 result.stdout + result.stderr)

        if result.stdout.strip():
            # Try to validate JSON output
            try:
                json.loads(result.stdout)
                out_file.parent.mkdir(parents=True, exist_ok=True)
                write_text(out_file, result.stdout)
                entries.append(StorageMapEntry(
                    tool="hardhat-storage-layout",
                    contract=name,
                    format="json",
                    path=str(out_file.relative_to(output_dir)),
                ))
                _log(f"hardhat storage layout for {name}")
            except json.JSONDecodeError:
                # Not JSON — save raw text anyway
                out_file = output_dir / f"hardhat-storage-{name}.txt"
                write_text(out_file, result.stdout)
                entries.append(StorageMapEntry(
                    tool="hardhat-storage-layout",
                    contract=name,
                    format="text",
                    path=str(out_file.relative_to(output_dir)),
                ))
                _log(f"hardhat storage layout for {name} (text fallback)")

    if not entries:
        _log("hardhat storage-layout produced no output")
    return entries


def run_oz_upgrades_validate(
    repo: Path,
    output_dir: Path,
) -> StorageMapEntry | None:
    """Run ``npx @openzeppelin/upgrades-core validate``."""
    if not which("npx"):
        _log("npx not found, skipping OZ upgrades validate")
        return None

    result = run(
        ["npx", "@openzeppelin/upgrades-core", "validate"],
        cwd=repo,
        timeout=180,
    )
    combined = result.stdout + result.stderr
    save_raw(output_dir, "oz-upgrades-validate", combined)

    # A non-zero exit is a run that did not happen: ``run`` reports rc 127 with
    # a "could not be executed" note for a missing binary and rc 124 on
    # timeout, and npm prints "could not determine executable to run" to
    # stderr — all of which are non-empty output. Gating on the text alone
    # published that error log as a storage map *and* stamped it
    # ``upgradeBaseline=True``, asserting an upgrade baseline that was never
    # validated. Keep the raw evidence, withhold the entry. (#3166)
    if result.returncode != 0:
        _log(f"OZ upgrades validate failed (rc={result.returncode}), no baseline")
        return None

    if combined.strip():
        out_file = output_dir / "oz-upgrades-validate.txt"
        out_file.parent.mkdir(parents=True, exist_ok=True)
        write_text(out_file, combined)
        _log("OZ upgrades validate completed")
        return StorageMapEntry(
            tool="oz-upgrades-core",
            contract="(all)",
            format="text",
            path=str(out_file.relative_to(output_dir)),
            upgradeBaseline=True,
        )

    _log("OZ upgrades validate produced no output")
    return None


def run_slither_storage_order(
    repo: Path,
    output_dir: Path,
) -> StorageMapEntry | None:
    """Run ``slither . --print variable-order``."""
    if not which("slither"):
        _log("slither not found, skipping variable-order printer")
        return None

    # Once per Solidity project root, not once per repo. `slither .` with
    # cwd=repo is a single compilation unit, and a staged multi-project target
    # has none: on the 26-root explorer-export target that reported this,
    # crytic-compile found no build system at the repo root, slither printed
    # `. analyzed (0 contracts)`, the rc-!=0 guard below then returned None —
    # and `storageMaps` carried NO slither entry at all while the upgrade
    # baseline read as if the tool simply had nothing to add. Per root, with
    # the per-file fallback inside a root that compiles nothing. (#3774)
    sweep = sweep_slither(repo, ["--print", "variable-order"])
    combined = sweep.text()
    if sweep.coverageLimitation:
        _log(f"variable-order: {sweep.coverageLimitation}")
        combined = f"=== coverage: {sweep.coverageLimitation} ===\n{combined}"
    save_raw(output_dir, "slither-variable-order", combined)

    # Same contract as the OZ runner: a compilation failure, a missing binary
    # (rc 127) or the 300 s timeout (rc 124) all leave a non-empty stderr, and
    # recording that as a "slither variable-order" storage map hands the
    # auditor a stack trace where a variable order should be. (#3166) The
    # question is now "did any unit analyse a contract", because a sweep in
    # which one of 26 roots failed still holds 25 real variable orders.
    if not sweep.produced:
        _log("slither variable-order analysed no contract in any root, skipping")
        return None

    if combined.strip():
        out_file = output_dir / "slither-variable-order.txt"
        out_file.parent.mkdir(parents=True, exist_ok=True)
        write_text(out_file, combined)
        _log("slither variable-order output saved")
        return StorageMapEntry(
            tool="slither",
            contract="(all)",
            format="text",
            path=str(out_file.relative_to(output_dir)),
        )

    _log("slither variable-order produced no output")
    return None


# ── Soroban / Rust storage scanning ───────────────────────────────────────

_RS_SOURCE_DIRS = ("src", "contracts", "crates", "programs")

_RS_PERSISTENT = re.compile(r"\.persistent\(\)")
_RS_TEMPORARY = re.compile(r"\.temporary\(\)")
_RS_INSTANCE = re.compile(r"\.instance\(\)")
_RS_STORAGE_EXTEND_TTL = re.compile(r"\.extend_ttl\s*\(")
_RS_DATAKEY_ENUM = re.compile(
    r"enum\s+(\w+(?:Storage|Key)\w*)\s*\{"
)

# The durability/TTL surface the phase-1.7.2 docstring has always promised. The
# patterns were compiled but never referenced — the usage scan was dropped when
# the file-listing approach went away and only the DataKey enums survived — so a
# Soroban audit reading this artifact got the ledger key *names* with nothing
# about which of them are persistent, which expire, and where TTL is extended.
# The generic `.get`/`.set`/`.has`/`.remove` patterns are gone rather than wired
# up: bare method calls match any Rust receiver, so counting them would have
# produced noise, not a storage picture. (#3253)
_RS_DURABILITY = (
    ("persistent", _RS_PERSISTENT),
    ("temporary", _RS_TEMPORARY),
    ("instance", _RS_INSTANCE),
    ("extend_ttl", _RS_STORAGE_EXTEND_TTL),
)


def _blank_rs_comments(text: str) -> str:
    """Same-length *text* with comment and string bodies replaced by spaces.

    The length is preserved so an index into the original text (the enum's
    opening brace) still points at the same character. Char literals and
    lifetimes are left alone: ``'}'`` and ``'a`` are indistinguishable without
    a real lexer, and blanking a lifetime would swallow live code.
    """
    out = list(text)
    i, n = 0, len(text)
    depth = 0  # Rust block comments nest
    while i < n:
        if depth:
            if text.startswith("/*", i):
                depth += 1
            elif text.startswith("*/", i):
                depth -= 1
            else:
                if text[i] != "\n":
                    out[i] = " "
                i += 1
                continue
            out[i] = out[i + 1] = " "
            i += 2
            continue
        if text.startswith("/*", i):
            depth = 1
            out[i] = out[i + 1] = " "
            i += 2
            continue
        if text.startswith("//", i):
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
            continue
        if text[i] == '"':
            out[i] = " "
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    out[i] = out[i + 1] = " "
                    i += 2
                    continue
                closing = text[i] == '"'
                if text[i] != "\n":
                    out[i] = " "
                i += 1
                if closing:
                    break
            continue
        i += 1
    return "".join(out)


# ``#[default]`` / ``#[serde(rename = "x")]`` on a variant. Any comma inside an
# attribute is bracketed, so the attribute stays glued to the variant that
# follows it once segments are split on top-level commas.
_RS_ATTR_RE = re.compile(r"#!?\[[^\[\]]*\]", re.DOTALL)


def _strip_rs_attributes(segment: str) -> str:
    """Segment with its (possibly nested) attributes removed."""
    prev = ""
    while prev != segment:
        prev = segment
        segment = _RS_ATTR_RE.sub(" ", segment)
    return segment


def _extract_enum_variants(text: str, start: int) -> list[str]:
    """Extract enum variant names starting just after the opening '{' at `start`.

    Uses brace counting so nested braces inside tuple variants don't cause
    premature truncation (fixing the [^}]* bug in the original regex), and
    splits each line on commas so a single-line enum
    (``enum FooKey { A, B, C }``) yields every variant rather than one blob.
    """
    # Count braces over comment-/string-blanked source. Comments used to be
    # stripped only *after* the count, so a ``}`` inside a ``// closing } here``
    # note ended the body at depth 0; the body then held no identifiers and the
    # caller's ``if variants:`` guard dropped the enum, silently taking the
    # whole ledger key set out of the storage diagram. (#3168)
    scan = _blank_rs_comments(text)
    depth = 1
    i = start
    body_chars: list[str] = []
    while i < len(scan) and depth > 0:
        ch = scan[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                break
        body_chars.append(ch)
        i += 1
    body = "".join(body_chars)
    # Split on *top-level* commas only, so a comma inside a tuple/struct payload
    # (``A(u32, u64, u128)`` / ``B { a: T, b: U }``) is not mistaken for a variant
    # separator — otherwise the interior fields leak as spurious variants.
    segments: list[str] = []
    buf: list[str] = []
    nest = 0
    for ch in body:
        if ch in "([{":
            nest += 1
        elif ch in ")]}":
            nest = max(0, nest - 1)
        if ch == "," and nest == 0:
            segments.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    segments.append("".join(buf))
    variants: list[str] = []
    for segment in segments:
        # Skipping a segment that merely *starts* with '#' threw away the
        # attribute and the variant it decorates — an ``#[default] Admin``
        # storage key vanished from the diagram. Strip the attributes and judge
        # what is left instead. (#3170)
        segment = _strip_rs_attributes(segment).strip()
        if not segment:
            continue
        name = segment.split("(")[0].split("{")[0].strip()
        if name and name.isidentifier():
            variants.append(name)
    return variants


def _crate_short_name(rel_path: str) -> str:
    """Derive a short, Mermaid-safe class name from a repo-relative file path.

    e.g. ``contracts/protocol/stellar/contracts/endpoint-v2/src/storage.rs``
    → ``endpoint_v2_storage``
    """
    parts = rel_path.replace("\\", "/").split("/")
    skip = {"contracts", "protocol", "stellar", "src", "crates", "programs"}
    meaningful: list[str] = []
    for p in parts:
        stem = p.rsplit(".", 1)[0]
        if stem and stem not in skip:
            meaningful.append(stem.replace("-", "_"))
    return "_".join(meaningful[-3:]) if meaningful else "unknown"


def _find_rs_source_root_storage(repo: Path) -> Path:
    for d in _RS_SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.rs")):
            return candidate
    return repo


def _run_soroban_storage_viz(
    repo: Path,
    scope: dict,
    environment: dict,
    existing_viz: dict,
    *,
    output_dir: Path | None = None,
) -> Visualizations:
    """Storage layout visualization for Soroban/Rust projects.

    Scans for DataKey enums (the ledger key set) and for persistent/temporary/
    instance storage usage plus TTL extension (the durability picture), emitting
    a Mermaid class diagram for the former and a per-file durability map for the
    latter.
    """
    _log("soroban storage layout visualization")

    source_root = _find_rs_source_root_storage(repo)
    _log(f"source root: {source_root}")

    viz_dir = output_dir / "visualizations" if output_dir else repo / "visualizations"
    viz_dir.mkdir(parents=True, exist_ok=True)

    storage_maps: list[StorageMapEntry] = []

    # Scan all .rs files
    rs_files: list[Path] = []
    for rs in source_root.rglob("*.rs"):
        parts = rs.relative_to(repo).parts
        if "target" in parts:
            continue
        if any(p in ("test", "tests", "ui", "integration-tests", "integration_tests") for p in parts):
            continue
        rs_files.append(rs)

    # Collect DataKey enums only — drop the file-listing approach
    data_keys: dict[str, list[str]] = {}  # short_crate_name::EnumName -> [variants]
    # kind -> {repo-relative file: call-site count}
    durability: dict[str, dict[str, int]] = {k: {} for k, _ in _RS_DURABILITY}

    for fpath in rs_files:
        try:
            text = fpath.read_text(errors="replace")
        except OSError:
            continue
        try:
            rel = str(fpath.relative_to(repo))
        except ValueError:
            rel = fpath.name

        # Count durability/TTL call sites on comment- and string-blanked source,
        # so a `.persistent()` mentioned in a doc comment is not evidence of a
        # persistent write. (#3253)
        blanked = _blank_rs_comments(text)
        for kind, pattern in _RS_DURABILITY:
            hits = len(pattern.findall(blanked))
            if hits:
                durability[kind][rel] = durability[kind].get(rel, 0) + hits

        for m in _RS_DATAKEY_ENUM.finditer(text):
            enum_name = m.group(1)
            variants = _extract_enum_variants(text, m.end())
            if variants:  # skip empty (e.g. re-exported type aliases)
                short = _crate_short_name(rel)
                key = f"{short}::{enum_name}"
                # Merge if same key seen (macro-generated duplicates)
                if key not in data_keys:
                    data_keys[key] = variants

    # No early return on an empty ``data_keys``: the old one skipped the raw
    # summary and the "done" log, so a Soroban target whose storage keys are
    # declared under a name the regex misses (``pub enum State``) left no
    # evidence at all — "ran and found nothing" was indistinguishable from
    # "never ran", which the phase-completeness reconciliation cannot close.
    # The diagram is guarded on its own below. (#3172)

    # Build Mermaid storage diagram — one class per DataKey enum
    mermaid_lines = ["classDiagram"]
    for key, variants in sorted(data_keys.items()):
        # Class ID: strip :: and any remaining non-alnum chars for Mermaid
        class_id = key.replace("::", "__").replace("-", "_")
        label = key  # shown as label
        mermaid_lines.append(f"    class {class_id}[\"{label}\"] {{")
        for v in variants:
            mermaid_lines.append(f"        +{v}")
        mermaid_lines.append("    }")

    if len(mermaid_lines) > 1:
        mermaid_text = "\n".join(mermaid_lines)
        out_path = viz_dir / "soroban-storage-layout.mmd"
        write_text(out_path, mermaid_text)
        storage_maps.append(StorageMapEntry(
            tool="source-parse",
            contract="soroban-ledger-storage",
            format="mermaid",
            # Relative to `viz_dir` — the same doubled-path defect as #2660:
            # `graph_analysis` resolves `viz_dir / path`, so a base-relative
            # value produced `visualizations/visualizations/…`. (#2903)
            path=str(out_path.relative_to(viz_dir)),
        ))
        _log("generated Mermaid storage diagram")

    # Durability/TTL map — guarded on its own like the diagram: with no matches
    # there is nothing to draw, and the raw summary below still records that the
    # scan ran and found none ("empty" must stay distinguishable from "never
    # ran"). (#3253)
    if any(durability.values()):
        dur_lines = ["# Soroban storage durability & TTL", ""]
        for kind, _pattern in _RS_DURABILITY:
            per_file = durability[kind]
            dur_lines.append(f"## {kind} ({sum(per_file.values())} call site(s))")
            for rel_path in sorted(per_file):
                dur_lines.append(f"- {rel_path}: {per_file[rel_path]}")
            dur_lines.append("")
        dur_path = viz_dir / "soroban-storage-durability.md"
        write_text(dur_path, "\n".join(dur_lines))
        storage_maps.append(StorageMapEntry(
            tool="source-parse",
            contract="soroban-storage-durability",
            format="markdown",
            # Relative to `viz_dir`, same as the diagram above. (#2903)
            path=str(dur_path.relative_to(viz_dir)),
        ))
        _log("generated storage durability/TTL map")

    result = _preserve_existing(
        Visualizations(storageMaps=storage_maps), existing_viz,
    )

    lines = [
        "=== Phase 1.7.2: Soroban Storage Layout ===",
        "",
        f"Source root: {source_root}",
        f"Rust files scanned: {len(rs_files)}",
        f"DataKey enums found: {len(data_keys)}",
        "",
    ]
    for key_path, variants in data_keys.items():
        lines.append(f"  {key_path}: {', '.join(variants)}")
    lines.append("")
    lines.append("Storage durability / TTL call sites:")
    for kind, _pattern in _RS_DURABILITY:
        lines.append(f"  {kind}: {sum(durability[kind].values())}")
    save_raw(output_dir, "storage-layout-viz", "\n".join(lines))

    _log("done")
    return result


# ── Storage layout diff ─────────────────────────────────────────────────


def _parse_storage_json(raw: dict | list) -> list[dict]:
    """Normalise storage layout JSON from forge/solc/hardhat into a list of
    ``{slot, label, type, offset, contract}`` dicts.

    Accepts the ``storageLayout.storage`` array from ``forge inspect`` or
    ``solc --storage-layout`` output directly, or a bare storage array (some
    tools emit just the list). Degrades to an empty list on other shapes.
    """
    entries: list[dict] = []

    # Some tools emit just the storage array — normalise to the dict shape
    # *before* any ``.get`` so a bare list can't raise ``AttributeError``.
    if isinstance(raw, list):
        raw = {"storage": raw}
    elif not isinstance(raw, dict):
        return entries

    # forge inspect / solc output: {"storage": [...], "types": {...}}
    storage = raw.get("storage")
    if not isinstance(storage, list):
        layout = raw.get("storageLayout")
        storage = layout.get("storage") if isinstance(layout, dict) else None
    if not isinstance(storage, list):
        return entries

    for item in storage:
        if not isinstance(item, dict):
            continue
        entries.append({
            "slot": str(item.get("slot", "")),
            "label": item.get("label", ""),
            "type": item.get("type", ""),
            "offset": int(item.get("offset", 0) or 0),
            # Never fall back to ``astId``: it is a per-compilation integer that
            # moves whenever anything earlier in the unit changes, so using it
            # as the contract identity made every variable miss both the
            # (contract,label) and the (contract,slot,offset) match — an
            # untouched layout came back all-removed + all-added and unsafe —
            # while a layout carrying ``contract`` on one side only mixed ints
            # with strs and crashed ``diffs.sort`` with a TypeError. An absent
            # contract name is simply empty; ``or ""`` also covers an explicit
            # null. (#3174)
            "contract": str(item.get("contract") or ""),
        })
    return entries


# solc embeds the *declaration's AST id* in the type identifier of every
# user-defined type — ``t_contract(IERC20)1234``, ``t_struct(Position)5678_storage``,
# ``t_enum(Status)42``, ``t_userDefinedValueType(Amount)77`` — and that id shifts
# whenever anything earlier in the compilation unit changes (a new import, an
# added declaration). Comparing the raw identifier reported an untouched
# variable at an untouched slot as a critical ``type-changed`` collision and
# declared a layout-preserving upgrade unsafe. Strip the id for *comparison*
# only; the report still carries the compiler's raw strings. The digits after
# ``t_array(...)`` are an array length — a genuine layout property — so only the
# user-defined-type constructors are rewritten. (#2910)
_AST_ID_RE = re.compile(
    r"(t_(?:contract|struct|enum|userDefinedValueType)\([^()]*\))\d+"
)


def _normalise_type(typ: object) -> str:
    """Type identifier with solc AST ids stripped, for layout comparison."""
    return _AST_ID_RE.sub(r"\1", str(typ or ""))


def _slot_sort_key(slot: str) -> tuple[int, str]:
    """Order numeric slots numerically and non-numeric slots lexically."""
    try:
        return (int(slot), "")
    except (TypeError, ValueError):
        return (10**9, str(slot))


# ── gap / ERC-7201 upgrade-safety helpers ─────────────────────────────────

# solc encodes a `uint256[N]` gap as ``t_array(t_uint256)N_storage``; some tools
# emit the plain ``uint256[N]`` form. N is the array *length* — the reserved slot
# count only when the element occupies a full 32-byte word (see ``_gap_capacity``).
# The length regex is anchored at the end: an unanchored search returned the
# *first* ``)N_storage`` it found, which for a struct element
# (``t_array(t_struct(Point)7_storage)50_storage``) is the struct's AST id — a
# gap of 50 structs was measured as a 7-slot reservation. (#3177)
_GAP_ARRAY_RE = re.compile(r"\)(\d+)_(?:dyn_)?storage$")
_BRACKET_ARRAY_RE = re.compile(r"\[(\d+)\]")

# The same two spellings, with the element type captured and with the length
# isolated so it can be stripped for a type-identity comparison.
_ARRAY_ELEM_RE = re.compile(r"^t_array\((?P<elem>.+)\)\d+_(?:dyn_)?storage$")
_BRACKET_ELEM_RE = re.compile(r"^(?P<elem>[^\[\]]+)\[\d+\]$")
_ARRAY_LEN_SUB_RE = re.compile(r"\)\d+(_(?:dyn_)?storage)")
_INT_WIDTH_RE = re.compile(r"^(?:t_)?u?int(\d+)$")
_BYTES_WIDTH_RE = re.compile(r"^(?:t_)?bytes([1-9]|[12]\d|3[0-2])$")

# Declared storage variables live on small sequential slots; the compiler places
# ERC-7201 namespaced structs at their computed keccak slot (a ~256-bit value).
# Anything at/above this threshold is a namespaced slot rather than a plain one.
_NAMESPACE_SLOT_THRESHOLD = 1 << 64
_UINT256_MASK = (1 << 256) - 1


def _array_elem_type(typ: str) -> str:
    """Element type of a fixed-size array identifier ('' when not an array)."""
    stripped = typ.strip()
    m = _ARRAY_ELEM_RE.match(stripped) or _BRACKET_ELEM_RE.match(stripped)
    return m.group("elem").strip() if m else ""


def _elem_bytes(elem: str) -> int | None:
    """Byte width of a gap array's element type, or None when unknown."""
    m = _INT_WIDTH_RE.match(elem)
    if m:
        bits = int(m.group(1))
        return bits // 8 if 8 <= bits <= 256 and bits % 8 == 0 else None
    m = _BYTES_WIDTH_RE.match(elem)
    if m:
        return int(m.group(1))
    if elem in ("t_uint", "uint", "t_int", "int", "t_bytes32", "bytes32"):
        return 32
    if elem in ("t_address", "address") or elem.startswith("t_contract("):
        return 20
    if elem in ("t_bool", "bool") or elem.startswith("t_enum("):
        return 1
    return None


def _type_bytes(typ: str, types: dict | None) -> int | None:
    """``numberOfBytes`` solc reports for *typ*, when the layout carries it."""
    if not isinstance(types, dict):
        return None
    info = types.get(typ)
    if not isinstance(info, dict):
        return None
    try:
        nbytes = int(str(info.get("numberOfBytes") or "0").strip())
    except (TypeError, ValueError):
        return None
    return nbytes if nbytes > 0 else None


def _types_map(raw: object) -> dict:
    """The layout's ``types`` map, from either the bare or the nested shape."""
    if not isinstance(raw, dict):
        return {}
    types = raw.get("types")
    if not isinstance(types, dict):
        layout = raw.get("storageLayout")
        types = layout.get("types") if isinstance(layout, dict) else None
    return types if isinstance(types, dict) else {}


# ── nested (types-table) shape comparison ─────────────────────────────────
#
# A layout entry's ``type`` is a *name*; the shape behind it lives in the
# layout's ``types`` table. The diff compared only the entries in ``storage``
# and the name on each, so anything that changed inside a user-defined type was
# invisible: a struct that gained a member kept the same normalised identifier
# (``_normalise_type`` strips the AST id, which is what makes a recompile not a
# diff) and the same top-level slot, so ``deployments`` at slot 3 growing from a
# 160-byte to a 192-byte struct value came back as "no changes detected",
# ``safe: true``. Growth behind a *mapping* happens to be safe — each value sits
# at its own ``keccak256(key . base)`` with nothing allocated after it — but the
# tool never determined that, and the identical growth in an array element or
# inline in the layout is a real collision that read exactly as clean. Resolve
# each entry through the ``types`` table and compare the SHAPE. (#3712)

# Depth cap and a visit set: a struct may reach itself through a mapping or a
# dynamic array (solc allows the recursion), so the walk needs both a cycle
# guard and a bound on pathological nesting.
_NESTED_MAX_DEPTH = 16


def _info_bytes(info: dict) -> int | None:
    """``numberOfBytes`` off a resolved types-table entry."""
    try:
        nbytes = int(str(info.get("numberOfBytes") or "0").strip())
    except (TypeError, ValueError):
        return None
    return nbytes if nbytes > 0 else None


def _behind_mapping(indirection: tuple[str, ...]) -> bool:
    """True when the LAST container reached before this type is a mapping.

    Appending to a struct is layout-safe only where nothing is allocated after
    it. A mapping value qualifies: it lives at ``keccak256(key . base)`` and the
    next value is a keccak image away, so a wider struct grows into unallocated
    space (modulo preimage resistance). An array element does not: elements are
    contiguous from ``keccak256(base)``, so a wider element reinterprets every
    element after the first. ``mapping(k => Item[])`` is therefore an ARRAY
    context even though a mapping was crossed on the way, which is why this
    asks about the last container rather than about membership.
    """
    if "mapping" not in indirection:
        return False
    last = len(indirection) - 1 - indirection[::-1].index("mapping")
    return "array" not in indirection[last + 1:]


def _compare_members(
    bmem: list,
    hmem: list,
    btypes: dict,
    htypes: dict,
    path: str,
    indirection: tuple[str, ...],
    seen: set,
    depth: int,
) -> list[tuple[str, str, tuple[str, ...]]]:
    """Compare two struct member lists positionally.

    Members are matched by position and compared on ``(slot, offset, type)``.
    A member *label* change at an unchanged slot/offset/type is layout
    preserving, so it is reported as a rename rather than a collision — the
    same grading pass 2 already gives a renamed top-level variable.
    """
    out: list[tuple[str, str, tuple[str, ...]]] = []
    common = min(len(bmem), len(hmem))
    for i in range(common):
        b, h = bmem[i], hmem[i]
        if not isinstance(b, dict) or not isinstance(h, dict):
            continue
        blabel, hlabel = str(b.get("label", "")), str(h.get("label", ""))
        bslot, hslot = str(b.get("slot", "")), str(h.get("slot", ""))
        boff = int(b.get("offset", 0) or 0)
        hoff = int(h.get("offset", 0) or 0)
        btyp, htyp = str(b.get("type", "")), str(h.get("type", ""))
        mpath = f"{path}.{hlabel or blabel}"
        if (bslot, boff) != (hslot, hoff):
            out.append((
                "layout",
                f"{mpath}: member moved from slot {bslot}+{boff} to "
                f"{hslot}+{hoff}",
                indirection,
            ))
            continue
        if _normalise_type(btyp) != _normalise_type(htyp):
            out.append((
                "layout", f"{mpath}: member type {btyp} -> {htyp}",
                indirection,
            ))
            continue
        if blabel != hlabel:
            out.append((
                "rename",
                f"{path}.{blabel} -> {hlabel} (same slot {bslot}+{boff}, "
                f"same type)",
                indirection,
            ))
        out += _compare_resolved(
            btyp, htyp, btypes, htypes, mpath, indirection, seen, depth + 1,
        )
    if len(hmem) > common:
        added = ", ".join(
            str(m.get("label", "")) for m in hmem[common:] if isinstance(m, dict)
        )
        out.append((
            "append",
            f"{path}: member(s) appended: {added} (struct grows from "
            f"{len(bmem)} to {len(hmem)} members)",
            indirection,
        ))
    elif len(bmem) > common:
        removed = ", ".join(
            str(m.get("label", "")) for m in bmem[common:] if isinstance(m, dict)
        )
        out.append((
            "layout", f"{path}: member(s) removed: {removed}", indirection,
        ))
    return out


def _compare_resolved(
    btyp: str,
    htyp: str,
    btypes: dict,
    htypes: dict,
    path: str,
    indirection: tuple[str, ...],
    seen: set,
    depth: int,
) -> list[tuple[str, str, tuple[str, ...]]]:
    """Structurally compare two type identifiers through their ``types`` tables.

    Returns ``(kind, message, indirection)`` triples, where *indirection* is the
    chain of containers crossed to reach the change (``("mapping",)``,
    ``("mapping", "array")``, ...). ``kind`` is ``layout`` for a change that
    moves or reinterprets storage, ``append`` for members added at the end of a
    struct (safe or not depending on where the struct sits — see
    ``_behind_mapping``), and ``rename`` for a label-only change.

    A missing types table on either side yields nothing: the identifier
    comparison the caller already did is then the whole of the available answer,
    and inventing a difference from an absent table would be a false positive.
    """
    out: list[tuple[str, str, tuple[str, ...]]] = []
    if depth > _NESTED_MAX_DEPTH:
        return out
    key = (_normalise_type(btyp), _normalise_type(htyp), path)
    if key in seen:
        return out
    seen.add(key)
    binfo = btypes.get(str(btyp)) if isinstance(btypes, dict) else None
    hinfo = htypes.get(str(htyp)) if isinstance(htypes, dict) else None
    if not isinstance(binfo, dict) or not isinstance(hinfo, dict):
        return out

    benc = str(binfo.get("encoding", ""))
    henc = str(hinfo.get("encoding", ""))
    if benc != henc:
        return [(
            "layout", f"{path}: encoding {benc or '?'} -> {henc or '?'}",
            indirection,
        )]

    if benc == "mapping":
        bkey, hkey = str(binfo.get("key", "")), str(hinfo.get("key", ""))
        if _normalise_type(bkey) != _normalise_type(hkey):
            out.append((
                "layout", f"{path}: mapping key type {bkey} -> {hkey}",
                indirection,
            ))
        return out + _compare_resolved(
            str(binfo.get("value", "")), str(hinfo.get("value", "")),
            btypes, htypes, f"{path}[value]",
            indirection + ("mapping",), seen, depth + 1,
        )

    if binfo.get("base") is not None and hinfo.get("base") is not None:
        # Array. The element recursion carries the real cause; the array's own
        # ``numberOfBytes`` change is that same event restated, so it is not
        # reported separately. A changed array *length* is already in the
        # identifier (``_normalise_type`` keeps it) and was caught by the
        # caller.
        return out + _compare_resolved(
            str(binfo.get("base", "")), str(hinfo.get("base", "")),
            btypes, htypes, f"{path}[]",
            indirection + ("array",), seen, depth + 1,
        )

    bmem, hmem = binfo.get("members"), hinfo.get("members")
    if isinstance(bmem, list) and isinstance(hmem, list):
        return out + _compare_members(
            bmem, hmem, btypes, htypes, path, indirection, seen, depth,
        )

    bbytes, hbytes = _info_bytes(binfo), _info_bytes(hinfo)
    if bbytes is not None and hbytes is not None and bbytes != hbytes:
        out.append((
            "layout", f"{path}: {bbytes} -> {hbytes} bytes", indirection,
        ))
    return out


def _nested_type_diffs(
    b: dict, h: dict, btypes: dict, htypes: dict,
) -> tuple[list[StorageSlotDiff], list[str]]:
    """Diffs for a variable whose type NAME is unchanged but whose shape moved.

    Returns the diff rows plus the collision strings among them. A struct that
    grew behind a mapping is reported at ``low`` risk and keeps ``safe`` true —
    it really is a layout-preserving change, and flagging it unsafe would make
    the tool cry wolf on the commonest legitimate upgrade. Any other shape
    change reinterprets storage that already holds data and is ``critical``.
    """
    label = h.get("label", "") or b.get("label", "")
    findings = _compare_resolved(
        str(b.get("type", "")), str(h.get("type", "")),
        btypes, htypes, label, (), set(), 0,
    )
    rows: list[StorageSlotDiff] = []
    collisions: list[str] = []
    contract = h.get("contract", "") or b.get("contract", "")
    for kind, message, indirection in findings:
        if kind == "rename":
            change, risk = "nested-renamed", "low"
        elif kind == "append" and _behind_mapping(indirection):
            change, risk = "nested-grown", "low"
        else:
            change, risk = "nested-type-changed", "critical"
        rows.append(StorageSlotDiff(
            slot=h.get("slot", ""), oldSlot=b.get("slot", ""),
            newSlot=h.get("slot", ""),
            contract=contract,
            oldLabel=b.get("label", ""), newLabel=h.get("label", ""),
            oldType=b.get("type", ""), newType=h.get("type", ""),
            oldOffset=int(b.get("offset", 0) or 0),
            newOffset=int(h.get("offset", 0) or 0),
            change=change, risk=risk, detail=message,
        ))
        if risk == "critical":
            prefix = f"{contract}: " if contract else ""
            collisions.append(
                f"{prefix}slot {h.get('slot', '')}: nested shape change: "
                f"{message}"
            )
    return rows, collisions


def _gap_elem_type(typ: object) -> str:
    """Array type with the length stripped, for comparing two ``__gap`` types.

    ``t_array(t_uint256)50_storage`` and ``t_array(t_uint256)49_storage`` both
    normalise to ``t_array(t_uint256)_storage`` — the canonical gap resize. A
    *narrowed element* does not, because it changes the reserved footprint.
    """
    normalised = _ARRAY_LEN_SUB_RE.sub(r")\1", _normalise_type(typ))
    return _BRACKET_ARRAY_RE.sub("[]", normalised)


def _gap_capacity(entry: dict, types: dict | None = None) -> int:
    """Number of 32-byte slots a ``__gap`` array reserves (0 if not a gap)."""
    if "__gap" not in entry.get("label", ""):
        return 0
    typ = str(entry.get("type", "")).strip()
    m = _GAP_ARRAY_RE.search(typ) or _BRACKET_ARRAY_RE.search(typ)
    if not m:
        return 0
    length = int(m.group(1))
    # The array *length* is the reserved slot count only for a full-word element.
    # Narrowing the element type (``uint256[50]`` -> ``uint128[50]``) halves the
    # footprint and shifts every inheriting contract's storage by 25 slots, yet
    # returning the length reported 50 for both revisions and the halving stayed
    # invisible. Prefer solc's own ``numberOfBytes`` for the array type — it is
    # packing- and struct-size aware — and fall back to the element width parsed
    # out of the type identifier. (#3177)
    nbytes = _type_bytes(typ, types)
    if nbytes is not None:
        return -(-nbytes // 32)
    width = _elem_bytes(_array_elem_type(typ))
    if width is None:
        # Unknown element (e.g. a struct, with no ``types`` map to consult): the
        # length is the only figure available. Keep it rather than returning 0 —
        # a zero capacity reads as "this contract reserves no gap" and would
        # silence the adequacy check entirely.
        return length
    return -(-length // max(1, 32 // width))


def _slot_int(slot: object) -> int | None:
    """Parse a storage slot (decimal or 0x-hex string) to int, or None."""
    s = str(slot).strip()
    if not s:
        return None
    try:
        return int(s, 16) if s.lower().startswith("0x") else int(s)
    except ValueError:
        return None


def erc7201_slot(namespace_id: str) -> int:
    """Compute the ERC-7201 base storage slot for a namespace id.

    Implements the standard preimage
    ``keccak256(abi.encode(uint256(keccak256(id)) - 1)) & ~bytes32(uint256(0xff))``.
    """
    inner = int.from_bytes(keccak256(namespace_id.encode("utf-8")), "big")
    encoded = ((inner - 1) & _UINT256_MASK).to_bytes(32, "big")
    root = int.from_bytes(keccak256(encoded), "big")
    return root & ~0xFF & _UINT256_MASK


def detect_erc7201_collisions(
    layout: dict | list,
    namespaces: list[str] | None = None,
) -> list[str]:
    """Detect ERC-7201 namespaced-storage slot collisions.

    Two independent signals:

    1. **Declared-layout overlap** — two storage entries occupying the *same*
       namespaced slot. Each struct's own members sit on distinct consecutive
       slots, so a shared namespaced slot means two different namespaces
       collided.
    2. **Namespace-id overlap** — when ``namespaces`` (erc7201 id strings, e.g.
       from ``@custom:storage-location erc7201:<id>``) are supplied: two ids that
       hash to the same base slot, or a duplicate id.

    A third signal used to be advertised and implemented here — "a namespace's
    base slot lands on a declared sequential-storage slot" — but it was vacuous:
    the candidate set only ever held slots below ``_NAMESPACE_SLOT_THRESHOLD``
    while an ERC-7201 base slot is a keccak-derived ~256-bit value, so no input
    could reach it (a hit needs a 2**-192 keccak coincidence). Documenting a
    signal that never fires reads as coverage the auditor does not have, so both
    the branch and the claim are gone rather than guessed at. (#3175)

    Degrades to an empty list when inputs are missing or malformed.
    """
    try:
        raw = layout if isinstance(layout, dict) else {"storage": layout}
        entries = _parse_storage_json(raw)
    except (AttributeError, TypeError):
        entries = []

    def _off_int(e: dict) -> int:
        try:
            return int(e.get("offset", 0) or 0)
        except (TypeError, ValueError):
            return 0

    collisions: list[str] = []
    ns_by_slot: dict[int, list[dict]] = {}
    for e in entries:
        si = _slot_int(e.get("slot", ""))
        if si is None:
            continue
        if si >= _NAMESPACE_SLOT_THRESHOLD:
            # A real overlap requires the same slot AND the same byte offset from
            # a different owner. Two members packed into one slot (same slot,
            # different offset) are legal — comparing only (label, contract)
            # flagged ordinary struct packing as a spurious critical collision
            # and forced report.safe=False. Bucket per slot so a genuine overlap
            # against ANY prior member is still caught, not just the first. (#915)
            eoff = _off_int(e)
            bucket = ns_by_slot.setdefault(si, [])
            for prev in bucket:
                if _off_int(prev) == eoff and (
                    (prev.get("label"), prev.get("contract"))
                    != (e.get("label"), e.get("contract"))
                ):
                    collisions.append(
                        f"namespaced slot 0x{si:064x}: "
                        f"{prev.get('contract', '')}.{prev.get('label', '')} "
                        f"overlaps {e.get('contract', '')}.{e.get('label', '')}"
                    )
                    break
            bucket.append(e)

    if namespaces:
        by_root: dict[int, str] = {}
        for nid in namespaces:
            if not nid:
                continue
            root = erc7201_slot(nid)
            other = by_root.get(root)
            if other == nid:
                collisions.append(
                    f"erc7201 namespace '{nid}' declared more than once "
                    f"(slot 0x{root:064x})"
                )
            elif other is not None:
                collisions.append(
                    f"erc7201 namespaces '{other}' and '{nid}' collide at "
                    f"slot 0x{root:064x}"
                )
            else:
                by_root[root] = nid
    return collisions


def load_layout_argument(
    value: str | Path, *, what: str = "storage layout",
) -> dict | list:
    """Decode a layout/slot-map argument given EITHER as JSON or as a path.

    The two entry points disagreed about which one they took, so each rejected
    what the other accepted: the MCP tool ``json.loads``-ed its argument (a path
    died with "Expecting value: line 1 column 1") while the CLI ``read_text``-ed
    the same argument (inline JSON died with "No such file or directory:
    '{\"storage\":[...'"), and the CLI's own help string described the MCP
    behaviour. A real ``forge inspect`` layout is several KB, so inlining it
    into a tool call is the worse of the two forms and was the only one the MCP
    tool would take. Accept both everywhere. (#3713)

    The form is decided by the first non-space character, not by trying one and
    falling back: a JSON layout is always an object or an array, and no path
    starts with ``{`` or ``[``, so the dispatch is exact and an error message
    always names the failure the caller actually made.
    """
    text = str(value)
    stripped = text.strip()
    if stripped[:1] in ("{", "["):
        try:
            return json.loads(stripped)
        except ValueError as exc:
            raise ValueError(f"cannot parse {what} JSON: {exc}") from exc
    try:
        raw = Path(text).read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise ValueError(f"cannot read {what} {text}: {exc}") from exc
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise ValueError(f"cannot parse {what} in {text}: {exc}") from exc


def diff_storage_layouts(
    base_layout: dict | list,
    head_layout: dict | list,
    base_commit: str = "",
    head_commit: str = "",
    *,
    base_slot_map: dict | None = None,
    head_slot_map: dict | None = None,
) -> StorageLayoutDiffReport:
    """Compare two storage layout JSONs and return a diff report.

    Each layout argument should be the decoded JSON from
    ``forge inspect <Contract> storageLayout`` or equivalent solc output.

    Variables are matched primarily by ``(contract, label)`` so a variable
    displaced to a new slot by an earlier insertion is reported as a
    ``shifted`` upgrade hazard rather than an unrelated remove+add — the core
    hazard when a field is inserted into a proxied contract's layout. Leftover
    base/head variables that land on the same ``(contract, slot, offset)`` are
    reconciled as ``renamed`` (identical type — a cosmetic, layout-preserving
    change) or ``type-changed`` (a genuine slot collision). A pure rename is
    never reported as a ``newSlotCollision``.

    A variable whose type NAME is unchanged is then resolved through the
    layout's ``types`` table and compared by SHAPE, which is how a struct
    growing a member is seen at all (``nested-*`` changes; see
    ``_nested_type_diffs``). (#3712)
    """
    base_slots = _parse_storage_json(base_layout)
    head_slots = _parse_storage_json(head_layout)
    nested_base_types = _types_map(base_layout)
    nested_head_types = _types_map(head_layout)

    def _lkey(s: dict) -> tuple[str, str]:
        return (s.get("contract", ""), s["label"])

    def _skey(s: dict) -> tuple[str, str, int]:
        return (s.get("contract", ""), s["slot"], s["offset"])

    def _collision(b: dict, h: dict) -> str:
        contract = h.get("contract", "") or b.get("contract", "")
        prefix = f"{contract}: " if contract else ""
        return (
            f"{prefix}slot {h['slot']} offset {h['offset']}: "
            f"{b['label']}:{b['type']} -> {h['label']}:{h['type']}"
        )

    diffs: list[StorageSlotDiff] = []
    gap_exhausted: list[str] = []
    collisions: list[str] = []
    contracts_seen: set[str] = set()

    base_by_label: dict[tuple[str, str], dict] = {_lkey(s): s for s in base_slots}
    head_by_label: dict[tuple[str, str], dict] = {_lkey(s): s for s in head_slots}
    matched_labels: set[tuple[str, str]] = set()

    # ── Pass 1: same variable name in both revisions = same logical slot ──
    # Compare slot/offset/type to detect an in-place type change (collision)
    # or a move to a different slot (the insertion-shift upgrade hazard).
    for lkey in sorted(set(base_by_label) & set(head_by_label)):
        b, h = base_by_label[lkey], head_by_label[lkey]
        matched_labels.add(lkey)
        contracts_seen.add(b.get("contract", ""))
        contracts_seen.add(h.get("contract", ""))

        # A ``__gap`` legitimately changes slot and array length on the canonical
        # "append a variable + shrink the gap" upgrade; that shift is not a slot
        # collision. Let the gap size-adequacy check below be the sole gap
        # adjudicator instead of tripping the type-changed/shifted critical path.
        # The exemption covers a length change of the *same element type* only:
        # skipping on the label alone hid a narrowed element (``uint256[50]`` ->
        # ``uint128[50]``), which halves the reserved footprint and shifts every
        # inheriting contract, behind "no changes detected". (#3177)
        if "__gap" in b["label"] and (
            _gap_elem_type(b["type"]) == _gap_elem_type(h["type"])
        ):
            continue

        if _normalise_type(b["type"]) != _normalise_type(h["type"]):
            change, risk = "type-changed", "critical"
        else:
            # Same type NAME on both sides. The shape behind that name can
            # still have moved, and until #3712 nothing looked: an identical
            # identifier at an identical slot returned "no changes detected"
            # even when the struct it names had grown a member.
            nested, nested_collisions = _nested_type_diffs(
                b, h, nested_base_types, nested_head_types,
            )
            diffs.extend(nested)
            collisions.extend(nested_collisions)
            if b["slot"] != h["slot"] or b["offset"] != h["offset"]:
                change, risk = "shifted", "high"
            else:
                continue  # identical — no change beyond any nested rows above

        diffs.append(StorageSlotDiff(
            slot=h["slot"], oldSlot=b["slot"], newSlot=h["slot"],
            contract=h.get("contract", b.get("contract", "")),
            oldLabel=b["label"], newLabel=h["label"],
            oldType=b["type"], newType=h["type"],
            oldOffset=b["offset"], newOffset=h["offset"],
            change=change, risk=risk,
        ))
        if change == "type-changed":
            collisions.append(_collision(b, h))

    base_left = [s for s in base_slots if _lkey(s) not in matched_labels]
    head_left = [s for s in head_slots if _lkey(s) not in matched_labels]

    # ── Pass 2: reconcile leftover base/head vars sharing a slot ──
    # Same (contract, slot, offset) but a different name: a rename if the type
    # is unchanged (layout-preserving), a type-changed collision otherwise.
    head_left_by_slot: dict[tuple[str, str, int], dict] = {}
    for s in head_left:
        head_left_by_slot.setdefault(_skey(s), s)
    consumed_head: set[int] = set()

    for b in base_left:
        contracts_seen.add(b.get("contract", ""))
        hm = head_left_by_slot.get(_skey(b))
        if hm is not None and id(hm) not in consumed_head:
            consumed_head.add(id(hm))
            contracts_seen.add(hm.get("contract", ""))
            # Pass 1 exempts a resized ``__gap``; pass 2 did not, so a
            # layout-preserving gap rename/split (``__gap`` uint256[50] ->
            # ``__gapA`` uint256[25] + ``__gapB`` uint256[25]) matched on
            # (contract, slot, offset), differed only in the array length, and
            # came back as a critical slot collision that blocks a safe upgrade —
            # while ``gapUndersized`` correctly found nothing wrong. Same rule as
            # pass 1: a length-only change between two gaps is a rename for the
            # size-adequacy check to adjudicate; a narrowed element type still
            # changes the reserved footprint and stays critical. (#3179)
            both_gaps = "__gap" in b["label"] and "__gap" in hm["label"]
            gap_resize = both_gaps and (
                _gap_elem_type(b["type"]) == _gap_elem_type(hm["type"])
            )
            if not gap_resize and (
                _normalise_type(b["type"]) != _normalise_type(hm["type"])
            ):
                change, risk = "type-changed", "critical"
            else:
                change, risk = "renamed", "low"
                # Second copy of the #3712 blindness: a variable RENAMED
                # across the upgrade keeps its type name, so the same
                # shape change was invisible on this path too.
                nested, nested_collisions = _nested_type_diffs(
                    b, hm, nested_base_types, nested_head_types,
                )
                diffs.extend(nested)
                collisions.extend(nested_collisions)
            diffs.append(StorageSlotDiff(
                slot=hm["slot"], oldSlot=b["slot"], newSlot=hm["slot"],
                contract=hm.get("contract", b.get("contract", "")),
                oldLabel=b["label"], newLabel=hm["label"],
                oldType=b["type"], newType=hm["type"],
                oldOffset=b["offset"], newOffset=hm["offset"],
                change=change, risk=risk,
            ))
            if change == "type-changed":
                collisions.append(_collision(b, hm))
        else:
            diffs.append(StorageSlotDiff(
                slot=b["slot"], oldSlot=b["slot"], newSlot="",
                contract=b.get("contract", ""),
                oldLabel=b["label"], newLabel="",
                oldType=b["type"], newType="",
                oldOffset=b["offset"], newOffset=0,
                change="removed",
                risk="medium" if "__gap" in b["label"] else "high",
            ))
            if "__gap" in b["label"]:
                gap_exhausted.append(f"slot {b['slot']}: gap variable removed")

    for h in head_left:
        if id(h) in consumed_head:
            continue
        contracts_seen.add(h.get("contract", ""))
        diffs.append(StorageSlotDiff(
            slot=h["slot"], oldSlot="", newSlot=h["slot"],
            contract=h.get("contract", ""),
            oldLabel="", newLabel=h["label"],
            oldType="", newType=h["type"],
            oldOffset=0, newOffset=h["offset"],
            change="added",
            risk="low",
        ))

    diffs.sort(key=lambda d: (
        d.contract,
        _slot_sort_key(d.newSlot or d.oldSlot),
        d.newOffset if d.change == "added" else d.oldOffset,
        d.newLabel or d.oldLabel,
    ))

    # ── Gap size-adequacy ──
    # Appending variables to an upgradeable contract must be absorbed by shrinking
    # its ``__gap`` so the contract's total reserved slot count (footprint) is
    # preserved. Any net footprint change — the gap shrinking by fewer *or* more
    # slots than were actually inserted — shifts every downstream
    # (inherited/proxied) slot, the hazard the removal-only check missed.
    #
    # When the gap is present in both revisions we measure the inserted-slot
    # count from the compiler-computed shift of the gap's start slot, which is
    # inherently packing- and struct-size aware (two ``uint128`` share one slot;
    # a multi-slot struct counts for all its slots); otherwise we fall back to
    # counting appended non-gap diffs.
    gap_undersized: list[str] = []
    base_gap: dict[str, int] = {}
    head_gap: dict[str, int] = {}
    base_gap_start: dict[str, int] = {}
    head_gap_start: dict[str, int] = {}
    # solc's own ``numberOfBytes`` is the authoritative footprint for a gap array
    # (it covers struct and packed elements the identifier alone cannot). (#3177)
    base_types = _types_map(base_layout)
    head_types = _types_map(head_layout)
    for s in base_slots:
        cap = _gap_capacity(s, base_types)
        if cap:
            key = s.get("contract", "")
            base_gap[key] = base_gap.get(key, 0) + cap
            si = _slot_int(s.get("slot", ""))
            if si is not None:
                base_gap_start[key] = min(si, base_gap_start.get(key, si))
    for s in head_slots:
        cap = _gap_capacity(s, head_types)
        if cap:
            key = s.get("contract", "")
            head_gap[key] = head_gap.get(key, 0) + cap
            si = _slot_int(s.get("slot", ""))
            if si is not None:
                head_gap_start[key] = min(si, head_gap_start.get(key, si))
    # Count appended variables off the head layout rather than off the ``added``
    # diffs: a new variable that lands on a slot freed by a deleted ``__gap`` is
    # reconciled in pass 2 as ``type-changed``, so the diff-derived count was one
    # short and the (now bidirectional) fallback read the footprint-preserving
    # "gap fully consumed by real variables" upgrade as a 1-slot shrink. (#2911)
    added_by_contract: dict[str, int] = {}
    for s in head_slots:
        if "__gap" in s.get("label", "") or _lkey(s) in base_by_label:
            continue
        key = s.get("contract", "")
        added_by_contract[key] = added_by_contract.get(key, 0) + 1
    # Judge adequacy only for contracts that actually reserve a gap.
    for contract in sorted(set(base_gap) | set(head_gap)):
        shrink = base_gap.get(contract, 0) - head_gap.get(contract, 0)
        bstart = base_gap_start.get(contract)
        hstart = head_gap_start.get(contract)
        if bstart is not None and hstart is not None:
            # Gap persists across the upgrade: size-aware footprint check.
            added = hstart - bstart
            if added < 0 or added == shrink:
                # Net removal before the gap (already flagged as high-risk
                # removed diffs) or a footprint-preserving append+shrink.
                continue
            if shrink < added:
                gap_undersized.append(
                    f"{contract or '(contract)'}: {added} slot(s) added but __gap "
                    f"reduced by only {shrink} (need {added}). Layout grows and "
                    f"downstream slots shift"
                )
            else:
                gap_undersized.append(
                    f"{contract or '(contract)'}: __gap reduced by {shrink} but "
                    f"only {added} slot(s) added (need {added}). Layout shrinks "
                    f"and downstream slots shift"
                )
        else:
            # Gap added/removed wholesale: one side has no gap start slot, so
            # fall back to the append-count check — bidirectionally, like the
            # both-present branch. The old one-directional ``shrink < added``
            # never fired for a deleted gap (shrink 50, added 0), so wiping a
            # contract's whole ``__gap`` read as safe even though its reserved
            # footprint collapsed and every inherited slot below it shifts.
            # A gap that appears grows the footprint the same way. (#2911)
            added = added_by_contract.get(contract, 0)
            delta = added - shrink  # net change in reserved slots
            if delta:
                direction = "grows" if delta > 0 else "shrinks"
                gap_undersized.append(
                    f"{contract or '(contract)'}: __gap capacity changed by "
                    f"{-shrink:+d} slot(s) with {added} slot(s) added. Reserved "
                    f"layout {direction} by {abs(delta)} slot(s) and downstream "
                    f"slots shift"
                )

    # ── ERC-7201 namespaced-storage collisions (evaluated on the head layout) ──
    namespace_collisions = detect_erc7201_collisions(head_layout)

    contracts_compared = sorted(c for c in contracts_seen if c)
    # An upgrade is unsafe if a slot's meaning collides, any variable moves /
    # is removed (high/critical), the gap fails to absorb appended variables, or
    # a namespaced slot overlaps. Pure renames and appends preserve layout.
    # Assembly-computed slots the declared layout structurally cannot see. Folded
    # in here rather than reported separately so one report answers "is this
    # upgrade layout-safe?" — a drift that only the symbolic map found is exactly
    # as unsafe as one the declared diff found. (#3352)
    from audit_core.phases.p1_fingerprinting.storage_slot_map import diff_slot_maps

    assembly_drift = diff_slot_maps(base_slot_map, head_slot_map)

    safe = (
        not collisions
        and not gap_undersized
        and not namespace_collisions
        and not assembly_drift
        and not any(d.risk in ("high", "critical") for d in diffs)
    )

    notes_parts: list[str] = []
    if diffs:
        critical = sum(1 for d in diffs if d.risk == "critical")
        high = sum(1 for d in diffs if d.risk == "high")
        notes_parts.append(f"{len(diffs)} diffs ({critical} critical, {high} high)")
    if collisions:
        notes_parts.append(f"{len(collisions)} slot collisions")
    nested_rows = sum(1 for d in diffs if d.change.startswith("nested-"))
    if nested_rows:
        notes_parts.append(
            f"{nested_rows} shape change(s) inside a user-defined type")
    if gap_exhausted:
        notes_parts.append(f"{len(gap_exhausted)} gap slots consumed")
    if gap_undersized:
        notes_parts.append(f"{len(gap_undersized)} undersized gaps")
    if namespace_collisions:
        notes_parts.append(f"{len(namespace_collisions)} namespace collisions")
    if assembly_drift:
        notes_parts.append(
            f"{len(assembly_drift)} assembly-computed slot(s) drifted, which the "
            "declared layout cannot see")

    return StorageLayoutDiffReport(
        baseCommit=base_commit,
        headCommit=head_commit,
        contractsCompared=contracts_compared,
        diffs=diffs,
        gapExhausted=gap_exhausted,
        gapUndersized=gap_undersized,
        newSlotCollisions=collisions,
        namespaceCollisions=namespace_collisions,
        assemblySlotDrift=assembly_drift,
        safe=safe,
        notes="; ".join(notes_parts) if notes_parts else "no changes detected",
    )


# ── orchestrator ────────────────────────────────────────────────────────────

def run_storage_layout_viz(
    repo: Path,
    scope: dict,
    environment: dict,
    fingerprint: dict,
    existing_viz: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> Visualizations:
    """Phase 1.7.2 — storage layout visualization.

    Returns a :class:`Visualizations` with ``storageMaps`` populated.
    Other Visualizations fields are preserved from *existing_viz*.
    """
    _log("starting storage layout visualization")

    # Soroban dispatch
    framework_env = environment.get("framework", "")
    if framework_env == "soroban":
        return _run_soroban_storage_viz(
            repo, scope, environment, existing_viz,
            output_dir=output_dir,
        )

    source_root = _find_source_root(repo, environment)
    upgradeable = _is_upgradeable(fingerprint, scope)
    contract_names = _scope_contract_names(scope, repo)
    framework = _detect_framework(scope, environment)

    _log(f"source root: {source_root}")
    _log(f"upgradeable: {upgradeable}, framework: {framework or '(unknown)'}")
    _log(f"target contracts: {contract_names or '(auto-detect)'}")

    viz_dir = output_dir / "visualizations" if output_dir else repo / "visualizations"
    viz_dir.mkdir(parents=True, exist_ok=True)

    storage_maps: list[StorageMapEntry] = []

    if not skip_tools:
        # sol2uml storage — works with any framework
        sol2uml_entries = run_sol2uml_storage(
            repo, source_root, viz_dir, contract_names,
        )
        storage_maps.extend(sol2uml_entries)

        # ERC-7201 namespace inventory — the layout a sequential renderer cannot
        # see. For an upgradeable target keeping its state at a namespaced slot,
        # this IS the upgrade baseline; sol2uml's empty diagram is not. (#3268)
        try:
            import json as _json
            ns = erc7201_namespaces(
                repo, sorted(source_root.rglob("*.sol")) if source_root.is_dir()
                else [source_root])
            if ns:
                ns_path = viz_dir / "erc7201-namespaces.json"
                write_text(ns_path, _json.dumps(ns, indent=2))
                storage_maps.append(StorageMapEntry(
                    tool="erc7201",
                    contract=", ".join(sorted({n["namespace"] for n in ns})),
                    format="json",
                    path=str(ns_path.relative_to(viz_dir)),
                    upgradeBaseline=True,
                ))
                bad = [n for n in ns if n.get("mismatch")]
                _log(f"ERC-7201: {len(ns)} namespace(s) mapped"
                     + (f", {len(bad)} SLOT MISMATCH" if bad else
                        ", all slots verified against the declared id"))
        except OSError as exc:
            _log(f"ERC-7201 namespace inventory skipped: {exc}")


        # Hardhat storage layout inspector
        if framework in ("hardhat", ""):
            hh_entries = run_hardhat_storage_layout(
                repo, viz_dir, contract_names, source_root=source_root,
            )
            storage_maps.extend(hh_entries)

        # Slither variable-order printer
        entry = run_slither_storage_order(repo, viz_dir)
        if entry:
            storage_maps.append(entry)

        # OZ Upgrades validate — only for upgradeable contracts
        if upgradeable:
            entry = run_oz_upgrades_validate(repo, viz_dir)
            if entry:
                storage_maps.append(entry)
        else:
            _log("not upgradeable, skipping OZ upgrades validate")

        # `upgradeBaseline` is a property of the ENTRY, not of the target.
        # This used to stamp every map in the list whenever the target happened
        # to be upgradeable, so a sol2uml diagram and a Hardhat inspector dump
        # were both labelled a validated upgrade baseline. #3166 fixed exactly
        # that shape one layer down, at the per-runner return sites; the two
        # entries that genuinely ARE a baseline (the OZ upgrades-validate run
        # and the ERC-7201 namespace inventory) set the flag themselves, which
        # is where the claim can actually be justified. (#3629)
    else:
        _log("skip-tools: all external tools skipped")

    # The SYMBOLIC slot map, alongside the rendered diagrams (#3352). sol2uml
    # draws the *sequential* layout, so a contract holding all of its state in an
    # ERC-7201 namespace renders an empty diagram and this phase reports success
    # over an artefact that maps nothing. The symbolic map covers exactly that
    # case, plus the assembly `sstore` no rendered layout can show, and it is
    # computed here rather than preserved so the two producers never disagree
    # about which one owns the field.
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    from audit_core.phases.p1_fingerprinting.storage_slot_map import (
        build_slot_map,
    )

    try:
        slot_map = build_slot_map(gather_sources(repo, scope)).to_dict()
    except Exception as exc:  # a source tree this cannot read must not fail 1.7.2
        slot_map = {
            "status": "skipped",
            "skippedReason": f"the symbolic slot map could not be built: {exc}",
        }

    # Build result, preserving every existing viz field 1.7.2 doesn't produce
    result = _preserve_existing(
        Visualizations(storageMaps=storage_maps, storageSlotMap=slot_map),
        existing_viz,
    )

    # Raw summary
    lines = [
        "=== Phase 1.7.2: Storage Layout Visualization ===",
        "",
        f"Source root: {source_root}",
        f"Upgradeable: {upgradeable}",
        f"Framework: {framework or '(unknown)'}",
        f"Target contracts: {contract_names or '(auto-detect)'}",
        f"Storage maps generated: {len(storage_maps)}",
        "",
    ]
    for i, sm in enumerate(storage_maps, 1):
        lines.extend([
            f"--- Storage Map {i} ---",
            f"  Tool: {sm.tool}",
            f"  Contract: {sm.contract}",
            f"  Format: {sm.format}",
            f"  Path: {sm.path}",
            f"  Upgrade baseline: {sm.upgradeBaseline}",
            "",
        ])
    if not storage_maps:
        lines.append("  (no storage maps generated)")
        lines.append("")
    save_raw(output_dir, "storage-layout-viz", "\n".join(lines))

    _log("done")
    return result


# ── the upgrade baseline that never existed (#3312) ─────────────────────
#
# `storage-layout-diff.json` needs two layouts to compare and nothing in the
# pipeline ever wrote the first one, so it was permanently N/A. The consequence
# lands in p9: remediation verification is supposed to check a fix is
# upgrade-safe, and the one *mechanical* check available — did the storage layout
# shift — was unavailable for want of a pre-fix baseline.
#
# That is the class that is easiest to miss in review: a storage collision
# introduced by a remediation is invisible in the source diff and catastrophic on
# deploy.

BASELINE_FILENAME = "storage-layout-baseline.json"

#: Where a build system writes the solc standard-json record of a compilation
#: (Hardhat 2/3 and forge both do; ``build_info_input_files`` tells the input
#: half from the ``.output.json`` sidecar).
_BUILD_INFO_DIRS = ("artifacts/build-info", "out/build-info")

#: Compilation jobs to recompile per project root. A root has one per distinct
#: compiler/settings group, so a handful covers every layout it can produce and
#: bounds the cost on an artefacts directory that has accumulated.
_BASELINE_BUILD_INFO_PER_ROOT = 8

#: Recompiling for ``storageLayout`` alone skips codegen entirely — the nine
#: packages of the target that reported this took 0.5 s in total — so this
#: bound only ever catches a pathological input.
_BASELINE_SOLC_TIMEOUT = 300


def _rel_root(repo: Path, root: Path) -> str:
    """*root* named relative to *repo*, or ``"."`` for the repo itself."""
    try:
        rel = root.resolve().relative_to(repo.resolve())
    except (ValueError, OSError):
        return str(root)
    return str(rel) or "."


def _baseline_roots(repo: Path) -> list[Path]:
    """Every project root to extract a storage layout from, shallowest first.

    The extraction ran once, with ``cwd=repo``. That is the right place for a
    single-project target and nowhere at all for a workspace: the target that
    reported this is an Nx + pnpm monorepo with eleven Hardhat packages and NO
    build config at the repo root, so the one invocation ran in a directory
    holding nothing to compile, every contract "failed to inspect", and the
    baseline came back empty for a target whose layouts a plain compile
    produces in half a second. Same shape as #3707 (`provenance_check` took its
    build root from one place and its framework from another) and #3708
    (`environment_setup` ran the build with ``cwd=repo``): a tool asking one
    directory a question the target answers eleven times. (#3697)

    A repo carrying a build config of its own is still probed first and a
    single-project target still resolves to exactly ``[repo]``, so nothing that
    worked before resolves differently.
    """
    from audit_core.phases.p0_scoping.scope_recon import project_roots

    return project_roots(repo) or [repo]


def _forge_layouts(
    root: Path, names: list[str],
) -> tuple[dict[str, dict], list[str]]:
    """``forge inspect <name> storageLayout`` for each of *names*, in *root*."""
    layouts: dict[str, dict] = {}
    failed: list[str] = []
    for name in names:
        proc = run(
            ["forge", "inspect", name, "storageLayout", "--json"],
            cwd=root, timeout=180,
        )
        raw = (proc.stdout or "").strip()
        if proc.returncode != 0 or not raw:
            failed.append(name)
            continue
        try:
            layouts[name] = json.loads(raw)
        except ValueError:
            failed.append(name)
    return layouts, failed


def _solc_standard_json(solc: Path, payload: dict, cwd: Path) -> dict | None:
    """``solc --standard-json`` over *payload*, or ``None`` when it did not answer.

    Fed on stdin: every source in a build-info record carries its ``content``
    inline under the name the compilation used, so solc resolves the whole unit
    from the payload and never touches the filesystem. That is what makes this
    work where `forge inspect` does not — no import remapping to reconstruct,
    no pnpm symlink forest to glob.
    """
    try:
        proc = subprocess.run(
            [str(solc), "--standard-json"],
            cwd=cwd, input=json.dumps(payload), capture_output=True,
            text=True, timeout=_BASELINE_SOLC_TIMEOUT,
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    try:
        parsed = json.loads(proc.stdout)
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _build_info_layouts(
    root: Path, names: list[str], label: str,
) -> tuple[dict[str, dict], dict[str, str], list[str]]:
    """Storage layouts recompiled from *root*'s own build-info record.

    Returns ``(layouts, provenance, notes)``.

    `forge inspect` is the wrong instrument for a Hardhat target and was the
    only one here. On the reported monorepo it cannot even be pointed at a
    package: each one's ``node_modules`` symlinks its siblings back into the
    tree, so forge globs the same contract under several paths and exits
    "Multiple contracts found with the name `Timestamp`" before compiling
    anything.

    The project's own build-info is the answer already on disk. It is the exact
    standard-json input the package compiled — every source inlined, the real
    remappings, the real ``evmVersion`` / ``optimizer`` / ``viaIR`` — so
    re-running solc over it with ``outputSelection`` narrowed to
    ``storageLayout`` reproduces the layout the package actually deploys, using
    THAT package's settings rather than a whole-repo guess. (#3697)

    The settings are copied and narrowed rather than rewritten: a baseline
    compiled with settings the target does not use is a baseline of a contract
    the target does not deploy.
    """
    from audit_core.runner import build_info_input_files, local_solc_binary

    wanted = set(names)
    layouts: dict[str, dict] = {}
    provenance: dict[str, str] = {}
    notes: list[str] = []
    for rel in _BUILD_INFO_DIRS:
        directory = root / rel
        if not directory.is_dir():
            continue
        for record in build_info_input_files(
            directory,
        )[:_BASELINE_BUILD_INFO_PER_ROOT]:
            if not wanted - set(layouts):
                return layouts, provenance, notes
            try:
                data = json.loads(record.read_text(errors="replace"))
            except (OSError, ValueError):
                continue
            payload = data.get("input") if isinstance(data, dict) else None
            version = str((data or {}).get("solcVersion") or "").strip()
            if not isinstance(payload, dict) or not version:
                continue
            solc = local_solc_binary(version)
            if solc is None:
                notes.append(
                    f"{label}: solc {version} is not installed, so this "
                    f"package's storage layout could not be recompiled from "
                    f"its build-info (fix: solc-select install {version})"
                )
                continue
            settings = dict(payload.get("settings") or {})
            settings["outputSelection"] = {"*": {"*": ["storageLayout"]}}
            out = _solc_standard_json(
                solc, {**payload, "settings": settings}, root,
            )
            if out is None:
                notes.append(
                    f"{label}: solc {version} produced no parseable output for "
                    f"{record.name}, so this package contributes no layout"
                )
                continue
            found = 0
            for source, contracts in (out.get("contracts") or {}).items():
                if not isinstance(contracts, dict):
                    continue
                for cname, entry in contracts.items():
                    if cname not in wanted or cname in layouts:
                        continue
                    layout = (
                        entry.get("storageLayout")
                        if isinstance(entry, dict) else None
                    )
                    if not isinstance(layout, dict) or not isinstance(
                        layout.get("storage"), list,
                    ):
                        continue
                    layouts[cname] = layout
                    provenance[cname] = f"{label}::{source}"
                    found += 1
            if not found:
                errors = [
                    str(e.get("formattedMessage") or e.get("message") or "")
                    for e in (out.get("errors") or [])
                    if isinstance(e, dict) and e.get("severity") == "error"
                ]
                if errors:
                    notes.append(
                        f"{label}: recompiling {record.name} for storageLayout "
                        f"reported {len(errors)} solc error(s), first: "
                        f"{errors[0].strip().splitlines()[0][:160]}"
                    )
    return layouts, provenance, notes


def capture_layout_baseline(
    repo: Path,
    scope: dict | None = None,
    fingerprint: dict | None = None,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> dict:
    """Extract and persist the audited commit's storage layout. (#3312)

    Extracts a layout per in-scope contract **once per project root**
    (:func:`_baseline_roots`), by ``forge inspect`` where forge is the build
    system and by recompiling the root's own build-info for ``storageLayout``
    where it is not (:func:`_build_info_layouts`). The result is the
    **audited-commit baseline** a later fix-branch run diffs against.

    Three honest outcomes, never a silent empty:

    * ``notApplicable`` — the target is immutable, so a layout shift is not a
      defect and there is nothing to baseline. Connext, for instance.
    * ``skipped`` — the upgrade question was never answered, or the extraction
      produced nothing.
    * ``captured`` — a real baseline, with the contracts it covers.

    ``coverageLimitations`` names every in-scope contract the baseline does
    NOT cover, plus each root it could not compile and why. A partial baseline
    is normal; a partial baseline that does not say which part is missing turns
    p9's "nothing to compare" into a silent pass.
    """
    repo = Path(repo)
    scope = scope or {}
    fingerprint = fingerprint or {}
    result: dict = {
        "status": "skipped", "contracts": [], "layouts": {},
        "commit": "", "reason": "", "tool": "forge inspect storageLayout",
    }

    signal = _upgrade_signal(fingerprint, scope)
    if signal is None:
        # Neither artefact has answered the question yet, which is a missing
        # INPUT and not a property of the target. Reporting it as
        # `notApplicable` made p9 skip the upgrade-safety diff with "an
        # immutable target's layout may shift freely" — a false pass. `skipped`
        # routes to `diff_against_baseline`'s honest "not checked". (#3697)
        result["reason"] = (
            "no upgrade determination was available when this ran. scope.json "
            "records no upgradeModel and no upgradeSurface, and "
            "fingerprint.json records no upgradeModel. surface_scan (phase "
            "1.2) is the only writer of the fingerprint field, and the "
            "phase-order gate does not sequence it before this tool. Run "
            "surface_scan, then run this tool again. This is 'could not run', "
            "NOT 'the target is immutable'"
        )
        _write_baseline(output_dir, result)
        return result

    if not signal:
        result["status"] = "notApplicable"
        # "Not upgradeable" is a stronger claim than a pattern scan can make.
        # It said exactly that for a clone factory whose implementations are
        # permissionlessly initializable, because EIP-1167 was in neither
        # pattern set. Say which one it is. (#3412)
        model = (fingerprint.get("upgradeModel") or "").strip()
        result["reason"] = (
            (f"the fingerprint records upgradeModel {model!r}, so the target is "
             "not upgradeable" if model.lower() == "none" else
             "no upgrade surface was FOUND in the scanned source (upgradeModel "
             "is empty), so a storage layout shift is presumed not to be a "
             "defect and no baseline is needed. 'None found' is weaker than "
             "'not upgradeable': if the target deploys behind a proxy or clones "
             "an implementation, take a baseline anyway")
            + ". This is 'does not apply', not 'could not run'"
        )
        _write_baseline(output_dir, result)
        return result

    if skip_tools:
        result["reason"] = "skipped (--skip-tools)"
        _write_baseline(output_dir, result)
        return result
    names = _scope_contract_names(scope, repo)[:60]
    roots = _baseline_roots(repo)
    result["roots"] = [_rel_root(repo, root) for root in roots]
    have_forge = bool(which("forge"))
    layouts: dict[str, dict] = {}
    provenance: dict[str, str] = {}
    notes: list[str] = []
    tools: list[str] = []

    for root in roots:
        missing = [name for name in names if name not in layouts]
        if not missing:
            break
        label = _rel_root(repo, root)
        has_build_info = any((root / d).is_dir() for d in _BUILD_INFO_DIRS)
        # forge where forge is the build system, and where there is no compiled
        # record to read instead — that second case is the bare source snapshot
        # this tool has always handled, and it keeps working unchanged.
        if have_forge and ((root / "foundry.toml").is_file() or not has_build_info):
            got, _failed = _forge_layouts(root, missing)
            if got:
                tools.append("forge inspect storageLayout")
            for name, layout in got.items():
                layouts.setdefault(name, layout)
                provenance.setdefault(name, f"{label}::forge")
            missing = [name for name in missing if name not in layouts]
        if not missing or not has_build_info:
            continue
        got, got_where, root_notes = _build_info_layouts(root, missing, label)
        notes += root_notes
        if got:
            tools.append("solc --standard-json over each project's build-info")
        for name, layout in got.items():
            layouts.setdefault(name, layout)
        for name, where in got_where.items():
            provenance.setdefault(name, where)

    uncovered = [name for name in names if name not in layouts]
    result["contracts"] = sorted(layouts)
    result["layouts"] = layouts
    result["layoutSources"] = provenance
    result["commit"] = _git_commit(repo)
    if tools:
        result["tool"] = ", ".join(dict.fromkeys(tools))
    # Every contract the baseline does NOT cover, by name. An in-scope contract
    # silently absent from `layouts` is a hole in p9's upgrade-safety diff that
    # reads there as "nothing to compare", i.e. as a pass. (#3697)
    limitations = list(notes)
    if uncovered:
        limitations.append(
            f"{len(uncovered)} of {len(names)} in-scope contract(s) have no "
            f"storage layout in this baseline, so a later upgrade-safety diff "
            f"cannot cover them: {', '.join(uncovered[:12])}"
            + (", …" if len(uncovered) > 12 else "")
        )
    if not have_forge and not any(
        (root / d).is_dir() for root in roots for d in _BUILD_INFO_DIRS
    ):
        limitations.append(
            "forge is not on PATH and no project root holds a build-info "
            "record, so there was no way to extract a layout at all"
        )
    result["coverageLimitations"] = limitations

    if layouts:
        result["status"] = "captured"
        result["reason"] = (
            f"baseline captured for {len(layouts)} contract(s) across "
            f"{len(roots)} project root(s) at "
            f"{result['commit'] or 'an unrecorded commit'}"
            + (f"; {len(uncovered)} in-scope contract(s) NOT covered: "
               f"{', '.join(uncovered[:6])}" if uncovered else "")
        )
    else:
        result["reason"] = (
            f"no storage layout could be extracted for any of the "
            f"{len(names)} in-scope contract(s) from any of the "
            f"{len(roots)} project root(s)"
            + (f": {limitations[0]}" if limitations else "")
            + ". No baseline, so a later upgrade-safety diff cannot run"
        )
    _write_baseline(output_dir, result)
    return result


def _git_commit(repo: Path) -> str:
    """The audited commit, so the baseline says what it is a baseline *of*."""
    proc = run(["git", "rev-parse", "HEAD"], cwd=repo, timeout=30)
    return (proc.stdout or "").strip() if proc.returncode == 0 else ""


def _write_baseline(output_dir: Path | None, payload: dict) -> None:
    if output_dir is None:
        return
    from audit_core.artifact_io import atomic_write_text

    Path(output_dir).mkdir(parents=True, exist_ok=True)
    atomic_write_text(
        Path(output_dir) / BASELINE_FILENAME, json.dumps(payload, indent=2) + "\n",
    )


def _no_head_to_diff(
    repo: Path, baseline: dict | None, fix_branch: str
) -> dict | None:
    """A ``skipped`` payload when there is no head distinct from the baseline.

    Three ways to have nothing to compare, each reported by name so the
    operator can tell "not checked" from "checked and clean". (#3679)
    """
    base_commit = str((baseline or {}).get("commit") or "").strip()
    head_commit = _git_commit(Path(repo))
    if not str(fix_branch or "").strip():
        reason = (
            "no fix branch was supplied, so the working tree IS the audited "
            "commit and this would diff the baseline against itself. NOT "
            "CHECKED, not 'layout unchanged'"
        )
    elif not head_commit:
        reason = (
            "the target has no git commit to name as the diff head (no "
            "repository, or a detached snapshot), so a layout diff cannot be "
            "attributed to a change. NOT CHECKED"
        )
    elif base_commit and head_commit == base_commit:
        reason = (
            f"the fix branch {str(fix_branch).strip()!r} resolves to the "
            f"audited commit {head_commit[:12]}, so there is no change to "
            f"diff. NOT CHECKED"
        )
    else:
        return None
    return {"status": "skipped", "reason": reason, "diffs": {}}


def diff_against_baseline(
    repo: Path,
    baseline: dict | None,
    *,
    skip_tools: bool = False,
    fix_branch: str = "",
) -> dict:
    """Diff the working tree's layout against the audited baseline. (#3312)

    This is what p9 calls on a fix branch. A baseline that was ``notApplicable``
    stays not-applicable — an immutable target's layout may shift freely — and an
    absent baseline is reported as such rather than as an empty (clean-looking)
    diff.

    *fix_branch* is what makes the diff a diff. Without one the working tree IS
    the audited commit, so this compared the baseline against itself and
    returned ``status: "run"``, ``breakingCount: 0``, ``safe: true`` and
    "diffed 1 contract(s) against the audited baseline" — a populated,
    confident, false upgrade-safety pass. #3312's own comment states the intent
    ("never an empty diff that reads as 'layout unchanged'") and covered only
    the absent-baseline case; a self-diff is worse than an empty one, because it
    carries a contract count. The tell was already in the output and unchecked:
    `baseCommit` and `headCommit` both empty. A diff whose two endpoints are
    unnamed is not a diff. (#3679)
    """
    status = (baseline or {}).get("status")
    if status == "notApplicable":
        return {
            "status": "notApplicable",
            "reason": (baseline or {}).get("reason", ""),
            "diffs": {},
        }
    layouts = (baseline or {}).get("layouts")
    if not isinstance(layouts, dict) or not layouts:
        return {
            "status": "skipped",
            "reason": (
                "no storage-layout baseline was captured at the audited commit, "
                "so there is nothing to diff against. An absent diff here is "
                "'not checked', not 'layout unchanged'"
            ),
            "diffs": {},
        }
    # Before the `forge` check, so the honest answer does not depend on a
    # binary being installed. (#3679)
    declined = _no_head_to_diff(repo, baseline, fix_branch)
    if declined:
        return declined
    if skip_tools or not which("forge"):
        return {
            "status": "skipped",
            "reason": "forge unavailable, so the head layout cannot be extracted",
            "diffs": {},
        }

    repo = Path(repo)
    diffs: dict[str, dict] = {}
    breaking = 0
    for name, base_layout in layouts.items():
        proc = run(
            ["forge", "inspect", name, "storageLayout", "--json"],
            cwd=repo, timeout=180,
        )
        raw = (proc.stdout or "").strip()
        if proc.returncode != 0 or not raw:
            continue
        try:
            head_layout = json.loads(raw)
        except ValueError:
            continue
        report = diff_storage_layouts(
            base_layout, head_layout,
            str((baseline or {}).get("commit") or ""), _git_commit(repo),
        )
        row = report.to_dict()
        diffs[name] = row
        if row.get("breakingChanges") or row.get("isBreaking"):
            breaking += 1

    return {
        "status": "run",
        "reason": (
            f"diffed {len(diffs)} contract(s) against the audited baseline; "
            f"{breaking} with a breaking layout change"
        ),
        "breakingCount": breaking,
        "diffs": diffs,
    }
