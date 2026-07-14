"""
Phase 0.2 — Code Provenance Check

Auto-populates provenance.json by verifying:
 - Commit hash exists and matches HEAD
 - Git submodules are pinned and verified
 - Vendored dependencies have local modifications
 - Build compiles (forge build / hardhat compile) — note: a clean compile is
   *not* byte-for-byte reproducibility, which we cannot prove here (#1670)
 - Deployed bytecode retrieval (a true match needs a local reference artifact
   to diff against, which this build does not have) (#1670)
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.models import Provenance, SubmoduleEntry, VendoredDep
from audit_core.runner import log, run, save_raw, which

PHASE = "0.2"


def _log(msg: str) -> None:
    log(PHASE, msg)


def _is_git_worktree(repo: Path) -> bool:
    """True when *repo* is a git working tree.

    ``.git`` is a directory in a normal clone but a *file* (a ``gitdir:``
    pointer) in a git worktree or submodule checkout — accept both, otherwise
    commit/submodule/vendored-dep verification is skipped for such repos. (#893)
    """
    dotgit = repo / ".git"
    return dotgit.is_dir() or dotgit.is_file()


# ── commit verification ────────────────────────────────────────────────────


def verify_commit(repo: Path, expected_commit: str) -> tuple[bool, str]:
    """Verify that the repo HEAD matches the expected commit hash."""
    result = run(["git", "rev-parse", "HEAD"], cwd=repo, timeout=10)
    if result.returncode != 0:
        return False, ""
    actual = result.stdout.strip()
    if not expected_commit:
        return True, actual  # no expectation, just report
    verified = actual.lower().startswith(expected_commit.lower())
    return verified, actual


# ── submodule verification ──────────────────────────────────────────────────


def verify_submodules(repo: Path) -> list[SubmoduleEntry]:
    """List and verify git submodule pins."""
    result = run(
        ["git", "submodule", "status", "--recursive"], cwd=repo, timeout=30,
    )
    if result.returncode != 0 or not result.stdout:
        return []

    entries: list[SubmoduleEntry] = []
    for line in result.stdout.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        # git submodule status prefixes the SHA with the working state: a clean
        # entry (checked out at the pinned SHA) starts with the hex SHA itself
        # (the leading space was stripped above), while '+' (checked out at a
        # different SHA), '-' (not initialized) and 'U' (merge conflict) all mean
        # the checkout does not match the pin. Only the clean state is verified —
        # the old ``startswith("+")`` test marked '-'/'U' entries verified=True.
        unverified = line[:1] in "+-U"
        parts = line.lstrip("+-U ").split(None, 2)
        if len(parts) >= 2:
            sha = parts[0]
            path = parts[1]
            entries.append(SubmoduleEntry(
                path=path,
                pinnedTo=sha,
                verified=not unverified,
            ))
    return entries


# ── vendored dependency diff ────────────────────────────────────────────────


def check_vendored_deps(repo: Path) -> list[VendoredDep]:
    """Check for local modifications in vendored/lib dependencies."""
    deps: list[VendoredDep] = []
    lib_dir = repo / "lib"
    if not lib_dir.is_dir():
        return deps

    for child in sorted(lib_dir.iterdir()):
        if not child.is_dir() or child.name.startswith("."):
            continue
        # A vendored dep under lib/ is usually a git submodule (its own work
        # tree). Running `git diff` from the parent on a gitlink only surfaces
        # the pinned-commit pointer, not edits to files *inside* the submodule —
        # exactly the "modified vendored dep" case this check exists to catch.
        # When the child is its own work tree, inspect it from within so tracked
        # edits and untracked additions are both detected. (#896)
        if (child / ".git").exists():
            result = run(
                ["git", "status", "--porcelain"],
                cwd=child,
                timeout=15,
            )
        else:
            result = run(
                ["git", "diff", "--stat", "--", child.name],
                cwd=lib_dir,
                timeout=15,
            )
        modified = bool(result.stdout and result.stdout.strip())
        diff_summary = result.stdout.strip() if modified else None
        deps.append(VendoredDep(
            path=f"lib/{child.name}",
            locallyModified=modified,
            diffSummary=diff_summary,
        ))
    return deps


# ── generated files detection ───────────────────────────────────────────────


def detect_generated_files(repo: Path) -> list[str]:
    """Detect files that appear to be auto-generated."""
    generated: list[str] = []
    gen_markers = [
        re.compile(r"DO NOT EDIT", re.IGNORECASE),
        re.compile(r"AUTO.?GENERATED", re.IGNORECASE),
        re.compile(r"GENERATED BY", re.IGNORECASE),
    ]
    source_dirs = ["src", "contracts", "solidity", "protocol"]
    # Scan every existing source dir — a mixed Hardhat+Foundry repo keeps
    # contracts under both src/ and contracts/, so stopping after the first
    # would miss generated-file markers in the other. (#894)
    for d in source_dirs:
        src = repo / d
        if not src.is_dir():
            continue
        for sol in src.rglob("*.sol"):
            try:
                # Only read first 5 lines for efficiency
                lines = sol.read_text(errors="replace").splitlines()[:5]
                header = "\n".join(lines)
            except OSError:
                continue
            for marker in gen_markers:
                if marker.search(header):
                    try:
                        generated.append(str(sol.relative_to(repo)))
                    except ValueError:
                        generated.append(sol.name)
                    break
    return generated


# ── build reproducibility ───────────────────────────────────────────────────


def check_build_reproducible(
    repo: Path, framework: str, *, skip_tools: bool = False,
) -> tuple[bool, str]:
    """Attempt a clean build and report whether it *compiles*.

    Returns (reproducible, notes). A successful compile only proves the sources
    build — it does **not** prove byte-for-byte reproducibility, which requires
    a pinned toolchain and a reference artifact we do not have here. So
    ``reproducible`` is never reported True on compile-success alone; absent
    that evidence we degrade to False with an explanatory note, mirroring the
    framework's "never claim clean without evidence" pattern. (#1670)
    """
    if skip_tools:
        return False, "build reproducibility check skipped (skip_tools)"

    compiled = False
    if framework == "foundry" and which("forge"):
        _log("verifying build compiles with forge build")
        result = run(["forge", "build"], cwd=repo, timeout=120)
        compiled = result.returncode == 0
    elif framework == "hardhat" and which("npx"):
        _log("verifying build compiles with hardhat compile")
        result = run(["npx", "hardhat", "compile"], cwd=repo, timeout=120)
        compiled = result.returncode == 0
    elif framework == "soroban":
        ws = _find_soroban_workspace(repo)
        if which("stellar"):
            _log("verifying build compiles with stellar contract build")
            result = run(["stellar", "contract", "build"], cwd=ws, timeout=300)
            compiled = result.returncode == 0
        elif which("cargo"):
            _log("verifying build compiles with cargo build --target wasm32-unknown-unknown")
            result = run(
                ["cargo", "build", "--target", "wasm32-unknown-unknown", "--release"],
                cwd=ws, timeout=300,
            )
            compiled = result.returncode == 0
        else:
            return False, "build not verified — no soroban build toolchain found"
    else:
        return False, "build not verified — no supported build toolchain found"

    if compiled:
        return False, "build compiles; reproducibility not verified"
    return False, "build failed to compile"


def _find_soroban_workspace(repo: Path) -> Path:
    """Locate the Cargo workspace root containing soroban-sdk."""
    for cargo in repo.rglob("Cargo.toml"):
        rel = str(cargo.relative_to(repo))
        if any(part in rel for part in ("target/", ".cargo/", "node_modules/")):
            continue
        try:
            text = cargo.read_text(errors="replace")
        except OSError:
            continue
        if "soroban-sdk" in text or "[workspace]" in text:
            return cargo.parent
    return repo


# ── deployed bytecode verification ──────────────────────────────────────────


def _has_deployment_addresses(scope: dict) -> bool:
    """Return True if scope.json contains at least one on-chain address."""
    chains = scope.get("chains", [])
    for chain in chains:
        addrs = chain.get("addresses", {})
        if addrs:
            return True
    return False


def verify_deployed_bytecode(
    repo: Path,
    scope: dict,
    framework: str,
    *,
    skip_tools: bool = False,
) -> tuple[bool, str]:
    """Fetch on-chain bytecode and report whether it matches build artifacts.

    Returns (matched, notes). We can *retrieve* on-chain bytecode, but this
    build has no local reference artifact to diff it against, so a genuine
    match cannot be confirmed here. ``matched`` is therefore only ever True
    when a real comparison was performed; when bytecode is merely retrieved we
    return (False, note) so callers do not mistake "retrieved" for "matched".
    If no addresses are provided this is a source-only audit and we likewise
    return (False, explanation) so callers can surface it properly. (#1670)
    """
    if skip_tools:
        return False, "bytecode verification skipped (skip_tools)"

    if not _has_deployment_addresses(scope):
        return False, (
            "Source-only audit — no on-chain addresses in scope.json. "
            "Bytecode verification will be deferred to post-deployment."
        )

    chains = scope.get("chains", [])
    for chain in chains:
        addrs = chain.get("addresses", {})
        rpc = chain.get("rpcUrl", "")
        if not addrs:
            continue

        if framework == "soroban":
            # Stellar: use `stellar contract info` if available
            if not which("stellar"):
                return False, "stellar-cli not found — cannot verify on-chain WASM"
            for label, addr in addrs.items():
                result = run(
                    ["stellar", "contract", "info", "--id", addr],
                    cwd=repo, timeout=30,
                )
                if result.returncode != 0 or not result.stdout.strip():
                    return False, f"Could not fetch contract info for {label} ({addr})"
            return False, (
                "on-chain contract info retrieved; no local artifact to compare "
                "(match not verified)"
            )

        # EVM: use `cast code` if available
        if not which("cast"):
            return False, "cast not found — cannot fetch on-chain bytecode"
        if not rpc:
            return False, (
                f"No rpcUrl for chain '{chain.get('name', '')}' — "
                "add rpcUrl to scope.json chains[] for bytecode verification"
            )
        for _label, addr in addrs.items():
            result = run(
                ["cast", "code", addr, "--rpc-url", rpc],
                cwd=repo, timeout=30,
            )
            on_chain = (result.stdout or "").strip()
            if not on_chain or on_chain == "0x":
                return False, f"No deployed bytecode at {addr} on {chain.get('name', '')}"
        return False, (
            "on-chain bytecode retrieved; no local artifact to compare "
            "(match not verified)"
        )

    return False, "No chains with addresses found"


# ── orchestrator ────────────────────────────────────────────────────────────


def run_provenance_check(
    repo: Path,
    scope: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> Provenance:
    """Phase 0.2 — Code Provenance Check → Provenance.

    Verifies commit, submodules, vendored deps, generated files,
    and build reproducibility.
    """
    _log("starting code provenance check")

    prov = Provenance()
    has_git = _is_git_worktree(repo)

    # ── commit verification ─────────────────────────────────────────────
    expected_commit = scope.get("target", {}).get("commit", "")
    if has_git:
        verified, actual = verify_commit(repo, expected_commit)
        prov.commit = actual
        prov.commitVerified = verified
        _log(f"commit: {actual[:8]}... verified={verified}")
        save_raw(output_dir, "commit-verify", (
            f"expected: {expected_commit}\nactual: {actual}\n"
            f"verified: {verified}\n"
        ))
    else:
        _log("no .git directory — skipping commit verification")

    # ── submodules ──────────────────────────────────────────────────────
    if has_git:
        prov.submodules = verify_submodules(repo)
        _log(f"submodules: {len(prov.submodules)} found")
        if prov.submodules:
            unverified = [s for s in prov.submodules if not s.verified]
            if unverified:
                _log(
                    f"WARNING: {len(unverified)} submodule(s) with local changes"
                )

    # ── vendored deps ───────────────────────────────────────────────────
    if has_git:
        prov.vendoredDeps = check_vendored_deps(repo)
        modified = [v for v in prov.vendoredDeps if v.locallyModified]
        if modified:
            _log(f"WARNING: {len(modified)} vendored dep(s) locally modified")
        else:
            _log(f"vendored deps: {len(prov.vendoredDeps)} (none modified)")

    # ── generated files ─────────────────────────────────────────────────
    prov.generatedFiles = detect_generated_files(repo)
    if prov.generatedFiles:
        _log(f"generated files: {len(prov.generatedFiles)}")

    # ── build reproducibility ───────────────────────────────────────────
    framework = scope.get("target", {}).get("framework", "")
    if not framework:
        # Try to detect
        from audit_core.phases.p0_scoping.scope_recon import detect_framework
        framework = detect_framework(repo)

    reproducible, build_notes = check_build_reproducible(
        repo, framework, skip_tools=skip_tools,
    )
    prov.buildReproducible = reproducible
    if build_notes:
        prov.notes = (prov.notes + "\n" + build_notes).strip()
    _log(f"build reproducible: {reproducible} ({build_notes})")

    # ── deployed bytecode verification ──────────────────────────────────
    matched, bytecode_notes = verify_deployed_bytecode(
        repo, scope, framework, skip_tools=skip_tools,
    )
    prov.deployedBytecodeMatch = matched
    if bytecode_notes:
        prov.notes = (prov.notes + "\n" + bytecode_notes).strip()
    _log(f"deployed bytecode match: {matched}")

    _log("done")
    return prov
