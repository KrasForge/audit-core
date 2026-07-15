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

import itertools
import re
import subprocess
from pathlib import Path

from audit_core.models import Provenance, SubmoduleEntry, VendoredDep
from audit_core.runner import log, run, save_raw, which

PHASE = "0.2"


def _log(msg: str) -> None:
    log(PHASE, msg)


def _as_dict(value: object) -> dict:
    """Return *value* if it is a ``dict``, else an empty dict.

    ``scope.json`` is read from the (untrusted) target repo; a valid-JSON but
    malformed shape like ``{"target": null}`` yields ``None`` for a present key,
    which would crash ``.get()`` chains. Coercing non-dicts to ``{}`` keeps the
    check degrading gracefully instead of aborting Phase 0. (#1750)
    """
    return value if isinstance(value, dict) else {}


def _as_list(value: object) -> list:
    """Return *value* if it is a ``list``, else an empty list (see ``_as_dict``)."""
    return value if isinstance(value, list) else []


def _run(cmd: list[str], cwd: Path, timeout: int) -> subprocess.CompletedProcess:
    """Run a subprocess via ``runner.run``, additionally tolerating non-UTF-8 output.

    ``runner.run`` decodes stdout/stderr in text mode; a vendored dep with
    non-UTF-8 filenames makes git emit bytes the codec cannot decode, which
    surfaces as ``UnicodeDecodeError`` from *inside* ``subprocess.run``
    (``runner.run`` only catches ``OSError``/``TimeoutExpired``). Treat that as
    an unreadable run (rc 126) so the check degrades rather than aborting the
    phase. (#1750)
    """
    try:
        return run(cmd, cwd=cwd, timeout=timeout)
    except UnicodeDecodeError:
        return subprocess.CompletedProcess(
            cmd, returncode=126, stdout="", stderr="tool output was not valid UTF-8",
        )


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
    """Verify that the repo HEAD matches the expected commit hash.

    Returns ``(verified, actual)``. ``verified`` is only ever ``True`` when a
    non-empty *expected_commit* was supplied and HEAD genuinely matches it. When
    no commit was pinned we report the resolved HEAD but return ``verified=False``
    — collapsing "nothing to check" to ``True`` would over-claim confidence,
    whereas the build/bytecode checks collapse the same unknown to the safe
    ``False``. The three-state distinction (verified / unverified / not-checked)
    is derived from the return by ``_commit_status``. (#1750)
    """
    result = _run(["git", "rev-parse", "HEAD"], cwd=repo, timeout=10)
    if result.returncode != 0:
        return False, ""
    actual = result.stdout.strip()
    expected = expected_commit.strip()
    if not expected:
        return False, actual  # no expectation → nothing was verified
    # ``actual`` is stripped above; strip ``expected`` too so a pinned commit
    # carrying trailing whitespace/newline in scope.json doesn't break the
    # prefix match and raise a false "unverified" against a HEAD that matches.
    verified = actual.lower().startswith(expected.lower())
    return verified, actual


def _commit_status(expected_commit: str, actual: str, verified: bool) -> str:
    """Three-state commit-verification status: verified | unverified | not-checked.

    ``not-checked`` when no client commit was pinned (nothing to check against),
    ``verified`` when a pinned commit matched HEAD, ``unverified`` when a commit
    was expected but could not be confirmed (mismatch, or HEAD unresolved). (#1750)
    """
    if not expected_commit.strip():
        return "not-checked"  # no (or whitespace-only) pin → nothing to check
    if not actual:
        return "unverified"  # expected a commit but git could not resolve HEAD
    return "verified" if verified else "unverified"


# ── submodule verification ──────────────────────────────────────────────────


def verify_submodules(
    repo: Path, *, degraded: list[str] | None = None,
) -> list[SubmoduleEntry]:
    """List and verify git submodule pins.

    When *degraded* is provided, a reason string is appended to it if the
    ``git submodule status`` command could not complete (binary absent → rc 127,
    timeout on a large tree → rc 124, other git error) — so the caller can tell
    "checked, no submodules" (rc 0, empty output) apart from "could not check",
    which otherwise both produce an empty list. (#1750)
    """
    result = _run(
        ["git", "submodule", "status", "--recursive"], cwd=repo, timeout=30,
    )
    if result.returncode != 0:
        if degraded is not None:
            degraded.append(
                f"`git submodule status` exited {result.returncode} — "
                "submodule pin verification could not complete",
            )
        return []
    if not result.stdout:
        return []  # rc 0 with no output → genuinely no submodules (clean)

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


def check_vendored_deps(
    repo: Path, *, degraded: list[str] | None = None,
) -> list[VendoredDep]:
    """Check for local modifications in vendored/lib dependencies.

    When *degraded* is provided, a reason string is appended to it if a git
    command for some dependency could not complete (binary absent, timeout, or
    other error) — otherwise the failed run's empty output collapses to
    ``locallyModified=False``, indistinguishable from "checked, clean". (#1750)
    """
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
            result = _run(
                ["git", "status", "--porcelain"],
                cwd=child,
                timeout=15,
            )
        else:
            result = _run(
                ["git", "diff", "--stat", "--", child.name],
                cwd=lib_dir,
                timeout=15,
            )
        if result.returncode != 0 and degraded is not None:
            degraded.append(
                f"`git` exited {result.returncode} for lib/{child.name} — "
                "local-modification check could not complete",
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
                # Read only the first 5 lines — generated-file markers live in
                # the file header. ``islice`` stops the file iterator early so a
                # large generated file is not slurped whole (the old
                # ``read_text().splitlines()[:5]`` loaded the entire file). (#1750)
                with sol.open("r", errors="replace") as fh:
                    header = "".join(itertools.islice(fh, 5))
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
        result = _run(["forge", "build"], cwd=repo, timeout=120)
        compiled = result.returncode == 0
    elif framework == "hardhat" and which("npx"):
        _log("verifying build compiles with hardhat compile")
        result = _run(["npx", "hardhat", "compile"], cwd=repo, timeout=120)
        compiled = result.returncode == 0
    elif framework == "soroban":
        ws = _find_soroban_workspace(repo)
        if which("stellar"):
            _log("verifying build compiles with stellar contract build")
            result = _run(["stellar", "contract", "build"], cwd=ws, timeout=300)
            compiled = result.returncode == 0
        elif which("cargo"):
            _log("verifying build compiles with cargo build --target wasm32-unknown-unknown")
            result = _run(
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
        # Component match (not substring) so a legitimate member dir whose name
        # merely ends in one of these (e.g. ``build-target/``) isn't skipped and
        # the workspace root mis-resolved to ``repo``.
        parts = {p.lower() for p in Path(rel).parts}
        if parts & {"target", ".cargo", "node_modules"}:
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
    for chain in _as_list(_as_dict(scope).get("chains")):
        addrs = _as_dict(chain).get("addresses")
        if isinstance(addrs, dict) and addrs:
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

    Every chain with addresses is processed (not just the first), and the
    per-chain notes are aggregated into the returned string. (#1750)
    """
    if skip_tools:
        return False, "bytecode verification skipped (skip_tools)"

    if not _has_deployment_addresses(scope):
        return False, (
            "Source-only audit — no on-chain addresses in scope.json. "
            "Bytecode verification will be deferred to post-deployment."
        )

    notes: list[str] = []
    for raw_chain in _as_list(_as_dict(scope).get("chains")):
        chain = _as_dict(raw_chain)
        addrs = _as_dict(chain.get("addresses"))
        rpc = chain.get("rpcUrl", "")
        if not isinstance(rpc, str):
            rpc = ""
        name = chain.get("name", "")
        if not addrs:
            continue

        if framework == "soroban":
            # Stellar: use `stellar contract info` if available
            if not which("stellar"):
                return False, "stellar-cli not found — cannot verify on-chain WASM"
            fetched = True
            for label, addr in addrs.items():
                # The address comes from untrusted scope.json; pass it as an
                # attached ``--id=<value>`` so a token like ``--help`` can't be
                # parsed as a separate flag — mirrors the EVM ``cast code`` path.
                result = _run(
                    ["stellar", "contract", "info", f"--id={addr}"],
                    cwd=repo, timeout=30,
                )
                if result.returncode != 0 or not result.stdout.strip():
                    notes.append(f"Could not fetch contract info for {label} ({addr})")
                    fetched = False
            if fetched:
                notes.append(
                    "on-chain contract info retrieved for "
                    f"'{name}'; no local artifact to compare (match not verified)",
                )
            continue

        # EVM: use `cast code` if available
        if not which("cast"):
            return False, "cast not found — cannot fetch on-chain bytecode"
        if not rpc:
            notes.append(
                f"No rpcUrl for chain '{name}' — "
                "add rpcUrl to scope.json chains[] for bytecode verification",
            )
            continue
        retrieved = True
        for _label, addr in addrs.items():
            # The address comes from the (untrusted) scope.json; pass it after a
            # `--` separator so an address like ``--rpc-url``/``-h`` is treated as
            # the positional WHO, never parsed as an option. (#1750)
            result = _run(
                ["cast", "code", "--rpc-url", rpc, "--", str(addr)],
                cwd=repo, timeout=30,
            )
            on_chain = (result.stdout or "").strip()
            if not on_chain or on_chain == "0x":
                notes.append(f"No deployed bytecode at {addr} on {name}")
                retrieved = False
        if retrieved:
            notes.append(
                "on-chain bytecode retrieved for "
                f"'{name}'; no local artifact to compare (match not verified)",
            )

    if not notes:
        return False, "No chains with addresses found"
    return False, " | ".join(notes)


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
    scope = _as_dict(scope)  # tolerate a non-dict top-level from untrusted scope.json
    has_git = _is_git_worktree(repo)
    git_binary = which("git")

    # Degradation accounting for the git-based provenance triad (commit /
    # submodules / vendored deps): "empty ≠ clean". Without a git worktree *and*
    # the git binary, or when a git command cannot complete, those results are
    # UNKNOWN rather than verified-clean — record that so an empty artefact is
    # never read as "checked, nothing wrong". Mirrors the sibling RunProvenance
    # degraded/completeness idiom. (#1750)
    degrade_notes: list[str] = []
    git_checks_ok = 0
    git_checks_total = 3  # commit, submodules, vendored deps
    if not has_git:
        degrade_notes.append("not a git worktree (.git absent)")
    elif not git_binary:
        degrade_notes.append("git binary not found on PATH")

    # ── commit verification ─────────────────────────────────────────────
    target = _as_dict(scope.get("target"))
    expected_commit = target.get("commit", "")
    if not isinstance(expected_commit, str):
        expected_commit = ""
    if has_git:
        verified, actual = verify_commit(repo, expected_commit)
        prov.commit = actual
        prov.commitVerified = verified
        prov.commitVerificationStatus = _commit_status(expected_commit, actual, verified)
        _log(f"commit: {actual[:8]}... status={prov.commitVerificationStatus}")
        save_raw(output_dir, "commit-verify", (
            f"expected: {expected_commit}\nactual: {actual}\n"
            f"verified: {verified}\nstatus: {prov.commitVerificationStatus}\n"
        ))
        if git_binary:
            if actual:
                git_checks_ok += 1
            else:
                degrade_notes.append("git could not resolve HEAD (rev-parse failed)")
    else:
        _log("no git worktree — skipping commit verification")

    # ── submodules ──────────────────────────────────────────────────────
    if has_git:
        submodule_failed: list[str] = []
        prov.submodules = verify_submodules(repo, degraded=submodule_failed)
        _log(f"submodules: {len(prov.submodules)} found")
        if prov.submodules:
            unverified = [s for s in prov.submodules if not s.verified]
            if unverified:
                _log(
                    f"WARNING: {len(unverified)} submodule(s) with local changes"
                )
        if git_binary:
            if submodule_failed:
                degrade_notes.extend(submodule_failed)
            else:
                git_checks_ok += 1

    # ── vendored deps ───────────────────────────────────────────────────
    if has_git:
        vendored_failed: list[str] = []
        prov.vendoredDeps = check_vendored_deps(repo, degraded=vendored_failed)
        modified = [v for v in prov.vendoredDeps if v.locallyModified]
        if modified:
            _log(f"WARNING: {len(modified)} vendored dep(s) locally modified")
        else:
            _log(f"vendored deps: {len(prov.vendoredDeps)} (none modified)")
        if git_binary:
            if vendored_failed:
                degrade_notes.extend(vendored_failed)
            else:
                git_checks_ok += 1

    # ── degradation signal (git provenance triad) ───────────────────────
    prov.completeness = round(git_checks_ok / git_checks_total, 4)
    prov.degraded = bool(degrade_notes)
    if degrade_notes:
        seen: list[str] = []
        for reason in degrade_notes:
            if reason not in seen:
                seen.append(reason)
        prov.notes = (prov.notes + "\n" + (
            "provenance degraded — " + "; ".join(seen) + ". "
            "Absence of commit/submodule/vendored-dep issues here is UNKNOWN "
            "(unverified), not a clean result."
        )).strip()
        _log(f"degraded: {'; '.join(seen)}")

    # ── generated files ─────────────────────────────────────────────────
    prov.generatedFiles = detect_generated_files(repo)
    if prov.generatedFiles:
        _log(f"generated files: {len(prov.generatedFiles)}")

    # ── build reproducibility ───────────────────────────────────────────
    framework = target.get("framework", "")
    if not isinstance(framework, str):
        framework = ""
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
