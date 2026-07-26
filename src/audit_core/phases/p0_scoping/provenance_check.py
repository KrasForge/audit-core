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


def _head_matches(expected_commit: str, actual: str) -> bool:
    """True when a non-empty pinned commit is a prefix of the resolved HEAD.

    Shared by ``verify_commit`` and the orchestrator's mismatch note so the two
    can never disagree about *why* a commit came back unverified — a hash
    mismatch and a dirty work tree both clear ``verified``. (#2719)

    ``actual`` is stripped by the caller; strip ``expected`` too so a pinned
    commit carrying trailing whitespace/newline in scope.json doesn't break the
    prefix match and raise a false "unverified" against a HEAD that matches.
    """
    expected = expected_commit.strip()
    if not expected:
        return False
    return actual.lower().startswith(expected.lower())


def verify_commit(
    repo: Path,
    expected_commit: str,
    *,
    dirty: list[str] | None = None,
    degraded: list[str] | None = None,
) -> tuple[bool, str]:
    """Verify that the repo HEAD matches the expected commit hash.

    Returns ``(verified, actual)``. ``verified`` is only ever ``True`` when a
    non-empty *expected_commit* was supplied and HEAD genuinely matches it. When
    no commit was pinned we report the resolved HEAD but return ``verified=False``
    — collapsing "nothing to check" to ``True`` would over-claim confidence,
    whereas the build/bytecode checks collapse the same unknown to the safe
    ``False``. The three-state distinction (verified / unverified / not-checked)
    is derived from the return by ``_commit_status``. (#1750)

    A matching HEAD says nothing about the *bytes* under review: uncommitted
    edits to tracked source are audited but are not in the pinned commit, so
    ``verified`` additionally requires a clean work tree — the old check
    compared HEAD alone and reported a backdoored working copy as "verified".
    Modified paths are appended to *dirty* (for the caller's note) and a
    ``git status`` that could not run is appended to *degraded*, in which case
    cleanliness is UNKNOWN and ``verified`` stays False. (#2573)
    """
    result = _run(["git", "rev-parse", "HEAD"], cwd=repo, timeout=10)
    if result.returncode != 0:
        return False, ""
    actual = result.stdout.strip()
    matched = _head_matches(expected_commit, actual)

    # ``-uno`` skips untracked files on purpose: the default ``audit-output/``
    # directory is untracked and would otherwise mark every run dirty. Tracked
    # modifications are what breaks the "the audited bytes are the pinned
    # commit" claim. (#2573)
    status = _run(["git", "status", "--porcelain", "-uno"], cwd=repo, timeout=15)
    if status.returncode != 0:
        if degraded is not None:
            degraded.append(
                f"`git status` exited {status.returncode} — could not confirm the "
                "work tree is clean at the reviewed commit",
            )
        return False, actual  # cleanliness unknown → never report verified
    # porcelain v1 lines are "XY <path>"; keep the path for the caller's note.
    modified = [ln[3:].strip() for ln in status.stdout.splitlines() if ln.strip()]
    if modified and dirty is not None:
        dirty.extend(modified)
    if not expected_commit.strip():
        return False, actual  # no expectation → nothing was verified
    return matched and not modified, actual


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


# ``git submodule status`` prints "<sha> <path>[ (<describe>)]". A submodule
# path may legally contain spaces, so the path is matched non-greedily up to an
# optional trailing describe suffix instead of being whitespace-split — the old
# ``split(None, 2)`` recorded "lib/my dep (v5)" under the truncated path
# "lib/my", attributing the pin verdict to a path that does not exist. (#3019)
_SUBMODULE_STATUS_RE = re.compile(
    r"^(?P<sha>[0-9a-fA-F]+)\s+(?P<path>.*?)(?:\s+\([^()]*\))?$",
)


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
        match = _SUBMODULE_STATUS_RE.match(line.lstrip("+-U "))
        if match and match.group("path").strip():
            entries.append(SubmoduleEntry(
                path=match.group("path").strip(),
                pinnedTo=match.group("sha"),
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
    A dep that is not its own git work tree has no reference to compare against
    at all, so it is likewise recorded as unverifiable rather than clean. (#3016)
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
            unverifiable = False
        else:
            # A plain vendored directory has no in-repo reference to diff
            # against: an audit target is a fresh clone, so working tree ==
            # index and the old `git diff --stat` was empty *by construction* —
            # recording a positive "clean" for the very case this check exists
            # to catch. `git status` still proves modification when it reports
            # something, but an empty result here is UNVERIFIABLE, not clean, so
            # it degrades instead of asserting a clean dep. (#3016)
            result = _run(
                ["git", "status", "--porcelain", "--", child.name],
                cwd=lib_dir,
                timeout=15,
            )
            unverifiable = result.returncode == 0 and not (result.stdout or "").strip()
        if result.returncode != 0 and degraded is not None:
            degraded.append(
                f"`git` exited {result.returncode} for lib/{child.name} — "
                "local-modification check could not complete",
            )
        modified = bool(result.stdout and result.stdout.strip())
        diff_summary = result.stdout.strip() if modified else None
        if unverifiable:
            if degraded is not None:
                degraded.append(
                    f"lib/{child.name} is not a git work tree — local "
                    "modifications relative to the upstream release could not "
                    "be established",
                )
            diff_summary = (
                "not a git work tree — no upstream reference to diff against; "
                "local modification is UNVERIFIABLE, not clean"
            )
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


def _build_outcome(label: str, rc: int, timeout: int) -> tuple[bool, str]:
    """Map a build process exit code to ``(reproducible, notes)``.

    Only rc 0 says anything about whether the sources compile. rc 124 (the
    runner's timeout), 126 (output that could not be decoded) and 127 (the
    binary could not be executed) mean the build never produced a verdict — the
    old code mapped every non-zero code to "build failed to compile" and so told
    the client their source does not compile when nothing was learned. A cold
    `forge build` that must fetch solc and compile a full dependency tree
    routinely blows the 120s budget. (#2714)
    """
    if rc == 0:
        return False, "build compiles; reproducibility not verified"
    if rc == 124:
        return False, f"build not verified — `{label}` timed out after {timeout}s"
    if rc in (126, 127):
        return False, (
            f"build not verified — `{label}` could not be executed (exited {rc})"
        )
    return False, "build failed to compile"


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

    The exit code (not just "was it zero") decides the note, so a timeout or an
    unrunnable toolchain is reported as an unknown rather than as a compile
    failure. (#2714)
    """
    if skip_tools:
        return False, "build reproducibility check skipped (skip_tools)"

    if framework == "foundry" and which("forge"):
        _log("verifying build compiles with forge build")
        result = _run(["forge", "build"], cwd=repo, timeout=120)
        return _build_outcome("forge build", result.returncode, 120)
    if framework == "hardhat" and which("npx"):
        _log("verifying build compiles with hardhat compile")
        result = _run(["npx", "hardhat", "compile"], cwd=repo, timeout=120)
        return _build_outcome("hardhat compile", result.returncode, 120)
    if framework == "soroban":
        ws = _find_soroban_workspace(repo)
        if which("stellar"):
            _log("verifying build compiles with stellar contract build")
            result = _run(["stellar", "contract", "build"], cwd=ws, timeout=300)
            return _build_outcome("stellar contract build", result.returncode, 300)
        if which("cargo"):
            _log("verifying build compiles with cargo build --target wasm32-unknown-unknown")
            result = _run(
                ["cargo", "build", "--target", "wasm32-unknown-unknown", "--release"],
                cwd=ws, timeout=300,
            )
            return _build_outcome("cargo build", result.returncode, 300)
        return False, "build not verified — no soroban build toolchain found"
    return False, "build not verified — no supported build toolchain found"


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
        for label, addr in addrs.items():
            # The address comes from the (untrusted) scope.json; pass it after a
            # `--` separator so an address like ``--rpc-url``/``-h`` is treated as
            # the positional WHO, never parsed as an option. (#1750)
            result = _run(
                ["cast", "code", "--rpc-url", rpc, "--", str(addr)],
                cwd=repo, timeout=30,
            )
            # Split "could not ask the chain" from "the chain says nothing is
            # there", as the soroban branch above does: an unreachable RPC, a
            # timeout (rc 124) or a vanished binary (rc 127) also produces empty
            # stdout, and the old code reported all of them as the factual claim
            # "No deployed bytecode at <addr>". That is an unknown, not a
            # negative. (#2574)
            if result.returncode != 0:
                notes.append(
                    f"Could not fetch bytecode for {label} ({addr}) on '{name}' — "
                    f"cast exited {result.returncode}",
                )
                retrieved = False
                continue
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
        dirty_paths: list[str] = []
        commit_failed: list[str] = []
        verified, actual = verify_commit(
            repo, expected_commit, dirty=dirty_paths, degraded=commit_failed,
        )
        prov.commit = actual
        prov.commitVerified = verified
        prov.commitVerificationStatus = _commit_status(expected_commit, actual, verified)
        _log(f"commit: {actual[:8]}... status={prov.commitVerificationStatus}")
        save_raw(output_dir, "commit-verify", (
            f"expected: {expected_commit}\nactual: {actual}\n"
            f"verified: {verified}\nstatus: {prov.commitVerificationStatus}\n"
            f"dirtyPaths: {len(dirty_paths)}\n"
        ))
        # A dirty work tree and a pin mismatch are *findings*, not degradations,
        # and both used to live only in the log and the boolean: the renderer
        # collapses commitVerificationStatus to "Verified: Yes/No", so a report
        # on a tree that is not the client's pinned commit came out
        # byte-identical to one where nothing was pinned. Write both into notes
        # so the distinction survives into the report. (#2573, #2719)
        if dirty_paths:
            shown = ", ".join(dirty_paths[:5])
            more = f" (+{len(dirty_paths) - 5} more)" if len(dirty_paths) > 5 else ""
            prov.notes = (prov.notes + "\n" + (
                f"WORKING TREE DIRTY — {len(dirty_paths)} tracked file(s) modified "
                f"since HEAD: {shown}{more}. The reviewed bytes are not commit "
                f"{actual or 'HEAD'}."
            )).strip()
        if expected_commit.strip() and actual and not _head_matches(
            expected_commit, actual,
        ):
            prov.notes = (prov.notes + "\n" + (
                f"COMMIT MISMATCH — scope.json pins {expected_commit.strip()} but "
                f"HEAD is {actual}; the reviewed tree is not the pinned commit."
            )).strip()
        if git_binary:
            if not actual:
                degrade_notes.append("git could not resolve HEAD (rev-parse failed)")
            elif commit_failed:
                degrade_notes.extend(commit_failed)
            else:
                git_checks_ok += 1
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
        elif vendored_failed:
            # "none modified" would over-claim when a dep could not be checked
            # against any reference at all (plain dir / failed git run). (#3016)
            _log(f"vendored deps: {len(prov.vendoredDeps)} (integrity unverified)")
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
