"""External-tool availability report (``audit-core tools`` / ``doctor``).

The framework orchestrates ~40 *optional* external tools that degrade
gracefully when missing — so how much of each phase actually runs depends
silently on what is installed. This module curates the tool registry (the
source of truth is the README "External Tools" table plus the per-phase
``which(...)`` probes in the phase modules) and reports what is present.

Pairs with ``validate``: one checks the artefacts, the other the environment.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from audit_core import logos_client
from audit_core.logic import souffle_aot
from audit_core.runner import _flag, which


@dataclass(frozen=True)
class ToolSpec:
    name: str  # human display name
    binary: str  # binary probed on PATH
    category: str  # README-aligned category
    phases: tuple[str, ...]  # pipeline phases that invoke it (p0..p9)
    install: str = ""  # one-line install hint (empty = no scripted path / proprietary)
    #: One line saying what the tool *does*. The registry could say how to
    #: install a tool but not what it was for, so that sentence lived only in
    #: `docs/integrations/external-tools.md` — where it was hand-maintained beside
    #: hand-maintained tables that drifted from this registry in every
    #: direction at once (wrong category counts, wrong phase columns, six tools
    #: never listed at all). Keeping the role beside the registration is what
    #: lets the doc be generated from here instead of typed twice. (#3383)
    role: str = ""
    #: Importable module name for a tool consumed as a *library* rather than a
    #: subprocess. When set, availability is an import probe and ``binary`` is
    #: only a display/registry key. EVMole is the case that forced this: it
    #: publishes bindings to npm/PyPI/crates but no executable at all, so a PATH
    #: probe reported "missing" on a machine where the tool was perfectly usable.
    module: str = ""
    #: Arguments for the optional liveness probe (``deep=True``). Empty means
    #: "do not probe" — for tools with no cheap no-op invocation.
    liveness: tuple[str, ...] = ("--version",)
    #: Other binaries this tool needs and does not ship. A tool whose own
    #: binary is on PATH but whose dependency is not reports **unavailable**,
    #: with the gap named.
    #:
    #: echidna and medusa forced this: both shell out to `crytic-compile`, and
    #: on a stock install it exists only inside the slither-analyzer pipx venv.
    #: `which("echidna")` said the p5 fuzz lane was ready, the phase looked
    #: green, and every campaign then died at compile time having decided
    #: nothing. An availability probe that stops at the front binary answers a
    #: narrower question than the one the ✓/✗ table is read for. (#3433)
    requires: tuple[str, ...] = ()
    #: Key into :data:`APPLICABILITY` naming the **target-side** precondition
    #: this tool needs. Empty means unconditional.
    #:
    #: The existing guards are `which(...)` / import probes, which answer "is
    #: the tool installed" — availability, never applicability. Nothing said
    #: which tools only apply to *some* targets, so the generated checklist
    #: listed the bytecode suite flat and an auditor on a contest repo (where
    #: source is essentially always shipped) hand-reconciled the same tools as
    #: N/A on every single run. A block that is habitually skipped trains the
    #: reader to skip blocks, which erodes the completeness contract instead of
    #: serving it. (#3393)
    applies_when: str = ""


#: Target-side preconditions a ToolSpec can carry: key → the sentence stating
#: it. The prose lives here, once, so the generated checklist, the ✓/✗ report
#: and the auto-reconciler cannot say three different things about the same
#: condition.
APPLICABILITY: dict[str, str] = {
    "bytecode-only": (
        "the target ships no source (bytecode-only or unverified deployment)"
    ),
    "zk-circuits": "the target ships ZK circuit sources (`*.circom`)",
}


# A tool can be on PATH and still be incapable of running: evm-cfg-builder was
# installed here and died importing the `pkg_resources` that setuptools>=81
# removed. It answered `which`, so it reported ✓ across p1 and p3 and was only
# discovered when those phases produced nothing.
#
# The probe cannot key on the exit code: plenty of healthy tools reject
# `--version` outright (gambit answers "unexpected argument", c4udit "flag
# provided but not defined"), and treating that as broken would be worse than
# the bug. What separates the two cases is *where* the failure happens — a
# startup crash unwinds through the interpreter and prints its stack, so
# require a crash marker together with a frame marker from the same runtime.
_PY_CRASH_MARKERS = ("ModuleNotFoundError", "ImportError", "SyntaxError")
_NODE_CRASH_MARKERS = ("Cannot find module", "is not a function", "SyntaxError")
_NODE_FRAME_MARKERS = ("node:internal/modules", "at Module._compile", "at require (")


#: Tools with more places to be than PATH.
_FINDERS: dict[str, Callable[[], bool]] = {
    "logos": logos_client.available,
    "souffle": lambda: bool(souffle_aot.souffle_binary()),
}

STRICT_VAR = "AUDIT_CORE_STRICT_TOOLCHAIN"


class ToolchainGap(RuntimeError):
    """A run that must not degrade is missing a solver."""


def strict_toolchain_gaps() -> list[str]:
    """What is missing of the tools without which p2 and p3 lose their solver arms."""
    gaps = []
    if not souffle_aot.souffle_binary():
        gaps.append("souffle is not installed")
    # A real problem, not a look for the command: a `logos` whose Python packages do not
    # fit is on PATH as well, and stops at its first import. (BAS-FIX-01)
    try:
        logos_client.solve_opt({
            "name": "strict-toolchain", "kind": "cutset", "exact_limit": 1,
            "paths": [{"id": "0", "elements": ["a"]}]})
    except logos_client.LogosUnavailable as exc:
        gaps.append(f"logos cannot solve: {exc}")
    return gaps


def require_strict_toolchain(asked: bool = False) -> None:
    """Raise :class:`ToolchainGap` when *asked*, or the environment, demands both solvers.

    Degrading is right for a workstation. On a production host it turns a broken
    deployment into an audit with a silent hole in it. (BAS-FIX-01)
    """
    if not (asked or _flag(STRICT_VAR)):
        return
    gaps = strict_toolchain_gaps()
    if gaps:
        raise ToolchainGap("strict toolchain: " + "; ".join(gaps))


def _startup_failure(output: str) -> str:
    """Why *output* shows the binary failing before it could do any work."""
    if "Traceback (most recent call last):" in output:
        for marker in _PY_CRASH_MARKERS:
            if marker in output:
                return f"python startup crash ({marker})"
    if any(frame in output for frame in _NODE_FRAME_MARKERS):
        for marker in _NODE_CRASH_MARKERS:
            if marker in output:
                return f"node startup crash ({marker})"
    return ""


def _liveness_error(spec: ToolSpec) -> str:
    """Run *spec*'s liveness probe; return why it is unusable, else ``""``.

    ``runner.run`` already swallows non-zero exits and timeouts, so only a
    genuinely unexpected failure (an unreadable cwd, say) can raise here. That
    is reported as no-error rather than as broken: a probe must not invent a
    fault it did not observe.
    """
    if not spec.liveness:
        return ""
    from pathlib import Path

    from audit_core.runner import run

    try:
        proc = run([spec.binary, *spec.liveness], Path.home(), timeout=20)
    except OSError:
        return ""
    return _startup_failure((proc.stdout or "") + "\n" + (proc.stderr or ""))


def _importable(module: str) -> bool:
    """Whether *module* can be located without importing it."""
    from importlib.util import find_spec

    try:
        return find_spec(module) is not None
    except (ImportError, ValueError):
        return False


# ── target applicability (#3393) ────────────────────────────────────────────
#
# Availability answers "can this machine run the tool". Applicability answers
# "does this target need it". They are different questions and only the first
# had an answer, so a checklist derived from the registry could not tell an
# auditor that six bytecode tools do not apply to a repo that ships source.


@dataclass(frozen=True, slots=True)
class TargetFacts:
    """What the audit target *is*, as far as tool applicability is concerned.

    A value object: built once by :func:`target_facts` from the repo (and
    ``scope.json`` when one exists) and only read afterwards. Kept deliberately
    small — this decides tool routing, not analysis.
    """

    source_available: bool = False
    source_files: int = 0
    onchain_addresses: int = 0
    #: How ``source_available`` was decided, for the recorded N/A reason.
    evidence: str = ""
    #: ZK circuit sources found under the target, and how that was decided.
    #: Separate from ``source_files`` because a circuit is not Solidity: the
    #: Solidity enumerator globs ``*.sol`` and cannot see one, so a repo can be
    #: source-available and circuit-less at the same time — the common case the
    #: ZK toolchain must reconcile to N/A.
    #:
    #: ``None`` means *we did not look* (no repo supplied, or an unreadable
    #: tree), which is not the same answer as ``0`` — "we found no circuit". Only
    #: the latter may reconcile the ZK toolchain away; the former stays
    #: undetermined, the same "empty is not clean" rule the phase producers keep.
    circuit_files: int | None = None
    circuit_evidence: str = ""


#: Applicability verdicts. ``unconditional`` is the common case (the tool
#: applies to every target); ``undetermined`` is what a report built without
#: target facts must say, because "we did not look" and "it does not apply" are
#: the same distinction this repo keeps having to restore.
APPLICABLE = "applicable"
NOT_APPLICABLE = "not-applicable"
UNCONDITIONAL = "unconditional"
UNDETERMINED = "undetermined"


def tool_applicability(
    spec: ToolSpec, facts: TargetFacts | None,
) -> tuple[str, str]:
    """``(verdict, reason)`` for *spec* against *facts*. Pure.

    With no facts a conditional tool is ``undetermined``, never applicable and
    never N/A: a report that has not seen the target must not answer the
    target's question. That is the same "empty is not clean" rule the phase
    producers follow.
    """
    if not spec.applies_when:
        return UNCONDITIONAL, ""
    condition = APPLICABILITY.get(spec.applies_when, spec.applies_when)
    if facts is None:
        return UNDETERMINED, (
            f"applies only when {condition}; no target was supplied, so this "
            f"was not decided. Reconcile it by hand"
        )
    if spec.applies_when == "bytecode-only":
        if facts.source_available:
            return NOT_APPLICABLE, (
                f"N/A: the target ships source ({facts.evidence}), and this "
                f"tool recovers from bytecode what source already states"
            )
        return APPLICABLE, (
            f"applies: no source was found ({facts.evidence}), so bytecode is "
            f"the only description of the deployed behaviour"
        )
    if spec.applies_when == "zk-circuits":
        if facts.circuit_files is None:
            return UNDETERMINED, (
                f"applies only when {condition}; the target was not searched for "
                f"circuit sources ({facts.circuit_evidence}), so this was not "
                f"decided. Reconcile it by hand"
            )
        if facts.circuit_files:
            return APPLICABLE, (
                f"applies: {facts.circuit_evidence}, so the verifying key can be "
                f"reproduced from the circuit and diffed against the deployed "
                f"verifier"
            )
        return NOT_APPLICABLE, (
            f"N/A: {facts.circuit_evidence}, so there is no circuit to recompile "
            f"and no ceremony transcript to verify"
        )
    # An unknown key is a registry bug, not a target verdict. Refusing to guess
    # keeps a typo from silently reconciling a tool away.
    return UNDETERMINED, (
        f"applies only when {condition}; audit-core has no rule for that "
        f"condition, so it was not decided"
    )


def _circuit_files(root: object) -> tuple[int | None, str]:
    """``(count, evidence)`` for the ZK circuit sources under *root*.

    A count of ``None`` means the tree could not be searched — never ``0``,
    which is the positive claim that we looked and there is no circuit.

    Enumeration is :func:`fork_delta.iter_circuit_paths`, the shared circuit
    selector the p3 circomspect pass also draws its corpus from, so the ✓/✗
    report and the analyzer cannot disagree about which circuits the target
    ships. That function carries the vendored / test / mock filter, which is in
    turn ``zk_provenance``'s own (#2938, #2940).
    """
    from pathlib import Path

    base = Path(str(root))
    # ``rglob`` on a path that is not a directory yields nothing rather than
    # raising, so without this guard a bogus target would report ``0`` — the
    # positive claim that we searched and it ships no circuit — and reconcile
    # the ZK toolchain away on a tree nobody ever looked at.
    if not base.is_dir():
        return None, f"{base} is not a readable directory"
    try:
        from audit_core.phases.p1_fingerprinting.fork_delta import iter_circuit_paths

        found = iter_circuit_paths(base)
    except OSError:
        return None, f"{base} could not be searched for circuit sources"
    if found:
        return len(found), f"{len(found)} ZK circuit source file(s) under {base.name}"
    return 0, f"no ZK circuit source (*.circom) under {base.name}"


def target_facts(repo: object | None, scope: dict | None = None) -> TargetFacts:
    """Read the target's source availability off disk. The I/O shell.

    Source availability is decided from the in-scope Solidity/Vyper files the
    rest of the pipeline already resolves (``sol_scope``), with the engagement's
    ``scope.json`` narrowing it exactly as every other producer does. A repo
    with no readable contract source and at least one on-chain address is the
    bytecode-only case the bytecode suite exists for.

    Circuit sources are enumerated separately: they are not Solidity, so
    ``sol_scope`` cannot see one however the scope is written.
    """
    from pathlib import Path

    if repo is None:
        return TargetFacts(
            evidence="no repository supplied",
            circuit_evidence="no repository supplied",
        )
    root = Path(str(repo))
    files: list[str] = []
    if root.is_dir():
        try:
            from audit_core.sol_scope import in_scope_sol_files

            files = in_scope_sol_files(root, scope)
        except OSError:
            # An unreadable tree is "we could not look", which must not read as
            # "no source": leave source_available False and say so.
            return TargetFacts(
                evidence=f"{root} could not be read",
                circuit_evidence=f"{root} could not be read",
            )
    circuits, circuit_evidence = _circuit_files(root)
    addresses = 0
    for chain in (scope or {}).get("chains") or []:
        addrs = chain.get("addresses") if isinstance(chain, dict) else None
        if isinstance(addrs, dict):
            addresses += sum(1 for a in addrs.values() if a)
        elif isinstance(addrs, list):
            addresses += sum(1 for a in addrs if a)
    return TargetFacts(
        source_available=bool(files),
        source_files=len(files),
        onchain_addresses=addresses,
        evidence=(
            f"{len(files)} in-scope Solidity source file(s)" if files
            else f"no in-scope Solidity source file under {root.name}"
        ),
        circuit_files=circuits,
        circuit_evidence=circuit_evidence,
    )


# Ordered phase labels for grouping/summary.
PHASE_LABELS: dict[str, str] = {
    "p0": "Phase 0 scoping",
    "p1": "Phase 1 fingerprinting",
    "p2": "Phase 2 threat modeling",
    "p3": "Phase 3 automated triage",
    "p4": "Phase 4 manual review",
    "p5": "Phase 5 dynamic analysis",
    "p6": "Phase 6 exploit development",
    "p7": "Phase 7 severity",
    "p8": "Phase 8 reporting",
    "p9": "Phase 9 remediation",
    "p10": "Phase 10 monitoring",
}


# Registry. Phases are derived from where each binary's ``which(...)`` call
# lives in the phase modules; category follows the README "External Tools" table.
# ``install`` is a best-effort one-line hint the pre-flight (Phase 0) and the
# ``/doctor`` report surface for a *missing* tool. It is intentionally empty for
# proprietary / license-gated / manual-download tools where no single scripted
# command exists — an empty hint reads as "no scripted install path" rather than
# a wrong command. The load-bearing analysis toolchains that
# ``scripts/install-audit-toolchains.sh`` installs point at that script.
_INSTALLER = "bash scripts/install-audit-toolchains.sh"

TOOLS: list[ToolSpec] = [
    # ── Static analysis ──────────────────────────────────────────────────
    # p2 is a CROSS-TAG, not a move (#3379): Slither's *printers*
    # (inheritance-graph, call-graph, data-dependency, function-summary) are the
    # classic model-comprehension aids, and `set_phase("p2")` surfaced none of
    # the tools that most help build a threat model. The detectors stay p1/p3/p4.
    ToolSpec("Slither", "slither", "Static analysis", ("p1", "p2", "p3", "p4"),
             install=f"pipx install slither-analyzer   (or {_INSTALLER})",
             role="The workhorse Solidity static-analysis detector suite + printers"),
    ToolSpec("Aderyn", "aderyn", "Static analysis", ("p3",),
             install=f"cargo install aderyn   (or {_INSTALLER})",
             role="Rust-based Solidity AST static analyzer"),
    ToolSpec("Wake", "wake", "Static analysis", ("p2", "p3"),
             install=f"pipx install eth-wake   (or {_INSTALLER})",
             role="Python framework static detectors and printers"),
    ToolSpec("Solhint", "solhint", "Static analysis", ("p3",),
             install=f"npm install -g solhint   (or {_INSTALLER})",
             role="Solidity linter (style + security rules)"),
    ToolSpec("Mythril", "myth", "Static analysis", ("p3",),
             install=f"pipx install mythril   (or {_INSTALLER})",
             role="Symbolic-execution bug finder over EVM bytecode"),
    ToolSpec("Semgrep", "semgrep", "Static analysis", ("p3",),
             install=f"pipx install semgrep   (or {_INSTALLER})",
             role="Pattern-based static analysis (custom Solidity rules)"),
    # 4naly3er ships no `bin` entry — package.json exposes only the `yarn
    # analyze` script — so the old `git clone && yarn` hint installed the repo
    # and still left the PATH probe unsatisfiable. The recipe has to build the
    # launcher too, and that launcher must write the report to stdout, because
    # 4naly3er's `main` does `fs.writeFileSync('report.md', …)` and prints only
    # its scope list. `npm install` is used over `yarn` since ts-node is a
    # regular dependency, so no extra package manager is required.
    ToolSpec("4naly3er", "4naly3er", "Static analysis", ("p3",),
             install=f"{_INSTALLER}   (clone + npm install + a launcher script)",
             role="Gas + QA/security report generator (needs a launcher: no `bin` entry, writes `report.md`)"),
    ToolSpec("c4udit", "c4udit", "Static analysis", ("p3",),
             install="go install github.com/byterocket/c4udit@latest",
             role="Fast gas/QA detector (Code4rena-style)"),
    # p3 only. The p1 wrapper called a subcommand that does not exist, so every
    # invocation was rejected by clap, and p1 discarded the result anyway — no
    # p1 code parses `raw/pyrometer-*`. p3 owns the tool, with the remappings
    # resolution and panic guard p1's duplicate never had. (#3630)
    ToolSpec("Pyrometer", "pyrometer", "Static analysis", ("p3",),
             install="cargo install --git https://github.com/nascentxyz/pyrometer",
             role="Data-flow / value-range analysis for Solidity"),
    ToolSpec("Olympix", "olympix", "Static analysis", ("p3",),
             role="AI-assisted vulnerability detection"),  # proprietary
    ToolSpec("CodeQL", "codeql", "Static analysis", ("p3",),
             install="download from github.com/github/codeql-cli-binaries",
             role="Semantic code-query engine (data-flow queries)"),
    # ── Bytecode ─────────────────────────────────────────────────────────
    #
    # The whole category recovers selectors, ABIs, CFGs and pseudocode *from
    # bytecode* — which is exactly what you do not need when the target ships
    # source. Every member therefore carries `applies_when="bytecode-only"`, so
    # a source-available audit reconciles them to N/A mechanically instead of
    # the auditor answering the same four entries by hand on every run. They
    # stay fully runnable: a bytecode-only target still runs the whole suite,
    # unchanged. (#3393)
    ToolSpec("Heimdall", "heimdall", "Bytecode", ("p1", "p3"),
             install=f"curl -L https://get.heimdall.rs | bash && bifrost   (or {_INSTALLER})",
             applies_when="bytecode-only",
             role="EVM bytecode decompiler / analysis toolkit"),
    # EVMole ships *bindings*, never an executable: the npm/PyPI/crates packages
    # are all libraries (`cargo install evmole` errors "has no binaries"). The
    # old `npm install -g evmole` hint could therefore never satisfy a PATH
    # probe, so audit-core consumes it as a Python library instead.
    ToolSpec("EVMole", "evmole", "Bytecode", ("p1", "p3"),
             install="pip install evmole", module="evmole",
             applies_when="bytecode-only",
             role="Function-selector and ABI extraction from bytecode"),
    # `evm_cfg_builder.__main__` imports `pkg_resources` at module scope, which
    # setuptools>=81 no longer ships, so a plain install lands a binary that
    # dies on every invocation. The pin is part of the install, not an extra.
    ToolSpec("evm-cfg-builder", "evm-cfg-builder", "Bytecode", ("p1", "p3"),
             install=("pipx install evm-cfg-builder && pipx inject evm-cfg-builder "
                      f"'setuptools<81'   (or {_INSTALLER})"),
             applies_when="bytecode-only",
             role="Control-flow-graph recovery from bytecode"),
    # No PyPI/npm package and the GitHub releases carry no assets, but the repo
    # commits a prebuilt artifact/EtherSolve.jar that runs on a modern JDK.
    # Building from source is not viable (gradle 6.3 + Java 8).
    ToolSpec("Ethersolve", "ethersolve", "Bytecode", ("p1", "p3"),
             install=("git clone https://github.com/SeUniVr/EtherSolve && install -D "
                      "EtherSolve/artifact/EtherSolve.jar ~/.local/lib/ethersolve/ "
                      "&& printf '#!/bin/sh\\nexec java -jar $HOME/.local/lib/"
                      "ethersolve/EtherSolve.jar \"$@\"\\n' > ~/.local/bin/ethersolve "
                      "&& chmod +x ~/.local/bin/ethersolve"),
             applies_when="bytecode-only",
             role="CFG + opcode-level bytecode analysis"),
    # Ethpector and Erever were retired from this registry (both upstreams
    # stopped; heimdall covers the decompile, and erever's disassembly fed
    # nothing downstream). They are named alongside these four wherever the
    # bytecode suite is discussed, so the note stays here rather than leaving a
    # reader to conclude the gating missed two tools.
    # ── Visualization ────────────────────────────────────────────────────
    ToolSpec("sol2uml", "sol2uml", "Visualization", ("p1", "p2"),
             install=f"npm install -g sol2uml   (or {_INSTALLER})",
             role="UML class diagrams from Solidity source"),
    ToolSpec("Surya", "surya", "Visualization", ("p1", "p2", "p3"),
             install=f"npm install -g surya   (or {_INSTALLER})",
             role="Call graphs, inheritance graphs, function summaries"),
    # Solgraph was removed with the rest of the dead engines: unmaintained since
    # 1.0.2 (npm, 2022-12-04) and its shipped `dist/bin.js` calls a
    # `commander.version()` that stopped being a function in commander 7, so it
    # died at module load on any current Node and no install could fix it.
    # sol2uml and surya cover the p1 call graphs.
    # Ethersplay was removed: it is a Binary Ninja plugin, not a PATH binary, so
    # `which` can never satisfy it and the liveness probe has nothing to run —
    # it could only ever report ✗ with no way to fix it.
    ToolSpec("sol2seq", "sol2seq", "Visualization", ("p1",),
             install="",
             role="Sequence diagrams from Solidity call flows"),  # not on PyPI; the GitHub repo ships no pyproject.toml
    # ── Dynamic / fuzzing ────────────────────────────────────────────────
    # p0 too: Phase 0's `provenance_check` compiles a Foundry target with
    # `forge build`, but the p0 tag was missing — so the pre-flight filed
    # Foundry under *later* phases only, the generated p0 checklist listed just
    # `cargo`/`cast`/`stellar`, and an auditor who reconciled that checklist
    # concluded the phase's binary surface was satisfied. `check_build_
    # reproducible` then fell through to `buildReproducible: false`, which reads
    # as a provenance red flag rather than as the missing binary the pre-flight
    # exists to install. (#3104)
    # p4 too: `check_upgradeability` shells `forge build` / `forge inspect` for
    # the storage-layout upgrade check, but the p4 tag was missing — so the
    # generated p4 checklist named only three binaries, `/doctor` filed Foundry
    # under every phase *but* manual review, and an auditor reconciling that
    # checklist read the phase's binary surface as satisfied while the upgrade
    # check was running degraded. (#2469)
    ToolSpec("Foundry (forge)", "forge", "Dynamic",
             ("p0", "p1", "p3", "p4", "p5", "p6"),
             install=f"curl -L https://foundry.paradigm.xyz | bash && foundryup   (or {_INSTALLER})",
             role="Compile / test / invariant-fuzz / fork harness, the runtime backbone"),
    # crytic-compile is the compiler driver echidna and medusa both shell out
    # to, and neither ships it. It is registered in its own right so the ✓/✗
    # table can say which of the three is actually missing. (#3433)
    ToolSpec("crytic-compile", "crytic-compile", "Dynamic", ("p5",),
             install=f"pipx install crytic-compile   (or {_INSTALLER})",
             role="Compiler driver echidna and medusa build the target with"),
    ToolSpec("Echidna", "echidna", "Dynamic", ("p2", "p5"),
             install=_INSTALLER,
             requires=("crytic-compile",),
             role="Property-based fuzzer"),
    # `sim_harness`'s posture-B gate requires anvil alongside forge; without a
    # ToolSpec it was never surfaced as a missing p5 dependency and the lane
    # silently never validated. Ships with Foundry. (#2323)
    ToolSpec("Anvil", "anvil", "Dynamic", ("p5", "p6"),
             install=f"curl -L https://foundry.paradigm.xyz | bash && foundryup   (or {_INSTALLER})",
             role="Local EVM / mainnet-fork node behind the posture-B fork harness"),
    ToolSpec("Medusa", "medusa", "Dynamic", ("p2", "p5"),
             install=f"go install github.com/crytic/medusa@latest   (or {_INSTALLER})",
             requires=("crytic-compile",),
             role="Parallelized, coverage-guided fuzzer"),
    ToolSpec("fuzz-utils", "fuzz-utils", "Dynamic", ("p5",),
             install="pipx install fuzz-utils",
             role="Generate Foundry unit tests from fuzzer corpora"),
    ToolSpec("ityfuzz", "ityfuzz", "Dynamic", ("p2",),
             install="curl -L https://ity.fuzz.land/ | bash && ityfuzzup",
             role="Snapshot-based hybrid (concolic) fuzzer"),
    ToolSpec("slither-prop", "slither-prop", "Dynamic", ("p5",),
             install="pipx install slither-analyzer",
             role="Auto-generate ERC property tests for Echidna"),
    ToolSpec("Ape", "ape", "Dynamic", ("p5",),
             install="pipx install eth-ape",
             role="Python smart-contract testing / dev framework"),
    # InvCon+, InvSol and Trace2Inv were removed: all three are academic research
    # code with no install path, so they could only ever report ✗ unactionably.
    # Their technique — Daikon-style dynamic invariant mining over real
    # transaction histories — is implemented in-tree instead
    # (`logic/absint/invariant_synth`, plus the fork-history/block-delta sample
    # sources), so the capability is owned rather than shelled out to.
    # ── Formal verification ──────────────────────────────────────────────
    ToolSpec("Halmos", "halmos", "Formal verification", ("p2", "p5"),
             install=f"pipx install halmos   (or {_INSTALLER})",
             role="Symbolic-execution bounded prover over Foundry tests"),
    # p2 as well as p5 (#3380): a CVL spec is *authored* against the trust
    # boundaries and invariants p2 derives, and surfacing the prover only at p5
    # put spec authoring after the phase that produces what the spec says.
    ToolSpec("Certora", "certoraRun", "Formal verification", ("p2", "p5"),
             install="pipx install certora-cli   (needs CERTORAKEY)",
             role="Commercial formal verification (CVL specs)"),
    # p5 too: `manual_dynamic_analysis` drives kontrol alongside the other
    # formal backends, not only p2's `threat_tooling`.
    ToolSpec("Kontrol", "kontrol", "Formal verification", ("p2", "p5"),
             install="kup install kontrol",
             role="K/KEVM symbolic testing of Foundry tests"),
    ToolSpec("Kani", "kani", "Formal verification", ("p5",),
             install="cargo install --locked kani-verifier && cargo kani setup",
             role="Rust model checker (CBMC-backed) for Rust/Wasm packs"),
    # p5 too: `scribble_arm` is a Phase-5 MCP tool that invokes this binary, but
    # the tag omitted p5 — so the p5 checklist never listed it and the phase's
    # completeness contract never prompted the auditor to install it. (#2325)
    ToolSpec("Scribble", "scribble", "Formal verification", ("p2", "p5"),
             install="npm install -g eth-scribble",
             role="Spec-annotation to runtime-assertion instrumentation"),
    # `solc-select use` is deliberately absent: since #3313 `smtcheck` picks the
    # newest *cached* compiler the target's own pragmas admit and ignores which
    # one PATH points at, so what matters is that the pinned version is
    # installed, not that it is selected. One pinned 0.8.26 does not cover a
    # `pragma solidity 0.8.7` target.
    ToolSpec("solc SMTChecker", "solc", "Formal verification", ("p3", "p5"),
             install="pipx install solc-select && solc-select install <the version the target's pragma pins>",
             role="solc's built-in SMT-based model checker"),
    ToolSpec("Logos", "logos", "Formal verification", ("p0", "p2", "p7"),
             install="uv tool install git+https://github.com/KrasForge/Logos",
             role="Solver for `design-model-check`, `mitigation-cutset`, "
                  "`economic-optimum`, `exploit-frontier` and the Soufflé arm of "
                  "`rule-equivalence`"),
    ToolSpec("Soufflé", "souffle", "Formal verification", ("p0", "p3"),
             install="installed with Logos: `logos toolchain`",
             role="Native Datalog engine: second opinion on the p3 taint and CPG rules"),
    ToolSpec("Chora", "chora", "Economic simulation", ("p6",),
             install="https://github.com/KrasForge/Chora",
             role="Bad debt over many blocks for `chora-sweep`"),
    # ── ZK ───────────────────────────────────────────────────────────────
    # Both binaries are Phase 1.9 (`zk_provenance`), which gates on
    # `all(which(t) for t in ("circom", "snarkjs"))` and shells out to circom for
    # the r1cs and to snarkjs for the setup, the VK export and the ceremony
    # verify. They were invoked from day one and registered nowhere, so the ✓/✗
    # report covered every other binary the pipeline runs and could not answer
    # for these two at all — the toolchain's absence surfaced only afterwards, as
    # `degraded: true` in an artefact nobody re-reads once the phase is closed.
    # (#3702)
    #
    # `applies_when` is what keeps that registration from costing more than it
    # pays: a ZK circuit is rare, so listing these unconditionally would hand
    # every non-ZK audit two more entries to reconcile by hand, and a block that
    # is habitually skipped trains the reader to skip blocks. (#3393)
    ToolSpec("circom", "circom", "ZK", ("p1",),
             install=f"cargo install --git https://github.com/iden3/circom circom   (or {_INSTALLER})",
             applies_when="zk-circuits",
             role="Circom circuit compiler: recompiles the circuit to an r1cs so the verifying key can be regenerated"),
    # p3, not p1: this one reads the circuit's CONSTRAINTS, where the sibling two
    # only reproduce its verifying key. `--version` is deliberately not the
    # liveness probe — circomspect's clap parser rejects the flag outright, so
    # `--help` is its only cheap no-op that exits 0. (#3704)
    ToolSpec("circomspect", "circomspect", "ZK", ("p3",),
             install="cargo install circomspect",
             applies_when="zk-circuits",
             liveness=("--help",),
             role="Circom circuit linter: unconstrained/under-constrained signals, non-strict Num2Bits, unconstrained LessThan and division"),
    ToolSpec("snarkjs", "snarkjs", "ZK", ("p1",),
             install=f"npm install -g snarkjs   (or {_INSTALLER})",
             applies_when="zk-circuits",
             role="Groth16/Plonk setup + verifying-key export and `zkey verify` for the trusted-setup ceremony"),
    # ── Metrics ──────────────────────────────────────────────────────────
    # The generic line counter. tokei is the PRIMARY: one invocation answers for
    # every language, where cloc is invoked per-language. (#3392)
    ToolSpec("tokei", "tokei", "Metrics", ("p1",),
             install="cargo install tokei",
             role="Fast lines-of-code counter (the primary; one pass, every language)"),
    # FALLBACK-ONLY. cloc answers the same question as tokei, so p1 runs it only
    # when tokei is absent, never in addition — two counters for one fact is two
    # subprocesses buying nothing. Installing neither is fine: the surface scan
    # falls through to its native counter and still produces its artefact.
    ToolSpec("cloc", "cloc", "Metrics", ("p1",),
             install="npm install -g cloc   (fallback for tokei)",
             role="Lines-of-code counter, the fallback used only when tokei is absent"),
    # ONE tool, two phases (#3382). There used to be two entries sharing this
    # install hint but declaring different binaries, `solidity-metrics` for p1
    # and `solidity-code-metrics` for p2. The npm package's `bin` map is
    # `{"solidity-code-metrics": "src/cli.js"}` — it ships that name only — so
    # p1's `which("solidity-metrics")` could never succeed and its complexity /
    # nSLOC path was permanently degraded. Silently: graceful degradation turns a
    # wrong binary NAME into an ordinary "tool not installed" skip, so the
    # artefact was empty and nothing said why.
    ToolSpec("solidity-code-metrics", "solidity-code-metrics", "Metrics",
             ("p1", "p2"),
             install="npm install -g solidity-code-metrics",
             role="Solidity complexity / nSLOC report"),
    # ── Threat modeling ──────────────────────────────────────────────────
    # Generic enterprise threat-modeling tools (Threagile/Threatspec/STRIDE-GPT)
    # and the Horus research tool were removed: STRIDE/DFD models map poorly to
    # DeFi bug classes, none is an invokable PATH binary (docker image / web app
    # / research code), and STRIDE-GPT duplicated the driving agent's own
    # reasoning. SC-appropriate threat modeling is the p2 modules plus the
    # comprehension aids cross-tagged from p1/p3 (Slither printers, Surya, …).
    ToolSpec("erc20-verifier", "erc20-verifier", "Threat modeling", ("p2",),
             install="pipx install slither-analyzer   (slither-check-erc)",
             role="Formal ERC-20 compliance verifier (Slither-based)"),
    # ── Coverage / mutation / dependencies ───────────────────────────────
    # p5 too: `mutation_testing._ENGINES` lists gambit as a mutation engine with
    # a p5 invocation, but the p3-only tag kept it off the p5 checklist — so an
    # auditor following the phase contract never installed a mutation engine and
    # `mutation_test` silently stayed at status `planned`. (#2324)
    ToolSpec("Gambit", "gambit", "Coverage / mutation", ("p3", "p5"),
             install="cargo install --git https://github.com/Certora/gambit",
             role="Solidity mutation generator (Certora)"),
    # `run_mutation_testing`'s own notes tell the user to "Install vertigo /
    # gambit / universalmutator to score the suite", but none of the three had a
    # ToolSpec, so the instruction was unfollowable through /doctor or the p5
    # checklist. (#2323)
    # One entry, probed on the `vertigo` binary, because the RareSkills fork
    # keeps upstream's `eth-vertigo` dist name *and* its `vertigo` console
    # script — no package anywhere produces a `vertigo-rs` executable, so the
    # old separate "Vertigo-rs" spec probed a binary that could never exist and
    # reported a permanent ✗. The abandoned PyPI eth-vertigo (1.3.0, last
    # released 2021-01-31) is no longer offered: the install hint points at the
    # maintained fork, which supersedes it in place.
    ToolSpec("Vertigo-rs", "vertigo", "Coverage / mutation", ("p5",),
             install="pipx install git+https://github.com/RareSkills/vertigo-rs",
             role="Solidity mutation-testing engine (mutate + re-run the suite)"),
    ToolSpec("universalmutator", "mutate", "Coverage / mutation", ("p5",),
             install="pipx install universalmutator",
             role="Language-agnostic regexp-driven mutant generator"),
    # p3 too: `coverage_analysis` reads tarpaulin coverage, not only p1's
    # `test_scan` / `environment_setup`.
    ToolSpec("cargo-tarpaulin", "cargo-tarpaulin", "Coverage / mutation", ("p1", "p3"),
             install="cargo install cargo-tarpaulin",
             role="Rust code-coverage (pack targets)"),
    ToolSpec("cargo-audit", "cargo-audit", "Dependencies", ("p3", "p4"),
             install="cargo install cargo-audit",
             role="RustSec advisory scan of Cargo dependencies"),
    ToolSpec("osv-scanner", "osv-scanner", "Dependencies", ("p4",),
             install="go install github.com/google/osv-scanner/cmd/osv-scanner@latest",
             role="OSV vulnerability scan of dependencies"),
    # p0 too: "is the source I audited what is actually deployed?" is Phase 0's
    # ground-truth question, and diffyscan is the tool that answers it — but it
    # was tagged p1 only (where it serves similarity / fork lineage), so the p0
    # pre-flight never listed it and the generated p0 checklist never named it.
    # `provenance_check` now drives it beside its own byte-level diff. (#3395)
    ToolSpec("Diffyscan", "diffyscan", "Dependencies", ("p0", "p1"),
             install="pipx install git+https://github.com/lidofinance/diffyscan",
             role="Compare deployed bytecode against source / verified code"),
    # ── Toolchain (EVM + non-EVM packs) ──────────────────────────────────
    ToolSpec("cast", "cast", "Toolchain", ("p0", "p1", "p9"),
             install="curl -L https://foundry.paradigm.xyz | bash && foundryup",
             role="Foundry's EVM RPC / ABI / encoding swiss-army CLI"),
    # Hardhat had no ToolSpec at all, so the binary every Hardhat lane shells
    # out to was invisible to `tools_report` and to every generated checklist:
    # p0 `provenance_check` (`npx hardhat compile`), p1 `environment_setup` /
    # `storage_layout_viz` / `hardhat_coverage`, p3 `coverage_analysis` and p5
    # `automated_test_prep` all gate on `which("npx")`. A Hardhat target on a
    # container without Node therefore reconciled those phases as complete
    # while the build/coverage lanes silently no-oped. (#3104)
    ToolSpec("Hardhat (npx)", "npx", "Toolchain", ("p0", "p1", "p3", "p5"),
             install="install Node.js 18+, npx ships with npm",
             role="Hardhat compile / test / coverage driver (Node)"),
    # `npm` had no ToolSpec either, so the binary three lanes shell out to was
    # invisible to the same surfaces: p1 `dependency_scan` and p4
    # `check_dependency_cves` both run `npm audit`, and p3
    # `bytecode_evm_analysis` gates the WhatsABI runner on `npm`. Without a spec
    # the p4 checklist claimed three binaries and a container without Node
    # reconciled those lanes as complete while they silently no-oped — a missing
    # dependency-CVE scan reading as "no CVEs". (#2469)
    ToolSpec("npm", "npm", "Toolchain", ("p1", "p3", "p4"),
             install="install Node.js 18+, npm ships with Node.js",
             role="Node package manager behind `npm audit` and the WhatsABI runner"),
    ToolSpec("Bulloak", "bulloak", "Toolchain", ("p1", "p2"),
             install="cargo install bulloak",
             role="Branching-Tree-Technique test scaffolder"),
    ToolSpec("git-cliff", "git-cliff", "Toolchain", ("p1",),
             install="cargo install git-cliff",
             role="Changelog / commit-history generation"),
    ToolSpec("cargo", "cargo", "Toolchain", ("p0", "p1", "p3", "p5"),
             install="curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh",
             role="Rust build / test driver (pack targets)"),
    ToolSpec("cargo-call-stack", "cargo-call-stack", "Toolchain", ("p1", "p3"),
             install="cargo install cargo-call-stack",
             role="Static stack-usage / call-graph analysis (Rust)"),
    ToolSpec("cargo-fuzz", "cargo-fuzz", "Toolchain", ("p5",),
             install="cargo install cargo-fuzz",
             role="libFuzzer-based Rust fuzzing"),
    ToolSpec("Scarb (Cairo)", "scarb", "Toolchain", ("p1",),
             install="curl --proto '=https' --tlsv1.2 -sSf https://docs.swmansion.com/scarb/install.sh | sh",
             role="Cairo package manager / build"),
    ToolSpec("snforge (Starknet)", "snforge", "Toolchain", ("p5",),
             install="curl -L https://raw.githubusercontent.com/foundry-rs/starknet-foundry/master/scripts/install.sh | sh && snfoundryup",
             role="Starknet Foundry test runner"),
    ToolSpec("Soroban CLI", "soroban", "Toolchain", ("p1", "p2"),
             install="cargo install --locked soroban-cli",
             role="Soroban contract build / inspect"),
    ToolSpec("Stellar CLI", "stellar", "Toolchain", ("p0", "p1"),
             install="cargo install --locked stellar-cli",
             role="Stellar / Soroban CLI"),
    ToolSpec("Aptos CLI (Move)", "aptos", "Toolchain", ("p1",),
             install="curl -fsSL https://aptos.dev/scripts/install_cli.py | python3",
             role="Move build / test (Aptos)"),
    ToolSpec("cargo-contract (ink!)", "cargo-contract", "Toolchain", ("p1",),
             install="cargo install --force --locked cargo-contract",
             role="ink! contract build tooling"),
    ToolSpec("cosmwasm-check", "cosmwasm-check", "Toolchain", ("p1",),
             install="cargo install cosmwasm-check",
             role="Validate CosmWasm Wasm artifacts"),
    # The typed-decision model is a library and a hosted API, not a binary:
    # availability is an import probe of the SDK, and every call is also gated
    # on TYPESAFE_API_KEY (audit_core.jev), because it sends target source to a
    # third party. It answers judgement points in every phase. (#3865)
    ToolSpec("Jev", "typesafe", "Decision model",
             ("p0", "p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8", "p9", "p10"),
             install="pip install audit-core[jev]", module="typesafe_sdk",
             liveness=(),
             role=("Typed-decision model (Noul / Choice / Score) over function "
                   "state; off until TYPESAFE_API_KEY is set")),
]


#: Per-category retirement notes. These used to live only in
#: `docs/integrations/external-tools.md` as hand-written blockquotes duplicating the `#`
#: comments beside the removals above, which is how the doc could keep a
#: "Solgraph was removed" note while its own category header still counted a
#: tool that no longer existed. The doc is generated from here now, so the note
#: and the removal it explains cannot drift apart. (#3383)
CATEGORY_NOTES: dict[str, str] = {
    "Visualization": (
        "Ethersplay was removed: it is a Binary Ninja plugin, not a PATH binary. "
        "Solgraph was removed: unmaintained since 2022 and it crashes at module "
        "load on any current Node, so no install could make it run."
    ),
    "Dynamic": (
        "InvCon+, InvSol and Trace2Inv were removed: academic research code with "
        "no install path. Their technique, Daikon-style dynamic invariant mining "
        "over real transaction histories, is implemented in-tree instead "
        "(`logic/absint/invariant_synth`), so the capability is owned, not "
        "shelled out."
    ),
    "ZK": (
        "circom and snarkjs are a set, not alternatives: `zk_provenance` gates on "
        "`all(which(t) ...)`, so installing one of the two leaves the harness "
        "exactly as degraded as installing neither, with `vkMatch` and "
        "`ceremonyVerified` both left `unknown`. Both entries reconcile to N/A "
        "on a target that ships no `*.circom`."
    ),
    "Formal verification": (
        "Logos solves what is not about smart contracts, and is part of the same "
        "system: install it with audit-core. Without it "
        "`design-model-check` still writes the model, the properties and the "
        "AG(EF exit) verdicts, `rule-equivalence` still checks the goldens, and "
        "the cut set, the frontier and the portfolio are skipped with a reason."
    ),
    "Threat modeling": (
        "Generic threat-modeling tools (Threagile, Threatspec, STRIDE-GPT) and the "
        "Horus research tool were removed: STRIDE/DFD models map poorly to DeFi "
        "bug classes, none is an invokable PATH binary, and STRIDE-GPT duplicated "
        "the driving agent's own reasoning. SC-appropriate threat modeling is the "
        "in-tree p2 modules plus the comprehension aids (Slither printers, Surya, "
        "sol2uml)."
    ),
}

#: Display headings for the categories whose registry key is terser than the
#: doc's own section title.
CATEGORY_HEADINGS: dict[str, str] = {
    "Dynamic": "Dynamic / fuzzing",
    "Toolchain": "Toolchain: EVM + non-EVM packs",
    "ZK": "ZK circuits & trusted setup",
}


def categories() -> list[str]:
    """Registry categories in first-registered order (the doc's section order)."""
    seen: list[str] = []
    for t in TOOLS:
        if t.category not in seen:
            seen.append(t.category)
    return seen


def probe_tools(
    tools: list[ToolSpec] | None = None,
    *,
    deep: bool = False,
    target: TargetFacts | None = None,
) -> list[dict]:
    """Probe each tool — ``which`` on PATH, or an import for library-only tools.

    With *deep*, every tool that PATH says is present is additionally run once
    to check it can start. One that cannot is reported missing, with ``error``
    naming the crash, because a tool that answers ``which`` and then dies is
    indistinguishable from a working one in the ✓/✗ table this feeds.

    *target* is the second, independent axis (#3393): ``available`` says the
    machine can run the tool, ``applicability`` says the target needs it. Both
    are always emitted, and ``applicability`` is ``undetermined`` for a
    conditional tool when no target was supplied — the report never answers a
    question it did not look at.

    A *missing* tool additionally carries whatever the toolchain installer
    observed for it (``unavailableReason``, plus ``archUnavailable`` when the
    reason is that this architecture has no build). A bare ✗ conflates "never
    requested", "install failed" and "no build exists for this machine", and
    only the last of the three is un-fixable by re-running the installer —
    which is exactly the distinction an ARM host needs and never had. (#3328)
    """
    from audit_core.toolchain_arch import load_install_outcomes

    registry = TOOLS if tools is None else tools
    outcomes = load_install_outcomes()
    results = []
    for t in registry:
        available = (
            _importable(t.module) if t.module
            else _FINDERS[t.binary]() if t.binary in _FINDERS
            else bool(which(t.binary)))
        # A dependency the tool needs and does not ship counts against
        # availability: an engine that answers `which` and then cannot compile
        # is indistinguishable from a working one in the table this feeds, which
        # is the same reasoning the `deep` liveness probe rests on. Only asked
        # when the tool's own binary is there — when it is not, the installer's
        # own account of why is the better explanation. (#3433)
        missing_deps = [d for d in t.requires if not which(d)] if available else []
        if missing_deps:
            available = False
        verdict, reason = tool_applicability(t, target)
        row = {
            "name": t.name,
            "binary": t.binary,
            "category": t.category,
            "phases": list(t.phases),
            "available": available,
            "install": t.install,
            # "" for the unconditional majority, so a reader scanning the rows
            # sees a condition only where one exists.
            "appliesWhen": APPLICABILITY.get(t.applies_when, t.applies_when),
            "applicability": verdict,
            "applicabilityReason": reason,
        }
        if missing_deps:
            row["missingDependencies"] = missing_deps
            row["unavailableReason"] = (
                f"{t.binary} is on PATH but needs "
                f"{', '.join(missing_deps)}, which is not. Install the "
                f"dependency; the tool cannot compile anything without it"
            )
        outcome = outcomes.get(t.binary)
        # Only a *gap* is attributed. A tool that is on PATH needs no excuse,
        # and a stale "failed" record beside a working binary would read as a
        # problem that no longer exists.
        if not available and not missing_deps and outcome is not None and outcome.reason:
            row["unavailableReason"] = outcome.reason
            row["archUnavailable"] = outcome.arch_attributable
        results.append(row)

    if not deep:
        return results

    from concurrent.futures import ThreadPoolExecutor

    probes = [
        (row, t) for row, t in zip(results, registry, strict=True)
        if row["available"] and not t.module
    ]
    with ThreadPoolExecutor(max_workers=8) as pool:
        for (row, _), error in zip(
            probes, pool.map(_liveness_error, [t for _, t in probes]), strict=True
        ):
            if error:
                row["available"] = False
                row["error"] = error
    return results


def _phase_summary(results: list[dict]) -> list[dict]:
    """Per-phase ✓/✗ split + available/total counts, in pipeline order.

    Every Phase-0 prose surface (docs/pipeline/phases.md, docs/pipeline/phases.md, the
    `/doctor` and `/scope` commands, the `scope-analyst` agent) describes this
    report as a ✓/✗ table "grouped by the phase that invokes each", and
    `/scope` tells the agent to present it that way and call out the
    load-bearing gaps per phase. The payload only ever grouped by *category*
    and appended bare per-phase counts, so an agent that took the documented
    shape at face value could print no more than "Phase 3: 4/24 available" —
    losing exactly the per-phase gap call-out the pre-flight exists for, and
    forcing every other caller to re-derive the grouping from each tool's
    `phases` list. Each row now also names the binaries present and missing in
    that phase, so the phase-grouped view is real data. (#3106)

    ``notApplicableTools`` is the auto-reconciliation (#3393): a tool the target
    does not need is answered here rather than by the auditor, on every run. It
    is reported *alongside* the availability split, never folded into it — a
    bytecode tool that is both absent and N/A is still absent, and quietly
    dropping it from ``missingTools`` would rewrite an environment fact with a
    target fact.
    """
    summary: list[dict] = []
    for phase, label in PHASE_LABELS.items():
        in_phase = [r for r in results if phase in r["phases"]]
        if not in_phase:
            continue
        available = [r["binary"] for r in in_phase if r["available"]]
        missing = [r["binary"] for r in in_phase if not r["available"]]
        not_applicable = [
            r["binary"] for r in in_phase
            if r.get("applicability") == NOT_APPLICABLE
        ]
        undetermined = [
            r["binary"] for r in in_phase
            if r.get("applicability") == UNDETERMINED
        ]
        summary.append(
            {
                "phase": phase,
                "label": label,
                "available": len(available),
                "total": len(in_phase),
                "availableTools": available,
                "missingTools": missing,
                "notApplicableTools": not_applicable,
                # Conditional tools nobody decided — the entries that still need
                # a hand-written run/N/A answer at phase close.
                "undeterminedTools": undetermined,
            }
        )
    return summary


def report_dict(
    tools: list[ToolSpec] | None = None,
    *,
    deep: bool = False,
    target: TargetFacts | None = None,
) -> dict:
    """Structured report for ``--json`` / MCP consumption."""
    from audit_core.kernel import kernel_info
    from audit_core.toolchain_arch import current_platform

    results = probe_tools(tools, deep=deep, target=target)
    service = logos_client.endpoint()
    available = sum(1 for r in results if r["available"])
    return {
        "tools": results,
        "phaseSummary": _phase_summary(results),
        "available": available,
        "total": len(results),
        # Which (os, machine) pair the ✗ marks were measured on. Release-binary
        # tools are published per pair, so a report read without it cannot tell
        # a fixable gap from an architecture that has no build. (#3328)
        "platform": current_platform(),
        "archUnavailable": [
            r["binary"] for r in results if r.get("archUnavailable")
        ],
        # Target-side applicability (#3393). ``target`` is null when the report
        # was built without a repo, which is what makes an ``undetermined``
        # verdict readable as "not looked at" rather than "not applicable".
        "target": (
            {
                "sourceAvailable": target.source_available,
                "sourceFiles": target.source_files,
                "onchainAddresses": target.onchain_addresses,
                "evidence": target.evidence,
            }
            if target is not None else None
        ),
        "notApplicable": sum(
            1 for r in results if r["applicability"] == NOT_APPLICABLE
        ),
        # The optional native kernel (#2053): built vs regex-fallback, reported
        # alongside the external binaries.
        "kernel": kernel_info(),
        "datalog_engine": souffle_aot.engine(),
        # Two facts, because a port that answers a health check solves nothing.
        "logos": {
            "endpoint": service.url,
            "endpoint_healthy": service.healthy,
            "endpoint_solves": service.solves,
            "reason": service.reason,
            "command": bool(logos_client.command()),
        },
    }


def format_report(
    tools: list[ToolSpec] | None = None,
    *,
    deep: bool = False,
    target: TargetFacts | None = None,
) -> str:
    """Human-readable ✓/✗ table, grouped by category *and* by phase."""
    from audit_core.toolchain_arch import current_platform

    results = probe_tools(tools, deep=deep, target=target)
    lines: list[str] = []
    # Name the platform up front: the ✗ marks below are per (os, machine), and
    # the reader has to know which one they were measured on. (#3328)
    lines.append(f"Platform: {current_platform()}")
    lines.append(f"Datalog engine: {souffle_aot.engine()}")
    lines.append("")

    # Detailed table, grouped by category (each tool listed once).
    categories: list[str] = []
    for r in results:
        if r["category"] not in categories:
            categories.append(r["category"])
    for cat in categories:
        rows = [r for r in results if r["category"] == cat]
        avail = sum(1 for r in rows if r["available"])
        lines.append(f"{cat}  ({avail}/{len(rows)})")
        for r in rows:
            mark = "✓" if r["available"] else "✗"
            phases = ",".join(p[1:] for p in r["phases"])  # p3 -> 3
            lines.append(f"  {mark} {r['name']:<24} {r['binary']:<20} phases {phases}")
            # A conditional tool states its precondition inline, so the reader
            # never has to hold "these six only apply to bytecode-only targets"
            # in their head while reconciling. (#3393)
            if r.get("appliesWhen"):
                lines.append(f"      only when: {r['appliesWhen']}")
            # Why it is missing, when the installer observed a reason. (#3328)
            if not r["available"] and r.get("unavailableReason"):
                lines.append(f"      unavailable: {r['unavailableReason']}")
            if r.get("applicability") == NOT_APPLICABLE:
                lines.append(f"      {r['applicabilityReason']}")
            # For a missing tool, show the one-line install hint so the report is
            # actionable — "how to install what's degraded", not just "what's degraded".
            # Two gates on it, for the same reason from opposite directions: a
            # tool the target does not need is not a gap (telling an auditor to
            # install a decompiler for a repo that ships source is the noise the
            # applicability gating removes, #3393), and an arch-attributable gap
            # is a gap the hint CANNOT close — telling an aarch64 reader to
            # re-run an installer that has no asset to fetch is the bare ✗ all
            # over again (#3328).
            elif (not r["available"] and r.get("install")
                    and not r.get("archUnavailable")):
                lines.append(f"      install: {r['install']}")
        lines.append("")

    # Per-phase ✓/✗ view. This section used to be counts only, so the report
    # the docs call "grouped by the phase that invokes each" never actually
    # named a phase's tools and the reader had to re-derive them from the
    # category table's `phases` column. (#3106)
    lines.append("Per-phase availability:")
    for s in _phase_summary(results):
        lines.append(f"  {s['label']}: {s['available']}/{s['total']} tools available")
        # Missing first — the gaps are the actionable half of the pre-flight.
        for mark, binaries in (("✗", s["missingTools"]), ("✓", s["availableTools"])):
            for i in range(0, len(binaries), 6):
                row = "  ".join(f"{mark} {b}" for b in binaries[i:i + 6])
                lines.append(f"    {row}")
        # The phase-close reconciliation, pre-answered where the answer is
        # known and left open where it is not. (#3393)
        if s["notApplicableTools"]:
            lines.append(
                "    N/A for this target: " + ", ".join(s["notApplicableTools"]),
            )
        if s["undeterminedTools"]:
            lines.append(
                "    applicability undetermined (reconcile by hand): "
                + ", ".join(s["undeterminedTools"]),
            )

    available = sum(1 for r in results if r["available"])
    lines.append("")
    lines.append(f"Total: {available}/{len(results)} external tools installed")
    n_a = sum(1 for r in results if r["applicability"] == NOT_APPLICABLE)
    if n_a:
        lines.append(
            f"{n_a} tool(s) reconciled N/A for this target (see 'only when' above)",
        )

    # Call the arch-attributable gaps out separately. They are the subset the
    # pre-flight's report -> install -> re-verify loop can never close, so
    # leaving them mixed into the ✗ column sends the auditor round that loop
    # forever. (#3328)
    arch_gaps = [r for r in results if r.get("archUnavailable")]
    if arch_gaps:
        lines.append(
            f"No build for {current_platform()}: "
            + ", ".join(r["binary"] for r in arch_gaps)
            + " (re-running the installer cannot fix these)"
        )

    # Optional native kernel presence (#2053), mirroring the binary probes.
    from audit_core.kernel import kernel_info

    info = kernel_info()
    mark = "✓" if info["available"] else "✗"
    detail = f"native (v{info['version']})" if info["available"] else "regex fallback"
    lines.append(f"Native kernel: {mark} {detail}")
    return "\n".join(lines)
