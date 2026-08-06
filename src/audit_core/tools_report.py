"""External-tool availability report (``audit-core tools`` / ``doctor``).

The framework orchestrates ~40 *optional* external tools that degrade
gracefully when missing — so how much of each phase actually runs depends
silently on what is installed. This module curates the tool registry (the
source of truth is the README "External Tools" table plus the per-phase
``which(...)`` probes in the phase modules) and reports what is present.

Pairs with ``validate``: one checks the artefacts, the other the environment.
"""

from __future__ import annotations

from dataclasses import dataclass

from audit_core.runner import which


@dataclass(frozen=True)
class ToolSpec:
    name: str  # human display name
    binary: str  # binary probed on PATH
    category: str  # README-aligned category
    phases: tuple[str, ...]  # pipeline phases that invoke it (p0..p9)
    install: str = ""  # one-line install hint (empty = no scripted path / proprietary)
    #: Importable module name for a tool consumed as a *library* rather than a
    #: subprocess. When set, availability is an import probe and ``binary`` is
    #: only a display/registry key. EVMole is the case that forced this: it
    #: publishes bindings to npm/PyPI/crates but no executable at all, so a PATH
    #: probe reported "missing" on a machine where the tool was perfectly usable.
    module: str = ""
    #: Arguments for the optional liveness probe (``deep=True``). Empty means
    #: "do not probe" — for tools with no cheap no-op invocation.
    liveness: tuple[str, ...] = ("--version",)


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


# Ordered phase labels for grouping/summary.
PHASE_LABELS: dict[str, str] = {
    "p0": "Phase 0 scoping",
    "p1": "Phase 1 fingerprinting",
    "p2": "Phase 2 threat modeling",
    "p3": "Phase 3 automated triage",
    "p4": "Phase 4 manual review",
    "p5": "Phase 5 dynamic analysis",
    "p6": "Phase 6 exploit development",
    "p9": "Phase 9 remediation",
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
             install=f"pipx install slither-analyzer   (or {_INSTALLER})"),
    ToolSpec("Aderyn", "aderyn", "Static analysis", ("p3",),
             install=f"cargo install aderyn   (or {_INSTALLER})"),
    ToolSpec("Wake", "wake", "Static analysis", ("p2", "p3"),
             install=f"pipx install eth-wake   (or {_INSTALLER})"),
    ToolSpec("Solhint", "solhint", "Static analysis", ("p3",),
             install=f"npm install -g solhint   (or {_INSTALLER})"),
    ToolSpec("Mythril", "myth", "Static analysis", ("p3",),
             install=f"pipx install mythril   (or {_INSTALLER})"),
    ToolSpec("Semgrep", "semgrep", "Static analysis", ("p3",),
             install=f"pipx install semgrep   (or {_INSTALLER})"),
    # 4naly3er ships no `bin` entry — package.json exposes only the `yarn
    # analyze` script — so the old `git clone && yarn` hint installed the repo
    # and still left the PATH probe unsatisfiable. The recipe has to build the
    # launcher too, and that launcher must write the report to stdout, because
    # 4naly3er's `main` does `fs.writeFileSync('report.md', …)` and prints only
    # its scope list. `npm install` is used over `yarn` since ts-node is a
    # regular dependency, so no extra package manager is required.
    ToolSpec("4naly3er", "4naly3er", "Static analysis", ("p3",),
             install=f"{_INSTALLER}   (clone + npm install + a launcher script)"),
    ToolSpec("c4udit", "c4udit", "Static analysis", ("p3",),
             install="go install github.com/byterocket/c4udit@latest"),
    ToolSpec("Pyrometer", "pyrometer", "Static analysis", ("p1", "p3"),
             install="cargo install --git https://github.com/nascentxyz/pyrometer"),
    ToolSpec("Olympix", "olympix", "Static analysis", ("p3",)),  # proprietary
    ToolSpec("CodeQL", "codeql", "Static analysis", ("p3",),
             install="download from github.com/github/codeql-cli-binaries"),
    # ── Bytecode ─────────────────────────────────────────────────────────
    ToolSpec("Heimdall", "heimdall", "Bytecode", ("p1", "p3"),
             install=f"curl -L https://get.heimdall.rs | bash && bifrost   (or {_INSTALLER})"),
    # EVMole ships *bindings*, never an executable: the npm/PyPI/crates packages
    # are all libraries (`cargo install evmole` errors "has no binaries"). The
    # old `npm install -g evmole` hint could therefore never satisfy a PATH
    # probe, so audit-core consumes it as a Python library instead.
    ToolSpec("EVMole", "evmole", "Bytecode", ("p1", "p3"),
             install="pip install evmole", module="evmole"),
    # `evm_cfg_builder.__main__` imports `pkg_resources` at module scope, which
    # setuptools>=81 no longer ships, so a plain install lands a binary that
    # dies on every invocation. The pin is part of the install, not an extra.
    ToolSpec("evm-cfg-builder", "evm-cfg-builder", "Bytecode", ("p1", "p3"),
             install=("pipx install evm-cfg-builder && pipx inject evm-cfg-builder "
                      f"'setuptools<81'   (or {_INSTALLER})")),
    # No PyPI/npm package and the GitHub releases carry no assets, but the repo
    # commits a prebuilt artifact/EtherSolve.jar that runs on a modern JDK.
    # Building from source is not viable (gradle 6.3 + Java 8).
    ToolSpec("Ethersolve", "ethersolve", "Bytecode", ("p1", "p3"),
             install=("git clone https://github.com/SeUniVr/EtherSolve && install -D "
                      "EtherSolve/artifact/EtherSolve.jar ~/.local/lib/ethersolve/ "
                      "&& printf '#!/bin/sh\\nexec java -jar $HOME/.local/lib/"
                      "ethersolve/EtherSolve.jar \"$@\"\\n' > ~/.local/bin/ethersolve "
                      "&& chmod +x ~/.local/bin/ethersolve")),
    # ── Visualization ────────────────────────────────────────────────────
    ToolSpec("sol2uml", "sol2uml", "Visualization", ("p1", "p2"),
             install=f"npm install -g sol2uml   (or {_INSTALLER})"),
    ToolSpec("Surya", "surya", "Visualization", ("p1", "p2", "p3"),
             install=f"npm install -g surya   (or {_INSTALLER})"),
    # Solgraph was removed with the rest of the dead engines: unmaintained since
    # 1.0.2 (npm, 2022-12-04) and its shipped `dist/bin.js` calls a
    # `commander.version()` that stopped being a function in commander 7, so it
    # died at module load on any current Node and no install could fix it.
    # sol2uml and surya cover the p1 call graphs.
    # Ethersplay was removed: it is a Binary Ninja plugin, not a PATH binary, so
    # `which` can never satisfy it and the liveness probe has nothing to run —
    # it could only ever report ✗ with no way to fix it.
    ToolSpec("sol2seq", "sol2seq", "Visualization", ("p1",),
             install=""),  # not on PyPI; the GitHub repo ships no pyproject.toml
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
             install=f"curl -L https://foundry.paradigm.xyz | bash && foundryup   (or {_INSTALLER})"),
    ToolSpec("Echidna", "echidna", "Dynamic", ("p2", "p5"),
             install=_INSTALLER),
    # `sim_harness`'s posture-B gate requires anvil alongside forge; without a
    # ToolSpec it was never surfaced as a missing p5 dependency and the lane
    # silently never validated. Ships with Foundry. (#2323)
    ToolSpec("Anvil", "anvil", "Dynamic", ("p5", "p6"),
             install=f"curl -L https://foundry.paradigm.xyz | bash && foundryup   (or {_INSTALLER})"),
    ToolSpec("Medusa", "medusa", "Dynamic", ("p2", "p5"),
             install=f"go install github.com/crytic/medusa@latest   (or {_INSTALLER})"),
    ToolSpec("fuzz-utils", "fuzz-utils", "Dynamic", ("p5",),
             install="pipx install fuzz-utils"),
    ToolSpec("ityfuzz", "ityfuzz", "Dynamic", ("p2",),
             install="curl -L https://ity.fuzz.land/ | bash && ityfuzzup"),
    ToolSpec("slither-prop", "slither-prop", "Dynamic", ("p5",),
             install="pipx install slither-analyzer"),
    ToolSpec("Ape", "ape", "Dynamic", ("p5",),
             install="pipx install eth-ape"),
    # InvCon+, InvSol and Trace2Inv were removed: all three are academic research
    # code with no install path, so they could only ever report ✗ unactionably.
    # Their technique — Daikon-style dynamic invariant mining over real
    # transaction histories — is implemented in-tree instead
    # (`logic/absint/invariant_synth`, plus the fork-history/block-delta sample
    # sources), so the capability is owned rather than shelled out to.
    # ── Formal verification ──────────────────────────────────────────────
    ToolSpec("Halmos", "halmos", "Formal verification", ("p2", "p5"),
             install=f"pipx install halmos   (or {_INSTALLER})"),
    # p2 as well as p5 (#3380): a CVL spec is *authored* against the trust
    # boundaries and invariants p2 derives, and surfacing the prover only at p5
    # put spec authoring after the phase that produces what the spec says.
    ToolSpec("Certora", "certoraRun", "Formal verification", ("p2", "p5"),
             install="pipx install certora-cli   (needs CERTORAKEY)"),
    # p5 too: `manual_dynamic_analysis` drives kontrol alongside the other
    # formal backends, not only p2's `threat_tooling`.
    ToolSpec("Kontrol", "kontrol", "Formal verification", ("p2", "p5"),
             install="kup install kontrol"),
    ToolSpec("Kani", "kani", "Formal verification", ("p5",),
             install="cargo install --locked kani-verifier && cargo kani setup"),
    # p5 too: `scribble_arm` is a Phase-5 MCP tool that invokes this binary, but
    # the tag omitted p5 — so the p5 checklist never listed it and the phase's
    # completeness contract never prompted the auditor to install it. (#2325)
    ToolSpec("Scribble", "scribble", "Formal verification", ("p2", "p5"),
             install="npm install -g eth-scribble"),
    # `solc-select use` is deliberately absent: since #3313 `smtcheck` picks the
    # newest *cached* compiler the target's own pragmas admit and ignores which
    # one PATH points at, so what matters is that the pinned version is
    # installed, not that it is selected. One pinned 0.8.26 does not cover a
    # `pragma solidity 0.8.7` target.
    ToolSpec("solc SMTChecker", "solc", "Formal verification", ("p3", "p5"),
             install="pipx install solc-select && solc-select install <the version the target's pragma pins>"),
    # The design-level model checkers. `modelcheck.driver` picks the first of the
    # three that answers `which`, so any one of them satisfies the phase; they are
    # listed separately because the install paths are unrelated. Registered with
    # #3362, which is when the track first became callable at all — until then
    # nothing in the pipeline could invoke them, so `/doctor` had no reason to
    # ask and the auditor had no way to learn the p2 checker step was dark.
    ToolSpec("Quint", "quint", "Formal verification", ("p2",),
             install="npm install -g @informalsystems/quint"),
    ToolSpec("Apalache", "apalache-mc", "Formal verification", ("p2",),
             install="download from github.com/apalache-mc/apalache/releases",
             liveness=("version",)),
    # The install hint deliberately carries no backticks: the generated phase
    # checklist wraps the whole hint in a code span, so a nested backtick closes
    # it early and the rest of the line renders as prose.
    ToolSpec("TLC", "tlc", "Formal verification", ("p2",),
             install="download tla2tools.jar from github.com/tlaplus/tlaplus/releases "
                     "and wrap it in a tlc launcher script on PATH",
             liveness=()),
    # ── Metrics ──────────────────────────────────────────────────────────
    # The generic line counter. tokei is the PRIMARY: one invocation answers for
    # every language, where cloc is invoked per-language. (#3392)
    ToolSpec("tokei", "tokei", "Metrics", ("p1",),
             install="cargo install tokei"),
    # FALLBACK-ONLY. cloc answers the same question as tokei, so p1 runs it only
    # when tokei is absent, never in addition — two counters for one fact is two
    # subprocesses buying nothing. Installing neither is fine: the surface scan
    # falls through to its native counter and still produces its artefact.
    ToolSpec("cloc", "cloc", "Metrics", ("p1",),
             install="npm install -g cloc   (fallback for tokei)"),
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
             install="npm install -g solidity-code-metrics"),
    # ── Threat modeling ──────────────────────────────────────────────────
    # Generic enterprise threat-modeling tools (Threagile/Threatspec/STRIDE-GPT)
    # and the Horus research tool were removed: STRIDE/DFD models map poorly to
    # DeFi bug classes, none is an invokable PATH binary (docker image / web app
    # / research code), and STRIDE-GPT duplicated the driving agent's own
    # reasoning. SC-appropriate threat modeling is the p2 modules plus the
    # comprehension aids cross-tagged from p1/p3 (Slither printers, Surya, …).
    ToolSpec("erc20-verifier", "erc20-verifier", "Threat modeling", ("p2",),
             install="pipx install slither-analyzer   (slither-check-erc)"),
    # ── Coverage / mutation / dependencies ───────────────────────────────
    # p5 too: `mutation_testing._ENGINES` lists gambit as a mutation engine with
    # a p5 invocation, but the p3-only tag kept it off the p5 checklist — so an
    # auditor following the phase contract never installed a mutation engine and
    # `mutation_test` silently stayed at status `planned`. (#2324)
    ToolSpec("Gambit", "gambit", "Coverage / mutation", ("p3", "p5"),
             install="cargo install --git https://github.com/Certora/gambit"),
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
             install="pipx install git+https://github.com/RareSkills/vertigo-rs"),
    ToolSpec("universalmutator", "mutate", "Coverage / mutation", ("p5",),
             install="pipx install universalmutator"),
    # p3 too: `coverage_analysis` reads tarpaulin coverage, not only p1's
    # `test_scan` / `environment_setup`.
    ToolSpec("cargo-tarpaulin", "cargo-tarpaulin", "Coverage / mutation", ("p1", "p3"),
             install="cargo install cargo-tarpaulin"),
    ToolSpec("cargo-audit", "cargo-audit", "Dependencies", ("p3", "p4"),
             install="cargo install cargo-audit"),
    ToolSpec("osv-scanner", "osv-scanner", "Dependencies", ("p4",),
             install="go install github.com/google/osv-scanner/cmd/osv-scanner@latest"),
    ToolSpec("Diffyscan", "diffyscan", "Dependencies", ("p1",),
             install="pipx install git+https://github.com/lidofinance/diffyscan"),
    # ── Toolchain (EVM + non-EVM packs) ──────────────────────────────────
    ToolSpec("cast", "cast", "Toolchain", ("p0", "p1", "p9"),
             install="curl -L https://foundry.paradigm.xyz | bash && foundryup"),
    # Hardhat had no ToolSpec at all, so the binary every Hardhat lane shells
    # out to was invisible to `tools_report` and to every generated checklist:
    # p0 `provenance_check` (`npx hardhat compile`), p1 `environment_setup` /
    # `storage_layout_viz` / `hardhat_coverage`, p3 `coverage_analysis` and p5
    # `automated_test_prep` all gate on `which("npx")`. A Hardhat target on a
    # container without Node therefore reconciled those phases as complete
    # while the build/coverage lanes silently no-oped. (#3104)
    ToolSpec("Hardhat (npx)", "npx", "Toolchain", ("p0", "p1", "p3", "p5"),
             install="install Node.js 18+, npx ships with npm"),
    # `npm` had no ToolSpec either, so the binary three lanes shell out to was
    # invisible to the same surfaces: p1 `dependency_scan` and p4
    # `check_dependency_cves` both run `npm audit`, and p3
    # `bytecode_evm_analysis` gates the WhatsABI runner on `npm`. Without a spec
    # the p4 checklist claimed three binaries and a container without Node
    # reconciled those lanes as complete while they silently no-oped — a missing
    # dependency-CVE scan reading as "no CVEs". (#2469)
    ToolSpec("npm", "npm", "Toolchain", ("p1", "p3", "p4"),
             install="install Node.js 18+, npm ships with Node.js"),
    ToolSpec("Bulloak", "bulloak", "Toolchain", ("p1", "p2"),
             install="cargo install bulloak"),
    ToolSpec("git-cliff", "git-cliff", "Toolchain", ("p1",),
             install="cargo install git-cliff"),
    ToolSpec("cargo", "cargo", "Toolchain", ("p0", "p1", "p3", "p5"),
             install="curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"),
    ToolSpec("cargo-call-stack", "cargo-call-stack", "Toolchain", ("p1", "p3"),
             install="cargo install cargo-call-stack"),
    ToolSpec("cargo-fuzz", "cargo-fuzz", "Toolchain", ("p5",),
             install="cargo install cargo-fuzz"),
    ToolSpec("Scarb (Cairo)", "scarb", "Toolchain", ("p1",),
             install="curl --proto '=https' --tlsv1.2 -sSf https://docs.swmansion.com/scarb/install.sh | sh"),
    ToolSpec("snforge (Starknet)", "snforge", "Toolchain", ("p5",),
             install="curl -L https://raw.githubusercontent.com/foundry-rs/starknet-foundry/master/scripts/install.sh | sh && snfoundryup"),
    ToolSpec("Soroban CLI", "soroban", "Toolchain", ("p1", "p2"),
             install="cargo install --locked soroban-cli"),
    ToolSpec("Stellar CLI", "stellar", "Toolchain", ("p0", "p1"),
             install="cargo install --locked stellar-cli"),
    ToolSpec("Aptos CLI (Move)", "aptos", "Toolchain", ("p1",),
             install="curl -fsSL https://aptos.dev/scripts/install_cli.py | python3"),
    ToolSpec("cargo-contract (ink!)", "cargo-contract", "Toolchain", ("p1",),
             install="cargo install --force --locked cargo-contract"),
    ToolSpec("cosmwasm-check", "cosmwasm-check", "Toolchain", ("p1",),
             install="cargo install cosmwasm-check"),
]


def probe_tools(
    tools: list[ToolSpec] | None = None,
    *,
    deep: bool = False,
) -> list[dict]:
    """Probe each tool — ``which`` on PATH, or an import for library-only tools.

    With *deep*, every tool that PATH says is present is additionally run once
    to check it can start. One that cannot is reported missing, with ``error``
    naming the crash, because a tool that answers ``which`` and then dies is
    indistinguishable from a working one in the ✓/✗ table this feeds.
    """
    registry = TOOLS if tools is None else tools
    results = []
    for t in registry:
        available = _importable(t.module) if t.module else bool(which(t.binary))
        row = {
            "name": t.name,
            "binary": t.binary,
            "category": t.category,
            "phases": list(t.phases),
            "available": available,
            "install": t.install,
        }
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

    Every Phase-0 prose surface (docs/phases/p0-scoping.md, docs/phases.md, the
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
    """
    summary: list[dict] = []
    for phase, label in PHASE_LABELS.items():
        in_phase = [r for r in results if phase in r["phases"]]
        if not in_phase:
            continue
        available = [r["binary"] for r in in_phase if r["available"]]
        missing = [r["binary"] for r in in_phase if not r["available"]]
        summary.append(
            {
                "phase": phase,
                "label": label,
                "available": len(available),
                "total": len(in_phase),
                "availableTools": available,
                "missingTools": missing,
            }
        )
    return summary


def report_dict(tools: list[ToolSpec] | None = None, *, deep: bool = False) -> dict:
    """Structured report for ``--json`` / MCP consumption."""
    from audit_core.kernel import kernel_info

    results = probe_tools(tools, deep=deep)
    available = sum(1 for r in results if r["available"])
    return {
        "tools": results,
        "phaseSummary": _phase_summary(results),
        "available": available,
        "total": len(results),
        # The optional native kernel (#2053): built vs regex-fallback, reported
        # alongside the external binaries.
        "kernel": kernel_info(),
    }


def format_report(tools: list[ToolSpec] | None = None, *, deep: bool = False) -> str:
    """Human-readable ✓/✗ table, grouped by category *and* by phase."""
    results = probe_tools(tools, deep=deep)
    lines: list[str] = []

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
            # For a missing tool, show the one-line install hint so the report is
            # actionable — "how to install what's degraded", not just "what's degraded".
            if not r["available"] and r.get("install"):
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

    available = sum(1 for r in results if r["available"])
    lines.append("")
    lines.append(f"Total: {available}/{len(results)} external tools installed")

    # Optional native kernel presence (#2053), mirroring the binary probes.
    from audit_core.kernel import kernel_info

    info = kernel_info()
    mark = "✓" if info["available"] else "✗"
    detail = f"native (v{info['version']})" if info["available"] else "regex fallback"
    lines.append(f"Native kernel: {mark} {detail}")
    return "\n".join(lines)
