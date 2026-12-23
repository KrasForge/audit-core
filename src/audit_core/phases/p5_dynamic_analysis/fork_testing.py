"""Phase 5.2 — fork testing.

Integration bugs — a protocol that behaves correctly against mocks but breaks
against the *real* oracle, router, or token on mainnet — only surface when the
suite runs against forked on-chain state. The pipeline otherwise leans on the
target's own suite; this pass scaffolds a dedicated **mainnet-fork harness**
seeded from the engagement's on-chain context (scope addresses, deployment set,
value-flow integrations) and enumerates the fork scenarios worth running.

Offline-first and deterministic: RPC URL and block number are inputs, and the
pass makes no live calls. It emits the scenario plan + a Foundry fork-test
scaffold; a `fork-results.json` interchange file (if present) flips status to
`run`.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core import runner
from audit_core.artifact_io import write_text
from audit_core.dyn_dedupe import dedupe_dynamic_results
from audit_core.keccak import keccak256
from audit_core.models import (
    BoundAddress,
    DynamicAnalysisResults,
    ForkScenario,
    ForkTesting,
)
from audit_core.phase_inputs import phase_output_dir
from audit_core.phases.p5_dynamic_analysis.gas_dos_testing import (
    _relative_harness_path,
)

PHASE = "fork-test"

_ADDR_RE = re.compile(r"\A0x[0-9a-fA-F]{40}\Z")


def _checksum_address(addr: str) -> str:
    """EIP-55-checksum a 20-byte hex address (assumes ``addr`` matches ``_ADDR_RE``)."""
    body = addr[2:].lower()
    digest = keccak256(body.encode("ascii")).hex()
    return "0x" + "".join(
        ch.upper() if ch.isalpha() and int(digest[i], 16) >= 8 else ch
        for i, ch in enumerate(body)
    )


def _solidity_address(addr: object) -> str:
    """Render a bound address as a *compilable* Solidity address literal.

    Solidity rejects a 40-hex-digit literal that fails the EIP-55 checksum, and
    scope addresses are frequently all-lowercase (from explorers/tooling) — so
    emitting the raw literal made ``ForkHarness.t.sol`` (and the ``forge build``
    smoke test) fail to compile. Emit the checksummed form; fall back to
    ``address(0)`` for anything that isn't a well-formed 20-byte address. (#1816)
    """
    if isinstance(addr, str) and _ADDR_RE.match(addr):
        return _checksum_address(addr)
    return "address(0)"

_ROLE_HINTS: list[tuple[tuple[str, ...], str]] = [
    (("oracle", "feed", "aggregator", "price", "chainlink"), "oracle"),
    (("router", "swap", "pool", "pair", "amm", "uniswap"), "router"),
    (("token", "erc20", "weth", "usdc", "dai", "asset"), "token"),
    (("proxy",), "proxy"),
    (("impl", "implementation", "logic"), "impl"),
]


def _role(name: str) -> str:
    low = name.lower()
    for keywords, role in _ROLE_HINTS:
        if any(k in low for k in keywords):
            return role
    return "integration"


def _bound_addresses(scope: dict, deployment_set: dict | None) -> list[BoundAddress]:
    out: list[BoundAddress] = []
    seen: set[tuple[str, str]] = set()

    def _add(name: str, addr: str, chain: str) -> None:
        if not addr or (name, addr) in seen:
            return
        seen.add((name, addr))
        out.append(BoundAddress(name=name, address=addr, chain=chain, role=_role(name)))

    for ch in scope.get("chains") or []:
        if not isinstance(ch, dict):
            continue
        chain = str(ch.get("name", "")) or str(ch.get("chainId", ""))
        addresses = ch.get("addresses") or {}
        if isinstance(addresses, dict):
            for name, addr in addresses.items():
                _add(str(name), str(addr), chain)

    # deployment-set proxy→impl pairs, if the artefact is present. The model
    # emits ``proxyImplementationPairs`` (ProxyImplPair: proxy / implementation /
    # chain / proxyType / source) — not ``proxies`` with a ``name``. Reading the
    # wrong keys meant this loop never bound anything. (#1130)
    for pair in (deployment_set or {}).get("proxyImplementationPairs") or []:
        if not isinstance(pair, dict):
            continue
        chain = str(pair.get("chain", ""))
        kind = str(pair.get("proxyType") or "").strip()
        # Keep "proxy" in the name so _role() resolves to "proxy" and the
        # proxy-upgrade fork scenario fires.
        _add(f"{kind}-proxy" if kind else "proxy",
             str(pair.get("proxy", "")), chain)
        _add(f"{kind}-impl" if kind else "impl",
             str(pair.get("implementation", "")), chain)
    return out


def _has_oracle_risk(value_flow: object) -> bool:
    """Whether ANY oracle-risk list actually has an entry. Pure. (#3657)

    `models.OracleRisks` is a dataclass of eight lists, serialised
    unconditionally, so the block is present-and-empty on every target and
    truthiness answers "is the field there", not "did we find anything".
    """
    risks = value_flow.get("oracleRisks") if isinstance(value_flow, dict) else None
    return isinstance(risks, dict) and any(risks.values())


def _scenarios(value_flow: dict, bound: list[BoundAddress]) -> list[ForkScenario]:
    scenarios: list[ForkScenario] = []
    text = json.dumps(value_flow).lower()
    roles = {b.role for b in bound}

    # `oracleRisks` is a dataclass with eight LIST fields, serialised
    # unconditionally, so the value is always a dict with eight keys and
    # `bool(...)` is always True. The `or` branch therefore always fired, and a
    # delegated-PoS staking contract with no price feed at all got an invented
    # oracle-staleness scenario as the ONLY entry in its artifact — with
    # `target: "the price oracle"`, the fallback string reached because no
    # bound address has role `oracle`. The tool had already established there
    # is no oracle and invented one anyway. `automated_monitoring` (#1236) is
    # the reference implementation. (#3657)
    if "oracle" in roles or _has_oracle_risk(value_flow):
        target = next((b.name for b in bound if b.role == "oracle"), "the price oracle")
        scenarios.append(ForkScenario(
            kind="oracle-staleness", target=target,
            description=(
                "read the live oracle at the fork block; assert the protocol "
                "rejects a stale/deviating answer instead of acting on it"
            ),
        ))
    if any(k in text for k in ("liquidat", "collateral", "health", "borrow", "debt")):
        scenarios.append(ForkScenario(
            kind="liquidation-at-real-price", target="the lending market",
            description=(
                "drive a position to the real liquidation threshold at forked "
                "prices; assert liquidation math and bad-debt handling hold"
            ),
        ))
    if "proxy" in roles:
        scenarios.append(ForkScenario(
            kind="proxy-upgrade", target="the proxy",
            description=(
                "fork the live proxy and exercise an upgrade to the audited "
                "implementation; assert storage layout survives"
            ),
        ))
    # Always exercise external-integration drift when there are bound integrations.
    integrations = [b for b in bound if b.role in ("router", "token", "integration")]
    if integrations:
        scenarios.append(ForkScenario(
            kind="integration-drift", target=", ".join(b.name for b in integrations[:5]),
            description=(
                "call the real external integrations at the fork block; assert "
                "behaviour matches the mocks the unit suite used"
            ),
        ))
    for i, sc in enumerate(scenarios, start=1):
        sc.id = f"FT{i:03d}"
    return scenarios


#: Keys a fork-results interchange file may use for its per-scenario outcomes.
_FORK_RESULT_KEYS = ("results", "scenarios", "runs", "testRuns", "forkRuns")


def _fork_results_present(path: Path) -> bool:
    """True when *path* is a fork-results file carrying at least one outcome. (#2253)"""
    if not path.is_file():
        return False
    try:
        data = json.loads(path.read_text(errors="replace"))
    except (json.JSONDecodeError, ValueError, OSError):
        return False
    if isinstance(data, list):
        return bool(data)
    if not isinstance(data, dict):
        return False
    return any(
        isinstance(data.get(k), list) and data[k] for k in _FORK_RESULT_KEYS
    )


def _constant_ident(name: str, used: set[str]) -> str:
    """A unique, valid Solidity constant identifier for *name*. (#2251, #2252)

    Non-identifier characters become ``_``; a digit-leading name is prefixed with
    ``A_`` (a bare ``_`` prefix would collide with the Solidity convention for
    internals); collisions get a numeric suffix so a label repeated across chains
    cannot redeclare.
    """
    ident = re.sub(r"[^A-Za-z0-9_]", "_", name or "").upper().strip("_") or "TARGET"
    if ident[0].isdigit():
        ident = f"A_{ident}"
    base, n = ident, 1
    while ident in used:
        n += 1
        ident = f"{base}_{n}"
    used.add(ident)
    return ident


def _harness(bound: list[BoundAddress], scenarios: list[ForkScenario], block: int) -> str:
    lines = [
        "// SPDX-License-Identifier: MIT",
        "// Auto-generated mainnet-fork harness (Phase 5.2).",
        "// Set FORK_RPC_URL in the environment; pass --fork-block or edit BLOCK.",
        "pragma solidity ^0.8.0;",
        "",
        'import "forge-std/Test.sol";',
        "",
        "contract ForkHarness is Test {",
        f"    uint256 internal constant BLOCK = {block if block > 0 else 0};",
        "    uint256 internal forkId;",
        "",
    ]
    # The constant name was `b.name.upper()` while `_bound_addresses` dedupes on
    # (name, address), so the same label on two chains — or two case variants of
    # one label — produced two `address internal constant WETH = …` declarations
    # in one contract (`DeclarationError: Identifier already declared`). And a
    # digit-leading label such as `1inch-router` became `1INCH_ROUTER`, not a
    # valid identifier at all (`ParserError: Expected identifier`) — the same
    # compilability class as the EIP-55 fix #1816, which addressed the value side
    # only. (#2251, #2252)
    used: set[str] = set()
    for b in bound:
        ident = _constant_ident(b.name, used)
        addr = _solidity_address(b.address)
        lines.append(f"    address internal constant {ident} = {addr}; // {b.role}")
    lines += [
        "",
        "    function setUp() public {",
        '        string memory url = vm.envOr("FORK_RPC_URL", string(""));',
        "        if (bytes(url).length == 0) return; // no RPC: harness is a no-op",
        "        forkId = BLOCK == 0 ? vm.createSelectFork(url)",
        "                            : vm.createSelectFork(url, BLOCK);",
        "        // TODO: deploy the audited contracts against forked state",
        "    }",
    ]
    for sc in scenarios:
        ident = re.sub(r"[^A-Za-z0-9_]", "_", sc.kind)
        lines += [
            "",
            f"    // {sc.id} {sc.kind}: {sc.target}",
            f"    function test_fork_{ident}_{sc.id}() public {{",
            f"        // {sc.description}",
            "        // TODO: exercise the scenario against forked state and assert",
            "    }",
        ]
    lines += ["}", ""]
    return "\n".join(lines)


def run_fork_testing(
    scope: dict | None,
    *,
    deployment_set: dict | None = None,
    value_flow: dict | None = None,
    output_dir: Path | None = None,
    repo: Path | None = None,
    skip_tools: bool = False,
    rpc_url: str = "",
    block_number: int = 0,
) -> dict:
    """Scaffold a mainnet-fork harness and enumerate fork scenarios.

    Returns a ``ForkTesting`` payload. Deterministic — no live calls; RPC and
    block are inputs. Degrades gracefully with no forge / no addresses.
    """
    scope = scope or {}
    value_flow = value_flow or {}

    bound = _bound_addresses(scope, deployment_set)
    scenarios = _scenarios(value_flow, bound)
    chains = [
        str(c.get("name", "")) for c in (scope.get("chains") or [])
        if isinstance(c, dict) and c.get("name")
    ]

    harness_path = ""
    if output_dir is not None and scenarios:
        hdir = phase_output_dir(output_dir, "p5_dynamic_analysis") / "fork-harness"
        hdir.mkdir(parents=True, exist_ok=True)
        hpath = hdir / "ForkHarness.t.sol"
        write_text(hpath, _harness(bound, scenarios, block_number))
        # Repo-/output-relative, like every other p5 harness writer: the fully
        # resolved local path leaked the auditor's directory layout — and the
        # client name in it — into fork-testing.json, which feeds p8 report
        # assembly. (#2339)
        harness_path = _relative_harness_path(hpath, repo, output_dir)

    tool_invoked = False
    build_ok: bool | None = None
    if not skip_tools and repo is not None and runner.which("forge") and scenarios:
        # NB: this builds the TARGET REPO, not the harness above — that lives
        # under the audit output dir, outside the compiled source paths, so it is
        # NOT part of this build and this is not the "`forge build` smoke test"
        # `_solidity_address` cites. The outcome used to be discarded inside a
        # bare `except: pass` while `toolInvoked: true` implied otherwise. (#2335)
        try:
            proc = runner.run(["forge", "build"], cwd=repo, timeout=600)
            build_ok = proc.returncode == 0
        except Exception:  # noqa: BLE001 — tool failure must not break the plan
            build_ok = False
        tool_invoked = True

    # A fork-results interchange file flips to "run" — but only when it actually
    # carries results. Its mere existence was enough, and `reproduced` derives
    # from `status == "run"`, so an empty `{}` from an errored CI job, or a stale
    # file surviving from a previous engagement in the same output dir, folded
    # into `test-results.json.forkSummary` as fork-reproduced evidence listing
    # the *planned* scenarios as if they had been exercised. (#2253)
    status = "planned"
    if output_dir is not None:
        results = phase_output_dir(output_dir, "p5_dynamic_analysis") / "fork-results.json"
        if _fork_results_present(results):
            status = "run"

    rpc_required = not rpc_url
    notes = (
        f"{len(scenarios)} fork scenario(s) across {len(chains) or 1} chain(s), "
        f"{len(bound)} bound address(es)"
    )
    if not bound:
        notes += ("; no on-chain addresses in scope, so scenarios derive from "
                  "value-flow signals")
    if rpc_required:
        notes += "; set FORK_RPC_URL to run the harness"
    if tool_invoked:
        # Say what was actually built. (#2335)
        notes += (
            "; `forge build` ran on the target repo"
            + ("" if build_ok else " and failed")
            + ", and the generated harness is not part of that build"
        )

    result = ForkTesting(
        status=status,
        rpcRequired=rpc_required,
        toolInvoked=tool_invoked,
        chains=chains,
        boundAddresses=bound,
        scenarios=scenarios,
        harnessScaffoldPath=harness_path,
        notes=notes,
    )
    return result.to_dict()


_MAX_FOLDED_SCENARIOS = 8


def summarize_for_test_results(result: dict | None) -> dict | None:
    """Compact fork-testing summary for folding into ``test-results.json``.

    Fork-scenario outcomes (the scenarios the harness exercised) plus the chains
    they run against; ``reproduced`` is true once the lane actually ran (an RPC
    was supplied and fork-results were produced). Returns None when there is no
    fork evidence (absent/empty result) so the fold is a clean no-op. (#1277)
    """
    if not result or not isinstance(result, dict):
        return None
    scenarios = [s for s in (result.get("scenarios") or []) if isinstance(s, dict)]
    if not scenarios:
        return None
    reproduced = (result.get("status") or "planned") == "run"
    return {
        "status": result.get("status") or "planned",
        "reproduced": reproduced,
        "chains": list(result.get("chains") or []),
        "scenarioCount": len(scenarios),
        "scenarios": [
            {
                "id": s.get("id") or "",
                "kind": s.get("kind") or "",
                "target": s.get("target") or "",
                "description": s.get("description") or "",
            }
            for s in scenarios[:_MAX_FOLDED_SCENARIOS]
        ],
    }


def fold_into_test_results(existing: dict | None, result: dict) -> dict:
    """Fold a compact fork-scenario summary onto a ``test-results.json`` dict.

    Sets ``forkSummary`` (scenario outcomes + whether they reproduced on a fork)
    so p7/p8 can corroborate ``realistic`` from the artefact they already read.
    No-op on absent/empty fork results. (#1277)"""
    data = dict(existing) if existing else DynamicAnalysisResults().to_dict()
    summary = summarize_for_test_results(result)
    if summary is not None:
        data["forkSummary"] = summary
    # Idempotent: folding the same run twice (halmos_check then
    # formal_verify, or a re-run while tuning) must not duplicate a
    # violation or a proven property. (#2254, #2295)
    return dedupe_dynamic_results(data)
