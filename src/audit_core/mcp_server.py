"""
audit-core MCP Server

Exposes the audit pipeline as an MCP server, allowing LLM agents
to orchestrate smart contract audits via tools and read artifacts
as resources.

Tools  — one per CLI subcommand, calling the same orchestrator functions.
Resources — each JSON artifact in the output directory.

Run:  python -m audit_core.mcp_server
       or via the ``audit-core-mcp`` console script.
"""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from mcp.server.fastmcp import Context, FastMCP
from pydantic import AnyUrl

mcp = FastMCP(
    "audit-core",
    instructions=(
        "Smart-contract audit automation framework. "
        "Use tools to run pipeline phases and resources to read artifacts."
    ),
)

DEFAULT_OUTPUT_DIR = "audit-output"


# ── helpers ─────────────────────────────────────────────────────────────


def _resolve(repo: str, output_dir: str | None) -> tuple[Path, Path]:
    r = Path(repo).resolve()
    o = Path(output_dir).resolve() if output_dir else r / DEFAULT_OUTPUT_DIR
    return r, o


def _load_json_file(path: Path) -> dict:
    if path.exists():
        try:
            return json.loads(path.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    return {}


def _upstream(output_dir: Path, phase_dir: str, name: str) -> dict:
    return _load_json_file(output_dir / phase_dir / name)


async def _write_and_return(path: Path, data: dict, ctx: Context | None = None) -> dict:
    from audit_core.render import render as _render_md

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n")
    md = _render_md(path.name, data)
    if md:
        path.with_suffix(".md").write_text(md + "\n")
    # Notify subscribed clients that this artifact changed.
    if ctx is not None:
        try:
            await ctx.session.send_resource_updated(
                AnyUrl(f"audit://{path.name}"),
            )
        except Exception:
            pass  # no active subscription — safe to ignore
    return data


# ── Phase 0 Tools ──────────────────────────────────────────────────────


@mcp.tool()
async def scope_recon(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 0.1 — Auto-populate scope.json from a repository.

    Detects framework, Solidity files, dependencies, upgrade model, git metadata.
    """
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    r, o = _resolve(repo, output_dir)
    p0 = o / "p0_scoping"
    result = run_scope_recon(r, output_dir=p0, skip_tools=skip_tools)
    return await _write_and_return(p0 / "scope.json", result.to_dict(), ctx)


@mcp.tool()
async def provenance_check(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 0.2 — Verify commit, submodules, vendored deps, build reproducibility."""
    from audit_core.phases.p0_scoping.provenance_check import run_provenance_check

    r, o = _resolve(repo, output_dir)
    p0 = o / "p0_scoping"
    scope = _upstream(o, "p0_scoping", "scope.json")
    result = run_provenance_check(r, scope, output_dir=p0, skip_tools=skip_tools)
    return await _write_and_return(p0 / "provenance.json", result.to_dict(), ctx)


# ── Phase 1 Tools ──────────────────────────────────────────────────────


@mcp.tool()
async def environment_setup(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.1 — Detect compiler, build system, test framework, run build + tests."""
    from audit_core.phases.p1_fingerprinting.environment_setup import (
        run_environment_setup,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    provenance = _upstream(o, "p0_scoping", "provenance.json")
    result = run_environment_setup(
        r, scope, provenance, output_dir=p1,
        skip_tests=skip_tools, skip_coverage=skip_tools,
    )
    return await _write_and_return(p1 / "environment.json", result.to_dict(), ctx)


@mcp.tool()
async def surface_scan(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.2.1 — Protocol category, scope, ERCs, nSLOC, inheritance."""
    from audit_core.phases.p1_fingerprinting.surface_scan import run_surface_scan

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    env = _upstream(o, "p1_fingerprinting", "environment.json")
    result = run_surface_scan(r, scope, env, output_dir=p1, skip_tools=skip_tools)
    return await _write_and_return(p1 / "fingerprint.json", result.to_dict(), ctx)


@mcp.tool()
async def control_plane_scan(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.2.2 — Privileged roles, auth model, access control patterns."""
    from audit_core.phases.p1_fingerprinting.control_plane_scan import (
        run_control_plane_scan,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    env = _upstream(o, "p1_fingerprinting", "environment.json")
    result = run_control_plane_scan(
        r, scope, fp, env, output_dir=p1, skip_tools=skip_tools,
    )
    return await _write_and_return(p1 / "actors.json", result.to_dict(), ctx)


@mcp.tool()
async def value_flow_scan(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.2.3 — Token surface, custody, fees, MEV exposure."""
    from audit_core.phases.p1_fingerprinting.value_flow_scan import (
        run_value_flow_scan,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    env = _upstream(o, "p1_fingerprinting", "environment.json")
    result = run_value_flow_scan(
        r, scope, fp, env, output_dir=p1, skip_tools=skip_tools,
    )
    return await _write_and_return(p1 / "value-flow.json", result.to_dict(), ctx)


@mcp.tool()
async def dependency_scan(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.2.4 — External dependencies, lifecycle risks, coverage gaps."""
    from audit_core.phases.p1_fingerprinting.dependency_scan import (
        run_dependency_scan,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    prov = _upstream(o, "p0_scoping", "provenance.json")
    result = run_dependency_scan(
        r, scope, fp, prov, output_dir=p1, skip_tools=skip_tools,
    )
    existing_fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    existing_fp["dependencies"] = [asdict(d) for d in result]
    return await _write_and_return(p1 / "fingerprint.json", existing_fp, ctx)


@mcp.tool()
async def test_scan(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.2.5 — Existing test suite analysis, coverage baseline."""
    from audit_core.phases.p1_fingerprinting.test_scan import run_test_scan

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    env = _upstream(o, "p1_fingerprinting", "environment.json")
    result = run_test_scan(r, scope, fp, env, output_dir=p1, skip_tools=skip_tools)
    existing_fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    existing_fp["testScan"] = asdict(result)
    return await _write_and_return(p1 / "fingerprint.json", existing_fp, ctx)


@mcp.tool()
async def doc_recon(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    llm: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.6 — Previous audits, related exploits, spec-drift, git history."""
    from audit_core.phases.p1_fingerprinting.doc_recon import run_doc_recon

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    result = run_doc_recon(r, scope, fp, output_dir=p1, skip_tools=skip_tools, llm=llm)
    return await _write_and_return(p1 / "recon.json", result.to_dict(), ctx)


@mcp.tool()
async def metadata_fingerprint(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.3.1 — Compiler metadata fingerprinting per contract."""
    from audit_core.phases.p1_fingerprinting.metadata_fingerprint import (
        run_metadata_fingerprint,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    env = _upstream(o, "p1_fingerprinting", "environment.json")
    result = run_metadata_fingerprint(r, scope, env, output_dir=p1, skip_tools=skip_tools)
    existing_fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    existing_fp["metadataFingerprints"] = [asdict(f) for f in result]
    return await _write_and_return(p1 / "fingerprint.json", existing_fp, ctx)


@mcp.tool()
async def selector_fingerprint(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.3.2 — Function selector collision & shadow detection."""
    from audit_core.phases.p1_fingerprinting.selector_fingerprint import (
        run_selector_fingerprint,
        scan_erc_compliance_diff,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    env = _upstream(o, "p1_fingerprinting", "environment.json")
    result = run_selector_fingerprint(r, scope, fp, env, output_dir=p1, skip_tools=skip_tools)
    existing_fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    existing_fp["selectorFingerprints"] = [asdict(f) for f in result]
    existing_fp["ercComplianceDiff"] = [
        asdict(d) for d in scan_erc_compliance_diff(r, existing_fp)
    ]
    return await _write_and_return(p1 / "fingerprint.json", existing_fp, ctx)


@mcp.tool()
async def abi_fingerprint(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.3.3 — ABI-level fingerprinting for known vulnerability patterns."""
    from audit_core.phases.p1_fingerprinting.abi_fingerprint import (
        run_abi_fingerprint,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    env = _upstream(o, "p1_fingerprinting", "environment.json")
    result = run_abi_fingerprint(r, scope, fp, env, output_dir=p1, skip_tools=skip_tools)
    existing_fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    existing_fp["abiFingerprints"] = [asdict(f) for f in result]
    return await _write_and_return(p1 / "fingerprint.json", existing_fp, ctx)


@mcp.tool()
async def structural_fingerprint(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.3.4 — AST structural fingerprinting for code similarity."""
    from audit_core.phases.p1_fingerprinting.structural_fingerprint import (
        run_structural_fingerprint,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    env = _upstream(o, "p1_fingerprinting", "environment.json")
    result = run_structural_fingerprint(r, scope, fp, env, output_dir=p1, skip_tools=skip_tools)
    existing_fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    existing_fp["structuralFingerprints"] = [asdict(f) for f in result]
    return await _write_and_return(p1 / "fingerprint.json", existing_fp, ctx)


@mcp.tool()
async def similarity_fingerprint(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.3.5 — Cross-contract similarity detection."""
    from audit_core.phases.p1_fingerprinting.similarity_fingerprint import (
        run_similarity_fingerprint,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    env = _upstream(o, "p1_fingerprinting", "environment.json")
    result = run_similarity_fingerprint(r, scope, fp, env, output_dir=p1, skip_tools=skip_tools)
    existing_fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    existing_fp["similarityFingerprints"] = [asdict(f) for f in result]
    return await _write_and_return(p1 / "fingerprint.json", existing_fp, ctx)


@mcp.tool()
async def fingerprinting_questions(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.4 — Attack surface questions: lifecycle, timing, encoding, invariants."""
    from audit_core.phases.p1_fingerprinting.fingerprinting_questions import (
        run_fingerprinting_questions,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    actors = _upstream(o, "p1_fingerprinting", "actors.json")
    vf = _upstream(o, "p1_fingerprinting", "value-flow.json")
    result = run_fingerprinting_questions(r, scope, fp, actors, vf, output_dir=p1)
    return await _write_and_return(p1 / "attack-surface.json", result.to_dict(), ctx)


@mcp.tool()
async def forge_coverage(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.5.1 — Forge test coverage analysis."""
    from audit_core.phases.p1_fingerprinting.forge_coverage import (
        run_forge_coverage,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    actors = _upstream(o, "p1_fingerprinting", "actors.json")
    result = run_forge_coverage(r, scope, fp, atk, actors, output_dir=p1, skip_tools=skip_tools)
    existing_atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    existing_atk["testCoverage"] = asdict(result)
    return await _write_and_return(p1 / "attack-surface.json", existing_atk, ctx)


@mcp.tool()
async def hardhat_coverage(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.5.2 — Hardhat test coverage analysis."""
    from audit_core.phases.p1_fingerprinting.hardhat_coverage import (
        run_hardhat_coverage,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    actors = _upstream(o, "p1_fingerprinting", "actors.json")
    result = run_hardhat_coverage(r, scope, fp, atk, actors, output_dir=p1, skip_tools=skip_tools)
    existing_atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    existing_atk["testCoverage"] = asdict(result)
    return await _write_and_return(p1 / "attack-surface.json", existing_atk, ctx)


@mcp.tool()
async def source_level_arch_viz(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.7.1 — Call graphs, inheritance graphs, sequence diagrams."""
    from audit_core.phases.p1_fingerprinting.source_level_arch_viz import (
        run_source_level_arch_viz,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    env = _upstream(o, "p1_fingerprinting", "environment.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    viz = _upstream(o, "p1_fingerprinting", "visualizations.json")
    result = run_source_level_arch_viz(r, scope, env, fp, viz, output_dir=p1, skip_tools=skip_tools)
    return await _write_and_return(p1 / "visualizations.json", result.to_dict(), ctx)


@mcp.tool()
async def storage_layout_viz(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.7.2 — Storage layout extraction and upgrade baseline."""
    from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
        run_storage_layout_viz,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    env = _upstream(o, "p1_fingerprinting", "environment.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    viz = _upstream(o, "p1_fingerprinting", "visualizations.json")
    result = run_storage_layout_viz(r, scope, env, fp, viz, output_dir=p1, skip_tools=skip_tools)
    return await _write_and_return(p1 / "visualizations.json", result.to_dict(), ctx)


@mcp.tool()
async def bytecode_arch_viz(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.7.3 — Bytecode-level CFGs and decompilation."""
    from audit_core.phases.p1_fingerprinting.bytecode_arch_viz import (
        run_bytecode_arch_viz,
    )

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    viz = _upstream(o, "p1_fingerprinting", "visualizations.json")
    result = run_bytecode_arch_viz(r, scope, fp, viz, output_dir=p1, skip_tools=skip_tools)
    return await _write_and_return(p1 / "visualizations.json", result.to_dict(), ctx)


@mcp.tool()
async def graph_analysis(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 1.7.5 — Parse visualization graphs, extract structural facts, cross-reference."""
    from audit_core.phases.p1_fingerprinting.graph_analysis import run_graph_analysis

    r, o = _resolve(repo, output_dir)
    p1 = o / "p1_fingerprinting"
    viz = _upstream(o, "p1_fingerprinting", "visualizations.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    actors = _upstream(o, "p1_fingerprinting", "actors.json")
    attack_surface = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    value_flow = _upstream(o, "p1_fingerprinting", "value-flow.json")
    result = run_graph_analysis(
        viz, scope, fp, actors, attack_surface, value_flow,
        repo=r, output_dir=p1,
    )
    return await _write_and_return(p1 / "graph-analysis.json", result.to_dict(), ctx)


# ── Phase 2 Tools ──────────────────────────────────────────────────────


@mcp.tool()
async def trust_boundaries(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.1.1 — Trust boundaries: external calls, privilege, oracles, assembly."""
    from audit_core.phases.p2_threat_modeling.trust_boundaries import (
        run_trust_boundaries,
    )

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    actors = _upstream(o, "p1_fingerprinting", "actors.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    result = run_trust_boundaries(r, actors, fp, atk, tm, output_dir=p2)
    out = tm.copy()
    out.update(result.to_dict())
    return await _write_and_return(p2 / "threat-model.json", out, ctx)


@mcp.tool()
async def threat_tooling(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    llm: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.1.4 — Threat tooling: risk clusters, hypotheses, attack trees.

    Set llm=True to generate threat hypotheses via LLM (requires LLM_BACKEND env).
    """
    from audit_core.phases.p2_threat_modeling.threat_tooling import (
        run_threat_tooling,
    )

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    result = run_threat_tooling(r, scope, tm, output_dir=p2, skip_tools=skip_tools, fingerprint=fp, llm=llm)
    out = tm.copy()
    out.update(result.to_dict())
    return await _write_and_return(p2 / "threat-model.json", out, ctx)


@mcp.tool()
async def spec_reconstruction(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    llm: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.3 — Spec reconstruction: invariants, flow specs from code + docs.

    Set llm=True to extract invariants via LLM (requires LLM_BACKEND env).
    """
    from audit_core.phases.p2_threat_modeling.spec_reconstruction import (
        run_spec_reconstruction,
    )

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    vf = _upstream(o, "p1_fingerprinting", "value-flow.json")
    actors = _upstream(o, "p1_fingerprinting", "actors.json")
    atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    tm_result, inv_result = run_spec_reconstruction(
        r, fp, vf, actors, atk, tm, output_dir=p2, skip_tools=skip_tools, llm=llm,
    )
    # Write threat-model.json
    out = tm.copy()
    out.update(tm_result.to_dict())
    await _write_and_return(p2 / "threat-model.json", out, ctx)
    # Write and return invariants.json
    return await _write_and_return(p2 / "invariants.json", inv_result.to_dict(), ctx)


@mcp.tool()
async def review_planning(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.2 — Review planning: lane assignments, sub-phase ordering."""
    from audit_core.phases.p2_threat_modeling.review_planning import (
        run_review_planning,
    )

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    actors = _upstream(o, "p1_fingerprinting", "actors.json")
    atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    result = run_review_planning(
        r, fp, actors, atk, tm, output_dir=p2, skip_tools=skip_tools,
    )
    out = tm.copy()
    out.update(result.to_dict())
    return await _write_and_return(p2 / "threat-model.json", out, ctx)


@mcp.tool()
async def boundary_analysis(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.1.2 — Boundary analysis: cross-boundary trust paths and risk surfaces."""
    from audit_core.phases.p2_threat_modeling.boundary_analysis import (
        run_boundary_analysis,
    )

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    actors = _upstream(o, "p1_fingerprinting", "actors.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    vf = _upstream(o, "p1_fingerprinting", "value-flow.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    result = run_boundary_analysis(r, tm, actors, vf, atk, tm, output_dir=p2)
    out = tm.copy()
    out.update(result.to_dict())
    return await _write_and_return(p2 / "threat-model.json", out, ctx)


@mcp.tool()
async def environment_audit(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.1.3 — Environment audit: deployment config, compiler, and infra risks."""
    from audit_core.phases.p2_threat_modeling.environment_audit import (
        run_environment_audit,
    )

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    vf = _upstream(o, "p1_fingerprinting", "value-flow.json")
    actors = _upstream(o, "p1_fingerprinting", "actors.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    result = run_environment_audit(
        r, fp, atk, vf, actors, scope, tm,
        output_dir=p2, skip_tools=skip_tools,
    )
    out = tm.copy()
    out.update(result.to_dict())
    return await _write_and_return(p2 / "threat-model.json", out, ctx)


@mcp.tool()
async def threat_outputs(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 2.4 — Threat outputs: final threat-model consolidation."""
    from audit_core.phases.p2_threat_modeling.threat_outputs import (
        run_threat_outputs,
    )

    r, o = _resolve(repo, output_dir)
    p2 = o / "p2_threat_modeling"
    actors = _upstream(o, "p1_fingerprinting", "actors.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    vf = _upstream(o, "p1_fingerprinting", "value-flow.json")
    result = run_threat_outputs(r, actors, tm, output_dir=p2, value_flow=vf)
    out = tm.copy()
    out.update(result.to_dict())
    return await _write_and_return(p2 / "threat-model.json", out, ctx)


# ── Phase 3 Tools ──────────────────────────────────────────────────────


@mcp.tool()
async def standard_static_analyzers(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    llm: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 3.1 — Static analysis: standard analyzers + custom patterns + bytecode + visualization.

    Set llm=True to generate custom Semgrep rules via LLM (requires LLM_BACKEND env).
    """
    from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
        run_standard_static_analyzers,
    )
    from audit_core.phases.p3_automated_triage.custom_pattern_matching import (
        run_custom_pattern_matching,
    )
    from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
        run_bytecode_evm_analysis,
    )
    from audit_core.phases.p3_automated_triage.viz_arch_extraction import (
        run_viz_arch_extraction,
    )

    r, o = _resolve(repo, output_dir)
    p3 = o / "p3_automated_triage"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")

    # 3.1.1 — Standard analyzers (Slither, Aderyn, Wake, …)
    result = run_standard_static_analyzers(
        r, scope, fp, atk, tm, output_dir=p3, skip_tools=skip_tools, llm=llm,
    )

    # 3.1.2 — Custom pattern matching (Semgrep categories, CodeQL, custom Slither)
    cpm = run_custom_pattern_matching(
        r, fp, atk, tm, output_dir=p3, skip_tools=skip_tools,
    )
    result.runs.extend(cpm.runs)
    result.customRuleSets.extend(cpm.customRuleSets)
    if cpm.notes:
        result.notes = f"{result.notes}; {cpm.notes}".strip("; ") if result.notes else cpm.notes

    # 3.1.3 — Bytecode / EVM analysis (Heimdall, Mythril bytecode, Panoramix)
    bca = run_bytecode_evm_analysis(
        r, scope, fp, atk, output_dir=p3, skip_tools=skip_tools,
    )
    result.runs.extend(bca.runs)
    if bca.notes:
        result.notes = f"{result.notes}; {bca.notes}".strip("; ") if result.notes else bca.notes

    # 3.1.4 — Visualization & architecture extraction
    existing_viz = _upstream(o, "p1_fingerprinting", "visualizations.json")
    viz = run_viz_arch_extraction(
        r, scope, existing_viz, output_dir=p3, skip_tools=skip_tools,
    )
    await _write_and_return(p3 / "visualizations.json", viz.to_dict(), ctx)

    return await _write_and_return(p3 / "static-analysis.json", result.to_dict(), ctx)


@mcp.tool()
async def triage_workflow(
    repo: str,
    output_dir: str | None = None,
    llm: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 3.2 — Full triage pipeline: workflow → cross-ref → FP classification → output.

    Set llm=True to generate per-finding reasoning via LLM (requires LLM_BACKEND env).
    """
    from audit_core.phases.p3_automated_triage.triage_workflow import (
        run_triage_workflow,
    )
    from audit_core.phases.p3_automated_triage.cross_referencing import (
        run_cross_referencing,
    )
    from audit_core.phases.p3_automated_triage.fp_classification import (
        run_fp_classification,
    )
    from audit_core.phases.p3_automated_triage.triage_output import (
        run_triage_output,
    )

    r, o = _resolve(repo, output_dir)
    p3 = o / "p3_automated_triage"
    sa = _upstream(o, "p3_automated_triage", "static-analysis.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    act = _upstream(o, "p1_fingerprinting", "actors.json")
    recon = _upstream(o, "p1_fingerprinting", "recon.json")
    inv = _upstream(o, "p2_threat_modeling", "invariants.json")

    # 3.2.1 — Triage workflow (sort, dedup, classify)
    triage_result = run_triage_workflow(sa, tm, fp, atk, repo=r, output_dir=p3, llm=llm)
    triage_dict = triage_result.to_dict()

    # 3.2.2 — Cross-referencing (enrich with Slither printers, hypotheses)
    triage_result = run_cross_referencing(
        triage_dict, tm, atk, fp, repo=r, recon=recon, invariants=inv, output_dir=p3,
    )
    triage_dict = triage_result.to_dict()

    # 3.2.3 — FP classification (context-aware dismissals)
    triage_result = run_fp_classification(
        triage_dict, fp, act, threat_model=tm, output_dir=p3,
    )
    triage_dict = triage_result.to_dict()

    # 3.2.4 — Triage output (validate, stats, summary report)
    triage_result = run_triage_output(triage_dict, output_dir=p3)

    return await _write_and_return(p3 / "triage.json", triage_result.to_dict(), ctx)


@mcp.tool()
async def coverage_analysis(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 3.3 — Coverage analysis: line/branch/function coverage gaps."""
    from audit_core.phases.p3_automated_triage.coverage_analysis import (
        run_coverage_analysis,
    )

    r, o = _resolve(repo, output_dir)
    p3 = o / "p3_automated_triage"
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    result = run_coverage_analysis(r, fp, atk, output_dir=p3, skip_tools=skip_tools)
    return await _write_and_return(p3 / "coverage-analysis.json", result, ctx)


# ── Phase 4A Tool ──────────────────────────────────────────────────────


@mcp.tool()
async def review_prep(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    fingerprint: dict | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 4A — Automated review prep: transfer sites, auth surface, CVEs, upgrade checks, gas patterns."""
    from audit_core.phases.p4_manual_review.automated_review_prep import (
        run_automated_review_prep,
    )

    r, o = _resolve(repo, output_dir)
    p4 = o / "p4_manual_review"
    fp = fingerprint or _upstream(o, "p1_fingerprinting", "fingerprint.json")
    result = run_automated_review_prep(r, output_dir=p4, skip_tools=skip_tools, fingerprint=fp)
    return await _write_and_return(p4 / "review-prep.json", result.to_dict(), ctx)


@mcp.tool()
async def review_workspace(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    fingerprint: dict | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 4B — Semi-automated review: accounting equations, diff targets, MEV surface, fuzz scaffolds."""
    from audit_core.phases.p4_manual_review.semi_automated_review import (
        run_semi_automated_review,
    )

    r, o = _resolve(repo, output_dir)
    p4 = o / "p4_manual_review"
    rp = _upstream(o, "p4_manual_review", "review-prep.json")
    vf = _upstream(o, "p1_fingerprinting", "value-flow.json")
    inv = _upstream(o, "p2_threat_modeling", "invariants.json")
    prov = _upstream(o, "p0_scoping", "provenance.json")
    tp = _upstream(o, "p0_scoping", "target-profile.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    tri = _upstream(o, "p3_automated_triage", "triage.json")
    act = _upstream(o, "p1_fingerprinting", "actors.json")
    cov = _upstream(o, "p3_automated_triage", "coverage-analysis.json")
    fp = fingerprint or _upstream(o, "p1_fingerprinting", "fingerprint.json")
    result = run_semi_automated_review(
        r,
        review_prep=rp,
        value_flow=vf,
        invariants=inv,
        provenance=prov,
        target_profile=tp,
        threat_model=tm,
        attack_surface=atk,
        triage=tri,
        actors=act,
        coverage_analysis=cov,
        output_dir=p4,
        skip_tools=skip_tools,
        fingerprint=fp,
    )
    return await _write_and_return(p4 / "review-workspace.json", result.to_dict(), ctx)


# ── Phase 4C Tools (Human-in-the-Loop Findings Collection) ────────────


@mcp.tool()
async def add_finding(
    repo: str,
    title: str,
    severity: str,
    description: str,
    file: str = "",
    line: int = 0,
    lane: str = "",
    status: str = "open",
    riskCluster: str = "",
    attackObjective: int = 0,
    hypothesis: str = "",
    needsPoc: bool = False,
    needsFuzz: bool = False,
    needsFormal: bool = False,
    finding_id: str = "",
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 4C — Record a manual review finding → findings.json.

    Call this whenever you identify a vulnerability during manual review.
    Auto-generates an ID (F-001, F-002, …) unless finding_id is provided.
    """
    from audit_core.phases.p4_manual_review.manual_findings import (
        add_finding as _add_finding,
    )

    _, o = _resolve(repo, output_dir)
    p4 = o / "p4_manual_review"
    result = _add_finding(
        p4,
        lane=lane,
        status=status,
        severity=severity,
        title=title,
        file=file,
        line=line,
        description=description,
        riskCluster=riskCluster,
        attackObjective=attackObjective,
        hypothesis=hypothesis,
        needsPoc=needsPoc,
        needsFuzz=needsFuzz,
        needsFormal=needsFormal,
        finding_id=finding_id,
    )
    return await _write_and_return(p4 / "findings.json", result.to_dict(), ctx)


@mcp.tool()
async def add_suspicious_site(
    repo: str,
    file: str,
    function: str,
    reason: str,
    lane: str = "",
    severity: str = "",
    hypothesis: str = "",
    riskCluster: str = "",
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 4C — Record a suspicious code site → suspicious-sites.json.

    Use when a code location is flagged but not yet a confirmed finding.
    These feed into Phase 5 fuzz and formal-verification targets.
    """
    from audit_core.phases.p4_manual_review.manual_findings import (
        add_suspicious_site as _add_suspicious_site,
    )

    _, o = _resolve(repo, output_dir)
    p4 = o / "p4_manual_review"
    result = _add_suspicious_site(
        p4,
        file=file,
        function=function,
        reason=reason,
        lane=lane,
        severity=severity,
        hypothesis=hypothesis,
        riskCluster=riskCluster,
    )
    return await _write_and_return(p4 / "suspicious-sites.json", result.to_dict(), ctx)


@mcp.tool()
async def promote_to_exploit_candidate(
    repo: str,
    findingId: str,
    title: str,
    severity: str,
    attackPath: str,
    lane: str = "",
    readyForPoc: bool = False,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 4C — Promote a finding to exploit candidate → exploit-candidates.json.

    Marks a finding as ready for Phase 6 PoC construction.
    """
    from audit_core.phases.p4_manual_review.manual_findings import (
        promote_to_exploit_candidate as _promote,
    )

    _, o = _resolve(repo, output_dir)
    p4 = o / "p4_manual_review"
    result = _promote(
        p4,
        findingId=findingId,
        lane=lane,
        title=title,
        severity=severity,
        attackPath=attackPath,
        readyForPoc=readyForPoc,
    )
    return await _write_and_return(p4 / "exploit-candidates.json", result.to_dict(), ctx)


@mcp.tool()
async def add_untested_invariant(
    repo: str,
    description: str,
    category: str = "",
    source: str = "",
    invariant_id: str = "",
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 4C — Record an untested invariant → untested-invariants.json.

    Invariants identified during review that were never tested.
    Hands off to Phase 5 for invariant discovery and fuzzing.
    """
    from audit_core.phases.p4_manual_review.manual_findings import (
        add_untested_invariant as _add_untested,
    )

    _, o = _resolve(repo, output_dir)
    p4 = o / "p4_manual_review"
    result = _add_untested(
        p4,
        description=description,
        category=category,
        source=source,
        invariant_id=invariant_id,
    )
    return await _write_and_return(
        p4 / "untested-invariants.json", result.to_dict(), ctx,
    )


# ── Phase 5 Tools ──────────────────────────────────────────────────────


@mcp.tool()
async def test_prep(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 5A — Test prep: existing suite analysis, invariant discovery, differential scaffolds."""
    from audit_core.phases.p5_dynamic_analysis.automated_test_prep import (
        run_automated_test_prep,
    )

    r, o = _resolve(repo, output_dir)
    p5 = o / "p5_dynamic_analysis"
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    prov = _upstream(o, "p0_scoping", "provenance.json")
    result = run_automated_test_prep(
        r, scope, fp, prov, output_dir=p5, skip_tools=skip_tools,
    )
    return await _write_and_return(p5 / "test-prep.json", result.to_dict(), ctx)


@mcp.tool()
async def test_workspace(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 5B — Test workspace: handler scaffolds, fuzz campaigns, adversarial mocks."""
    from audit_core.phases.p5_dynamic_analysis.semi_automated_testing import (
        run_semi_automated_testing,
    )

    r, o = _resolve(repo, output_dir)
    p5 = o / "p5_dynamic_analysis"
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    tp = _upstream(o, "p5_dynamic_analysis", "test-prep.json")
    inv = _upstream(o, "p2_threat_modeling", "invariants.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    findings = _upstream(o, "p4_manual_review", "findings.json")
    result = run_semi_automated_testing(
        r, fp, tp, inv, tm, findings=findings,
        output_dir=p5, skip_tools=skip_tools,
    )
    return await _write_and_return(p5 / "test-workspace.json", result.to_dict(), ctx)


@mcp.tool()
async def test_results(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 5C — Manual dynamic analysis: collect and aggregate test results from all lanes."""
    from audit_core.phases.p5_dynamic_analysis.manual_dynamic_analysis import (
        run_manual_dynamic_analysis,
    )

    r, o = _resolve(repo, output_dir)
    p5 = o / "p5_dynamic_analysis"
    tw = _upstream(o, "p5_dynamic_analysis", "test-workspace.json")
    findings = _upstream(o, "p4_manual_review", "findings.json")
    untested = _upstream(o, "p4_manual_review", "untested-invariants.json")
    result = run_manual_dynamic_analysis(
        r, tw,
        findings=findings or None,
        untested_invariants=untested or None,
        output_dir=p5,
    )
    return await _write_and_return(p5 / "test-results.json", result.to_dict(), ctx)


# ── Phase 6 Tools ──────────────────────────────────────────────────────


@mcp.tool()
async def exploit_prep(
    repo: str,
    output_dir: str | None = None,
    llm: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 6A — Exploit prep: candidates with economics templates.

    Set llm=True to generate LLM-enhanced PoC scaffolds (requires LLM_BACKEND env).
    """
    from audit_core.phases.p6_exploit_development.automated_exploit_prep import (
        run_automated_exploit_prep,
    )

    r, o = _resolve(repo, output_dir)
    p6 = o / "p6_exploit_development"
    findings = _upstream(o, "p4_manual_review", "findings.json")
    test_results = _upstream(o, "p5_dynamic_analysis", "test-results.json")
    actors = _upstream(o, "p1_fingerprinting", "actors.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    atk = _upstream(o, "p1_fingerprinting", "attack-surface.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    result = run_automated_exploit_prep(
        r, findings, test_results, actors, tm, scope, atk,
        output_dir=p6, fingerprint=fp, llm=llm,
    )
    return await _write_and_return(p6 / "exploit-prep.json", result.to_dict(), ctx)


@mcp.tool()
async def exploit_validation(
    repo: str,
    output_dir: str | None = None,
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 6B — Exploit validation: red team checklists, compilation, incentive screens."""
    from audit_core.phases.p6_exploit_development.semi_automated_validation import (
        run_semi_automated_validation,
    )

    r, o = _resolve(repo, output_dir)
    p6 = o / "p6_exploit_development"
    ep = _upstream(o, "p6_exploit_development", "exploit-prep.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    result = run_semi_automated_validation(
        r, ep, tm, scope, output_dir=p6, skip_tools=skip_tools,
    )
    return await _write_and_return(p6 / "exploit-validation.json", result.to_dict(), ctx)


@mcp.tool()
async def validated_findings(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 6C — Validated findings: promote candidates, assemble validated-findings.json."""
    from audit_core.phases.p6_exploit_development.manual_exploit_development import (
        run_manual_exploit_development,
    )

    r, o = _resolve(repo, output_dir)
    p6 = o / "p6_exploit_development"
    ep = _upstream(o, "p6_exploit_development", "exploit-prep.json")
    ev = _upstream(o, "p6_exploit_development", "exploit-validation.json")
    result = run_manual_exploit_development(r, ep, ev, output_dir=p6)
    return await _write_and_return(p6 / "validated-findings.json", result.to_dict(), ctx)


# ── Phase 7 Tools ──────────────────────────────────────────────────────


@mcp.tool()
async def severity_prep(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 7A — Severity prep: impact pre-fill, confidence scoring, platform rubrics."""
    from audit_core.phases.p7_severity_triage.automated_severity_prep import (
        run_automated_severity_prep,
    )

    r, o = _resolve(repo, output_dir)
    p7 = o / "p7_severity_triage"
    vf = _upstream(o, "p6_exploit_development", "validated-findings.json")
    test_results = _upstream(o, "p5_dynamic_analysis", "test-results.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    result = run_automated_severity_prep(
        r, vf, test_results, scope, tm, output_dir=p7,
    )
    return await _write_and_return(p7 / "severity-prep.json", result.to_dict(), ctx)


@mcp.tool()
async def severity_calibration(
    repo: str,
    output_dir: str | None = None,
    llm: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 7B — Severity calibration: chain detection, condition annotation, design vs impl."""
    from audit_core.phases.p7_severity_triage.semi_automated_calibration import (
        run_semi_automated_calibration,
    )

    r, o = _resolve(repo, output_dir)
    p7 = o / "p7_severity_triage"
    sp = _upstream(o, "p7_severity_triage", "severity-prep.json")
    vf = _upstream(o, "p6_exploit_development", "validated-findings.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    result = run_semi_automated_calibration(
        r, sp, vf, tm, scope, output_dir=p7, llm=llm,
    )
    return await _write_and_return(p7 / "severity-calibration.json", result.to_dict(), ctx)


@mcp.tool()
async def severity_triage(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 7C — Severity triage: final severity judgment → triaged-findings.json."""
    from audit_core.phases.p7_severity_triage.manual_severity_judgment import (
        run_manual_severity_judgment,
    )

    r, o = _resolve(repo, output_dir)
    p7 = o / "p7_severity_triage"
    sp = _upstream(o, "p7_severity_triage", "severity-prep.json")
    sc = _upstream(o, "p7_severity_triage", "severity-calibration.json")
    vf = _upstream(o, "p6_exploit_development", "validated-findings.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    result = run_manual_severity_judgment(
        r, sp, sc, vf, tm, scope, output_dir=p7,
    )
    return await _write_and_return(p7 / "triaged-findings.json", result.to_dict(), ctx)


# ── Phase 8 Tool ───────────────────────────────────────────────────────


@mcp.tool()
async def report_prep(
    repo: str,
    output_dir: str | None = None,
    llm: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 8A — Report prep: finding IDs, pre-filled write-ups, platform template.

    Set llm=True to generate report draft sections via LLM (requires LLM_BACKEND env).
    """
    from audit_core.phases.p8_reporting.automated_report_prep import (
        run_automated_report_prep,
    )

    r, o = _resolve(repo, output_dir)
    p8 = o / "p8_reporting"
    triaged = _upstream(o, "p7_severity_triage", "triaged-findings.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    tr = _upstream(o, "p5_dynamic_analysis", "test-results.json")
    vf = _upstream(o, "p6_exploit_development", "validated-findings.json")
    result = run_automated_report_prep(
        r, triaged, scope, fp, tm, tr, vf, output_dir=p8, llm=llm,
    )
    return await _write_and_return(p8 / "report-prep.json", result.to_dict(), ctx)


@mcp.tool()
async def report_validation(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 8B — Report validation: hardening checks, completeness, packaging, compliance, disputes."""
    from audit_core.phases.p8_reporting.semi_automated_report_validation import (
        run_semi_automated_report_validation,
    )

    r, o = _resolve(repo, output_dir)
    p8 = o / "p8_reporting"
    rp = _upstream(o, "p8_reporting", "report-prep.json")
    triaged = _upstream(o, "p7_severity_triage", "triaged-findings.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    result = run_semi_automated_report_validation(
        r, rp, triaged, scope, tm, output_dir=p8,
    )
    return await _write_and_return(p8 / "report-validation.json", result.to_dict(), ctx)


@mcp.tool()
async def report_write(
    repo: str,
    output_dir: str | None = None,
    ctx: Context | None = None,
) -> dict:
    """Phase 8C — Report writing: exec summary, polished findings, platform format, disputes."""
    from audit_core.phases.p8_reporting.manual_report_writing import (
        run_manual_report_writing,
    )

    r, o = _resolve(repo, output_dir)
    p8 = o / "p8_reporting"
    rp = _upstream(o, "p8_reporting", "report-prep.json")
    rv = _upstream(o, "p8_reporting", "report-validation.json")
    triaged = _upstream(o, "p7_severity_triage", "triaged-findings.json")
    vf = _upstream(o, "p6_exploit_development", "validated-findings.json")
    scope = _upstream(o, "p0_scoping", "scope.json")
    fp = _upstream(o, "p1_fingerprinting", "fingerprint.json")
    tm = _upstream(o, "p2_threat_modeling", "threat-model.json")
    result = run_manual_report_writing(
        r, rp, rv, triaged, vf, scope, fp, tm, output_dir=p8,
    )
    return await _write_and_return(p8 / "report.json", result.to_dict(), ctx)


# ── Phase 9 Tool ───────────────────────────────────────────────────────


@mcp.tool()
async def remediation_check(
    repo: str,
    output_dir: str | None = None,
    deployment_info: str | None = None,
    fix_branch: str = "",
    base_branch: str = "",
    skip_tools: bool = False,
    ctx: Context | None = None,
) -> dict:
    """Phase 9A — Remediation verification: fix verification, deployment, operational readiness."""
    from audit_core.phases.p9_remediation.automated_remediation import (
        run_automated_remediation,
    )

    r, o = _resolve(repo, output_dir)
    p9 = o / "p9_remediation"
    findings = _upstream(o, "p4_manual_review", "findings.json")
    if not findings.get("findings"):
        findings = _upstream(o, "p7_severity_triage", "triaged-findings.json")
    test_results = _upstream(o, "p5_dynamic_analysis", "test-results.json")
    triage = _upstream(o, "p7_severity_triage", "triaged-findings.json")
    dep_info: dict | None = None
    if deployment_info:
        dep_info = json.loads(Path(deployment_info).read_text())
    result = run_automated_remediation(
        r, findings,
        deployment_info=dep_info,
        test_results=test_results,
        triage_results=triage,
        fix_branch=fix_branch,
        base_branch=base_branch,
        output_dir=p9,
        skip_tools=skip_tools,
    )
    return await _write_and_return(p9 / "remediation.json", result.to_dict(), ctx)


# ── Discoverability ────────────────────────────────────────────────────


@mcp.tool()
def list_artifacts() -> dict:
    """List all pipeline artifacts with their phase, description, URI, and existence status."""
    root = _get_resource_root()
    artifacts = []
    for name, info in _ARTIFACT_MAP.items():
        phase_dir = info[0]
        description = info[1]
        filename = info[2] if len(info) > 2 else name
        path = root / phase_dir / filename
        artifacts.append({
            "artifact": name,
            "uri": f"audit://{name}",
            "phase": phase_dir,
            "description": description,
            "exists": path.is_file(),
        })
    return {"artifacts": artifacts}


# ── Resources ──────────────────────────────────────────────────────────

_ARTIFACT_MAP: dict[str, tuple[str, ...]] = {
    "scope.json": ("p0_scoping", "Scope: target, in-scope files, dependencies, upgrade model"),
    "provenance.json": ("p0_scoping", "Provenance: commit verification, submodules, build"),
    "environment.json": ("p1_fingerprinting", "Environment: compiler, framework, build, tests"),
    "fingerprint.json": ("p1_fingerprinting", "Fingerprint: protocol category, ERCs, nSLOC, scope"),
    "actors.json": ("p1_fingerprinting", "Actors: privileged roles, auth model"),
    "value-flow.json": ("p1_fingerprinting", "Value flow: token surface, custody, fees, MEV"),
    "attack-surface.json": ("p1_fingerprinting", "Attack surface: dependencies, lifecycle, coverage"),
    "recon.json": ("p1_fingerprinting", "Recon: past audits, exploits, spec-drift, git history"),
    "threat-model.json": ("p2_threat_modeling", "Threat model: trust boundaries, risk clusters, hypotheses"),
    "invariants.json": ("p2_threat_modeling", "Invariants: accounting, auth, lifecycle, economic"),
    "static-analysis.json": ("p3_automated_triage", "Static analysis: tool runs and findings"),
    "triage.json": ("p3_automated_triage", "Triage: confirmed, suspicious, dismissed"),
    "coverage-analysis.json": ("p3_automated_triage", "Coverage: line/branch/function gaps"),
    "visualizations.json": ("p1_fingerprinting", "Visualizations: call graphs, inheritance, control flow, decompilations"),
    "p3-visualizations.json": ("p3_automated_triage", "Visualizations: CFGs, storage maps, decompilations (Phase 3)", "visualizations.json"),
    "review-prep.json": ("p4_manual_review", "Review prep: transfer sites, auth, CVEs, gas patterns"),
    "review-workspace.json": ("p4_manual_review", "Review workspace: accounting, diff targets, MEV, fuzz scaffolds"),
    "findings.json": ("p4_manual_review", "Findings: all findings from 14 manual review lanes"),
    "suspicious-sites.json": ("p4_manual_review", "Suspicious sites: not yet confirmed, manual triage"),
    "exploit-candidates.json": ("p4_manual_review", "Exploit candidates: ready for Phase 6 PoC construction"),
    "untested-invariants.json": ("p4_manual_review", "Untested invariants: need dynamic testing in Phase 5"),
    "test-prep.json": ("p5_dynamic_analysis", "Test prep: suite results, invariants, scaffolds"),
    "test-workspace.json": ("p5_dynamic_analysis", "Test workspace: fuzz campaigns, mocks"),
    "test-results.json": ("p5_dynamic_analysis", "Test results: run outcomes, violations, coverage"),
    "exploit-prep.json": ("p6_exploit_development", "Exploit prep: candidates with economics"),
    "exploit-validation.json": ("p6_exploit_development", "Exploit validation: checklists, incentives"),
    "validated-findings.json": ("p6_exploit_development", "Validated findings: proven/discarded with PoCs and economics"),
    "severity-prep.json": ("p7_severity_triage", "Severity prep: impact, confidence, rubrics"),
    "severity-calibration.json": ("p7_severity_triage", "Severity calibration: chains, conditions"),
    "triaged-findings.json": ("p7_severity_triage", "Triaged findings: final severity, impact, economics"),
    "report-prep.json": ("p8_reporting", "Report prep: finding IDs, write-ups, template"),
    "report-validation.json": ("p8_reporting", "Report validation: hardening, completeness, compliance, disputes"),
    "report.json": ("p8_reporting", "Report: final audit report with executive summary and findings"),
    "remediation.json": ("p9_remediation", "Remediation: fixes, deployment, readiness, knowledge"),
    "target-profile.json": ("p0_scoping", "Target profile: protocol type, objectives, competitive edge"),
}


# Global to hold the output directory for resource resolution.
# Set by the ``--output-dir`` CLI argument when the server starts.
_resource_root: Path | None = None


def _get_resource_root() -> Path:
    return _resource_root or Path(DEFAULT_OUTPUT_DIR)


@mcp.resource("audit://{artifact}")
def read_artifact(artifact: str) -> str:
    """Read an audit artifact JSON file by name (e.g. 'fingerprint.json')."""
    if artifact not in _ARTIFACT_MAP:
        return json.dumps({"error": f"unknown artifact: {artifact}"})
    entry = _ARTIFACT_MAP[artifact]
    phase_dir = entry[0]
    filename = entry[2] if len(entry) > 2 else artifact
    path = _get_resource_root() / phase_dir / filename
    if not path.exists():
        return json.dumps({"error": f"artifact not found: {path}"})
    return path.read_text()


# ── External MCP Servers ────────────────────────────────────────────────

_EXTERNAL_SERVERS: list[dict] = [
    # Tier 1
    {
        "name": "github",
        "tier": 1,
        "package": "@modelcontextprotocol/server-github",
        "install": "npx -y @modelcontextprotocol/server-github",
        "envVars": ["GITHUB_PERSONAL_ACCESS_TOKEN"],
        "phases": ["0.2 provenance", "1.6.4 git-history", "9.1 remediation"],
        "feeds": ["provenance.json", "recon.json"],
        "description": "GitHub API: PR diffs, commit history, CI status, file contents.",
    },
    {
        "name": "etherscan",
        "tier": 1,
        "package": "mcp-etherscan",
        "install": "npx -y mcp-etherscan",
        "envVars": ["ETHERSCAN_API_KEY"],
        "phases": ["0.2 provenance", "1.3.1 metadata", "1.3.2 selectors", "6A exploit-prep"],
        "feeds": ["fingerprint.json", "provenance.json"],
        "description": "Etherscan API: verified source, ABI, deployment tx, compiler settings.",
    },
    {
        "name": "fetch",
        "tier": 1,
        "package": "@modelcontextprotocol/server-fetch",
        "install": "npx -y @modelcontextprotocol/server-fetch",
        "envVars": [],
        "phases": ["1.6.3 spec-drift", "2.3 spec-reconstruction"],
        "feeds": ["recon.json", "threat-model.json", "invariants.json"],
        "description": "Web page fetch: audit reports, whitepapers, docs, governance posts.",
    },
    # Tier 2
    {
        "name": "evm",
        "tier": 2,
        "package": "mcp-evm",
        "install": "npx -y mcp-evm",
        "envVars": ["EVM_RPC_URL"],
        "phases": ["1.3.4 structural", "1.2.3 value-flow", "6A exploit-prep", "9.2 deployment"],
        "feeds": ["fingerprint.json", "attack-surface.json"],
        "description": "Direct EVM RPC: eth_getCode, eth_getStorageAt, debug_traceTransaction.",
    },
    {
        "name": "ddg",
        "tier": 2,
        "package": "@anthropic/mcp-ddg",
        "install": "npx -y @anthropic/mcp-ddg",
        "envVars": [],
        "phases": ["1.6.2 ecosystem-recon", "3.2.2 cross-referencing"],
        "feeds": ["recon.json", "threat-model.json"],
        "description": "DuckDuckGo web search: exploit history, CVE lookup, protocol intelligence. Free, no API key.",
    },
    {
        "name": "alchemy",
        "tier": 2,
        "package": "@anthropic/mcp-alchemy",
        "install": "npx -y @anthropic/mcp-alchemy",
        "envVars": ["ALCHEMY_API_KEY"],
        "phases": ["1.2.3 value-flow", "6A exploit-prep"],
        "feeds": ["value-flow.json", "exploit-prep.json"],
        "description": "Alchemy enhanced RPC: token balances, NFT metadata, trace_call, TVL.",
    },
    # Tier 3
    {
        "name": "dune",
        "tier": 3,
        "package": "mcp-dune",
        "install": "npx -y mcp-dune",
        "envVars": ["DUNE_API_KEY"],
        "phases": ["6A exploit economics"],
        "feeds": ["exploit-prep.json", "exploit-validation.json"],
        "description": "Dune Analytics SQL: TVL time series, gas stats, flash loan pool sizes.",
    },
    {
        "name": "sqlite-kb",
        "tier": 3,
        "package": "@modelcontextprotocol/server-sqlite",
        "install": "npx -y @modelcontextprotocol/server-sqlite <db-path>",
        "envVars": [],
        "phases": ["3.2.2 cross-referencing", "7.3 severity-calibration", "9.4 knowledge-capture"],
        "feeds": ["triage.json", "severity-calibration.json"],
        "description": "Local SQLite knowledge base: past findings, exploit patterns, TP/FP rates.",
    },
]


@mcp.tool()
def list_external_servers(tier: int | None = None) -> list[dict]:
    """List external MCP servers that complement audit-core.

    These servers provide on-chain data, web search, and knowledge base
    capabilities that audit-core tools can reference during an audit.
    Filter by tier (1=essential, 2=high-value, 3=nice-to-have).
    """
    if tier is not None:
        return [s for s in _EXTERNAL_SERVERS if s["tier"] == tier]
    return _EXTERNAL_SERVERS


@mcp.tool()
def check_external_server_env(name: str | None = None) -> dict:
    """Check which external MCP servers have their required env vars set.

    Returns readiness status for each server. Pass a server name to check
    only that server, or omit to check all.
    """
    import os

    results: dict[str, dict] = {}
    servers = _EXTERNAL_SERVERS
    if name:
        servers = [s for s in _EXTERNAL_SERVERS if s["name"] == name]
        if not servers:
            return {"error": f"unknown server: {name}",
                    "available": [s["name"] for s in _EXTERNAL_SERVERS]}

    for srv in servers:
        env_vars = srv["envVars"]
        if not env_vars:
            results[srv["name"]] = {"ready": True, "missing": []}
        else:
            missing = [v for v in env_vars if not os.environ.get(v)]
            results[srv["name"]] = {
                "ready": len(missing) == 0,
                "missing": missing,
            }
    return results


# ── Entrypoint ─────────────────────────────────────────────────────────


def main() -> None:
    """Run the MCP server (stdio transport)."""
    import sys

    # Allow --output-dir to set the resource root
    global _resource_root
    args = sys.argv[1:]
    for i, arg in enumerate(args):
        if arg == "--output-dir" and i + 1 < len(args):
            _resource_root = Path(args[i + 1]).resolve()
            break

    mcp.run()


if __name__ == "__main__":
    main()
