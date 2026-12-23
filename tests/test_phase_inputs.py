"""Parity test for the shared PHASE_INPUTS spec (issue #1291).

The spec in ``audit_core.phase_inputs`` is the single source of truth for the
upstream artifacts every phase consumes. These tests hold both entrypoints —
``cli.py`` and ``mcp_server.py`` — to that spec so the same audit can never
again produce different results depending on the entrypoint (#1259 / #1260 /
#1261 / #1280).
"""

from __future__ import annotations

import ast
import re
import textwrap
from functools import cache
from pathlib import Path

import pytest

import audit_core.cli as cli_mod
import audit_core.mcp_server as mcp_mod
from audit_core.phase_inputs import (
    PHASE_DIRS,
    PHASE_INPUTS,
    Artifact,
    PhaseInputSpec,
    get_spec,
    input_params,
    load_phase_artifacts,
    resolve_paths,
)
from audit_core.prerequisites import APPLY_PREREQUISITES

ALL_KEYS = sorted(PHASE_INPUTS)


def _top_level_functions(src: str, tree: ast.Module) -> dict[str, str]:
    """name → source text, for every top-level function in *tree*."""
    out: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            seg = ast.get_source_segment(src, node)
            if seg is not None:
                out[node.name] = seg
    return out


@cache
def _module_functions(path: str) -> dict[str, str]:
    """Parsed once per file: the CLI is 13k lines and every case reads it."""
    src = Path(path).read_text()
    return _top_level_functions(src, ast.parse(src))


def _function_source(module, name: str) -> str:
    """Source of the top-level function *name*, plus the helpers it calls.

    One level of module-local helper is inlined. The check greps for each
    declared artifact filename, so factoring a load out into a helper — e.g.
    `remediation_finalize`'s findings-with-fallback read — hid the filename from
    the entrypoint's own text and read as "this tool stopped loading a declared
    input". That is a refactor, not a regression, and the guard should not
    punish it; following the call keeps the real contract enforced (the tool
    must still reach every declared artifact) without forbidding a helper.
    """
    funcs = _module_functions(module.__file__)
    if name not in funcs:
        raise AssertionError(f"{name} not found in {module.__name__}")
    seg = funcs[name]
    called = {
        n.func.id
        for n in ast.walk(ast.parse(textwrap.dedent(seg)))
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
    }
    return "\n".join([seg, *(funcs[c] for c in sorted(called) if c in funcs)])


def _covers(source: str, spec: PhaseInputSpec) -> list[str]:
    """Filenames the *source* fails to reference (empty == full coverage).

    An entrypoint may reference each artifact filename literally, or delegate the
    whole set to the shared loader via ``load_phase_artifacts("<key>", ...)`` —
    either satisfies the parity contract.
    """
    if "load_phase_artifacts" in source and f'"{spec.key}"' in source:
        return []
    # An apply step names its input once, in APPLY_PREREQUISITES. (AUDIT-202)
    step = re.search(r'require_apply_input\(\s*"(\w+)"', source)
    declared = set(APPLY_PREREQUISITES[step.group(1)].files) if step else set()
    return [fn for fn in spec.filenames() if fn not in source and fn not in declared]


# ── structural integrity ─────────────────────────────────────────────────────


@pytest.mark.parametrize("key", ALL_KEYS)
def test_spec_keys_are_self_consistent(key: str) -> None:
    spec = PHASE_INPUTS[key]
    assert spec.key == key


@pytest.mark.parametrize("key", ALL_KEYS)
def test_output_phase_is_known(key: str) -> None:
    assert PHASE_INPUTS[key].output_phase in PHASE_DIRS


@pytest.mark.parametrize("key", ALL_KEYS)
def test_artifact_phase_dirs_are_known(key: str) -> None:
    for art in PHASE_INPUTS[key].artifacts:
        assert art.phase_dir in PHASE_DIRS, f"{key}:{art.param} -> {art.phase_dir}"


@pytest.mark.parametrize("key", ALL_KEYS)
def test_params_are_unique(key: str) -> None:
    params = PHASE_INPUTS[key].params()
    assert len(params) == len(set(params)), f"duplicate param in {key}"


@pytest.mark.parametrize("key", ALL_KEYS)
def test_filenames_are_json(key: str) -> None:
    for art in PHASE_INPUTS[key].artifacts:
        assert art.filename.endswith(".json")


def test_phase_dirs_match_repo_layout() -> None:
    phases_root = Path(cli_mod.__file__).parent / "phases"
    on_disk = {p.name for p in phases_root.iterdir() if p.is_dir() and p.name.startswith("p")}
    assert set(PHASE_DIRS) == on_disk


# ── the parity contract ──────────────────────────────────────────────────────


@pytest.mark.parametrize("key", ALL_KEYS)
def test_cli_covers_declared_inputs(key: str) -> None:
    spec = PHASE_INPUTS[key]
    src = _function_source(cli_mod, spec.cli_handler)
    missing = _covers(src, spec)
    assert not missing, f"CLI {spec.cli_handler} omits {missing}"


@pytest.mark.parametrize("key", ALL_KEYS)
def test_mcp_covers_declared_inputs(key: str) -> None:
    spec = PHASE_INPUTS[key]
    src = _function_source(mcp_mod, spec.mcp_tool)
    missing = _covers(src, spec)
    assert not missing, f"MCP {spec.mcp_tool} omits {missing}"


@pytest.mark.parametrize("key", ALL_KEYS)
def test_cli_and_mcp_agree_on_input_set(key: str) -> None:
    """Neither entrypoint may reference an upstream filename the other omits.

    This is the core anti-divergence assertion: for each declared phase the CLI
    handler and MCP tool must reference exactly the same set of the spec's
    artifact filenames (or both delegate to the shared loader).
    """
    spec = PHASE_INPUTS[key]
    cli_src = _function_source(cli_mod, spec.cli_handler)
    mcp_src = _function_source(mcp_mod, spec.mcp_tool)
    declared = set(spec.filenames())
    cli_seen = declared if (not _covers(cli_src, spec)) else {
        fn for fn in declared if fn in cli_src
    }
    mcp_seen = declared if (not _covers(mcp_src, spec)) else {
        fn for fn in declared if fn in mcp_src
    }
    assert cli_seen == mcp_seen, (
        f"{key}: CLI-only {cli_seen - mcp_seen}, MCP-only {mcp_seen - cli_seen}"
    )


# ── helper behaviour ─────────────────────────────────────────────────────────


def test_get_spec_unknown_key_lists_known() -> None:
    with pytest.raises(KeyError, match="review_workspace"):
        get_spec("does-not-exist")


def test_input_params_matches_artifacts() -> None:
    spec = PHASE_INPUTS["review_workspace"]
    assert input_params("review_workspace") == frozenset(a.param for a in spec.artifacts)


def test_resolve_paths_places_files_under_phase_dirs() -> None:
    out = Path("/audit-output")
    paths = resolve_paths("review_workspace", out)
    assert paths["fingerprint"] == out / "p1_fingerprinting" / "fingerprint.json"
    assert paths["scope"] == out / "p0_scoping" / "scope.json"
    assert paths["review_prep"] == out / "p4_manual_review" / "review-prep.json"


def test_load_phase_artifacts_reads_every_declared_input(tmp_path: Path) -> None:
    import json

    # Seed two upstream artifacts; the rest are absent and must default to {}.
    (tmp_path / "p1_fingerprinting").mkdir(parents=True)
    (tmp_path / "p1_fingerprinting" / "fingerprint.json").write_text(
        json.dumps({"framework": "soroban"})
    )
    (tmp_path / "p0_scoping").mkdir(parents=True)
    (tmp_path / "p0_scoping" / "scope.json").write_text(json.dumps({"in": ["a"]}))

    def reader(p: Path) -> dict:
        return json.loads(p.read_text()) if p.exists() else {}

    arts = load_phase_artifacts("review_workspace", tmp_path, reader=reader)
    # Exactly the declared params, no more, no fewer.
    assert set(arts) == input_params("review_workspace")
    assert arts["fingerprint"] == {"framework": "soroban"}
    assert arts["scope"] == {"in": ["a"]}
    assert arts["invariants"] == {}  # absent upstream -> empty


def test_load_phase_artifacts_honours_overrides(tmp_path: Path) -> None:
    import json

    custom = tmp_path / "custom-fp.json"
    custom.write_text(json.dumps({"framework": "evm"}))

    def reader(p: Path) -> dict:
        return json.loads(p.read_text()) if p.exists() else {}

    arts = load_phase_artifacts(
        "review_workspace",
        tmp_path,
        reader=reader,
        overrides={"fingerprint": custom},
    )
    assert arts["fingerprint"] == {"framework": "evm"}


def test_review_workspace_declares_soroban_fingerprint() -> None:
    # Regression guard for #1259: fingerprint.json drives the Soroban review
    # path and must be part of the shared spec both entrypoints consume.
    fps = {a.filename for a in PHASE_INPUTS["review_workspace"].artifacts}
    assert "fingerprint.json" in fps


def test_remediation_declares_validated_findings() -> None:
    # Regression guard for #1260: validated-findings.json carries the PoCs
    # re-executed by verify_fixes; it must be declared for both entrypoints.
    fps = {a.filename for a in PHASE_INPUTS["remediation_check"].artifacts}
    assert "validated-findings.json" in fps


def test_artifact_is_frozen() -> None:
    import dataclasses

    art = Artifact("x", "p0_scoping", "x.json")
    with pytest.raises(dataclasses.FrozenInstanceError):
        art.param = "y"  # type: ignore[misc]


def test_no_unused_private_helper_in_phase_inputs() -> None:
    # `_spec(spec) -> spec` was left over from a registration-decorator design
    # that was never adopted: nothing in src/ or tests/ ever called it, yet a
    # maintainer adding a PhaseInputSpec could reasonably read it as required
    # boilerplate and wrap the new entry in it. Adding a phase is a plain dict
    # entry — the module must not carry a helper that suggests a ritual. (#3218)
    import audit_core.phase_inputs as phase_inputs_mod

    src = Path(phase_inputs_mod.__file__).read_text()
    tree = ast.parse(src)
    private = {
        node.name
        for node in tree.body
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        and node.name.startswith("_")
    }
    referenced = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    unused = sorted(private - referenced)
    assert not unused, f"unused private helper(s) in phase_inputs: {unused}"


# ── #3307: the umbrella — consumers declared, reads instrumented ────────────


def test_the_newly_wired_artifacts_have_a_declared_consumer() -> None:
    """Of 25 terminal artifacts exactly one was read by another producer.

    A declared consumer is what makes the existing gate apply, and what turns a
    vacuous producer from ignorable into visible. These are the artifacts this
    round of wiring gave a consumer to.
    """
    declared = {
        fn for spec in PHASE_INPUTS.values() for fn in spec.filenames()
    }
    for artifact in (
        "surface-sweep.json",            # #3316
        "async-composition.json",        # #3317
        "known-exploit-matches.json",    # #3318
        "adversary-hypotheses.json",     # #3319
        "taint.json",                    # #3324
        "correlation.json",              # #3315
    ):
        assert artifact in declared, f"{artifact} still has no declared consumer"


def test_the_last_four_orphan_artifacts_have_a_declared_consumer() -> None:
    """The four produced-and-read-by-nothing artifacts now have a consumer. (#3307)

    vm-semantic-diff / zk-provenance / monotonicity route into the p4 lane
    briefing (cross-chain, business-logic, accounting); reference-differential
    divergences become p6 exploit candidates. Each was surfaced only in the
    `audit://` resource map before, so whether anything read it depended on the
    agent pulling the resource.
    """
    declared = {
        fn for spec in PHASE_INPUTS.values() for fn in spec.filenames()
    }
    for artifact, consumer in (
        ("vm-semantic-diff.json", "lane_briefing"),
        ("zk-provenance.json", "lane_briefing"),
        ("monotonicity.json", "lane_briefing"),
        ("reference-differential.json", "exploit_prep"),
    ):
        assert artifact in declared, f"{artifact} still has no declared consumer"
        assert artifact in PHASE_INPUTS[consumer].filenames(), (
            f"{artifact} should be consumed by {consumer}"
        )


def test_artifact_reads_are_counted() -> None:
    """"unconsumed by code" and "never opened by anyone" are different claims,
    and only one of them was measurable. Every `audit://` read routes through
    `read_artifact`, so counting there yields the second."""
    from audit_core.mcp_server import artifact_read_log, read_artifact

    before = artifact_read_log().get("fingerprint.json", 0)
    read_artifact("fingerprint.json")
    assert artifact_read_log()["fingerprint.json"] == before + 1


def test_the_read_log_is_a_copy() -> None:
    from audit_core.mcp_server import artifact_read_log

    log = artifact_read_log()
    log["injected.json"] = 99
    assert "injected.json" not in artifact_read_log()


def test_no_required_input_is_produced_by_a_downstream_consumer() -> None:
    """A required edge that points back at the consumer is a cycle. (#3673)

    `report_write` declared `report-validation.json` required, and 8B reads
    `report.json` — the file only 8C writes. No ordering satisfies both, so
    every first `report_write` landed `degraded / unmet upstream:
    report_validation` and clearing it took a second run. A guaranteed
    degradation is indistinguishable from a real one, on the tool whose
    degradation matters most.

    Walked over required edges only: an optional input is not a precondition
    and cannot force the stamp.
    """
    # Resolved through the edge's OWN `produced_by`, not through whichever spec
    # happens to write that filename. Both alternatives are wrong here and each
    # produced a false positive: an index keyed on `produced_by` alone names the
    # first spec that MENTIONS the producer (a sibling reader), and one keyed on
    # `output_file` alone cannot see that `remediation.json` is written by 9A
    # and rewritten by 9C, so the valid 9A -> 9B -> 9C order read as a cycle.
    # The edge says which producer it means; believe it.
    def upstream_of(art) -> str:
        key = str(art.produced_by or "").replace("-", "_")
        return key if key in PHASE_INPUTS else ""

    def requires_back(upstream_key: str, consumer_key: str) -> bool:
        """Whether *upstream_key* requires an artifact *consumer_key* produces.

        Matched on the edge's `produced_by` at BOTH ends, because a filename
        can have more than one writer: `remediation.json` is written by 9A and
        rewritten by 9C, and 9B requires the 9A one — so comparing filenames
        alone reads the valid 9A -> 9B -> 9C order as a cycle.
        """
        spec = PHASE_INPUTS.get(upstream_key)
        if spec is None:
            return False
        return any(
            upstream_of(a) == consumer_key for a in spec.required_artifacts()
        )

    resolved = 0
    for key, spec in PHASE_INPUTS.items():
        for art in spec.required_artifacts():
            upstream_key = upstream_of(art)
            if not upstream_key or upstream_key == key:
                continue
            resolved += 1
            assert not requires_back(upstream_key, key), (
                f"{key} requires {art.filename} from {upstream_key}, which "
                f"requires {spec.output_file} back: no run order satisfies "
                f"both, so one of them is degraded on every first run"
            )
    # A graph walk that resolves nothing passes for free, which is the
    # "empty != clean" failure one level up in the guard itself. The floor is
    # low because it can only be: `PHASE_INPUTS` declares 37 of the surface's
    # producers, so most of the 110 required edges name a producer with no
    # spec of its own and no reachable back-edge to check.
    assert resolved >= 15, (
        f"only {resolved} required edges resolved to a declared producer; the "
        f"`produced_by` -> spec-key mapping has drifted and this check is no "
        f"longer walking the graph"
    )
