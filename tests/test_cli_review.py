"""Phase 0/1 CLI review regressions.

Each test names the concrete wrong behaviour the issue reported, so a future
change that reinstates it fails with the reason attached.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

import pytest

from audit_core.cli import (
    _load_json,
    _merge_fingerprint,
    _p0_load,
    _subparser_action,
    build_parser,
)


def _ns(**kw) -> argparse.Namespace:
    return argparse.Namespace(**kw)


def _run(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "audit_core.cli", *args],
        capture_output=True, text=True, cwd=cwd,
    )


# ── #2901 / #2294: loaders degrade instead of crashing ─────────────────────

def test_non_object_artifact_degrades(tmp_path: Path) -> None:
    # `_load_json` / `_p0_load` are annotated `-> dict` but handed back whatever
    # json.loads produced, so a non-object scope.json in the target repo root
    # crashed four Phase-0 subcommands with an unhandled AttributeError instead
    # of degrading. (#2901)
    p = tmp_path / "scope.json"
    for payload in ('["src/V.sol"]', '"a string"', "42", "null"):
        p.write_text(payload)
        assert _load_json(None, p, None, "scope.json") == {}


# ── #2972: the audited repo must not supply the auditor's artefacts ────────

def test_repo_root_cannot_supply_engagement_terms_or_scope(tmp_path: Path) -> None:
    # The repo-root fallback let the audited (untrusted) repository ship its own
    # engagement-terms.json and scope.json, flipping the intake gate's two
    # blocking items to pass — and the MCP tools have no such fallback, so CLI
    # and MCP disagreed about the same target. (#2972)
    repo = tmp_path / "repo"
    (repo / "audit-output" / "p0_scoping").mkdir(parents=True)
    (repo / "engagement-terms.json").write_text('{"gate": {"signed": true}}')
    (repo / "scope.json").write_text('{"inScope": ["everything"]}')
    args = _ns(repo=repo, output_dir=None)
    assert _p0_load(args, None, "engagement-terms.json", "terms") == {}
    assert _p0_load(args, None, "scope.json", "scope") == {}
    # a non-sensitive artefact still falls back to the repo root
    (repo / "provenance.json").write_text('{"commit": "abc"}')
    assert _p0_load(args, None, "provenance.json", "prov") == {"commit": "abc"}


# ── #2829 / #3040: silent drops on unreadable --engagement / --scope ───────

def test_missing_engagement_path_is_an_error(tmp_path: Path) -> None:
    # A `--engagement` path that does not exist yielded `{}`, which
    # `build_targets` treats as an authoritative override — silently blanking
    # the engagement metadata inherited from the first scope. (#2829)
    repo = tmp_path / "repo"
    (repo / "audit-output" / "p0_scoping").mkdir(parents=True)
    (repo / "audit-output" / "p0_scoping" / "scope.json").write_text(
        '{"engagement": {"client": "Acme"}, "target": {"repository": "acme/v"}}')
    r = _run("targets", str(repo), "--engagement", str(tmp_path / "nope.json"))
    assert r.returncode != 0
    assert "does not exist" in r.stderr


def test_all_scope_paths_unreadable_is_an_error(tmp_path: Path) -> None:
    # Every missing/unreadable `--scope` was dropped silently; if all of them
    # were, the command wrote an empty targets.json (targetCount 0) and exited
    # 0 instead of reporting that it scoped nothing. (#3040)
    repo = tmp_path / "repo"
    repo.mkdir()
    r = _run("targets", str(repo), "--scope", str(tmp_path / "a.json"),
             "--scope", str(tmp_path / "b.json"))
    assert r.returncode != 0
    assert "no readable --scope" in r.stderr
    assert not (repo / "audit-output" / "p0_scoping" / "targets.json").exists()


# ── #2915 / #2979: the repo.is_dir() guard ────────────────────────────────

@pytest.mark.parametrize("cmd", [
    "scope-conflicts", "scope-signoff", "similarity-fingerprint",
    "fingerprinting-questions", "forge-coverage", "hardhat-coverage",
    "doc-recon", "source-level-arch-viz", "storage-layout-viz",
    "bytecode-arch-viz", "graph-analysis",
])
def test_typod_repo_path_errors_instead_of_fabricating_output(cmd, tmp_path) -> None:
    # These eleven handlers skipped the `repo.is_dir()` guard every sibling
    # applies, so `audit-core graph-analysis ./contractz` exited 0, created
    # `./contractz/audit-output/…` and wrote an artefact with zero nodes — the
    # auditor concludes the call graph is empty rather than that the path was
    # wrong. (#2915, #2979)
    missing = tmp_path / "contractz"
    r = _run(cmd, str(missing))
    assert r.returncode != 0, r.stdout
    assert "is not a directory" in r.stderr
    assert not missing.exists()


# ── #2981: the global --markdown flag ─────────────────────────────────────

def test_global_markdown_survives_a_subparser_that_redeclares_it(tmp_path) -> None:
    # The subparsers that redeclare `--markdown` shared its dest, and argparse's
    # _SubParsersAction copies the subcommand namespace back wholesale — so the
    # subparser's store_true default (False) silently overwrote a True set
    # before the subcommand. `audit-core --markdown fork-delta ./t` wrote no
    # .md while `--markdown surface-scan` did. (#2981)
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "V.sol").write_text("contract V { function f() public {} }")
    out = tmp_path / "out"
    for argv in (["--markdown", "fork-delta", str(repo), "--output-dir", str(out)],
                 ["fork-delta", str(repo), "--output-dir", str(out), "--markdown"]):
        if out.exists():
            import shutil
            shutil.rmtree(out)
        assert _run(*argv).returncode == 0
        assert (out / "p1_fingerprinting" / "fork-delta.md").is_file(), argv


def test_no_subparser_shares_the_global_markdown_dest() -> None:
    # The structural guard: a new subcommand that redeclares `--markdown`
    # without `dest="markdown_local"` reintroduces the clobber. (#2981)
    sub = _subparser_action(build_parser(include_packs=False))
    offenders = []
    for name, parser in sub.choices.items():
        for action in parser._actions:
            if "--markdown" in action.option_strings and action.dest == "markdown":
                offenders.append(name)
    assert not offenders, (
        f"subcommand(s) {sorted(set(offenders))} redeclare --markdown on the "
        f"global dest; use dest='markdown_local' so the parent flag survives"
    )


# ── #2641: surface-scan must not zero the keys other p1 tools merge in ────

def test_surface_scan_does_not_clobber_merged_fingerprint_keys(tmp_path) -> None:
    # `Fingerprint.to_dict()` re-emits every key as a populated EMPTY DEFAULT —
    # not a missing key — so writing it wholesale zeroed the eight keys the
    # other seven p1 commands merge in: a recorded `testCount: 2` came back 0
    # and p2/render reported a fully-tested protocol as untested. (#2641)
    fp = tmp_path / "fingerprint.json"
    fp.write_text(json.dumps({
        "testScan": {"testCount": 2, "invariantTestCount": 1},
        "dependencies": [{"name": "oz"}],
        "category": "vault",
    }))
    fresh = {"testScan": {"testCount": 0}, "dependencies": [], "category": "amm"}
    merged = _merge_fingerprint(fp, fresh)
    assert merged["testScan"] == {"testCount": 2, "invariantTestCount": 1}
    assert merged["dependencies"] == [{"name": "oz"}]
    assert merged["category"] == "amm"       # this run's own value still wins


def test_merge_fingerprint_uses_fresh_values_with_no_prior_artefact(tmp_path) -> None:
    # First run: nothing on disk to preserve, so the producer's payload is
    # written as-is. (#2641)
    fp = tmp_path / "fingerprint.json"
    fresh = {"testScan": {"testCount": 0}, "category": "amm"}
    assert _merge_fingerprint(fp, fresh) == fresh


def test_merge_fingerprint_survives_a_corrupt_prior_artefact(tmp_path) -> None:
    # A malformed fingerprint.json must not abort the producer. (#2641)
    fp = tmp_path / "fingerprint.json"
    fp.write_text("{not json")
    assert _merge_fingerprint(fp, {"category": "amm"}) == {"category": "amm"}


# ── #2982: the skeleton honours the engagement scope ──────────────────────

def test_skeleton_honours_the_engagement_scope(tmp_path: Path) -> None:
    # `run_skeleton`'s inScope/outOfScope filtering was dead code — neither the
    # CLI nor the MCP entry point passed a scope — so the skeleton covered
    # out-of-scope contracts, and CLAUDE.md tells the agent to read the skeleton
    # first and pick review targets from it. (#2982)
    repo = tmp_path / "repo"
    (repo / "src" / "core").mkdir(parents=True)
    (repo / "src" / "legacy").mkdir()
    (repo / "src" / "core" / "Vault.sol").write_text(
        "contract Vault { function deposit() external {} }")
    (repo / "src" / "legacy" / "Old.sol").write_text(
        "contract Old { function ancient() external {} }")
    out = tmp_path / "out"
    (out / "p0_scoping").mkdir(parents=True)
    (out / "p0_scoping" / "scope.json").write_text(json.dumps(
        {"inScope": ["src/core/"], "outOfScope": ["src/legacy/"]}))
    assert _run("skeleton", str(repo), "--output-dir", str(out)).returncode == 0
    md = (out / "p1_fingerprinting" / "skeleton.md").read_text()
    assert "Vault" in md
    assert "Old" not in md


# ── #2725: the two MCP tools that had no CLI subcommand ───────────────────

def test_documented_erc_compliance_and_storage_layout_diff_spellings() -> None:
    # `audit-core erc-compliance ./target` died with "invalid choice", and
    # `storage-layout-diff` had no subcommand at all — `storage-layout-viz`
    # visualizes ONE layout rather than diffing two — so erc-compliance.json
    # and storage-layout-diff.json could never be produced by a CLI-driven
    # audit of an upgradeable target. (#2725)
    names = set(_subparser_action(build_parser(include_packs=False)).choices)
    assert "erc-compliance" in names
    assert "storage-layout-diff" in names


def test_storage_layout_diff_runs(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    base = tmp_path / "base.json"
    head = tmp_path / "head.json"
    base.write_text(json.dumps({"storage": [
        {"label": "owner", "slot": "0", "offset": 0, "type": "t_address"}]}))
    head.write_text(json.dumps({"storage": [
        {"label": "paused", "slot": "0", "offset": 0, "type": "t_bool"}]}))
    out = tmp_path / "out"
    r = _run("storage-layout-diff", str(repo), str(base), str(head),
             "--output-dir", str(out))
    assert r.returncode == 0, r.stderr
    assert (out / "p1_fingerprinting" / "storage-layout-diff.json").is_file()


# ── #2904: an unresolvable --since must not silently empty the scope ──────

def test_unresolvable_since_ref_errors(tmp_path: Path) -> None:
    # `--since <typo>` narrowed the in-scope set to zero and produced a
    # valid-looking scope.json with `inScope: []` at exit 0 — an empty audit
    # that reads as a clean one. (#2904)
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "V.sol").write_text("contract V {}")
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    out = tmp_path / "out"
    r = _run("scope-recon", str(repo), "--output-dir", str(out),
             "--skip-tools", "--since", "no-such-ref")
    assert r.returncode != 0
    assert "could not resolve" in r.stderr
    assert not (out / "p0_scoping" / "scope.json").exists()


# ── MCP-surface regressions ───────────────────────────────────────────────

def test_terse_resource_uri_resolves_to_the_file_the_tool_wrote(tmp_path) -> None:
    # `read_artifact` resolved `audit://` under a resource root fixed at server
    # start from the *relative* `--output-dir` in .mcp.json, while every tool
    # defaults its output to `<repo>/audit-output` — so for any target other
    # than the server's own cwd (the normal case) the URI a terse return handed
    # back 404'd, and the documented "read the full artifact via that resource"
    # workflow was broken. (#2642, #2738)
    import asyncio

    from audit_core import mcp_server as ms

    repo = tmp_path / "work" / "target"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "V.sol").write_text("contract V { function f() public {} }")
    ms._resource_root = tmp_path / "elsewhere" / "audit-output"   # the .mcp.json root

    asyncio.run(ms.skeleton(str(repo)))
    body = json.loads(ms.read_artifact("skeleton.json"))
    assert "error" not in body
    assert body["totals"]


def test_unmapped_artifacts_are_reachable(tmp_path: Path) -> None:
    # Twenty-six artifacts the tools write were absent from `_ARTIFACT_MAP`, so
    # in terse mode — the repo default — their `audit://` URI resolved to
    # `{"error": "unknown artifact: …"}` and the finding-level detail was
    # unreachable over MCP. (#2638, #2733)
    from audit_core.mcp_server import _ARTIFACT_MAP

    for name in ("effort-estimate.json", "sbom.json", "intake.json",
                 "engagement-terms.json", "deployment-set.json", "targets.json",
                 "composability-assumptions.json", "fork-delta.json",
                 "erc-compliance.json", "storage-layout-diff.json"):
        assert name in _ARTIFACT_MAP, name


def test_mcp_tools_expose_the_cli_knobs() -> None:
    # Each of these was reachable from the CLI and not from MCP, breaking the
    # parity invariant CLAUDE.md states.
    import inspect

    from audit_core.mcp_server import (
        engagement_terms,
        environment_setup,
        run_pipeline,
        scope_recon,
    )

    sr = inspect.signature(scope_recon).parameters
    assert {"since", "until", "with_dependents"} <= set(sr)          # #2697
    assert "terms_input" in inspect.signature(engagement_terms).parameters  # #2853
    es = inspect.signature(environment_setup).parameters
    assert {"skip_tests", "skip_coverage"} <= set(es)                # #2990
    rp = inspect.signature(run_pipeline).parameters
    assert "only" in rp                                              # #2923
    # …and the defaults now match the `audit-core run` subcommand, which had
    # silently produced a materially thinner audit over MCP.
    assert rp["skip_tools"].default is False
    assert rp["keep_going"].default is False


# ── shared-file integration of the cluster agents' findings ───────────────

def test_chain_entry_round_trips_rpc_url() -> None:
    # Five phase modules read `scope.chains[].rpcUrl` as a raw dict key, but a
    # scope.json round-tripped through the dataclass dropped it — making the
    # on-chain bytecode paths dead for exactly the engagements that configured
    # an RPC. (#2871)
    from audit_core.models import ChainEntry, ScopeArtefact

    scope = ScopeArtefact(chains=[ChainEntry(
        name="mainnet", chainId=1, rpcUrl="https://rpc.example/x")])
    assert scope.to_dict()["chains"][0]["rpcUrl"] == "https://rpc.example/x"


def test_scope_template_declares_rpc_url() -> None:
    # The artefact schema must declare the field the phases read. (#2871)
    from pathlib import Path as _P

    tmpl = json.loads(
        (_P("src/audit_core/json/p0_scoping/scope.json")).read_text())
    assert "rpcUrl" in tmpl["chains"][0]


def test_risk_families_are_not_all_labelled_encoding() -> None:
    # Seven non-encoding families are collected into `encodingRisks`, so p2
    # named every one of them "Encoding risk" and attached "calldata decoding
    # mismatch" / "type confusion" — sending the review lane after the wrong
    # bug class for a bridge or proxy finding. (#2843)
    from audit_core.phases.p2_threat_modeling.boundary_analysis import (
        _clusters_from_attack_surface,
    )

    surface = {"encodingRisks": [
        {"pattern": "abi.encodePacked", "category": "encoding"},
        {"pattern": "trustedRemote", "category": "bridge"},
        {"pattern": "_authorizeUpgrade", "category": "upgrade"},
        {"pattern": "castVote", "category": "governance"},
    ]}
    by_name = {c.name: c for c in _clusters_from_attack_surface(surface)}
    assert "Encoding risk: abi.encodePacked" in by_name
    assert "Bridge risk: trustedRemote" in by_name
    assert "Upgrade risk: _authorizeUpgrade" in by_name
    assert "Governance risk: castVote" in by_name
    assert "cross-chain replay" in by_name["Bridge risk: trustedRemote"].risks
    assert "calldata decoding mismatch" not in \
        by_name["Upgrade risk: _authorizeUpgrade"].risks
    # an untagged entry (an older artefact) still reads as encoding
    untagged = _clusters_from_attack_surface(
        {"encodingRisks": [{"pattern": "abi.encodeWithSelector"}]})
    assert untagged[0].name.startswith("Encoding risk")


def test_overhead_must_be_a_fraction() -> None:
    # `type=float` accepted unbounded negatives; the estimator clamped and
    # recorded a lever, but the operator never saw their error. (#3037)
    from audit_core.cli import _overhead_fraction

    assert _overhead_fraction("0.35") == 0.35
    for bad in ("-0.5", "1.0", "2", "abc"):
        with pytest.raises(argparse.ArgumentTypeError):
            _overhead_fraction(bad)


def test_nsloc_read_is_capped(tmp_path: Path) -> None:
    # p0 sizes the review-day budget from this counter, so an oversized
    # in-scope blob must not be slurped whole. (#2825)
    from audit_core.phases.p1_fingerprinting import surface_scan as ss

    big = tmp_path / "Big.sol"
    big.write_text("uint x;\n" * 2_000_000)          # ~16 MB
    assert big.stat().st_size > ss._MAX_READ_BYTES
    counted = ss._count_nsloc_native([big])
    assert 0 < counted < 2_000_000


# ── #2844: the 0C.2 manual levers were unreachable from CLI and MCP ────────

def test_scope_signoff_registers_the_manual_levers() -> None:
    # `run_manual_scoping` has always accepted agreed_in_scope / assumptions /
    # out_of_scope_acks, but neither interface registered them, so an auditor
    # could only ever record the auto-derived scope — a negotiated carve-out
    # never reached the client sign-off. (#2844)
    action = _subparser_action(build_parser())
    opts = {a.dest for a in action.choices["scope-signoff"]._actions}
    assert {"agreed_in_scope", "assumptions", "out_of_scope_acks"} <= opts


def test_scope_signoff_forwards_the_manual_levers(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Vault.sol").write_text("contract V {}\n")
    p0 = tmp_path / "audit-output" / "p0_scoping"
    p0.mkdir(parents=True)
    (p0 / "scope.json").write_text(json.dumps(
        {"inScope": ["src/Vault.sol", "src/Router.sol"]}))

    r = _run(
        "scope-signoff", str(tmp_path),
        "--agreed-in-scope", json.dumps(["src/Vault.sol"]),
        "--assumptions", json.dumps(["the oracle is honest"]),
        "--out-of-scope-acks", json.dumps(
            [{"item": "src/Router.sol", "reason": "third-party"}]),
    )
    assert r.returncode == 0, r.stderr
    data = json.loads((p0 / "scope-signoff.json").read_text())
    assert data["agreedInScope"] == ["src/Vault.sol"]
    assert data["assumptions"] == ["the oracle is honest"]
    assert [a.get("item") for a in data["outOfScopeAcknowledgements"]] == [
        "src/Router.sol"]


def test_scope_signoff_without_levers_still_derives_scope(tmp_path: Path) -> None:
    # The control: omitting the levers must keep the auto-derived behaviour.
    (tmp_path / "src").mkdir()
    p0 = tmp_path / "audit-output" / "p0_scoping"
    p0.mkdir(parents=True)
    (p0 / "scope.json").write_text(json.dumps({"inScope": ["src/Vault.sol"]}))
    assert _run("scope-signoff", str(tmp_path)).returncode == 0
    data = json.loads((p0 / "scope-signoff.json").read_text())
    assert data["agreedInScope"] == ["src/Vault.sol"]


def test_scope_signoff_malformed_lever_json_degrades(tmp_path: Path) -> None:
    # Malformed inline JSON warns and falls back to the auto-derived scope
    # rather than aborting the phase. (#2844)
    (tmp_path / "src").mkdir()
    p0 = tmp_path / "audit-output" / "p0_scoping"
    p0.mkdir(parents=True)
    (p0 / "scope.json").write_text(json.dumps({"inScope": ["src/Vault.sol"]}))
    r = _run("scope-signoff", str(tmp_path), "--agreed-in-scope", "{not json")
    assert r.returncode == 0, r.stderr
    assert json.loads(
        (p0 / "scope-signoff.json").read_text())["agreedInScope"] == [
            "src/Vault.sol"]
