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
    _merge_threat_model,
    _p0_load,
    _subparser_action,
    build_parser,
)
from audit_core.output_location import default_output_dir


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


# ── #3779: an explicit path is never silently swapped for the default ──────

def test_explicit_artefact_path_that_cannot_be_read_is_an_error(tmp_path: Path) -> None:
    # `--scope <path>` fell through to the phase's own artefact whenever the
    # named path could not be read, so the run continued against a scope nobody
    # asked for. `mutation-test --scope harness/veno/src` (a directory, and
    # relative so it did not even exist from the invocation directory) produced
    # a plan byte-identical to the no-flag run — which reads as a registered
    # flag that does nothing. (#3779)
    default = tmp_path / "scope.json"
    default.write_text('{"inScope": ["contracts/"]}')

    missing = tmp_path / "nope" / "harness"
    with pytest.raises(SystemExit) as exc:
        _load_json(missing, default, None, "scope.json")
    assert "no such file" in str(exc.value)
    assert str(missing) in str(exc.value)
    assert "not a source path to filter on" in str(exc.value), (
        "the misreading is that the flag takes a source path; say so here"
    )

    a_dir = tmp_path / "harness"
    a_dir.mkdir()
    with pytest.raises(SystemExit):
        _load_json(a_dir, default, None, "scope.json")

    not_json = tmp_path / "notes.txt"
    not_json.write_text("harness/veno/src\n")
    with pytest.raises(SystemExit):
        _load_json(not_json, default, None, "scope.json")

    # the default is still used when no explicit path was named
    assert _load_json(None, default, None, "scope.json") == {"inScope": ["contracts/"]}
    # and a readable explicit path still wins over it
    named = tmp_path / "harness-scope.json"
    named.write_text('{"inScope": ["harness/"]}')
    assert _load_json(named, default, None, "scope.json") == {"inScope": ["harness/"]}


def test_multi_scope_survey_still_degrades(tmp_path: Path) -> None:
    # `targets --scopes a.json b.json` reports its own unreadable entries and
    # must keep running on the readable ones: #3040 chose that deliberately, and
    # #3779's hard exit would kill a multi-target run over one bad entry.
    missing = tmp_path / "gone.json"
    assert _load_json(missing, missing, None, "scope", require_explicit=False) == {}


def test_mutation_test_scope_flag_documents_that_it_takes_a_file() -> None:
    # A bare `--scope SCOPE` with no help is how the flag got read as a source
    # filter in the first place. (#3779)
    action = _subparser_action(build_parser())
    mt = action.choices["mutation-test"]
    scope = next(a for a in mt._actions if "--scope" in a.option_strings)
    assert scope.help and "not a source directory" in scope.help


def test_mutation_test_rejects_a_source_path_as_scope(tmp_path: Path) -> None:
    """End to end: the no-op is now a refusal the operator cannot miss."""
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "V.sol").write_text("contract V { uint x = a + b; }\n")
    proc = _run("mutation-test", str(repo), "--scope", str(repo / "src"),
                "--skip-tools", "--no-campaign")
    assert proc.returncode != 0, "a scope path that cannot be read is not a plan"
    assert "cannot read the scope.json" in proc.stderr
    assert "`inScope`" in proc.stderr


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


def test_merge_fingerprint_keeps_the_coverage_stamps(tmp_path) -> None:
    # `fingerprintCoverage` is written only by record_fingerprint_coverage, i.e.
    # by the same producers whose `*Fingerprints` keys are preserved — and it is
    # the record of WHY each of those is empty. It was missing from the
    # allowlist, so a surface-scan re-run kept the five (empty) lists and
    # dropped the note distinguishing "this producer had no input" from "this
    # producer found nothing".
    fp = tmp_path / "fingerprint.json"
    fp.write_text(json.dumps({
        "selectorFingerprints": [],
        "fingerprintCoverage": {
            "stamped": ["selectorFingerprints"],
            "selectorFingerprints": "no deployed bytecode in scope",
        },
    }))
    merged = _merge_fingerprint(
        fp, {"selectorFingerprints": [], "fingerprintCoverage": {}},
    )
    assert merged["fingerprintCoverage"]["stamped"] == ["selectorFingerprints"]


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


# ── Phase 4 CLI: proposals intake, degradation and the .md siblings ────────


def _p4_repo(tmp_path: Path) -> Path:
    """A minimal target repo with one in-scope contract."""
    (tmp_path / "src").mkdir(parents=True, exist_ok=True)
    (tmp_path / "src" / "Vault.sol").write_text("contract Vault {}\n")
    return tmp_path


def test_finding_proposals_apply_rejects_a_missing_proposals_file(
    tmp_path: Path,
) -> None:
    # --proposals is a required input with no fallback path, but it was read via
    # the optional-artifact loader, which returns {} for a path that does not
    # exist. A mistyped path was therefore indistinguishable from an empty batch:
    # the command printed a zeroed result and exited 0 while the agent's whole
    # batch of proposed findings was dropped on the floor. (#2369)
    repo = _p4_repo(tmp_path)
    r = _run("finding-proposals-apply", str(repo),
             "--proposals", str(tmp_path / "typo.json"),
             "--output-dir", str(tmp_path / "out"), cwd=tmp_path)
    assert r.returncode == 1, r.stdout
    assert "proposals file not found" in r.stderr
    assert not (tmp_path / "out").exists()


def test_finding_proposals_apply_reads_the_documented_list_payload(
    tmp_path: Path,
) -> None:
    # The same optional-artifact loader also discards any payload that is not an
    # object — and the documented --proposals format is a bare *list*. A
    # correctly formed proposals file warned "is a list, not an object" and
    # applied nothing, so the agent's findings never reached findings.json while
    # the command still reported success. (#2369)
    repo = _p4_repo(tmp_path)
    out = tmp_path / "out"
    proposals = tmp_path / "proposals.json"
    proposals.write_text(json.dumps([
        {"title": "Unchecked transfer", "file": "src/Vault.sol", "line": 7,
         "description": "return value ignored", "severity": "medium"},
    ]))
    r = _run("finding-proposals-apply", str(repo), "--proposals", str(proposals),
             "--output-dir", str(out), cwd=tmp_path)
    assert r.returncode == 0, r.stderr
    findings = json.loads((out / "p4_manual_review" / "findings.json").read_text())
    assert [f["title"] for f in findings["findings"]] == ["Unchecked transfer"]


def test_finding_proposals_apply_rejects_an_unreadable_proposals_file(
    tmp_path: Path,
) -> None:
    # A truncated proposals file must fail loudly too — silently applying zero
    # proposals is the same lost-batch failure as a missing path. (#2369)
    repo = _p4_repo(tmp_path)
    proposals = tmp_path / "proposals.json"
    proposals.write_text("{not json")
    r = _run("finding-proposals-apply", str(repo), "--proposals", str(proposals),
             "--output-dir", str(tmp_path / "out"), cwd=tmp_path)
    assert r.returncode == 1, r.stdout
    assert "cannot read finding proposals" in r.stderr


def test_review_prep_degrades_on_a_corrupt_upstream_artifact(
    tmp_path: Path,
) -> None:
    # review-prep was the only Phase-4 handler reading its seven upstreams with a
    # bare json.load, so a truncated fingerprint.json aborted the command with an
    # uncaught JSONDecodeError and wrote no p4 output at all — while the
    # identical MCP tool degraded and completed. An auditor with one hand-edited
    # artefact lost the whole phase instead of one input. (#2423)
    repo = _p4_repo(tmp_path)
    out = tmp_path / "out"
    (out / "p1_fingerprinting").mkdir(parents=True)
    (out / "p1_fingerprinting" / "fingerprint.json").write_text("{bad json")
    r = _run("review-prep", str(repo), "--skip-tools", "--output-dir", str(out),
             cwd=tmp_path)
    assert r.returncode == 0, r.stderr
    assert "warning: failed to read fingerprint.json" in r.stderr
    assert (out / "p4_manual_review" / "review-prep.json").is_file()


def test_review_workspace_defines_the_overrides_its_handler_reads() -> None:
    # _cmd_review_workspace has always read fingerprint / graph_analysis /
    # code_scan override slots that the parser never defined, so they were
    # permanently None: dead wiring, and only the MCP twin could override the
    # fingerprint that drives the Soroban review path. (#2476)
    action = _subparser_action(build_parser())
    opts = {a.dest for a in action.choices["review-workspace"]._actions}
    assert {"fingerprint", "graph_analysis", "code_scan"} <= opts


def test_p4_commands_with_renderers_accept_a_local_markdown_flag() -> None:
    # review-prep, review-workspace and the four 4C collectors all have
    # registered renderers, but none of their parsers declared --markdown, so
    # `review-prep . --markdown` was an argparse error and the .md sibling was
    # unreachable from that position while the MCP twins rendered it. (#2425)
    action = _subparser_action(build_parser())
    for name in (
        "review-prep", "review-workspace", "add-finding", "add-suspicious-site",
        "promote-candidate", "add-untested-invariant",
    ):
        opts = {a.dest for a in action.choices[name]._actions}
        assert "markdown_local" in opts, name


def test_add_finding_writes_its_markdown_sibling(tmp_path: Path) -> None:
    # The 4C collectors called the emitter with no markdown= argument at all, so
    # findings.md could not be produced by either spelling of the flag. (#2425)
    repo = _p4_repo(tmp_path)
    out = tmp_path / "out"
    r = _run("add-finding", str(repo), "--title", "Unchecked transfer",
             "--severity", "medium", "--description", "return value ignored",
             "--markdown", "--output-dir", str(out), cwd=tmp_path)
    assert r.returncode == 0, r.stderr
    assert (out / "p4_manual_review" / "findings.md").is_file()


def test_add_finding_leaves_the_atomic_write_intact(tmp_path: Path) -> None:
    # `manual_findings._save` persists findings.json with temp+fsync+os.replace
    # precisely because it is the auditor's work product; the shell then
    # re-serialised the same payload over it with a truncating write_text,
    # voiding that guarantee — a crash in that window leaves an empty
    # findings.json, which reads as "no findings". The shell must print and
    # render on top of the atomic write, not repeat it. (#2373)
    repo = _p4_repo(tmp_path)
    out = tmp_path / "out"
    p4 = out / "p4_manual_review"
    p4.mkdir(parents=True)
    (p4 / "findings.json").write_text(json.dumps({
        "meta": {"phase": "p4"},
        "findings": [{"id": "F-001", "title": "First",
                      "lineage": [{"phase": "p4", "event": "confirmed"}]}],
        "notes": "",
    }))
    r = _run("add-finding", str(repo), "--title", "Second", "--severity", "low",
             "--description", "x", "--output-dir", str(out), cwd=tmp_path)
    assert r.returncode == 0, r.stderr
    text = (p4 / "findings.json").read_text()
    data = json.loads(text)
    # _save's byte-for-byte output, untouched by the shell.
    assert text == json.dumps(data, indent=2) + "\n"
    # …and the key-preserving upsert it made still stands.
    assert data["meta"] == {"phase": "p4"}
    assert data["findings"][0]["lineage"] == [{"phase": "p4", "event": "confirmed"}]


def test_surface_sweep_markdown_writes_the_sibling() -> None:
    # This test previously asserted the opposite: #2477 removed `--markdown`
    # from surface-sweep because surface-sweep.json had no renderer, so the flag
    # exited 0 having written no sibling and no warning — indistinguishable from
    # "the .md is there". #2464/#2484 built the view, so the premise is gone and
    # the flag is honoured again. Rewritten rather than worked around, because
    # the old assertion encodes a decision the renderer superseded.
    from audit_core.render import _RENDERERS

    assert "surface-sweep.json" in _RENDERERS
    action = _subparser_action(build_parser())
    opts = {a.dest for a in action.choices["surface-sweep"]._actions}
    assert "markdown_local" in opts


def test_surface_sweep_markdown_end_to_end(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "V.sol").write_text(
        "contract V {\n  uint256 public total;\n"
        "  function pull(uint256 a) external { total += a; }\n}\n")
    r = _run("surface-sweep", str(tmp_path), "--markdown")
    assert r.returncode == 0, r.stderr
    p4 = default_output_dir(tmp_path) / "p4_manual_review"
    assert (p4 / "surface-sweep.json").is_file()
    assert (p4 / "surface-sweep.md").is_file()
    assert (p4 / "surface-sweep.md").read_text().strip()


# ── Phase 2 CLI regressions ───────────────────────────────────────────────

def _p2_lz_repo(tmp_path: Path) -> Path:
    """A LayerZero-style OApp: peers, ordered nonce, compose hook, config setters."""
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "OApp.sol").write_text(
        "// SPDX-License-Identifier: MIT\n"
        "pragma solidity ^0.8.20;\n"
        "contract OApp {\n"
        "    mapping(uint32 => bytes32) public peers;\n"
        "    mapping(uint32 => mapping(bytes32 => uint64)) public inboundNonce;\n"
        "    function setPeer(uint32 eid, bytes32 p) external { peers[eid] = p; }\n"
        "    function setSendLibrary(uint32 eid, address lib) external { }\n"
        "    function setReceiveLibrary(uint32 eid, address lib) external { }\n"
        "    function setConfig(uint32 eid, bytes calldata c) external { }\n"
        "    function setDelegate(address d) external { }\n"
        "    function lzReceive(uint32 srcEid, bytes32 sender, uint64 nonce,\n"
        "                       bytes calldata payload) external {\n"
        "        require(peers[srcEid] == sender, \"peer\");\n"
        "        require(nonce == inboundNonce[srcEid][sender] + 1, \"nonce\");\n"
        "        inboundNonce[srcEid][sender] = nonce;\n"
        "        (address to, uint256 amt) = abi.decode(payload, (address, uint256));\n"
        "        lzCompose(to, amt);\n"
        "    }\n"
        "    function lzCompose(address to, uint256 amt) internal { }\n"
        "    function send(uint32 dst, bytes calldata p) external payable {\n"
        "        bytes memory e = abi.encode(msg.sender, p);\n"
        "    }\n"
        "}\n"
    )
    return repo


# ── #2505: a producer that does not own a key must not erase it ───────────

def test_threat_model_merge_keeps_external_state_dependencies() -> None:
    # Every p2 producer returns a whole ThreatModel, so `to_dict()` re-emits the
    # dataclass default for fields it never computes. Blanket-updating with that
    # dict let `threat-tooling` (2.1.4) reset the externalStateDependencies that
    # `environment-audit` (2.1.3) had just written — the shipped threat model
    # then claimed zero external state dependencies, so boundary-analysis and
    # the renderer saw nothing. (#2505)
    existing = {"externalStateDependencies": [{"name": "chainlink-feed"}],
                "trustBoundaries": [{"name": "owner"}]}
    produced = {"externalStateDependencies": [], "toolPlan": ["slither"]}
    out = _merge_threat_model(existing, produced)
    assert out["externalStateDependencies"] == [{"name": "chainlink-feed"}]
    assert out["toolPlan"] == ["slither"]     # the producer's own key still wins


def test_threat_model_merge_lets_a_real_value_replace_the_prior_one() -> None:
    # The guard only restores when the producer emitted nothing; a producer that
    # actually computed the key must still be able to update it. (#2505)
    existing = {"externalStateDependencies": [{"name": "old"}]}
    produced = {"externalStateDependencies": [{"name": "new"}]}
    assert _merge_threat_model(existing, produced)["externalStateDependencies"] == [
        {"name": "new"}]


def test_threat_tooling_does_not_wipe_external_state_dependencies(
    tmp_path: Path,
) -> None:
    # End to end over the canonical p2 order: the step that runs straight after
    # environment-audit used to ship threat-model.json with
    # externalStateDependencies == []. (#2505)
    repo = _p2_lz_repo(tmp_path)
    out = tmp_path / "out"
    (out / "p2_threat_modeling").mkdir(parents=True)
    (out / "p2_threat_modeling" / "threat-model.json").write_text(json.dumps({
        "protocol": "demo",
        "externalStateDependencies": [{"name": "chainlink-feed", "kind": "oracle"}],
        "trustBoundaries": [],
    }))
    r = _run("threat-tooling", str(repo), "--output-dir", str(out),
             "--skip-tools", cwd=tmp_path)
    assert r.returncode == 0, r.stderr
    tm = json.loads((out / "p2_threat_modeling" / "threat-model.json").read_text())
    assert tm["externalStateDependencies"] == [
        {"name": "chainlink-feed", "kind": "oracle"}]


# ── #2498: --input config surfaces were parsed into nothing ───────────────

def test_config_interaction_honours_input_file_surfaces(tmp_path: Path) -> None:
    # `_cmd_config_interaction` built `surfaces=[]` unconditionally in the
    # --input branch, so every surface the operator described was discarded and
    # the 2.7 analysis ran on nothing: config-interactions.json shipped empty
    # surfaces, no suspicious transitions and only the generic scenario, with no
    # error and no validationErrors entry — exit 0 on a silently empty
    # artefact. (#2498)
    repo = _p2_lz_repo(tmp_path)
    inp = tmp_path / "in.json"
    inp.write_text(json.dumps({
        "protocol": "layerzero", "eras": ["v1", "v2"],
        "surfaces": [{"name": "defaultSendLib", "module": "Endpoint",
                      "setter": "relayer", "setterRole": "relayer",
                      "defaultValue": "UlnV2", "overrideValue": "UlnV3"}],
    }))
    out = tmp_path / "out"
    r = _run("config-interaction", str(repo), "--input", str(inp),
             "--output-dir", str(out), "--format", "json", cwd=tmp_path)
    assert r.returncode == 0, r.stderr
    d = json.loads((out / "p2_threat_modeling" / "config-interactions.json").read_text())
    assert [s["name"] for s in d["surfaces"]] == ["defaultSendLib"]
    # The scenarios the empty input silently dropped.
    ids = {s.get("id") for s in d["scenarios"]}
    assert "untrusted-setter-defaultSendLib" in ids
    assert "library-deregistration" in ids
    assert "fallback-unintended-default" in ids
    # …and the v1→v2 era transition.
    assert d["suspiciousTransitions"]


def test_config_interaction_input_tolerates_unknown_surface_keys(
    tmp_path: Path,
) -> None:
    # A hand-written --input file is operator prose, not a schema-checked
    # artefact: an unknown key must degrade to "not supplied", never abort the
    # phase with a TypeError. (#2498)
    repo = _p2_lz_repo(tmp_path)
    inp = tmp_path / "in.json"
    inp.write_text(json.dumps({
        "protocol": "layerzero",
        "surfaces": [{"name": "defaultSendLib", "typo": "ignored"}],
    }))
    out = tmp_path / "out"
    r = _run("config-interaction", str(repo), "--input", str(inp),
             "--output-dir", str(out), "--format", "json", cwd=tmp_path)
    assert r.returncode == 0, r.stderr
    d = json.loads((out / "p2_threat_modeling" / "config-interactions.json").read_text())
    assert [s["name"] for s in d["surfaces"]] == ["defaultSendLib"]


# ── #2538: the 2.6/2.7/2.8 CLI handlers skipped the MCP twins' auto-scan ──

def test_p2_cross_chain_clis_match_their_mcp_twins(tmp_path: Path) -> None:
    # The CLI built its input purely from flags while the MCP twin auto-scanned
    # the repo first, so the same target produced a different analysis and a
    # differently shaped artefact depending on the entrypoint — the CLI missed
    # auto-detected OApp feature flags (and with them a critical hostile-OApp
    # scenario), and wrote no codeScan block at all. (#2538)
    import asyncio

    from audit_core import mcp_server

    repo = _p2_lz_repo(tmp_path)
    cli_out, mcp_out = tmp_path / "cli", tmp_path / "mcp"
    pairs = (
        ("message-lifecycle", mcp_server.message_lifecycle_analysis,
         "message-lifecycle.json"),
        ("config-interaction", mcp_server.config_interaction_analysis,
         "config-interactions.json"),
        ("oapp-integration-misuse", mcp_server.oapp_integration_misuse_analysis,
         "oapp-integration-misuse.json"),
    )
    for name, tool, artefact in pairs:
        r = _run(name, str(repo), "--protocol", "layerzero",
                 "--output-dir", str(cli_out), "--format", "json", cwd=tmp_path)
        assert r.returncode == 0, r.stderr
        asyncio.run(getattr(tool, "fn", tool)(
            repo=str(repo), protocol="layerzero", output_dir=str(mcp_out)))
        a = json.loads((cli_out / "p2_threat_modeling" / artefact).read_text())
        b = json.loads((mcp_out / "p2_threat_modeling" / artefact).read_text())
        assert "codeScan" in a, name
        assert a == b, name


def test_message_lifecycle_cli_sets_payload_hash_semantics(tmp_path: Path) -> None:
    # payloadHashSemantics has no CLI flag and was never populated, so the
    # encoding-driven replay classes stayed dormant on the CLI path. (#2538)
    repo = _p2_lz_repo(tmp_path)
    out = tmp_path / "out"
    r = _run("message-lifecycle", str(repo), "--protocol", "layerzero",
             "--output-dir", str(out), "--format", "json", cwd=tmp_path)
    assert r.returncode == 0, r.stderr
    d = json.loads((out / "p2_threat_modeling" / "message-lifecycle.json").read_text())
    assert d["codeScan"]["messagePatterns"]
    assert any(h["pattern"] == "encode" for h in d["codeScan"]["messagePatterns"])


def test_oapp_cli_auto_detects_the_feature_flags(tmp_path: Path) -> None:
    # With no scan the CLI saw every OApp feature as absent, so the hostile-OApp
    # scenarios that need an ordered nonce / trusted peer / compose hook were
    # never generated and the run under-reported its risk summary. (#2538)
    repo = _p2_lz_repo(tmp_path)
    out = tmp_path / "out"
    r = _run("oapp-integration-misuse", str(repo), "--protocol", "layerzero",
             "--output-dir", str(out), "--format", "json", cwd=tmp_path)
    assert r.returncode == 0, r.stderr
    d = json.loads(
        (out / "p2_threat_modeling" / "oapp-integration-misuse.json").read_text())
    assert d["scenarios"], "auto-detected features must drive scenarios"
    assert "critical" in d["riskSummary"]
    assert {h["feature"] for h in d["codeScan"]["oappFeatures"]}


# ── #2539 / #2554: the documented MCP spellings must resolve on the CLI ───

def test_p2_subcommands_resolve_under_their_mcp_names() -> None:
    # docs/mcp-reference.md and docs/contributing.md promise "MCP names
    # snake-cased, CLI names dash-cased", but six p2 subcommands were registered
    # only under a shortened name: an agent following the documented rule — or
    # the p2 checklist, which lists MCP tool names — hit argparse "invalid
    # choice" for a capability that exists. (#2539, #2554)
    names = set(_subparser_action(build_parser(include_packs=False)).choices)
    for documented in (
        "config-interaction-analysis",
        "message-lifecycle-analysis",
        "oapp-integration-misuse-analysis",
        "assumption-liveness-analysis",
        "scenario-harness-generator",
        "vm-semantic-diff",
    ):
        assert documented in names, documented


def test_mcp_alias_dispatches_to_the_same_handler() -> None:
    # An alias that parses but routes elsewhere would be worse than the error.
    # (#2539, #2554)
    parser = build_parser(include_packs=False)
    for short, alias in (
        ("config-interaction", "config-interaction-analysis"),
        ("message-lifecycle", "message-lifecycle-analysis"),
        ("oapp-integration-misuse", "oapp-integration-misuse-analysis"),
        ("assumption-liveness", "assumption-liveness-analysis"),
        ("scenario-harness", "scenario-harness-generator"),
    ):
        assert (parser.parse_args([short, "."]).func
                is parser.parse_args([alias, "."]).func), alias
    assert (parser.parse_args(
        ["vm-diff", ".", "--source-chain", "evm", "--dest-chain", "solana"]).func
        is parser.parse_args(
        ["vm-semantic-diff", ".", "--source-chain", "evm",
         "--dest-chain", "solana"]).func)
