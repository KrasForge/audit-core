"""Tests for the Phase 0 expansion — subphases 0.5–0.9.

0.5 effort estimation, 0.6 deployment enumeration, 0.7 SBOM ingestion,
0.8 rules of engagement, 0.9 client-intake readiness.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.models import (
    DeploymentSet,
    EffortEstimate,
    EngagementTerms,
    Intake,
    Sbom,
)
from audit_core.phases.p0_scoping.deployment_enumeration import (
    detect_source_shapes,
    enumerate_deployment_artifacts,
    run_deployment_set,
)
from audit_core.phases.p0_scoping.effort_estimation import (
    build_segments,
    compute_coverage,
    count_nsloc,
    run_effort_estimate,
)
from audit_core.phases.p0_scoping.intake_readiness import (
    _has_runnable_tests,
    build_questionnaire,
    compute_readiness,
    run_intake,
)
from audit_core.phases.p0_scoping.rules_of_engagement import (
    compute_roe_gate,
    run_engagement_terms,
)
from audit_core.phases.p0_scoping.sbom_ingestion import (
    detect_compiler,
    find_lockfiles,
    parse_package_json,
    parse_remappings,
    parse_submodules,
    run_sbom,
)
from audit_core.render import render


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


# ── models ──────────────────────────────────────────────────────────────────


def test_new_model_defaults_and_to_dict() -> None:
    for cls in (EffortEstimate, DeploymentSet, Sbom, EngagementTerms, Intake):
        obj = cls()
        d = obj.to_dict()
        assert isinstance(d, dict)
    assert EffortEstimate().baselineNslocPerDay == 500
    assert EffortEstimate().coverageGate == "unknown"
    assert EngagementTerms().roeGate == "fail"
    assert Intake().documentationReadiness.gate == "fail"


# ── 0.5 effort estimation ───────────────────────────────────────────────────


def test_count_nsloc_excludes_comments_and_blanks(tmp_path: Path) -> None:
    _write(tmp_path / "A.sol", """
        // a comment
        pragma solidity 0.8.20;

        /* block
           comment */
        contract A { uint256 x; }
    """)
    assert count_nsloc([tmp_path / "A.sol"]) == 2  # pragma + contract line


def test_effort_complexity_multiplier_and_tier(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Math.sol",
           "contract M { function f() external { uint256 y = mulDiv(a,b,c); } }")
    scope = {"target": {"framework": "foundry"}, "inScope": ["src/Math.sol"]}
    segs = build_segments(tmp_path, scope)
    assert len(segs) == 1
    assert "advanced-math" in segs[0].factors
    assert segs[0].multiplier == 2.0
    assert segs[0].complexityTier == "complex"


def test_effort_factors_compose_multiplicatively_and_cap(tmp_path: Path) -> None:
    # #889: factors compose multiplicatively (docs §5.3), not by max().
    # assembly ×2.0 × zk ×3.0 = ×6.0, clamped to the ×4.0 cap.
    _write(tmp_path / "src" / "Z.sol",
           "contract Z { function v() external { verify_proof(); "
           "assembly { mstore(0,1) } } }")
    scope = {"inScope": ["src/Z.sol"]}
    segs = build_segments(tmp_path, scope)
    assert segs[0].multiplier == 4.0
    assert segs[0].complexityTier == "very-complex"
    assert "novel-crypto-zk" in segs[0].factors
    assert "inline-assembly" in segs[0].factors


def test_effort_forked_from_known_reduces_multiplier(tmp_path: Path) -> None:
    # #889: target-profile reducing factors apply. advanced-math ×2.0 with a
    # fork-from-audited ×0.6 → ×1.2 (was: fork discount never applied).
    _write(tmp_path / "src" / "M.sol",
           "contract M { function f() external { uint256 y = mulDiv(a,b,c); } }")
    scope = {"inScope": ["src/M.sol"]}
    tp = {"selection": {"forkedFromKnown": "aave-v3"}}
    segs = build_segments(tmp_path, scope, tp)
    assert "forked-from-audited" in segs[0].factors
    assert segs[0].multiplier == 1.2


def test_effort_reducing_factors_floor_at_half(tmp_path: Path) -> None:
    # #889: reducing factors do not stack below ×0.5 (0.6 × 0.8 = 0.48 → 0.5).
    _write(tmp_path / "src" / "S.sol", "contract S { uint256 x; }")
    scope = {"inScope": ["src/S.sol"]}
    tp = {"selection": {"forkedFromKnown": "x", "previousAuditsAvailable": True}}
    segs = build_segments(tmp_path, scope, tp)
    assert segs[0].multiplier == 0.5


def test_effort_formula_matches_docs_5_5_worked_example() -> None:
    # #888: docs §5.5 canonical FAIL example — 14.8 review-days, 2 auditors,
    # 10 business-day window. The old model (÷0.7 overhead, ÷auditors, raw
    # calendar days) wrongly PASSed this; §5.4 must FAIL it.
    auditor_days, eff, calendar, usable, gate = compute_coverage(14.8, 2, 10)
    assert auditor_days == 19.98        # 14.8 × 1.35  (docs round to 20.0)
    assert eff == 0.85                  # parallel efficiency for 2 auditors
    assert calendar == 11.75            # 19.98 / (2 × 0.85)  (docs round to 11.8)
    assert usable == 8.0                # 10 × 0.80
    assert gate == "fail"               # 11.75 > 8.0


def test_effort_coverage_gate_pass(tmp_path: Path) -> None:
    # A PASS now has to be earned on non-zero review-days: the one-liner this
    # used to use scored 0.0 review-days, i.e. exactly the zero-work green-light
    # the gate must refuse (#2609). windowDays is inclusive, matching
    # windowBusinessDays — 2026-07-01..07-30 is a 30-day window (#3032).
    _write(tmp_path / "src" / "S.sol",
           "contract S {\n"
           "    uint256 x;\n"
           "    function set(uint256 v) external { x = v; }\n"
           "}")
    scope = {
        "inScope": ["src/S.sol"],
        "engagement": {"startDate": "2026-07-01", "endDate": "2026-07-30"},
    }
    est = run_effort_estimate(tmp_path, scope)
    assert est.windowDays == 30
    assert est.reviewDaysTotal > 0
    assert est.coverageGate == "pass"
    assert est.nslocSource == "pre-scan"


def test_effort_coverage_gate_fail_emits_levers(tmp_path: Path) -> None:
    # Large, complex code in a 1-day window → fail.
    body = "\n".join(f"uint256 v{i} = mulDiv(a,b,c);" for i in range(600))
    _write(tmp_path / "src" / "Big.sol",
           f"contract Big {{ function f() external {{ {body} }} }}")
    scope = {
        "inScope": ["src/Big.sol"],
        "engagement": {"startDate": "2026-07-01", "endDate": "2026-07-02"},
    }
    est = run_effort_estimate(tmp_path, scope)
    assert est.coverageGate == "fail"
    assert est.levers


def test_effort_unknown_gate_without_window(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "S.sol", "contract S { uint256 x; }")
    est = run_effort_estimate(tmp_path, {"inScope": ["src/S.sol"]})
    assert est.coverageGate == "unknown"


def test_effort_uses_fingerprint_nsloc_and_flags_divergence(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "S.sol", "contract S { uint256 x; }")
    scope = {"inScope": ["src/S.sol"]}
    fingerprint = {"scope": {"nsloc": 5000}}  # far above the 1-line pre-scan
    est = run_effort_estimate(tmp_path, scope, fingerprint)
    assert est.nslocSource == "fingerprint"
    assert est.nslocTotal == 5000
    assert any("diverges" in lever for lever in est.levers)


# ── 0.7 SBOM ingestion ──────────────────────────────────────────────────────


def test_find_lockfiles(tmp_path: Path) -> None:
    _write(tmp_path / "package-lock.json", "{}")
    _write(tmp_path / ".gitmodules", "")
    found = find_lockfiles(tmp_path)
    assert "package-lock.json" in found
    assert ".gitmodules" in found


def test_parse_remappings_flags_submodule(tmp_path: Path) -> None:
    _write(tmp_path / "remappings.txt",
           "@openzeppelin/=lib/openzeppelin-contracts/contracts/\n"
           "# comment\n")
    remaps = parse_remappings(tmp_path)
    assert len(remaps) == 1
    assert remaps[0].prefix == "@openzeppelin/"
    assert remaps[0].resolvesToSubmodule is True


def test_parse_remappings_from_foundry_toml(tmp_path: Path) -> None:
    # parse_remappings was only ever driven through remappings.txt, so the
    # foundry.toml remappings-array branch never executed. A regression there —
    # notably on the near-universal multi-line array form — yields zero
    # remappings for a foundry-only layout, and the SBOM then records an import
    # graph the compiler never uses while reading as a clean result. (#2934)
    _write(tmp_path / "foundry.toml",
           '[profile.default]\n'
           'remappings = [\n'
           '  "@openzeppelin/=lib/openzeppelin-contracts/contracts/",\n'
           '  "forge-std/=lib/forge-std/src/",\n'
           ']\n')
    remaps = {r.prefix: r for r in parse_remappings(tmp_path)}
    assert set(remaps) == {"@openzeppelin/", "forge-std/"}
    assert remaps["@openzeppelin/"].target == "lib/openzeppelin-contracts/contracts/"
    assert all(r.resolvesToSubmodule is True for r in remaps.values())


def test_parse_remappings_txt_wins_over_foundry_toml(tmp_path: Path) -> None:
    # forge reads remappings.txt in preference to the foundry.toml array, which
    # is what the `entries.setdefault` overlay encodes. Recording the
    # foundry.toml target for a shared prefix instead would point the whole
    # dependency review at a tree the build never compiles. (#2934)
    _write(tmp_path / "remappings.txt",
           "@openzeppelin/=lib/openzeppelin-contracts/contracts/\n")
    _write(tmp_path / "foundry.toml",
           '[profile.default]\n'
           'remappings = ["@openzeppelin/=node_modules/@openzeppelin/contracts/",\n'
           '              "solmate/=lib/solmate/src/"]\n')
    remaps = {r.prefix: r.target for r in parse_remappings(tmp_path)}
    assert remaps["@openzeppelin/"] == "lib/openzeppelin-contracts/contracts/"
    # ...and a prefix declared only in foundry.toml still comes through.
    assert remaps["solmate/"] == "lib/solmate/src/"


def test_parse_package_json_detects_ranges(tmp_path: Path) -> None:
    _write(tmp_path / "package.json",
           '{"dependencies":{"a":"^5.0.0","b":"~1.2.3","c":"1.0.0"}}')
    direct, unpinned = parse_package_json(tmp_path)
    assert {d.name for d in direct} == {"a", "b", "c"}
    reasons = {u.name: u.reason for u in unpinned}
    assert reasons == {"a": "caret-range", "b": "tilde-range"}


def test_parse_submodules_branch_is_unpinned(tmp_path: Path) -> None:
    _write(tmp_path / ".gitmodules",
           '[submodule "lib/oz"]\n\tpath = lib/oz\n\tbranch = master\n')
    pins, unpinned = parse_submodules(tmp_path)
    assert any(p.resolvedPath == "lib/oz" for p in pins)
    assert any(u.reason == "branch-submodule" for u in unpinned)


def test_detect_compiler_pinned_foundry(tmp_path: Path) -> None:
    _write(tmp_path / "foundry.toml", '[profile.default]\nsolc = "0.8.24"\n')
    version, pinned = detect_compiler(tmp_path)
    assert version == "0.8.24"
    assert pinned is True


def test_detect_compiler_unpinned_pragma(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "A.sol", "pragma solidity ^0.8.0;\ncontract A {}")
    version, pinned = detect_compiler(tmp_path)
    assert pinned is False


def test_sbom_no_lockfile_flagged(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "A.sol", "pragma solidity =0.8.24;\ncontract A {}")
    sbom = run_sbom(tmp_path, {})
    assert any(u.reason == "no-lockfile" for u in sbom.unpinned)


def test_sbom_known_compiler_bug_matched(tmp_path: Path) -> None:
    # This pinned solc 0.8.20, so both assertions were satisfied by the
    # unrelated PUSH0 *range* branch and never touched the _SOLC_KNOWN_BUGS
    # table it is named for — the whole table could be deleted with the suite
    # still green, while a target pinned to the 0.8.13-0.8.15 calldata
    # head-overflow miscompilation silently stopped being flagged. 0.8.13 sits
    # below the PUSH0 floor, so only the table can answer here. (#2654)
    _write(tmp_path / "foundry.toml", '[profile.default]\nsolc = "0.8.13"\n')
    _write(tmp_path / "package-lock.json", "{}")
    sbom = run_sbom(tmp_path, {})
    assert sbom.compiler == "0.8.13"
    assert any("Head-overflow" in b for b in sbom.compilerKnownBugs)
    assert not any("PUSH0" in b for b in sbom.compilerKnownBugs)
    # `note` is what distinguishes the two code paths in the client artifact.
    from_table = [a for a in sbom.advisoriesMatched
                  if a.dependency == "solc" and a.note == "solc known-bugs list"]
    assert from_table
    assert from_table[0].version == "0.8.13"


# ── 0.6 deployment enumeration ──────────────────────────────────────────────


def test_detect_source_shapes_proxy_and_factory(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Proxy.sol",
           "contract P is UUPSUpgradeable { function _authorizeUpgrade(address) "
           "internal {} }")
    _write(tmp_path / "src" / "Factory.sol",
           "contract F { event InstanceDeployed(address a); "
           "function createVault() external { "
           # A factory is a CREATE site, not a `create…`-shaped name: this used
           # to emit `address(0)` and still be detected. (#3702)
           "emit InstanceDeployed(address(new Vault())); } }")
    scope = {"inScope": ["src/Proxy.sol", "src/Factory.sol"]}
    proxy_types, factories = detect_source_shapes(tmp_path, scope)
    assert "uups" in proxy_types
    assert factories
    assert any("InstanceDeployed" in f.childEvent for f in factories)


def test_enumerate_broadcast_artifacts(tmp_path: Path) -> None:
    _write(tmp_path / "broadcast" / "Deploy.s.sol" / "1" / "run-latest.json",
           '{"chain":1,"transactions":[{"contractName":"Vault",'
           '"contractAddress":"0x1111111111111111111111111111111111111111"}]}')
    insts = enumerate_deployment_artifacts(tmp_path)
    assert len(insts) == 1
    assert insts[0].label == "Vault"
    assert insts[0].source == "broadcast"


def test_deployment_set_offline_lists_unresolved(tmp_path: Path) -> None:
    _write(tmp_path / "broadcast" / "D.s.sol" / "1" / "run-latest.json",
           '{"chain":1,"transactions":[{"contractName":"V",'
           '"contractAddress":"0x1111111111111111111111111111111111111111"}]}')
    scope = {"chains": [{"name": "ethereum"}]}
    dset = run_deployment_set(tmp_path, scope)  # no rpc → offline
    assert dset.onchainProbed is False
    assert dset.unresolved
    # Broadcast chainId 1 groups under the canonical "ethereum" chain.
    assert any(c.name == "ethereum" and c.instances for c in dset.chains)


def test_deployment_set_scope_addresses_grouped(tmp_path: Path) -> None:
    scope = {"chains": [{"name": "base", "addresses": {
        "vault": "0x2222222222222222222222222222222222222222"}}]}
    dset = run_deployment_set(tmp_path, scope)
    base = next(c for c in dset.chains if c.name == "base")
    assert any(i.source == "intake" for i in base.instances)


# ── 0.8 rules of engagement ─────────────────────────────────────────────────


def test_roe_gate_fails_when_unsigned() -> None:
    gate, gaps = compute_roe_gate(EngagementTerms())
    assert gate == "fail"
    assert any("not signed" in g for g in gaps)


def test_roe_gate_passes_when_captured() -> None:
    terms = EngagementTerms(signedBeforeTechnicalWork=True)
    terms.nda.signed = True
    terms.disclosure.policy = "coordinated"
    terms.disclosure.securityContact = "sec@acme.io"
    gate, gaps = compute_roe_gate(terms)
    assert gate == "pass"
    assert gaps == []


def test_roe_mainnet_writes_require_safe_harbor() -> None:
    terms = EngagementTerms(signedBeforeTechnicalWork=True, escalationPath="signal")
    terms.nda.signed = True
    terms.disclosure.policy = "coordinated"
    terms.disclosure.securityContact = "sec@acme.io"
    terms.testing.mainnetWritesPermitted = True  # no safe harbor
    gate, gaps = compute_roe_gate(terms)
    assert gate == "fail"
    assert any("safe harbor" in g for g in gaps)


def test_run_engagement_terms_merges_input() -> None:
    scope = {"engagement": {"client": "Acme"}}
    terms_input = {
        "signedBeforeTechnicalWork": True,
        "nda": {"signed": True},
        "disclosure": {"policy": "coordinated", "securityContact": "s@a.io"},
    }
    terms = run_engagement_terms(scope, terms_input)
    assert terms.nda.signed is True
    assert terms.disclosure.policy == "coordinated"
    assert terms.roeGate == "pass"


def test_run_engagement_terms_scalar_over_nested_dataclass_ignored() -> None:
    # #897: malformed input placing a scalar where a nested dataclass lives must
    # be ignored, not clobber the sub-structure — otherwise compute_roe_gate
    # would throw AttributeError on terms.nda.signed.
    terms = run_engagement_terms({}, {"nda": "yes", "disclosure": 123})
    assert terms.nda.signed is False  # dataclass preserved, not the string
    gate, _gaps = compute_roe_gate(terms)  # must not raise
    assert gate == "fail"


def test_run_engagement_terms_malformed_scope_no_crash() -> None:
    # p0.8 receives scope.json as raw JSON read off disk with no shape
    # coercion, so a hand-edited or client-supplied `{"engagement": null}`, a
    # bare list, or a scalar where an object belongs aborted the whole phase
    # with AttributeError instead of degrading — `.get(k, default)` only covers
    # an *absent* key. Every sibling p0 module guards this; p0.8 had no test
    # pinning it. The gate must still come back "fail" — never a crash, and
    # never a silent pass on input the gate exists to read. (#2648, #2626)
    for scope in ({"engagement": None}, None, [], {"engagement": "Acme"},
                  {"engagement": ["Acme"]}):
        terms = run_engagement_terms(scope)
        assert terms.roeGate == "fail", scope
        assert terms.blockingGaps, scope

    # The intake path carries the same hazard one level deeper: a scalar
    # `questionnaire` must not take down the authorized-contacts seed.
    terms = run_engagement_terms({}, None, None, {"questionnaire": "x"})
    assert terms.roeGate == "fail"
    assert terms.authorizedContacts == []

    # ...while a well-formed questionnaire still seeds contacts (deduped), so
    # the coercion withholds nothing it should have kept.
    terms = run_engagement_terms(
        {}, None, None,
        {"questionnaire": {"authorizedContacts": ["a@acme.io", "a@acme.io",
                                                  "b@acme.io"]}})
    assert terms.authorizedContacts == ["a@acme.io", "b@acme.io"]

    # A null `effort` must not defeat the schedule note either.
    terms = run_engagement_terms({}, None, None, None)
    assert terms.roeGate == "fail"


# ── 0.9 client intake ───────────────────────────────────────────────────────


def test_build_questionnaire_seeds_from_scope() -> None:
    scope = {
        "target": {"commit": "abc123"},
        "inScope": ["src/A.sol"],
        "chains": [{"name": "ethereum"}],
        "actors": [{"name": "admin", "trustLevel": "trusted"}],
    }
    q = build_questionnaire(scope)
    assert q["commit"] == "abc123"
    assert q["deploymentTargets"] == ["ethereum"]
    assert "admin" in q["trustedActors"]


def test_readiness_gate_blocks_on_missing_tests_and_terms(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "A.sol",
           "/// @notice x\npragma solidity 0.8.20;\ncontract A {}")
    scope = {"target": {"commit": "a" * 40}, "inScope": ["src/A.sol"]}
    dr = compute_readiness(tmp_path, scope, terms=None)
    assert dr.gate == "fail"
    gaps = " ".join(dr.blockingGaps)
    assert "runnable tests" in gaps
    assert "signed terms" in gaps


def test_readiness_gate_passes_when_ready(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "A.sol",
           "/// @notice documented\npragma solidity 0.8.20;\ncontract A {}")
    _write(tmp_path / "foundry.toml", "[profile.default]\n")
    _write(tmp_path / "test" / "A.t.sol", "contract T {}")
    _write(tmp_path / "script" / "D.s.sol", "contract D {}")
    _write(tmp_path / "docs" / "spec.md", "# Spec")
    scope = {"target": {"commit": "b" * 40}, "inScope": ["src/A.sol"]}
    terms = {"signedBeforeTechnicalWork": True}
    dr = compute_readiness(tmp_path, scope, terms)
    assert dr.gate == "pass"
    assert dr.blockingGaps == []


def test_has_runnable_tests_soroban_integration_dir(tmp_path: Path) -> None:
    # #890: a Soroban/Rust target with a cargo-test suite must count as having
    # runnable tests — no foundry.toml / hardhat.config required.
    _write(tmp_path / "Cargo.toml", "[package]\nname = \"c\"\n")
    _write(tmp_path / "tests" / "integration.rs", "#[test]\nfn t() {}")
    assert _has_runnable_tests(tmp_path) is True


def test_has_runnable_tests_soroban_inline_unit(tmp_path: Path) -> None:
    # #890: an inline #[cfg(test)] module in src/ also counts.
    _write(tmp_path / "Cargo.toml", "[package]\nname = \"c\"\n")
    _write(tmp_path / "src" / "lib.rs",
           "pub fn f() {}\n#[cfg(test)]\nmod tests { #[test] fn t() {} }")
    assert _has_runnable_tests(tmp_path) is True


def test_has_runnable_tests_cargo_without_tests_is_false(tmp_path: Path) -> None:
    # A Cargo project with no tests is still not runnable-test-ready.
    _write(tmp_path / "Cargo.toml", "[package]\nname = \"c\"\n")
    _write(tmp_path / "src" / "lib.rs", "pub fn f() {}")
    assert _has_runnable_tests(tmp_path) is False


def test_run_intake_fail_sets_note(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "A.sol", "contract A {}")
    intake = run_intake(tmp_path, {"inScope": ["src/A.sol"]})
    assert intake.documentationReadiness.gate == "fail"
    assert "readiness gate FAIL" in intake.notes


# ── renderers ───────────────────────────────────────────────────────────────


def test_all_new_renderers_produce_markdown() -> None:
    samples = {
        "effort-estimate.json": EffortEstimate(nslocTotal=100).to_dict(),
        "deployment-set.json": DeploymentSet().to_dict(),
        "sbom.json": Sbom(compiler="0.8.24", compilerPinned=True).to_dict(),
        "engagement-terms.json": EngagementTerms().to_dict(),
        "intake.json": Intake().to_dict(),
    }
    for name, data in samples.items():
        md = render(name, data)
        assert md.startswith("#"), name
        assert len(md) > 20, name
