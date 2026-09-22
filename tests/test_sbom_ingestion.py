"""Focused tests for Phase 0.7 SBOM advisory cross-referencing (#892).

Covers the PUSH0 range logic (solc >= 0.8.20 vs the old exact-``0.8.20`` match)
and the offline dependency-advisory slice matched against resolved pins.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

from audit_core.models import AdvisoryMatch, Sbom
from audit_core.phases.p0_scoping.sbom_ingestion import (
    detect_compiler,
    parse_package_json,
    parse_remappings,
    parse_submodules,
    run_sbom,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


def _push0(sbom: Sbom) -> list[AdvisoryMatch]:
    return [a for a in sbom.advisoriesMatched
            if a.dependency == "solc" and "PUSH0" in a.advisory]


# ── PUSH0 range logic (finding 2) ────────────────────────────────────────────

def test_push0_flagged_for_solc_ge_0820_on_pre_shanghai_chain(
    tmp_path: Path,
) -> None:
    # 0.8.22 is >= 0.8.20 but != 0.8.20 — the old exact match missed it.
    _write(tmp_path / "foundry.toml", '[profile.default]\nsolc = "0.8.22"\n')
    sbom = run_sbom(tmp_path, {"chains": [{"name": "bsc"}]})

    matches = _push0(sbom)
    assert matches, "solc 0.8.22 on a pre-Shanghai chain must flag PUSH0"
    assert matches[0].version == "0.8.22"
    assert matches[0].severity == "medium"
    assert "bsc" in matches[0].note
    assert any("PUSH0" in b for b in sbom.compilerKnownBugs)


def test_push0_not_flagged_below_0820(tmp_path: Path) -> None:
    _write(tmp_path / "foundry.toml", '[profile.default]\nsolc = "0.8.19"\n')
    sbom = run_sbom(tmp_path, {"chains": [{"name": "bsc"}]})

    assert not _push0(sbom), "0.8.19 predates the PUSH0 default and must not flag"
    assert not any("PUSH0" in b for b in sbom.compilerKnownBugs)


def test_push0_suppressed_when_all_targets_support_push0(
    tmp_path: Path,
) -> None:
    # Ethereum ships PUSH0 (post-Shanghai) — a 0.8.22 build there is safe.
    _write(tmp_path / "foundry.toml", '[profile.default]\nsolc = "0.8.22"\n')
    sbom = run_sbom(tmp_path, {"chains": [{"name": "ethereum"}]})

    assert not _push0(sbom)


def test_push0_suppressed_when_evmversion_pinned_paris(tmp_path: Path) -> None:
    _write(tmp_path / "foundry.toml",
           '[profile.default]\nsolc = "0.8.22"\nevm_version = "paris"\n')
    sbom = run_sbom(tmp_path, {"chains": [{"name": "bsc"}]})

    assert not _push0(sbom), "evmVersion=paris mitigates PUSH0"


def test_push0_flagged_low_when_target_unknown(tmp_path: Path) -> None:
    # No scope chains: cannot confirm the target is PUSH0-safe, so still flag
    # (preserves the pre-#892 default-flag behaviour) but at low severity.
    _write(tmp_path / "foundry.toml", '[profile.default]\nsolc = "0.8.26"\n')
    sbom = run_sbom(tmp_path, {})

    matches = _push0(sbom)
    assert matches and matches[0].severity == "low"


# ── offline dependency advisory slice (finding 1) ────────────────────────────

def test_vulnerable_oz_pin_is_flagged(tmp_path: Path) -> None:
    _write(tmp_path / "package.json",
           '{"dependencies": {"@openzeppelin/contracts": "4.9.3"}}')
    sbom = run_sbom(tmp_path, {})

    oz = [a for a in sbom.advisoriesMatched
          if a.dependency == "@openzeppelin/contracts"]
    assert oz, "OZ 4.9.3 must surface an advisory"
    assert oz[0].version == "4.9.3"
    assert "GHSA-9vx6-7xxf-x967" in oz[0].advisory


def test_patched_oz_pin_is_not_flagged(tmp_path: Path) -> None:
    _write(tmp_path / "package.json",
           '{"dependencies": {"@openzeppelin/contracts": "4.9.4"}}')
    sbom = run_sbom(tmp_path, {})

    assert not [a for a in sbom.advisoriesMatched
                if a.dependency == "@openzeppelin/contracts"]


# ── Medium: malformed package.json must not crash run_sbom ───────────────────

def test_parse_package_json_non_dict_top_level_does_not_crash(
    tmp_path: Path,
) -> None:
    # null / list / scalar / string top level → degrade to no direct deps, but
    # the unreadable manifest is now *recorded* rather than read as "this repo
    # has no dependencies" (the assertion below used to require unpinned == []).
    # (#2734)
    for body in ("null", "[1]", "5", '"str"'):
        _write(tmp_path / "package.json", body)
        direct, unpinned = parse_package_json(tmp_path)
        assert direct == []
        assert [u.reason for u in unpinned] == ["unparseable-manifest"]
        # Full pipeline must survive the same malformed manifest.
        sbom = run_sbom(tmp_path, {})
        assert sbom.directDependencies == []
        assert "could not be parsed" in sbom.notes


def test_parse_package_json_non_dict_dependency_section_does_not_crash(
    tmp_path: Path,
) -> None:
    for body in ('{"dependencies": ["a"]}', '{"dependencies": "oops"}'):
        _write(tmp_path / "package.json", body)
        direct, unpinned = parse_package_json(tmp_path)
        assert direct == [] and unpinned == []
        assert run_sbom(tmp_path, {}).directDependencies == []


# ── Medium: malformed package-lock.json must not crash run_sbom ──────────────

def test_resolve_lock_versions_non_dict_node_does_not_crash(
    tmp_path: Path,
) -> None:
    # A str package node (instead of an object) must not raise; the declared
    # pin is left untouched.
    _write(tmp_path / "package.json", '{"dependencies": {"foo": "1.0.0"}}')
    _write(tmp_path / "package-lock.json",
           '{"packages": {"node_modules/foo": "1.0.0"}}')
    sbom = run_sbom(tmp_path, {})
    foo = [d for d in sbom.directDependencies if d.name == "foo"]
    assert foo and foo[0].version == "1.0.0" and foo[0].source == "npm"


def test_resolve_lock_versions_non_dict_top_level_does_not_crash(
    tmp_path: Path,
) -> None:
    _write(tmp_path / "package.json", '{"dependencies": {"foo": "1.0.0"}}')
    _write(tmp_path / "package-lock.json", "[1, 2, 3]")
    sbom = run_sbom(tmp_path, {})
    assert any(d.name == "foo" for d in sbom.directDependencies)


def test_resolve_lock_versions_resolves_well_formed_node(tmp_path: Path) -> None:
    # Regression guard: the isinstance hardening must not break the happy path.
    _write(tmp_path / "package.json", '{"dependencies": {"foo": "^1.0.0"}}')
    _write(tmp_path / "package-lock.json",
           '{"packages": {"node_modules/foo": '
           '{"version": "1.2.3", "integrity": "sha512-abc"}}}')
    sbom = run_sbom(tmp_path, {})
    foo = [d for d in sbom.directDependencies if d.name == "foo"][0]
    assert foo.version == "1.2.3" and foo.source == "npm-locked"


# ── Low: OZ vendored as a Foundry submodule must surface advisories ──────────

def test_oz_submodule_advisory_is_flagged(tmp_path: Path) -> None:
    # OZ installed via `forge install` → git submodule dir name +
    # commit-SHA version, but its package.json carries the real npm coords.
    _write(tmp_path / ".gitmodules",
           '[submodule "lib/openzeppelin-contracts"]\n'
           '\tpath = lib/openzeppelin-contracts\n')
    _write(tmp_path / "lib" / "openzeppelin-contracts" / "package.json",
           '{"name": "@openzeppelin/contracts", "version": "4.9.3"}')
    sbom = run_sbom(tmp_path, {})

    oz = [a for a in sbom.advisoriesMatched
          if a.dependency == "openzeppelin-contracts"]
    assert oz, "vendored OZ 4.9.3 submodule must surface an advisory"
    assert oz[0].version == "4.9.3"
    assert "GHSA-9vx6-7xxf-x967" in oz[0].advisory


def test_patched_oz_submodule_is_not_flagged(tmp_path: Path) -> None:
    _write(tmp_path / ".gitmodules",
           '[submodule "lib/openzeppelin-contracts"]\n'
           '\tpath = lib/openzeppelin-contracts\n')
    _write(tmp_path / "lib" / "openzeppelin-contracts" / "package.json",
           '{"name": "@openzeppelin/contracts", "version": "4.9.4"}')
    sbom = run_sbom(tmp_path, {})

    assert not [a for a in sbom.advisoriesMatched
                if a.dependency == "openzeppelin-contracts"]


# ── Low: UnpinnedDep.reason must not mislabel non-caret ranges ───────────────

def test_unpinned_reason_labels_are_accurate(tmp_path: Path) -> None:
    _write(tmp_path / "package.json", (
        '{"dependencies": {'
        '"caret": "^1.0.0",'
        '"tilde": "~1.0.0",'
        '"cmp": ">=4.0.0",'
        '"xr": "1.x",'
        '"hyphen": "1.0.0 - 2.0.0",'
        '"orr": "1 || 2",'
        '"star": "*"'
        '}}'
    ))
    _, unpinned = parse_package_json(tmp_path)
    reasons = {u.name: u.reason for u in unpinned}
    assert reasons == {
        "caret": "caret-range",
        "tilde": "tilde-range",
        "cmp": "comparator-range",
        "xr": "x-range",
        "hyphen": "hyphen-range",
        "orr": "or-range",
        "star": "wildcard",
    }
    # The core bug: a comparator range was previously mislabelled "caret-range".
    assert reasons["cmp"] != "caret-range"


# ── Low: dist-tags float and must be flagged unpinned ────────────────────────

def test_npm_dist_tags_are_flagged_unpinned(tmp_path: Path) -> None:
    _write(tmp_path / "package.json",
           '{"dependencies": {"a": "next", "b": "beta", "c": "canary"}}')
    _, unpinned = parse_package_json(tmp_path)
    reasons = {u.name: u.reason for u in unpinned}
    assert reasons == {"a": "dist-tag", "b": "dist-tag", "c": "dist-tag"}


# ── Low: a literal `x` in a pre-release tag is not a range ───────────────────

def test_prerelease_x_is_not_misflagged_as_range(tmp_path: Path) -> None:
    _write(tmp_path / "package.json",
           '{"dependencies": {"foo": "1.0.0-x.7"}}')
    direct, unpinned = parse_package_json(tmp_path)
    assert any(d.name == "foo" for d in direct)
    assert not unpinned, "1.0.0-x.7 is an exact pre-release pin, not a range"


# ── Low: caret range without a lockfile is a false-positive advisory match ───

def test_unresolved_caret_range_is_not_advisory_matched(tmp_path: Path) -> None:
    # ^4.7.0 with no lockfile could resolve to anything >= 4.7.0; taking its
    # lower bound (4.7.0) and flagging GHSA-wprv is a false positive.
    _write(tmp_path / "package.json",
           '{"dependencies": {"@openzeppelin/contracts": "^4.7.0"}}')
    sbom = run_sbom(tmp_path, {})
    assert not [a for a in sbom.advisoriesMatched
                if a.dependency == "@openzeppelin/contracts"]
    # ...but it is still recorded as unpinned.
    assert any(u.name == "@openzeppelin/contracts"
               and u.reason == "caret-range" for u in sbom.unpinned)


def test_lockfile_resolved_caret_to_vulnerable_is_matched(tmp_path: Path) -> None:
    # Once the lockfile resolves ^4.7.0 to a concrete vulnerable pin, it matches.
    _write(tmp_path / "package.json",
           '{"dependencies": {"@openzeppelin/contracts": "^4.7.0"}}')
    _write(tmp_path / "package-lock.json",
           '{"packages": {"node_modules/@openzeppelin/contracts": '
           '{"version": "4.7.1"}}}')
    sbom = run_sbom(tmp_path, {})
    oz = [a for a in sbom.advisoriesMatched
          if a.dependency == "@openzeppelin/contracts"]
    assert oz and oz[0].version == "4.7.1"
    assert any("GHSA-wprv-93r4-jj2p" in a.advisory for a in oz)


# ── Low: malformed chainId must not crash _classify_targets ──────────────────

def test_float_chainid_does_not_crash(tmp_path: Path) -> None:
    _write(tmp_path / "foundry.toml", '[profile.default]\nsolc = "0.8.22"\n')
    # A float / list chainId would raise inside chains.resolve — must be skipped.
    sbom = run_sbom(tmp_path, {"chains": [{"chainId": 1.5}]})
    matches = _push0(sbom)
    # Unconfirmed target → still flagged, but at low severity, without crashing.
    assert matches and matches[0].severity == "low"

    sbom_list = run_sbom(tmp_path, {"chains": [{"chainId": [1, 2]}]})
    assert _push0(sbom_list)


def test_malformed_chainid_alongside_valid_chain(tmp_path: Path) -> None:
    _write(tmp_path / "foundry.toml", '[profile.default]\nsolc = "0.8.22"\n')
    # ethereum (supports PUSH0) resolves; the float entry is skipped, not fatal.
    sbom = run_sbom(
        tmp_path, {"chains": [{"chainId": 1.5}, {"name": "ethereum"}]})
    assert not _push0(sbom)


# ── Low: git submodule status raw output is persisted under output_dir ───────

def test_submodule_status_raw_output_persisted(
    tmp_path: Path, monkeypatch,
) -> None:
    from audit_core import runner

    _write(tmp_path / ".gitmodules",
           '[submodule "lib/oz"]\n\tpath = lib/oz\n')
    raw = " 1234abcd lib/oz (v4.9.3)\n"
    monkeypatch.setattr(runner, "which", lambda name: True)
    monkeypatch.setattr(
        runner, "run",
        lambda cmd, **kw: subprocess.CompletedProcess(
            cmd, 0, stdout=raw, stderr=""))

    out_dir = tmp_path / "audit-output"
    pins, _ = parse_submodules(tmp_path, output_dir=out_dir)

    saved = out_dir / "raw" / "submodule-status.txt"
    assert saved.is_file(), "raw `git submodule status` output must be persisted"
    assert "lib/oz" in saved.read_text()
    # The SHA is still parsed into the pin (behaviour unchanged).
    assert any(p.version == "1234abcd" for p in pins)


# ── regression: partial numeric npm versions float (phase-0 review) ──────────


def test_partial_npm_version_flagged_unpinned(tmp_path: Path) -> None:
    # npm treats "1" as >=1.0.0 <2.0.0 and "1.2" as >=1.2.0 <1.3.0 — both float,
    # so they must be reported unpinned, not silently recorded as exact pins.
    _write(tmp_path / "package.json",
           '{"dependencies": {"foo": "1", "bar": "1.2", "baz": "1.2.3"}}')
    pins, unpinned = parse_package_json(tmp_path)
    unpinned_names = {u.name for u in unpinned}
    assert "foo" in unpinned_names
    assert "bar" in unpinned_names
    # a full major.minor.patch is a genuine pin and must NOT be flagged
    assert "baz" not in unpinned_names
    assert "baz" in {p.name for p in pins}


# ── regression: foundry.toml must be parsed as TOML, not regex-scraped ───────


def test_commented_out_solc_does_not_win_over_live_pin(tmp_path: Path) -> None:
    # A `# solc = "0.8.13"` comment above the live `solc = "0.8.26"` used to win
    # the regex scrape: the SBOM reported the wrong compiler and fabricated a
    # medium-severity 0.8.13 known-bug advisory in the client-facing artifact
    # for a build that never used it. (#2576)
    _write(tmp_path / "foundry.toml",
           '[profile.default]\nsrc = "src"\n'
           '# solc = "0.8.13" # pinned during the audit of the old release\n'
           'solc = "0.8.26"\n')
    sbom = run_sbom(tmp_path, {"chains": [{"name": "bsc"}]})

    assert sbom.compiler == "0.8.26" and sbom.compilerPinned
    assert not [a for a in sbom.advisoriesMatched if a.version == "0.8.13"]
    assert not any("0.8.16" in b for b in sbom.compilerKnownBugs)
    # ...and the real 0.8.26 PUSH0 analysis now runs.
    assert _push0(sbom)


def test_commented_out_evm_version_does_not_suppress_push0(
    tmp_path: Path,
) -> None:
    # A disabled `# evm_version = "paris"` line masqueraded as a live PUSH0
    # mitigation, suppressing the advisory for a build that really targets
    # cancun on a pre-Shanghai chain. (#2576)
    _write(tmp_path / "foundry.toml",
           '[profile.default]\nsolc = "0.8.26"\n'
           '# evm_version = "paris" # disabled, we target cancun now\n')
    sbom = run_sbom(tmp_path, {"chains": [{"name": "bsc"}]})

    matches = _push0(sbom)
    assert matches, "a commented-out evm_version must not mitigate PUSH0"
    assert matches[0].severity == "medium"


def test_commented_out_remappings_do_not_win(tmp_path: Path) -> None:
    # The first `remappings = [...]` the regex found won even when commented
    # out, so the SBOM recorded a remapping set the compiler never uses. (#2576)
    _write(tmp_path / "foundry.toml",
           '[profile.default]\n'
           '# remappings = ["@openzeppelin/=lib/openzeppelin-old/"]\n'
           'remappings = ["@openzeppelin/=lib/openzeppelin-contracts/"]\n')
    targets = {r.prefix: r.target for r in parse_remappings(tmp_path)}
    assert targets == {"@openzeppelin/": "lib/openzeppelin-contracts/"}


def test_malformed_foundry_toml_falls_back_to_regex_scrape(
    tmp_path: Path,
) -> None:
    # Graceful degradation: a foundry.toml tomllib rejects must still yield the
    # compiler pin via the historical scrape, not silently no pin. (#2576)
    _write(tmp_path / "foundry.toml",
           '[profile.default\nsolc = "0.8.24"\nevm_version = "paris"\n')
    version, pinned = detect_compiler(tmp_path)
    assert version == "0.8.24" and pinned is True
    sbom = run_sbom(tmp_path, {"chains": [{"name": "bsc"}]})
    assert not _push0(sbom), "the scraped evm_version=paris still mitigates"


# ── regression: a non-string lockfile version must not abort the phase ───────


def test_non_string_lock_version_does_not_crash(tmp_path: Path) -> None:
    # A JSON *number* for `version` in package-lock.json was copied verbatim
    # into DependencyPin.version and blew up _is_exact_pin with
    # `AttributeError: 'float' object has no attribute 'strip'`, so `audit-core
    # sbom` died with a traceback and wrote no sbom.json at all. (#2724)
    _write(tmp_path / "package.json",
           '{"dependencies": {"@openzeppelin/contracts": "^4.7.0"}}')
    _write(tmp_path / "package-lock.json",
           '{"packages": {"node_modules/@openzeppelin/contracts": '
           '{"version": 4.9, "integrity": 7}}}')
    sbom = run_sbom(tmp_path, {})
    oz = [d for d in sbom.directDependencies
          if d.name == "@openzeppelin/contracts"][0]
    # The unusable value is ignored; the declared range stands.
    assert oz.version == "^4.7.0" and oz.source == "npm"
    assert oz.integrity == ""


# ── regression: .gitmodules section boundaries ───────────────────────────────


def test_gitmodules_branch_before_path_stays_in_its_section(
    tmp_path: Path,
) -> None:
    # Key order inside a [submodule] section is not constrained by git. With
    # `branch` written before `path`, the branch was attributed to the PREVIOUS
    # submodule: forge-std was falsely reported as branch-tracking while
    # lib/solmate, the one that actually floats, was not flagged at all. (#2730)
    _write(tmp_path / ".gitmodules",
           '[submodule "lib/forge-std"]\n'
           '\tpath = lib/forge-std\n'
           '\turl = https://x\n'
           '[submodule "lib/solmate"]\n'
           '\tbranch = main\n'
           '\tpath = lib/solmate\n'
           '\turl = https://y\n')
    pins, unpinned = parse_submodules(tmp_path)

    assert [p.resolvedPath for p in pins] == ["lib/forge-std", "lib/solmate"]
    assert {(u.name, u.declared, u.reason) for u in unpinned} == {
        ("forge-std", "lib/forge-std", "unresolved-submodule-pin"),
        ("solmate", "lib/solmate", "unresolved-submodule-pin"),
        ("solmate", "main", "branch-submodule"),
    }


def test_unresolved_submodule_pin_is_explicitly_unpinned(tmp_path: Path) -> None:
    _write(tmp_path / ".gitmodules",
           '[submodule "lib/dep"]\n\tpath = lib/dep\n\turl = https://x\n')
    sbom = run_sbom(tmp_path, {})
    assert [(p.resolvedPath, p.version) for p in sbom.submodules] == [("lib/dep", "")]
    assert any(u.name == "dep" and u.reason == "unresolved-submodule-pin"
               for u in sbom.unpinned)


def test_push0_uses_each_projects_own_evm_version(tmp_path: Path) -> None:
    _write(tmp_path / "foundry.toml",
           '[profile.default]\nsolc = "0.8.22"\nevm_version = "paris"\n')
    _write(tmp_path / "src" / "Root.sol", "pragma solidity 0.8.22; contract R {}")
    _write(tmp_path / "member" / "foundry.toml",
           '[profile.default]\nsolc = "0.8.22"\nevm_version = "cancun"\n')
    _write(tmp_path / "member" / "src" / "Member.sol",
           "pragma solidity 0.8.22; contract M {}")

    sbom = run_sbom(tmp_path, {"chains": [{"name": "bsc"}]})
    matches = _push0(sbom)
    assert len(matches) == 1
    assert "project member" in matches[0].note
    assert "evmVersion=cancun" in matches[0].note


# ── regression: an unreadable package.json is not "no dependencies" ──────────


def test_bom_prefixed_package_json_is_parsed(tmp_path: Path) -> None:
    # npm accepts a UTF-8 BOM and Windows/VS Code-authored manifests carry one,
    # but json.loads choked on the decoded U+FEFF and the failure was swallowed
    # as "no dependencies" — the known-vulnerable OZ 4.9.3 pin was never
    # seen. (#2734)
    (tmp_path / "package.json").write_bytes(
        b'\xef\xbb\xbf{"dependencies": {"@openzeppelin/contracts": "4.9.3"}}')
    sbom = run_sbom(tmp_path, {})

    assert [d.name for d in sbom.directDependencies] == [
        "@openzeppelin/contracts"]
    assert any("GHSA-9vx6-7xxf-x967" in a.advisory
               for a in sbom.advisoriesMatched)


def test_unparseable_package_json_is_recorded_not_silently_empty(
    tmp_path: Path,
) -> None:
    # "empty ≠ clean": a manifest that failed to parse must not make the SBOM
    # affirmatively assert a dependency-free repo. (#2734)
    _write(tmp_path / "package.json", '{"dependencies": {"a": "1.0.0",}')
    sbom = run_sbom(tmp_path, {})

    assert sbom.directDependencies == []
    assert any(u.name == "package.json"
               and u.reason == "unparseable-manifest" for u in sbom.unpinned)
    assert "UNKNOWN, not empty" in sbom.notes


def test_unparseable_package_lock_is_recorded(tmp_path: Path) -> None:
    # Same rule for the lockfile: an unreadable package-lock.json leaves the
    # declared ranges unresolved, which must be stated, not implied. (#2734)
    _write(tmp_path / "package.json", '{"dependencies": {"a": "^1.0.0"}}')
    _write(tmp_path / "package-lock.json", "{not json")
    sbom = run_sbom(tmp_path, {})

    assert "UNRESOLVED" in sbom.notes


# ── regression: non-npm lockfiles must actually be read ─────────────────────


def test_yarn_lock_resolves_declared_range(tmp_path: Path) -> None:
    # yarn.lock was detected but never read, so the identical npm case was
    # advisory-matched while the yarn one was not — the advisory outcome flipped
    # purely on package-manager choice. 4.7.1 is inside GHSA-wprv's
    # [4.3.0, 4.7.2) range. (#2740)
    _write(tmp_path / "package.json",
           '{"dependencies": {"@openzeppelin/contracts": "^4.7.0"}}')
    _write(tmp_path / "yarn.lock",
           '"@openzeppelin/contracts@^4.7.0":\n'
           '  version "4.7.1"\n'
           '  resolved "https://registry.yarnpkg.com/x"\n')
    sbom = run_sbom(tmp_path, {})

    oz = [d for d in sbom.directDependencies
          if d.name == "@openzeppelin/contracts"][0]
    assert oz.version == "4.7.1" and oz.source == "yarn-locked"
    assert any("GHSA-wprv-93r4-jj2p" in a.advisory
               for a in sbom.advisoriesMatched)


def test_yarn_berry_lock_resolves_declared_range(tmp_path: Path) -> None:
    # yarn berry writes `name@npm:<range>` descriptors and `version: x`. (#2740)
    _write(tmp_path / "package.json",
           '{"dependencies": {"@openzeppelin/contracts": "^4.7.0"}}')
    _write(tmp_path / "yarn.lock",
           '"@openzeppelin/contracts@npm:^4.7.0":\n'
           '  version: 4.7.1\n'
           '  resolution: "@openzeppelin/contracts@npm:4.7.1"\n')
    sbom = run_sbom(tmp_path, {})

    oz = [d for d in sbom.directDependencies
          if d.name == "@openzeppelin/contracts"][0]
    assert oz.version == "4.7.1"


def test_pnpm_lock_resolves_declared_range(tmp_path: Path) -> None:
    # pnpm-lock.yaml was likewise detected and never read. (#2740)
    _write(tmp_path / "package.json",
           '{"dependencies": {"@openzeppelin/contracts": "^4.7.0"}}')
    _write(tmp_path / "pnpm-lock.yaml",
           "lockfileVersion: '6.0'\n\npackages:\n\n"
           "  /@openzeppelin/contracts@4.7.1:\n"
           "    resolution: {integrity: sha512-abc}\n"
           "    dev: false\n")
    sbom = run_sbom(tmp_path, {})

    oz = [d for d in sbom.directDependencies
          if d.name == "@openzeppelin/contracts"][0]
    assert oz.version == "4.7.1" and oz.source == "pnpm-locked"


def test_soldeer_lock_resolves_pins(tmp_path: Path) -> None:
    # soldeer.lock is TOML with a [[dependencies]] array. (#2740)
    _write(tmp_path / "package.json",
           '{"dependencies": {"@openzeppelin/contracts": "^4.7.0"}}')
    _write(tmp_path / "soldeer.lock",
           '[[dependencies]]\nname = "@openzeppelin/contracts"\n'
           'version = "4.7.1"\n')
    sbom = run_sbom(tmp_path, {})

    oz = [d for d in sbom.directDependencies
          if d.name == "@openzeppelin/contracts"][0]
    assert oz.version == "4.7.1" and oz.source == "soldeer-locked"


def test_ambiguous_yarn_entry_leaves_declared_range(tmp_path: Path) -> None:
    # Two versions of the same package and no descriptor match: guessing one
    # would fabricate (or hide) an advisory, so the declared range stands. Only
    # the resolved-but-unclaimed versions land as transitive components. (#2740)
    _write(tmp_path / "package.json", '{"dependencies": {"foo": "^1.0.0"}}')
    _write(tmp_path / "yarn.lock",
           '"foo@^2.0.0":\n  version "2.1.0"\n\n'
           '"foo@^3.0.0":\n  version "3.1.0"\n')
    sbom = run_sbom(tmp_path, {})

    foo = [d for d in sbom.directDependencies if d.name == "foo"][0]
    assert foo.version == "^1.0.0" and foo.source == "npm"


def test_binary_bun_lockfile_gap_is_recorded(tmp_path: Path) -> None:
    # bun.lockb cannot be read offline; the gap must be stated so an empty
    # resolution never reads as a clean, fully pinned tree. (#2740)
    _write(tmp_path / "package.json", '{"dependencies": {"foo": "^1.0.0"}}')
    (tmp_path / "bun.lockb").write_bytes(b"\x00\x01binary")
    sbom = run_sbom(tmp_path, {})

    assert "bun.lockb" in sbom.notes


# ── regression: transitive components must be recovered from the lockfile ────


def test_transitive_dependencies_are_collected_and_matched(
    tmp_path: Path,
) -> None:
    # OZ 4.9.3 installed transitively via some-sdk was invisible: the advisory
    # cross-reference spliced in a permanently empty transitiveDependencies
    # list even though the version sat in the lockfile already parsed. (#2744)
    _write(tmp_path / "package.json",
           '{"dependencies": {"some-sdk": "1.0.0"}}')
    _write(tmp_path / "package-lock.json",
           '{"packages": {"node_modules/some-sdk": {"version": "1.0.0"},'
           '"node_modules/@openzeppelin/contracts": {"version": "4.9.3"}}}')
    sbom = run_sbom(tmp_path, {})

    names = {d.name for d in sbom.transitiveDependencies}
    assert names == {"@openzeppelin/contracts"}
    assert any("GHSA-9vx6-7xxf-x967" in a.advisory
               for a in sbom.advisoriesMatched)


def test_transitive_dependencies_from_v1_lock_tree(tmp_path: Path) -> None:
    # npm v1 lockfiles nest the tree under `dependencies`. (#2744)
    _write(tmp_path / "package.json",
           '{"dependencies": {"some-sdk": "1.0.0"}}')
    _write(tmp_path / "package-lock.json",
           '{"dependencies": {"some-sdk": {"version": "1.0.0", '
           '"dependencies": {"@openzeppelin/contracts": '
           '{"version": "4.9.3"}}}}}')
    sbom = run_sbom(tmp_path, {})

    assert {(d.name, d.version) for d in sbom.transitiveDependencies} == {
        ("@openzeppelin/contracts", "4.9.3")}


# ── regression: a range-only pragma set must still flag an unpinned solc ─────


def test_range_only_pragmas_flag_unpinned_compiler(tmp_path: Path) -> None:
    # detect_compiler returned "" precisely when every pragma is a range, and
    # run_sbom gates the unpinned-compiler flag on a non-empty version — so a
    # build floating across every 0.8.x patch, exactly what this phase exists to
    # flag, produced no 'unpinned-compiler' entry at all. (#2749)
    _write(tmp_path / "contracts" / "A.sol",
           "pragma solidity ^0.8.0;\ncontract A {}")
    version, pinned = detect_compiler(tmp_path)
    assert version == "^0.8.0" and pinned is False

    sbom = run_sbom(tmp_path, {})
    assert any(u.name == "solc" and u.reason == "unpinned-compiler"
               for u in sbom.unpinned)


def test_no_solidity_sources_reports_no_compiler(tmp_path: Path) -> None:
    # Guard the other side: with no pragmas at all there is nothing to flag.
    # (#2749)
    _write(tmp_path / "package.json", "{}")
    sbom = run_sbom(tmp_path, {})
    assert sbom.compiler == ""
    assert not any(u.reason == "unpinned-compiler" for u in sbom.unpinned)


# ── regression: non-registry npm specs are not pins ─────────────────────────


def test_non_semver_specs_are_flagged_unpinned(tmp_path: Path) -> None:
    # A github:/git+/workspace:/file: spec carries no semver, so it fell through
    # the range grammar and was presented as a concrete pin — a branch-tracking
    # git dep resolves to a different commit on every install, the strongest
    # form of floating. (#2754)
    _write(tmp_path / "package.json", (
        '{"dependencies": {'
        '"solmate": "github:transmissions11/solmate#main",'
        '"gitdep": "git+https://github.com/a/b.git#main",'
        '"shorthand": "transmissions11/solmate",'
        '"alias": "npm:@openzeppelin/contracts@^4.9.0",'
        '"ws": "workspace:*",'
        '"local": "file:../vendor/foo",'
        '"empty": ""'
        '}}'
    ))
    _, unpinned = parse_package_json(tmp_path)
    reasons = {u.name: u.reason for u in unpinned}
    assert reasons == {
        "solmate": "git-url",
        "gitdep": "git-url",
        "shorthand": "git-url",
        "alias": "caret-range",
        "ws": "workspace-protocol",
        "local": "local-path",
        "empty": "wildcard",
    }


def test_sha_pinned_git_spec_is_not_flagged(tmp_path: Path) -> None:
    # A 40-hex commit ref IS an immutable pin — flagging it would be the false
    # alarm this module is meant to avoid. (#2754)
    sha = "a" * 40
    _write(tmp_path / "package.json",
           '{"dependencies": {"solmate": '
           f'"github:transmissions11/solmate#{sha}",'
           '"alias": "npm:@openzeppelin/contracts@4.9.4"}}')
    _, unpinned = parse_package_json(tmp_path)
    assert unpinned == []


# ── regression: provenance.json must actually be consumed ───────────────────


def test_provenance_fills_unresolved_submodule_pins(tmp_path: Path) -> None:
    # run_sbom accepted `provenance` and never read it, so the CLI's
    # --provenance flag and the MCP server's upstream read of provenance.json
    # were dead wiring: the submodule pin state Phase 0.2 already computed was
    # parsed and thrown away. (#2918)
    _write(tmp_path / ".gitmodules",
           '[submodule "lib/oz"]\n\tpath = lib/oz\n')
    provenance = {
        "submodules": [
            {"path": "lib/oz", "pinnedTo": "deadbeef", "verified": True},
            {"path": "lib/solady", "pinnedTo": "cafebabe", "verified": True},
        ],
        "vendoredDeps": [{"path": "lib/vendored-oz", "locallyModified": True}],
    }
    sbom = run_sbom(tmp_path, {}, provenance)

    pins = {p.resolvedPath: p.version for p in sbom.submodules}
    # git was unavailable here, so .gitmodules alone left lib/oz with no SHA.
    assert pins["lib/oz"] == "deadbeef"
    # ...and a submodule .gitmodules never named is still a component.
    assert pins["lib/solady"] == "cafebabe"
    assert any(u.name == "vendored-oz"
               and u.reason == "locally-modified-vendored"
               for u in sbom.unpinned)


def test_provenance_absent_or_malformed_is_a_no_op(tmp_path: Path) -> None:
    # Graceful degradation: a missing / malformed provenance block must not
    # raise or invent submodules. (#2918)
    _write(tmp_path / ".gitmodules",
           '[submodule "lib/oz"]\n\tpath = lib/oz\n')
    for prov in (None, {}, {"submodules": None, "vendoredDeps": None},
                 {"submodules": ["oops", {}]}):
        sbom = run_sbom(tmp_path, {}, prov)
        assert [p.resolvedPath for p in sbom.submodules] == ["lib/oz"]


# ── regression: one component per package, all declared sections read ───────


def test_package_listed_in_two_sections_is_one_component(
    tmp_path: Path,
) -> None:
    # A package declared in both dependencies and devDependencies appeared twice
    # in the inventory ("Direct Dependencies (2)" for one installed package) and
    # was resolved twice against the lockfile. (#3022)
    _write(tmp_path / "package.json",
           '{"dependencies": {"foo": "1.0.0"}, '
           '"devDependencies": {"foo": "1.0.0"}}')
    direct, _ = parse_package_json(tmp_path)
    assert [(d.name, d.version) for d in direct] == [("foo", "1.0.0")]


def test_peer_and_optional_dependencies_are_read(tmp_path: Path) -> None:
    # peerDependencies / optionalDependencies were never read at all, so their
    # floating ranges escaped the unpinned list. (#3022)
    _write(tmp_path / "package.json",
           '{"peerDependencies": {"peer": "^1.0.0"}, '
           '"optionalDependencies": {"opt": "~2.0.0"}}')
    direct, unpinned = parse_package_json(tmp_path)
    assert {d.name for d in direct} == {"peer", "opt"}
    assert {u.name: u.reason for u in unpinned} == {
        "peer": "caret-range", "opt": "tilde-range"}


def test_submodules_read_from_every_project_root(tmp_path: Path) -> None:
    """#3742, the SBOM half: `parse_submodules` was called on the repo root
    alone while every other part of the SBOM already read each project root, so
    a workspace whose `.gitmodules` lives in a member project reported
    `submodules: []` — the same root-only blind spot as `provenance_check`.
    """
    (tmp_path / "member").mkdir()
    (tmp_path / "member" / "foundry.toml").write_text(
        '[profile.default]\nsrc="src"\n')
    (tmp_path / "member" / "src").mkdir()
    (tmp_path / "member" / "src" / "A.sol").write_text("contract A {}")
    (tmp_path / "member" / ".gitmodules").write_text(
        '[submodule "lib/oz"]\n\tpath = lib/oz\n'
        "\turl = https://example.com/oz\n",
    )

    sbom = run_sbom(tmp_path, {})

    paths = [p.resolvedPath for p in sbom.submodules]
    assert paths == ["member/lib/oz"], paths
