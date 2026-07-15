"""Focused tests for Phase 0.7 SBOM advisory cross-referencing (#892).

Covers the PUSH0 range logic (solc >= 0.8.20 vs the old exact-``0.8.20`` match)
and the offline dependency-advisory slice matched against resolved pins.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

from audit_core.models import AdvisoryMatch, Sbom
from audit_core.phases.p0_scoping.sbom_ingestion import (
    parse_package_json,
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
    # null / list / scalar / string top level → degrade to no direct deps.
    for body in ("null", "[1]", "5", '"str"'):
        _write(tmp_path / "package.json", body)
        direct, unpinned = parse_package_json(tmp_path)
        assert direct == [] and unpinned == []
        # Full pipeline must survive the same malformed manifest.
        sbom = run_sbom(tmp_path, {})
        assert sbom.directDependencies == []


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
