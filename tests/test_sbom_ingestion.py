"""Focused tests for Phase 0.7 SBOM advisory cross-referencing (#892).

Covers the PUSH0 range logic (solc >= 0.8.20 vs the old exact-``0.8.20`` match)
and the offline dependency-advisory slice matched against resolved pins.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.models import AdvisoryMatch, Sbom
from audit_core.phases.p0_scoping.sbom_ingestion import run_sbom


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
