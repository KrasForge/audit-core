"""Tests for Phase 0.5 effort estimation — issue #1745.

Covers the false-PASS on an empty pre-scan with a Phase-1 fingerprint count,
input robustness against null/mistyped upstream JSON, the non-Solidity fallback
glob, the complexity-tier baseline, and the segment-table render label. The
happy-path multiplier/gate math lives in ``test_phase0_expansion.py``.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.models import EffortEstimate, EffortSegment
from audit_core.phases.p0_scoping.effort_estimation import (
    build_segments,
    run_effort_estimate,
)
from audit_core.render import render


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


# ── High: empty pre-scan + fingerprint must not false-PASS on 0 review-days ──


def test_empty_prescan_with_fingerprint_does_not_false_pass(tmp_path: Path) -> None:
    # #1745 High: inScope paths that don't resolve → pre-scan 0, but Phase 1
    # counted real code. The old model set reviewDaysTotal=0, calendar=0 and a
    # silent "pass". Now review-days derive flat from the fingerprint count and
    # a degraded-estimate lever is recorded.
    scope = {
        "inScope": ["src/DoesNotExist.sol"],  # resolves to zero files
        "engagement": {"startDate": "2026-07-01", "endDate": "2026-07-30"},
    }
    fingerprint = {"scope": {"nsloc": 5000}}
    est = run_effort_estimate(tmp_path, scope, fingerprint)
    assert est.nslocTotal == 5000
    assert est.nslocSource == "fingerprint"
    assert est.reviewDaysTotal == 10.0  # 5000 / 500 baseline, ×1.0
    assert est.calendarDaysNeeded > 0   # was 0.0 (false PASS) before the fix
    assert any("degraded estimate" in lever for lever in est.levers)


def test_empty_prescan_with_fingerprint_no_window_is_unknown(tmp_path: Path) -> None:
    # Same degraded path but without an engagement window: the gate must be
    # "unknown", never a false "pass" on zero calendar-days.
    est = run_effort_estimate(
        tmp_path, {"inScope": ["src/Nope.sol"]}, {"scope": {"nsloc": 2000}})
    assert est.reviewDaysTotal == 4.0
    assert est.coverageGate == "unknown"
    assert any("degraded estimate" in lever for lever in est.levers)


# ── Low 5: non-Solidity fallback glob resolves source ────────────────────────


def test_non_solidity_fallback_glob_finds_vyper(tmp_path: Path) -> None:
    # #1745: a Vyper target with no explicit inScope must not fall back to a
    # *.sol-only glob (which resolves nothing → the High false-PASS).
    _write(tmp_path / "src" / "Token.vy",
           "@external\ndef transfer(to: address, amount: uint256):\n"
           "    self.balances[to] += amount\n")
    scope = {"target": {"framework": "vyper"}}  # no inScope → fallback glob
    segs = build_segments(tmp_path, scope)
    assert segs
    assert sum(s.nsloc for s in segs) > 0


def test_non_solidity_fallback_glob_finds_rust_pack(tmp_path: Path) -> None:
    # Rust-based packs (solana/stylus/ink/cosmwasm) glob *.rs, not just soroban.
    _write(tmp_path / "src" / "lib.rs",
           "pub fn transfer(to: Pubkey) {\n    do_thing(to);\n}\n")
    scope = {"target": {"framework": "solana"}}
    segs = build_segments(tmp_path, scope)
    assert segs
    assert sum(s.nsloc for s in segs) > 0


# ── Medium 1: null / mistyped nested upstream JSON must degrade, not crash ────


def test_survives_null_target_engagement_and_fingerprint_scope(tmp_path: Path) -> None:
    # #1745 Medium: {"target": null, "engagement": null} + a null fingerprint
    # scope previously aborted with NoneType.get; must degrade gracefully.
    _write(tmp_path / "src" / "S.sol", "contract S { uint256 x; }")
    scope = {"target": None, "engagement": None, "inScope": ["src/S.sol"]}
    est = run_effort_estimate(tmp_path, scope, fingerprint={"scope": None})
    assert est.nslocSource == "pre-scan"  # null fp scope → 0 → pre-scan
    assert est.coverageGate == "unknown"  # null engagement → no window


def test_survives_null_selection_in_target_profile(tmp_path: Path) -> None:
    # #1745 Medium: target-profile {"selection": null} (present-but-null) must
    # not blow up _codebase_factors / build_segments on sel.get(...).
    _write(tmp_path / "src" / "S.sol", "contract S { uint256 x; }")
    segs = build_segments(
        tmp_path, {"inScope": ["src/S.sol"]}, {"selection": None})
    assert segs  # produced a segment without raising


def test_survives_scalar_target_profile(tmp_path: Path) -> None:
    # A scalar where target-profile should be a dict must be ignored.
    _write(tmp_path / "src" / "S.sol", "contract S { uint256 x; }")
    segs = build_segments(tmp_path, {"inScope": ["src/S.sol"]}, "not-a-dict")
    assert segs


# ── Medium 2: non-string dates and non-numeric nSLOC must degrade ────────────


def test_survives_non_string_engagement_dates(tmp_path: Path) -> None:
    # #1745 Medium: numeric dates previously hit `start[:10]` → TypeError.
    _write(tmp_path / "src" / "S.sol", "contract S { uint256 x; }")
    scope = {
        "inScope": ["src/S.sol"],
        "engagement": {"startDate": 20260101, "endDate": 20260130},
    }
    est = run_effort_estimate(tmp_path, scope)  # must not raise
    assert est.windowDays == 0
    assert est.coverageGate == "unknown"


def test_survives_non_numeric_fingerprint_nsloc(tmp_path: Path) -> None:
    # #1745 Medium: int("lots") previously raised ValueError.
    _write(tmp_path / "src" / "S.sol", "contract S { uint256 x; }")
    est = run_effort_estimate(
        tmp_path, {"inScope": ["src/S.sol"]},
        fingerprint={"scope": {"nsloc": "lots"}})
    assert est.nslocSource == "pre-scan"  # unparseable → 0 → pre-scan fallback


def test_float_fingerprint_nsloc_is_accepted(tmp_path: Path) -> None:
    # A float-serialized nSLOC should still be honored, not dropped.
    _write(tmp_path / "src" / "S.sol", "contract S { uint256 x; }")
    est = run_effort_estimate(
        tmp_path, {"inScope": ["src/S.sol"]},
        fingerprint={"scope": {"nsloc": 3000.0}})
    assert est.nslocSource == "fingerprint"
    assert est.nslocTotal == 3000


# ── Low 1/2: complexity-tier baseline ────────────────────────────────────────


def test_baseline_multiplier_is_standard_tier(tmp_path: Path) -> None:
    # #1745: a segment with no amplifying/reducing factors (×1.0) is the
    # standard-complexity baseline — not "trivial" as the old table returned.
    _write(tmp_path / "src" / "Plain.sol", "contract P { uint256 x; }")
    segs = build_segments(tmp_path, {"inScope": ["src/Plain.sol"]})
    assert segs[0].multiplier == 1.0
    assert segs[0].complexityTier == "standard"


def test_reduced_multiplier_is_trivial_tier(tmp_path: Path) -> None:
    # Below the ×1.0 baseline (fork + prior-audit discounts, floored at 0.5)
    # → "trivial" via the terminal return, agreeing with the table.
    _write(tmp_path / "src" / "S.sol", "contract S { uint256 x; }")
    tp = {"selection": {"forkedFromKnown": "x", "previousAuditsAvailable": True}}
    segs = build_segments(tmp_path, {"inScope": ["src/S.sol"]}, tp)
    assert segs[0].multiplier == 0.5
    assert segs[0].complexityTier == "trivial"


# ── Low 3: segment-table render label ────────────────────────────────────────


def test_render_segment_column_labeled_review_days() -> None:
    # #1745: EffortSegment.auditorDays holds review-days (pre-overhead); the
    # segment table must not mislabel that column "Auditor-days".
    est = EffortEstimate(nslocTotal=100)
    est.segments = [EffortSegment(name="core", nsloc=100, auditorDays=0.2)]
    md = render("effort-estimate.json", est.to_dict())
    assert "Review-days" in md  # segment column header, hyphenated


# ── regression: no-fingerprint empty pre-scan must not false-PASS (phase-0 review) ──


def test_empty_prescan_no_fingerprint_with_window_is_unknown(tmp_path: Path) -> None:
    # inScope paths that don't resolve AND no Phase-1 fingerprint → 0 review-days.
    # With a real engagement window the gate previously PASSed on 0 calendar-days
    # (a self-contradictory green-light); it must now be "unknown".
    scope = {
        "inScope": ["src/DoesNotExist.sol"],
        "engagement": {"startDate": "2026-07-01", "endDate": "2026-07-30"},
    }
    est = run_effort_estimate(tmp_path, scope)
    assert est.reviewDaysTotal == 0
    assert est.coverageGate == "unknown"
    assert any("no reviewable code" in lev for lev in est.levers)


def test_empty_prescan_no_scope_files_no_window_stays_unknown(tmp_path: Path) -> None:
    # Genuinely empty scope with no window → unknown (unchanged behavior).
    est = run_effort_estimate(tmp_path, {"inScope": []})
    assert est.coverageGate == "unknown"
