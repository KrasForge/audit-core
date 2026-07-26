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


# ── p0 review cluster: measurement soundness of the size and effort axes ─────


def test_tiny_segment_rounding_does_not_zero_the_fingerprint_estimate(
        tmp_path: Path) -> None:
    # A scope that mis-declares one 3-line stub against a Phase-1 count of 20 000
    # nSLOC used to round the single segment to 0.0 review-days *before* the
    # fingerprint rescale multiplied it, so a 20 000-nSLOC engagement was
    # green-lit on 0 calendar-days. The total must now track the authoritative
    # count. (#2609)
    _write(tmp_path / "src" / "S.sol", "contract S {\n uint256 x;\n uint256 y;\n}\n")
    scope = {
        "inScope": ["src/S.sol"],
        "engagement": {"startDate": "2026-07-01", "endDate": "2026-07-30"},
    }
    tp = {"selection": {"forkedFromKnown": "x", "previousAuditsAvailable": True}}
    est = run_effort_estimate(
        tmp_path, scope, {"scope": {"nsloc": 20000}}, target_profile=tp)
    assert est.nslocTotal == 20000
    assert est.reviewDaysTotal == 20.0  # 20000 × ×0.5 / 500, was 0.0
    assert est.coverageGate == "fail"   # 27.0 calendar-days vs 17.6 usable


def test_gate_never_passes_on_zero_review_days_via_the_fingerprint_path(
        tmp_path: Path) -> None:
    # The zero-work guard used to skip the fingerprint path entirely
    # (nslocSource != "fingerprint"), so a rescaled total of 0.0 review-days
    # cleared the window silently. A PASS on zero work is self-contradictory
    # whatever the nSLOC source. (#2609)
    _write(tmp_path / "src" / "S.sol", "contract S {\n uint256 x;\n uint256 y;\n}\n")
    scope = {
        "inScope": ["src/S.sol"],
        "engagement": {"startDate": "2026-07-01", "endDate": "2026-07-30"},
    }
    est = run_effort_estimate(tmp_path, scope, {"scope": {"nsloc": 1}})
    assert est.reviewDaysTotal == 0.0
    assert est.coverageGate == "unknown"  # was "pass"
    assert est.levers


def test_non_string_in_scope_entries_degrade_instead_of_raising(
        tmp_path: Path) -> None:
    # An object-shaped scope table ({"path": ...}) or a stray null/int in
    # inScope crashed the whole tool with `TypeError: unsupported operand
    # type(s) for /: 'PosixPath' and 'dict'` instead of writing a degraded
    # estimate; the usable string entries must still be measured. (#2612)
    _write(tmp_path / "src" / "A.sol", "contract A {\n uint256 x;\n uint256 y;\n}\n")
    scope = {"inScope": [{"path": "src/A.sol"}, None, 42, "src/A.sol"]}
    est = run_effort_estimate(tmp_path, scope)  # must not raise
    assert est.nslocTotal > 0
    assert est.nslocSource == "pre-scan"


def test_no_in_scope_and_sources_outside_the_fallback_dirs_is_not_a_pass(
        tmp_path: Path) -> None:
    # A monorepo whose Solidity lives under packages/protocol/contracts with a
    # scope that carries only the engagement window resolved zero files, and the
    # false-PASS guard fired only when inScope was declared — so the artifact was
    # a completely silent green-light on 0 nSLOC with no levers at all. (#2615)
    _write(tmp_path / "packages" / "protocol" / "contracts" / "V.sol",
           "contract V { uint256 x; }")
    scope = {"engagement": {"startDate": "2026-07-01", "endDate": "2026-07-30"}}
    est = run_effort_estimate(tmp_path, scope)
    assert est.nslocTotal == 0
    assert est.coverageGate == "unknown"  # was "pass"
    assert any("no inScope declared" in lev for lev in est.levers)


def test_open_ended_end_date_does_not_overflow(tmp_path: Path) -> None:
    # The day-by-day weekday walk stepped past date.max on the common open-ended
    # sentinel endDate "9999-12-31" and raised an unhandled OverflowError, so no
    # effort-estimate.json was written at all for a schema-valid scope. (#2786)
    _write(tmp_path / "src" / "S.sol", "contract S { uint256 x; }")
    scope = {
        "inScope": ["src/S.sol"],
        "engagement": {"startDate": "2026-01-01", "endDate": "9999-12-31"},
    }
    est = run_effort_estimate(tmp_path, scope)  # must not raise
    assert est.windowBusinessDays > 2_000_000
    assert est.coverageGate in ("pass", "unknown")


def test_business_days_closed_form_matches_the_inclusive_window() -> None:
    # The O(1) replacement must preserve the inclusive Mon–Fri semantics the
    # docstring states, including partial trailing weeks. (#2786)
    from audit_core.phases.p0_scoping.effort_estimation import _business_days

    def biz(start: str, end: str) -> int:
        return _business_days({"engagement": {"startDate": start, "endDate": end}})

    assert biz("2026-07-06", "2026-07-06") == 1   # a single Monday
    assert biz("2026-07-11", "2026-07-12") == 0   # Sat + Sun only
    assert biz("2026-07-06", "2026-07-10") == 5   # one full working week
    assert biz("2026-07-01", "2026-07-30") == 22
    assert biz("2026-07-06", "2026-07-19") == 10  # two full weeks


def test_directory_entry_in_scope_is_expanded(tmp_path: Path) -> None:
    # Competition scope tables list directories, and `inScope: ["src"]` was
    # silently dropped by the later is_file() gate — the whole staffing model
    # returned 0 nSLOC for a repo whose code was sitting right there. (#2794)
    _write(tmp_path / "src" / "core" / "A.sol",
           "contract A {\n uint256 x;\n uint256 y;\n}\n")
    est = run_effort_estimate(tmp_path, {"inScope": ["src"]})
    assert est.nslocTotal > 0
    assert est.segments


def test_flat_and_nested_layouts_score_the_same(tmp_path: Path) -> None:
    # `_segment_key`'s two branches both returned parts[0], so a file directly
    # under src/ became its own single-file segment: byte-identical code scored
    # ×2.0 twice when flat and ×4.0 once when nested, doubling the estimate on a
    # pure directory move. (#2799)
    asm = "contract V {\n" + "".join(
        f" function f{i}() external {{ assembly {{ mstore(0,{i}) }} }}\n"
        for i in range(50)) + "}\n"
    math = "contract M {\n" + "".join(
        f" function g{i}() external {{ uint256 y = mulDiv(a,b,{i}); }}\n"
        for i in range(50)) + "}\n"

    flat = tmp_path / "flat"
    _write(flat / "src" / "V.sol", asm)
    _write(flat / "src" / "M.sol", math)
    est_flat = run_effort_estimate(flat, {"inScope": ["src/V.sol", "src/M.sol"]})

    nested = tmp_path / "nested"
    _write(nested / "src" / "core" / "V.sol", asm)
    _write(nested / "src" / "core" / "M.sol", math)
    est_nested = run_effort_estimate(
        nested, {"inScope": ["src/core/V.sol", "src/core/M.sol"]})

    assert est_flat.nslocTotal == est_nested.nslocTotal
    assert est_flat.reviewDaysTotal == est_nested.reviewDaysTotal


def test_vyper_hash_comments_are_not_counted_as_code(tmp_path: Path) -> None:
    # The Phase-1 counter only strips // and /* */, so every `#` line and the
    # docstring of a Vyper source the fallback glob deliberately reaches was
    # billed as reviewable code — a 17× overstatement of the size axis. (#2807)
    comments = "\n".join(f"# comment {i}" for i in range(100))
    _write(tmp_path / "src" / "Token.vy",
           f'"""\n@title Token\n"""\n{comments}\n'
           "@external\ndef transfer():\n    pass\n")
    est = run_effort_estimate(tmp_path, {"target": {"framework": "vyper"}})
    assert est.nslocTotal == 3  # @external + def + pass, was 106


def test_func_semicolon_comments_are_not_counted_as_code(tmp_path: Path) -> None:
    # Same for TON FunC, whose line comment is `;;`. (#2807)
    comments = "\n".join(f";; comment {i}" for i in range(50))
    _write(tmp_path / "src" / "m.fc", f"{comments}\n() main() {{ }}\n")
    est = run_effort_estimate(tmp_path, {"target": {"framework": "ton"}})
    assert est.nslocTotal == 1  # was 51


def test_adding_in_scope_code_never_lowers_the_estimate(tmp_path: Path) -> None:
    # Rounding each segment to 2 dp before the fp/prescan rescale amplified the
    # residual by the scale factor: 3 nSLOC in scope estimated 16.67 days while
    # 5 nSLOC estimated 10.0 — strictly more in-scope code produced a 40%
    # *smaller* number. (#2813)
    fingerprint = {"scope": {"nsloc": 5000}}
    _write(tmp_path / "src" / "core" / "A.sol",
           "contract A {\n uint256 x;\n uint256 y;\n}\n")
    _write(tmp_path / "src" / "core" / "B.sol", "contract B {\n uint256 z;\n}\n")
    one = run_effort_estimate(
        tmp_path, {"inScope": ["src/core/A.sol"]}, fingerprint)
    two = run_effort_estimate(
        tmp_path, {"inScope": ["src/core/A.sol", "src/core/B.sol"]}, fingerprint)
    assert two.reviewDaysTotal >= one.reviewDaysTotal
    assert one.reviewDaysTotal == 10.0  # 5000 / 500 at ×1.0, was 16.67


def test_english_prose_does_not_fire_the_novel_crypto_multiplier(
        tmp_path: Path) -> None:
    # `pairing` was unanchored and `Verifier` matched case-insensitively, so
    # "repairing the accounting bug" in a comment — or a plain ECDSA
    # SignatureVerifier — scored ×3.0, the largest amplifier in the model, and
    # tripled the segment's review-days off an English participle. (#2819)
    _write(tmp_path / "src" / "core" / "Vault.sol",
           "contract SignatureVerifier {\n"
           "    // TODO: repairing the accounting bug before launch\n"
           "    // despairing about gas costs\n"
           "    uint256 total;\n}\n")
    segs = build_segments(tmp_path, {"inScope": ["src/core/Vault.sol"]})
    assert "novel-crypto-zk" not in segs[0].factors
    assert segs[0].multiplier == 1.0


def test_complexity_signals_ignore_commented_out_code(tmp_path: Path) -> None:
    # Multipliers are meant to reflect code, not prose: a factor mentioned only
    # in a comment must not amplify the review-day budget. (#2819)
    _write(tmp_path / "src" / "core" / "Plain.sol",
           "contract Plain {\n"
           "    // we removed the assembly { mstore(0,1) } block last week\n"
           "    uint256 total;\n}\n")
    segs = build_segments(tmp_path, {"inScope": ["src/core/Plain.sol"]})
    assert segs[0].factors == []
    assert segs[0].multiplier == 1.0


def test_real_zk_verifiers_still_score_novel_crypto(tmp_path: Path) -> None:
    # The anchoring must not blind the detector to genuine ZK code. (#2819)
    _write(tmp_path / "src" / "core" / "Z.sol",
           "contract Groth16Verifier {\n"
           "    function verifyProof(uint256[8] calldata p) external {}\n}\n")
    segs = build_segments(tmp_path, {"inScope": ["src/core/Z.sol"]})
    assert "novel-crypto-zk" in segs[0].factors
    assert segs[0].multiplier == 3.0


def test_in_scope_entries_escaping_the_repo_are_skipped(tmp_path: Path) -> None:
    # `repo / "/etc/passwd"` normalizes to /etc/passwd, which passed is_file()
    # and was read, regex-scanned and emitted as a segment named "/". (#2825)
    repo = tmp_path / "repo"
    _write(repo / "src" / "A.sol", "contract A {\n uint256 x;\n}\n")
    _write(tmp_path / "outside" / "X.sol", "contract X {\n uint256 y;\n}\n")
    scope = {"inScope": ["/etc/passwd", "../outside/X.sol", "src/A.sol"]}
    est = run_effort_estimate(repo, scope)
    assert [s.name for s in est.segments] == ["root"]  # was also a "/" segment
    assert est.nslocTotal == 3  # only src/A.sol


def test_complexity_scan_read_is_capped(tmp_path: Path, monkeypatch) -> None:
    # `read_text()` had no size cap, so an in-repo multi-GB blob (or a symlink to
    # one) listed in inScope was slurped whole into memory. (#2825)
    from audit_core.phases.p0_scoping import effort_estimation as ee

    monkeypatch.setattr(ee, "_MAX_READ_BYTES", 40)
    _write(tmp_path / "src" / "Big.sol",
           "contract Big {\n" + "    uint256 padpadpadpad;\n" * 20
           + "    function f() external { assembly { mstore(0,1) } }\n}\n")
    segs = ee.build_segments(tmp_path, {"inScope": ["src/Big.sol"]})
    assert "inline-assembly" not in segs[0].factors  # beyond the cap


def test_window_days_is_inclusive_like_window_business_days(
        tmp_path: Path) -> None:
    # A single-day engagement reported windowDays=0 next to
    # windowBusinessDays=1 — two contradictory numbers in the client-facing
    # terms rules_of_engagement reads side by side. (#3032)
    _write(tmp_path / "src" / "S.sol", "contract S { uint256 x; }")
    scope = {
        "inScope": ["src/S.sol"],
        "engagement": {"startDate": "2026-07-06", "endDate": "2026-07-06"},
    }
    est = run_effort_estimate(tmp_path, scope)
    assert est.windowDays == 1
    assert est.windowBusinessDays == 1


def test_negative_overhead_is_clamped(tmp_path: Path) -> None:
    # `--overhead -2` (argparse has no bounds) produced negative auditor-days and
    # calendar-days, so the gate PASSed any window silently and the report
    # printed "review × -1.00". (#3037)
    body = "\n".join(f"    uint256 v{i} = mulDiv(a,b,c);" for i in range(600))
    _write(tmp_path / "src" / "Big.sol",
           f"contract Big {{\n function f() external {{\n{body}\n }}\n}}\n")
    scope = {
        "inScope": ["src/Big.sol"],
        "engagement": {"startDate": "2026-07-01", "endDate": "2026-07-02"},
    }
    est = run_effort_estimate(tmp_path, scope, overhead=-2.0)
    assert est.overheadFraction == 0.0
    assert est.auditorDaysTotal >= est.reviewDaysTotal > 0
    assert est.calendarDaysNeeded > 0
    assert est.coverageGate == "fail"  # was a silent "pass" on negative days


def test_output_dir_writes_a_human_readable_segment_digest(tmp_path: Path) -> None:
    # `output_dir` was accepted, passed by both wrappers, and never read — no
    # digest was written and nothing marked the argument as a deliberate no-op,
    # so an auditor got only the JSON and a maintainer got no signal either way.
    # It now writes the raw segment digest the sibling 0.B runner writes. (#3122)
    repo = tmp_path / "repo"
    _write(repo / "src" / "core" / "Vault.sol",
           "contract Vault {\n uint256 x;\n"
           " function f() external { assembly { mstore(0,1) } }\n}\n")
    out = tmp_path / "audit-output" / "p0_scoping"
    scope = {
        "inScope": ["src/core"],
        "engagement": {"startDate": "2026-07-01", "endDate": "2026-07-30"},
    }
    est = run_effort_estimate(repo, scope, output_dir=out)

    digest = out / "raw" / "effort-estimate-summary.txt"
    assert digest.is_file()  # nothing was written at all before the fix
    text = digest.read_text()
    assert "core" in text                       # the segment name
    assert "inline-assembly" in text            # the factor that drove ×2.0
    assert str(est.nslocTotal) in text
    assert est.coverageGate.upper() in text


def test_output_dir_is_documented_as_a_parameter() -> None:
    # The Parameters block documented every argument except `output_dir`, so the
    # docstring itself was the reason a maintainer could not tell whether the
    # argument was inert on purpose. (#3122)
    doc = run_effort_estimate.__doc__ or ""
    assert "output_dir:" in doc


def test_unwritable_output_dir_still_returns_the_estimate(
        tmp_path: Path, monkeypatch) -> None:
    # The digest is ancillary: an output dir that cannot be written must degrade
    # to "no digest", never throw the computed estimate away. (#3122)
    from audit_core.phases.p0_scoping import effort_estimation as ee

    def _boom(*_a, **_kw):
        raise OSError("read-only file system")

    monkeypatch.setattr(ee, "save_raw", _boom)
    _write(tmp_path / "src" / "S.sol", "contract S {\n uint256 x;\n}\n")
    est = ee.run_effort_estimate(
        tmp_path, {"inScope": ["src/S.sol"]}, output_dir=tmp_path / "out")
    assert est.nslocTotal == 3


def test_digest_omits_the_factor_list_when_a_segment_has_none(
        tmp_path: Path) -> None:
    # A plain segment must not render a dangling empty "()" in the digest — the
    # raw file is read by hand, so it has to stay scannable. (#3122)
    out = tmp_path / "p0"
    _write(tmp_path / "src" / "Plain.sol", "contract Plain {\n uint256 x;\n}\n")
    run_effort_estimate(tmp_path, {"inScope": ["src/Plain.sol"]}, output_dir=out)
    text = (out / "raw" / "effort-estimate-summary.txt").read_text()
    assert "()" not in text
