"""Phase 5D sim-harness regressions (posture B/C)."""

from __future__ import annotations

from audit_core.phases.p5_dynamic_analysis import sim_harness as sh

# ── Phase 5 review: sim-harness regressions ──────────────────────────────


def test_harness_lands_where_forge_compiles_it(tmp_path):
    # Foundry only compiles src/test/script, so a harness under the audit output
    # dir was never discovered: posture B's `forge test --match-path` matched
    # nothing and forkValidation was structurally always "unknown"/degraded,
    # whatever the target. (#2276)
    repo = tmp_path / "repo"
    repo.mkdir()
    rel = sh._write_sim_harness(
        {"id": "first-mover-exit", "bugClass": "22.4", "actors": 3,
         "honestPayoff": 0.4, "adversarialPayoff": 0.9, "title": "bank run"},
        repo, repo / "audit-output", "Vault")
    assert rel == "test/audit-core/sim-harnesses/first-mover-exit.t.sol"
    assert (repo / rel).is_file()


def test_unwired_harness_is_skipped_not_asserted(tmp_path):
    # Every race body asserts `assertLe(adversarial, honest)` over compile-time
    # constants copied from the abstract engine — and a strategy is only
    # surfaced when adversarial > honest — so the assertion failed by
    # construction and posture B recorded `reproduced`: target evidence derived
    # from numbers that never touched the target. (#2275)
    repo = tmp_path / "repo"
    repo.mkdir()
    rel = sh._write_sim_harness(
        {"id": "auction-gaming", "bugClass": "22.9",
         "honestPayoff": 0.4, "adversarialPayoff": 0.9, "title": "snipe"},
        repo, repo / "audit-output", "Auction")
    code = (repo / rel).read_text()
    assert "bool internal constant WIRED_TO_TARGET = false;" in code
    # An early `return`, not `vm.skip`: that landed in forge-std ~v1.7, and
    # v1.4.0 is the newest release compatible with a `pragma solidity =0.8.7`
    # target — so the emitted harness could not compile, and because it lands
    # inside the target's `test` tree it took the whole workspace down with it.
    # (#3423)
    assert "vm.skip" not in code
    assert "if (!WIRED_TO_TARGET) {" in code
    # the guard sits inside the test function, before the assertion
    body = code.split("function test_")[1]
    assert body.index("WIRED_TO_TARGET") < body.index("assertLe")
    assert body.index("return;") < body.index("assertLe")


def test_unwired_sentinel_is_not_read_as_reproduction():
    # Belt-and-braces for a forge-std without `vm.skip`, where the guard would
    # surface as a failure and be read as "reproduced". (#2275)
    assert sh.parse_validation_output(
        "[FAIL. Reason: audit-core sim-harness not wired to the target]"
    ) == "unknown"
    assert sh.parse_validation_output(
        "[FAIL. Reason: 22.9 auction-gaming reproduces]") == "reproduced"


def test_the_harness_compiles_on_a_forge_std_without_vm_skip(tmp_path):
    """`grep -c "function skip" lib/forge-std/src/Vm.sol` was 0 on the target.

    The generated file used `vm.skip`, so every subsequent `forge build` in the
    workspace failed with `Error (9582): Member "skip" not found` — including
    the invariant suite this phase depends on. (#3423)
    """
    repo = tmp_path / "repo"
    repo.mkdir()
    rel = sh._write_sim_harness(
        {"id": "first-mover-exit", "bugClass": "22.4",
         "honestPayoff": 0.2, "adversarialPayoff": 0.8, "title": "run"},
        repo, repo / "audit-output", "Vault")
    code = (repo / rel).read_text()
    # Nothing from the post-1.4 forge-std surface.
    for cheat in ("vm.skip", "vm.assume(", "vm.pauseGasMetering"):
        assert cheat not in code
    # …and the fabricated source layout is gone: a path that was never checked
    # reads as one that was.
    assert '"../../../src/' not in code


def test_the_unwired_log_line_matches_what_the_parser_looks_for():
    # The guard emits the sentinel and the ingestion reads it, so a harness that
    # runs unwired resolves to `unknown` rather than to a verdict.
    assert sh._UNWIRED_SENTINEL in sh._UNWIRED_GUARD
    assert sh.parse_validation_output(
        f"[PASS] test_x() ... {sh._UNWIRED_SENTINEL}") == "unknown"
