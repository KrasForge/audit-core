"""Tests for the aggregate scan runner (#456)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.scan_all import (
    fold_into_static_analysis,
    registered_tools,
    run_findings,
)

# A contract that trips several different passes at once.
MULTI = """
pragma solidity ^0.7.0;

contract Bad {
    address public owner;
    mapping(address => uint256) public credit;

    function setOwner(address o) external {
        owner = o;
    }

    function draw() external view returns (uint256) {
        return uint256(block.prevrandao) % 10;
    }

    function pay(address to, uint256 amount) external {
        to.transfer(amount);
    }
}
"""


def test_registry_covers_expected_tools():
    tools = registered_tools()
    for expected in (
        "oracle-scan", "arithmetic-scan", "access-scan", "proxy-scan",
        "dos-scan", "mev-scan", "lowlevel-scan", "randomness-scan", "vault-scan",
        "governance-scan", "bridge-scan", "gas-scan", "validation-scan",
        "nft-scan", "emergency-scan", "ethvalue-scan",
        "storage-scan", "encoding-scan", "rounding-scan", "token-scan",
        "signature-scan",
    ):
        assert expected in tools
    # no duplicate runs
    assert len(tools) == len(set(tools))


# Detector modules that expose scan_findings() but are DELIBERATELY not in
# _PASSES. scan_all is a curated zero-false-positive vulnerability sweep
# (tests/test_evm_precision.py asserts zero findings on clean contracts), so:
#   * vyper_scan          — targets .vy, which the Solidity gatherer never yields
#   * code_hygiene_scan   — informational hygiene (magic numbers, evaluation
#   * process_defect_scan   order, missing NatSpec) that fires on clean idiomatic
#                           Solidity; opt-in standalone passes, not aggregated.
#   * pause_coverage_scan — advisory: a permissionless value path left unpaused is
#                           often intentional (users withdrawing their own funds
#                           while paused), indistinguishable at the source level
#                           from a forgotten guard; opt-in standalone.
#   * spec_conformance_scan — advisory spec-conformance review seeds (NatSpec-vs-
#                           code access contradictions, requirement TODOs): leads
#                           for a human review, not confirmed vulns; opt-in.
#   * conservation_scan   — sound-analysis passes (semantics track, ADR-006 G2/G3):
#   * effect_scan           they classify proven-safe/violable/unknown and emit the
#                           violable/unknown set as review leads for p3/p4, not
#                           zero-FP confirmed vulns; opt-in standalone, folded into
#                           static-analysis via fold_into_static_analysis, not the
#                           curated scan_all aggregate.
#   * interval_scan       — the same semantics-track category as the two above:
#                           an abstract-interpretation pass (K2) whose verdicts
#                           are proven-safe / violable / unknown over an interval
#                           domain. #3079/#3080 asked for it on the CLI/MCP
#                           surface so its verdicts reach static-analysis.json —
#                           which is not the same as joining the curated zero-FP
#                           aggregate, where an "unknown" would read as a
#                           confirmed vuln. Opt-in standalone.
_INTENTIONALLY_UNREGISTERED = {
    "vyper_scan", "code_hygiene_scan", "process_defect_scan", "pause_coverage_scan",
    "spec_conformance_scan", "conservation_scan", "effect_scan", "interval_scan",
}


def test_scan_findings_modules_registration_is_accounted_for():
    """Guard: every ``*_scan.py`` with a ``scan_findings()`` is either wired into
    ``_PASSES`` or explicitly listed as an intentional exclusion.

    This makes the curated boundary of ``scan_all`` explicit and regression-safe:
    a brand-new vulnerability detector that is forgotten from ``_PASSES`` fails
    here (it is neither registered nor allowlisted), while the deliberate
    hygiene/vyper exclusions stay pinned with their rationale above — so nobody
    "fixes" the aggregate by wiring the noisy hygiene passes back in and
    breaking the zero-FP precision floor.
    """
    import pathlib

    import audit_core.phases.p3_automated_triage as p3pkg
    from audit_core.phases.p3_automated_triage.scan_all import (
        _DEMOTED_PASSES,
        _PASSES,
    )

    pkg_dir = pathlib.Path(p3pkg.__file__).resolve().parent
    with_scan_findings = {
        f.stem
        for f in pkg_dir.glob("*_scan.py")
        if any(ln.startswith("def scan_findings")
               for ln in f.read_text().splitlines())
    }
    registered = {mod for _tool, mod, fn in _PASSES + _DEMOTED_PASSES
                  if fn == "scan_findings"}

    unaccounted = with_scan_findings - registered - _INTENTIONALLY_UNREGISTERED
    assert not unaccounted, (
        "detector modules with scan_findings() neither registered in "
        f"scan_all._PASSES nor allowlisted as intentional: {sorted(unaccounted)}"
    )
    # Keep the allowlist honest: every pinned exclusion must still exist and be
    # genuinely absent from _PASSES (else drop it from the allowlist).
    assert _INTENTIONALLY_UNREGISTERED <= with_scan_findings, (
        "stale allowlist entries (no such scan_findings module): "
        f"{sorted(_INTENTIONALLY_UNREGISTERED - with_scan_findings)}"
    )
    assert not (_INTENTIONALLY_UNREGISTERED & registered), (
        "allowlisted module is actually registered — remove it from the "
        f"exclusion list: {sorted(_INTENTIONALLY_UNREGISTERED & registered)}"
    )


def test_passes_exclusion_note_matches_the_pinned_allowlist():
    """The ``_PASSES`` exclusion NOTE is the comment an auditor reads to learn why a
    detector is absent from the curated aggregate, so it must name exactly the set
    this guard pins: it silently omitted ``conservation_scan``/``effect_scan`` and
    closed by citing ``test_every_scan_findings_module_is_registered``, a test that
    exists nowhere in the repo — a dead pointer to the guard. (#2739)
    """
    import pathlib
    import re

    import audit_core.phases.p3_automated_triage.scan_all as scan_all

    src = pathlib.Path(scan_all.__file__).resolve()
    lines = src.read_text().splitlines()
    start = next(
        i for i, ln in enumerate(lines) if ln.startswith("# NOTE: a few source-level"))
    end = next(
        (i for i in range(start, len(lines)) if not lines[i].startswith("#")),
        len(lines))
    note = "\n".join(lines[start:end])

    missing = sorted(m for m in _INTENTIONALLY_UNREGISTERED if m not in note)
    assert not missing, (
        "exclusion NOTE in scan_all.py does not name every pinned exclusion: "
        f"{missing}")

    # Every test the NOTE cites must actually exist — either as a test module under
    # tests/ or as a function in this one. A pointer to a nonexistent test reads as
    # a guarantee that nothing guards.
    tests_dir = pathlib.Path(__file__).resolve().parent
    dangling = sorted(
        name for name in set(re.findall(r"\btest_[a-z0-9_]+", note))
        if name not in globals() and not (tests_dir / f"{name}.py").exists())
    assert not dangling, (
        f"exclusion NOTE cites tests that do not exist: {dangling}")


def test_every_doc_that_lists_the_standalone_passes_lists_all_of_them():
    """The exclusion list is restated in prose an auditor reads to decide what
    still has to be run, and every hand-maintained copy has drifted: the p3
    skill said seven while nine were excluded, `docs/pipeline/phases.md` said six, and
    `docs/architecture/tool-surfaces.md` said nine but with a different nine.

    The derived set (`phase_surface.SCAN_ALL_STANDALONE`, subtracted from the
    live `p3-scan:*` surface) is the only source of truth. A restating document
    must name every member of it. The p3 SKILL.md copy is no longer hand-written
    at all -- it is a generated block -- and this catches the rest.
    """
    import pathlib

    from audit_core.phase_surface import SCAN_ALL_STANDALONE

    root = pathlib.Path(__file__).resolve().parents[1]
    docs = {
        "docs/pipeline/phases.md": "Standalone (not in `scan_all`)",
        "docs/architecture/tool-surfaces.md": "standalone passes",
        ".claude/skills/p3-triage/SKILL.md": "not exhaustive",
    }
    for rel, anchor in docs.items():
        text = (root / rel).read_text(encoding="utf-8")
        assert anchor in text, f"{rel} no longer restates the exclusion list"
        # The paragraph that restates it: from the anchor to the next blank line
        # in prose, or the end of the table row.
        start = text.index(anchor)
        para = text[start:start + 1400]
        for name in SCAN_ALL_STANDALONE:
            dashed = name.replace("_", "-")
            assert name in para or dashed in para, (
                f"{rel} restates the standalone-pass list without {name}; "
                "regenerate/update it from phase_surface.SCAN_ALL_STANDALONE"
            )


def test_run_findings_returns_one_entry_per_pass():
    results = run_findings([("Bad.sol", MULTI)])
    assert len(results) == len(registered_tools())
    tools = {t for t, _ in results}
    assert tools == set(registered_tools())


def test_multibug_fixture_trips_several_passes():
    results = dict(run_findings([("Bad.sol", MULTI)], include_demoted=True))
    # pragma ^0.7.0 -> floating + outdated
    assert any(f.detector == "floating-pragma" for f in results["pragma-scan"])
    # block.prevrandao % -> weak randomness
    assert any(f.detector == "weak-randomness" for f in results["randomness-scan"])
    # to.transfer(amount) -> fixed-gas stipend
    assert any(f.detector == "fixed-gas-stipend" for f in results["gas-scan"])
    # setOwner stores an address with no zero check
    assert any(
        f.detector == "missing-zero-address-check"
        for f in results["validation-scan"])


def test_fold_appends_every_pass_run():
    results = run_findings([("Bad.sol", MULTI)])
    data = fold_into_static_analysis(None, results)
    tools = {r["tool"] for r in data["runs"]}
    assert tools == set(registered_tools())


def test_fold_preserves_existing_runs():
    existing = {"runs": [
        {"tool": "slither", "command": "", "pathFilters": [], "findings": []}]}
    data = fold_into_static_analysis(existing, run_findings([("Bad.sol", MULTI)]))
    assert any(r["tool"] == "slither" for r in data["runs"])


# --- per-pass error isolation (#1862) -------------------------------------


def test_one_raising_pass_does_not_abort_the_aggregate(monkeypatch):
    """A single pass that raises must degrade to an empty run, not sink the
    whole aggregate: every other pass still runs and the one-entry-per-pass
    shape is preserved."""
    import audit_core.phases.p3_automated_triage.scan_all as scan_all

    # Point the very first pass at a module/function that blows up on call,
    # leaving the rest of _PASSES untouched.
    boom_tool = scan_all._PASSES[0][0]

    def _boom(_sources):
        raise RuntimeError("detonate")

    real_import = scan_all.import_module

    def fake_import(name):
        mod = real_import(name)
        if name.endswith(scan_all._PASSES[0][1]):
            class _Shim:
                scan_findings = staticmethod(_boom)
                token_findings = staticmethod(_boom)
                signature_findings = staticmethod(_boom)
            return _Shim
        return mod

    monkeypatch.setattr(scan_all, "import_module", fake_import)

    results = scan_all.run_findings([("Bad.sol", MULTI)])

    # Same number of entries, same tool set — nothing dropped.
    assert len(results) == len(registered_tools())
    assert {t for t, _ in results} == set(registered_tools())
    # The detonating pass degraded to an empty run...
    by_tool = dict(results)
    assert by_tool[boom_tool] == []
    # ...while an unrelated pass still produced its findings.
    assert any(f.detector == "weak-randomness" for f in by_tool["randomness-scan"])


def test_import_failure_of_one_pass_is_isolated(monkeypatch):
    """An ImportError raised while resolving a pass's module is contained the
    same way a runtime crash is."""
    import audit_core.phases.p3_automated_triage.scan_all as scan_all

    boom_tool = scan_all._PASSES[0][0]
    boom_mod = scan_all._PASSES[0][1]
    real_import = scan_all.import_module

    def fake_import(name):
        if name.endswith(boom_mod):
            raise ImportError("no such module")
        return real_import(name)

    monkeypatch.setattr(scan_all, "import_module", fake_import)

    results = dict(scan_all.run_findings([("Bad.sol", MULTI)]))
    assert results[boom_tool] == []
    assert set(results) == set(registered_tools())


def test_a_demoted_pass_leaves_the_sweep_and_keeps_its_reason():
    from audit_core.phases.p3_automated_triage.scan_all import _DEMOTED_PASSES, DEMOTED

    names = {tool for tool, _mod, _fn in _DEMOTED_PASSES}
    assert names == set(DEMOTED) and all(DEMOTED.values())
    assert not names & set(registered_tools())
    seconds: dict[str, float] = {}
    swept = {t for t, _ in run_findings([("Bad.sol", MULTI)], seconds=seconds)}
    assert not names & swept
    assert set(seconds) == swept


def test_nobody_owes_a_demoted_pass(tmp_path):
    from audit_core import phase_closure as pc
    from audit_core.phases.p3_automated_triage.scan_all import DEMOTED

    p3 = next(c for c in pc.closure(tmp_path) if c.phase == "p3")
    assert len(DEMOTED) >= 10
    for tool in DEMOTED:
        key = tool.replace("-", "_")
        assert key not in p3.open_tools
        assert "demoted" in p3.auto_na[key]
