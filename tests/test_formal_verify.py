"""Tests for the EVM formal-verify aggregator (#698).

The four ``run_*`` callables are monkeypatched in the aggregator's namespace to
return canned result dicts, so no real solc/halmos/certora/scribble binary is
needed.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest

from audit_core.cli import main
from audit_core.phases.p5_dynamic_analysis import formal_verify as fv

# ── canned per-tool results ────────────────────────────────────────────


def _halmos_result() -> dict:
    return {
        "tool": "halmos", "available": True, "ran": True, "ok": False,
        "skippedReason": "",
        "provenProperties": [
            {"property": "check_supply", "tool": "halmos", "scope": "symbolic"},
            {"property": "shared_prop", "tool": "halmos", "scope": "symbolic"},
        ],
        "violations": [
            {"property": "check_solvency", "tool": "halmos", "method": "symbolic",
             "counterexample": "x=1"},
        ],
        "testRuns": [
            {"method": "symbolic", "tool": "halmos", "property": "check_supply",
             "result": "pass"},
        ],
    }


def _certora_result() -> dict:
    return {
        "tool": "certora", "available": True, "ran": True, "ok": True,
        "skippedReason": "",
        "provenProperties": [
            {"property": "shared_prop", "tool": "certora", "scope": "formal"},
            {"property": "rule_x", "tool": "certora", "scope": "formal"},
        ],
        "violations": [],
        "testRuns": [
            {"method": "formal", "tool": "certora", "property": "rule_x",
             "result": "pass"},
        ],
    }


def _smtcheck_result() -> dict:
    return {
        "tool": "smtcheck", "available": True, "ran": True, "ok": False,
        "skippedReason": "",
        "provenProperties": [
            {"property": "overflow", "tool": "smtchecker", "scope": "formal",
             "engine": "chc"},
        ],
        "violations": [
            # same name as halmos' violation but a different file: NOT a dupe.
            {"property": "check_solvency", "tool": "smtchecker", "method": "formal",
             "file": "src/Bad.sol", "line": 5},
        ],
        "testRuns": [],
    }


def _scribble_result() -> dict:
    return {
        "tool": "scribble", "available": False, "ran": False, "ok": False,
        "skippedReason": "scribble not found on PATH",
        "testRuns": [
            {"method": "instrumentation", "tool": "scribble", "result": "skip"},
        ],
    }


def _patch_all(monkeypatch) -> None:
    monkeypatch.setattr(fv, "run_halmos", lambda *a, **k: _halmos_result())
    monkeypatch.setattr(fv, "run_certora", lambda *a, **k: _certora_result())
    monkeypatch.setattr(fv, "run_scribble", lambda *a, **k: _scribble_result())
    monkeypatch.setattr(fv, "run_smtchecker", lambda *a, **k: _smtcheck_result())


# ── merge / dedupe ─────────────────────────────────────────────────────


def test_registry_covers_four_tools() -> None:
    assert set(fv.TOOLS) == {"halmos", "certora", "scribble", "smtcheck"}


def test_merges_and_dedupes(monkeypatch, tmp_path) -> None:
    _patch_all(monkeypatch)
    # Select explicitly: this test is about MERGING and DEDUPING several tools'
    # results, so it must not also depend on which tools the default selection
    # happens to include. smtcheck became a fallback in #3348 and no longer
    # runs by default; `TestEscalation` owns that behaviour.
    summary = fv.run_formal_verify(
        tmp_path, tools=["certora", "scribble", "smtcheck"])

    # Halmos is still held back, so `check_supply` does not appear. (#3313)
    proven_names = sorted(_proven_key(p) for p in summary["provenProperties"])
    assert proven_names == ["overflow", "rule_x", "shared_prop"]
    assert summary["counts"]["proven"] == 3

    # violations merged; same name + different file are both kept.
    files = {v.get("file", "") for v in summary["violations"]}
    assert files == {"src/Bad.sol"}

    # per-tool availability + counts.
    assert summary["available"] == ["certora", "smtcheck"]
    assert summary["counts"]["toolsRun"] == 2
    rows = {r["tool"]: r for r in summary["tools"]}
    assert "halmos" not in rows
    assert rows["certora"]["provenCount"] == 2
    assert rows["scribble"]["available"] is False
    assert rows["scribble"]["ran"] is False
    assert "not found" in rows["scribble"]["skippedReason"]
    # smtcheck is explicitly selected above, so a fallback IS in this run. What
    # must not have happened is an ESCALATION, which would additionally have
    # pulled halmos in. (#3348) Since #3312 the reason names the filter rather
    # than certora's health: the caller chose this set, and that decision — not
    # the primary's verdict — is why halmos stayed out.
    assert "halmos" not in summary["fallback"]["ranTools"]
    assert summary["fallback"]["suppressedByFilter"] is True
    assert "explicit tool filter" in summary["fallback"]["reason"]


def _proven_key(p: dict) -> str:
    return str(p.get("property") or p.get("target") or "")


def test_same_name_same_file_violation_deduped(monkeypatch, tmp_path) -> None:
    def _dup(*a, **k):
        return {
            "tool": "halmos", "available": True, "ran": True, "ok": False,
            "violations": [
                {"property": "v", "file": "a.sol"},
                {"property": "v", "file": "a.sol"},
            ],
            "provenProperties": [],
        }

    monkeypatch.setattr(fv, "run_halmos", _dup)
    summary = fv.run_formal_verify(tmp_path, tools=["halmos"])
    assert summary["counts"]["violations"] == 1


def test_violations_same_file_different_line_kept(monkeypatch, tmp_path) -> None:
    """#1807: SMTChecker safety targets sharing property+file but differing on
    ``line`` are distinct violations and must not be deduped away."""
    def _smt(*a, **k):
        return {
            "tool": "smtcheck", "available": True, "ran": True, "ok": False,
            "violations": [
                {"property": "overflow", "tool": "smtchecker", "file": "Vault.sol",
                 "line": 41, "message": "arithmetic overflow"},
                {"property": "overflow", "tool": "smtchecker", "file": "Vault.sol",
                 "line": 88, "message": "arithmetic overflow"},
            ],
            "provenProperties": [],
        }

    monkeypatch.setattr(fv, "run_smtchecker", _smt)
    summary = fv.run_formal_verify(tmp_path, tools=["smtcheck"])
    assert summary["counts"]["violations"] == 2
    assert sorted(v["line"] for v in summary["violations"]) == [41, 88]
    # same property, file AND line collapses to one (still deduped).
    rows = {r["tool"]: r for r in summary["tools"]}
    assert rows["smtcheck"]["violationCount"] == 2


def test_empty_key_violations_not_collapsed(monkeypatch, tmp_path) -> None:
    """#1807: two violations lacking name+file+line+message have an empty key and
    must both survive (mirror of _dedupe_proven's empty-key guard)."""
    def _loc_only(*a, **k):
        return {
            "tool": "halmos", "available": True, "ran": True, "ok": False,
            "violations": [{"tool": "halmos"}, {"tool": "halmos"}],
            "provenProperties": [],
        }

    monkeypatch.setattr(fv, "run_halmos", _loc_only)
    summary = fv.run_formal_verify(tmp_path, tools=["halmos"])
    assert summary["counts"]["violations"] == 2


def test_non_dict_violation_does_not_crash(monkeypatch, tmp_path) -> None:
    """#1807: a malformed (non-dict / null) violation degrades gracefully to an
    empty key instead of raising in _violation_key."""
    def _bad(*a, **k):
        return {
            "tool": "halmos", "available": True, "ran": True, "ok": False,
            "violations": ["not-a-dict", None, {"property": "real", "file": "x.sol"}],
            "provenProperties": [],
        }

    monkeypatch.setattr(fv, "run_halmos", _bad)
    summary = fv.run_formal_verify(tmp_path, tools=["halmos"])
    # both empty-key non-dicts survive (not deduped) + the one real violation.
    assert summary["counts"]["violations"] == 3


def test_tools_filter(monkeypatch, tmp_path) -> None:
    _patch_all(monkeypatch)
    summary = fv.run_formal_verify(tmp_path, tools=["halmos", "smtcheck"])
    assert [r["tool"] for r in summary["tools"]] == ["halmos", "smtcheck"]
    assert summary["available"] == ["halmos", "smtcheck"]


def test_tools_filter_is_case_insensitive(monkeypatch, tmp_path) -> None:
    _patch_all(monkeypatch)
    summary = fv.run_formal_verify(tmp_path, tools=["HALMOS", " certora "])
    assert [r["tool"] for r in summary["tools"]] == ["halmos", "certora"]


def test_all_unavailable(monkeypatch, tmp_path) -> None:
    def _unavail(name):
        return lambda *a, **k: {
            "tool": name, "available": False, "ran": False, "ok": False,
            "skippedReason": "not found", "violations": [], "provenProperties": [],
        }

    monkeypatch.setattr(fv, "run_halmos", _unavail("halmos"))
    monkeypatch.setattr(fv, "run_certora", _unavail("certora"))
    monkeypatch.setattr(fv, "run_scribble", _unavail("scribble"))
    monkeypatch.setattr(fv, "run_smtchecker", _unavail("smtcheck"))
    summary = fv.run_formal_verify(tmp_path)
    assert summary["available"] == []
    assert summary["counts"] == {"proven": 0, "violations": 0, "toolsRun": 0}


def test_skip_tools_path(monkeypatch, tmp_path) -> None:
    seen: dict[str, bool] = {}

    def _skip(name):
        def _run(*a, **k):
            seen[name] = k.get("skip_tools", False)
            return {
                "tool": name, "available": False, "ran": False, "ok": False,
                "skippedReason": "skipped (--skip-tools)",
                "violations": [], "provenProperties": [],
            }
        return _run

    monkeypatch.setattr(fv, "run_halmos", _skip("halmos"))
    monkeypatch.setattr(fv, "run_certora", _skip("certora"))
    monkeypatch.setattr(fv, "run_scribble", _skip("scribble"))
    monkeypatch.setattr(fv, "run_smtchecker", _skip("smtcheck"))
    fv.run_formal_verify(tmp_path, skip_tools=True)
    assert seen == {"halmos": True, "certora": True, "scribble": True, "smtcheck": True}


def test_raising_tool_is_caught(monkeypatch, tmp_path) -> None:
    def _boom(*a, **k):
        raise RuntimeError("engine exploded")

    monkeypatch.setattr(fv, "run_halmos", _boom)
    monkeypatch.setattr(fv, "run_certora", lambda *a, **k: _certora_result())
    monkeypatch.setattr(fv, "run_scribble", lambda *a, **k: _scribble_result())
    monkeypatch.setattr(fv, "run_smtchecker", lambda *a, **k: _smtcheck_result())
    # Halmos is the fallback now, so name it explicitly to exercise the
    # raises-during-run path. (#3313)
    summary = fv.run_formal_verify(tmp_path, tools=["halmos", "certora"])
    row = {r["tool"]: r for r in summary["tools"]}["halmos"]
    assert row["available"] is False and row["ok"] is False
    assert "RuntimeError" in row["skippedReason"]
    assert "engine exploded" in row["skippedReason"]
    # the other tool still ran.
    assert summary["counts"]["toolsRun"] == 1


# ── artefacts ──────────────────────────────────────────────────────────


def test_writes_artefacts_and_folds(monkeypatch, tmp_path) -> None:
    _patch_all(monkeypatch)
    out = tmp_path / "out"
    fv.run_formal_verify(tmp_path, output_dir=out)

    p5 = out / "p5_dynamic_analysis"
    summary = json.loads((p5 / "formal-verification.json").read_text())
    assert summary["counts"]["proven"] == 2

    tr = json.loads((p5 / "test-results.json").read_text())
    # every RUN tool's proven properties + violations folded in.
    assert any(p["property"] == "rule_x" for p in tr["provenProperties"])
    # check_supply is halmos-only and overflow is smtchecker-only; both are
    # fallbacks, and neither runs while certora delivers a verdict. (#3348)
    assert not any(p["property"] == "check_supply" for p in tr["provenProperties"])
    assert not any(p["property"] == "overflow" for p in tr["provenProperties"])


def test_folds_into_existing_test_results(monkeypatch, tmp_path) -> None:
    _patch_all(monkeypatch)
    out = tmp_path / "out"
    p5 = out / "p5_dynamic_analysis"
    p5.mkdir(parents=True)
    (p5 / "test-results.json").write_text(json.dumps({
        "testRuns": [{"tool": "manual", "result": "pass"}],
        "violations": [{"property": "pre_existing"}],
        "provenProperties": [{"property": "pre_existing_proof"}],
    }))
    # Explicit selection for the same reason as test_merges_and_dedupes: this
    # is about FOLDING into a pre-existing artefact. (#3348)
    fv.run_formal_verify(
        tmp_path, output_dir=out, tools=["certora", "scribble", "smtcheck"])
    tr = json.loads((p5 / "test-results.json").read_text())
    assert any(v["property"] == "pre_existing" for v in tr["violations"])
    assert any(v["property"] == "check_solvency" for v in tr["violations"])


# ── CLI end-to-end ─────────────────────────────────────────────────────


def test_cli_end_to_end(monkeypatch, tmp_path, capsys) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    out = tmp_path / "out"
    _patch_all(monkeypatch)
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "formal-verify", str(repo), "--output-dir", str(out)],
    )
    main()
    summary = json.loads(
        (out / "p5_dynamic_analysis" / "formal-verification.json").read_text())
    assert summary["counts"]["proven"] == 2
    err = capsys.readouterr().err
    assert "certora" in err and "scribble" in err


def test_cli_tools_filter(monkeypatch, tmp_path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    out = tmp_path / "out"
    _patch_all(monkeypatch)
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "formal-verify", str(repo),
         "--output-dir", str(out), "--tools", "halmos,certora"],
    )
    main()
    summary = json.loads(
        (out / "p5_dynamic_analysis" / "formal-verification.json").read_text())
    assert [r["tool"] for r in summary["tools"]] == ["halmos", "certora"]


# ── MCP tool ───────────────────────────────────────────────────────────


def test_mcp_tool(monkeypatch, tmp_path) -> None:
    from audit_core.mcp_server import formal_verify as mcp_formal_verify
    from audit_core.phases.p5_dynamic_analysis import formal_verify as fvmod

    monkeypatch.setattr(fvmod, "run_halmos", lambda *a, **k: _halmos_result())
    monkeypatch.setattr(fvmod, "run_certora", lambda *a, **k: _certora_result())
    monkeypatch.setattr(fvmod, "run_scribble", lambda *a, **k: _scribble_result())
    monkeypatch.setattr(fvmod, "run_smtchecker", lambda *a, **k: _smtcheck_result())

    repo = tmp_path / "repo"
    repo.mkdir()
    out = tmp_path / "out"
    summary = asyncio.run(mcp_formal_verify(str(repo), output_dir=str(out)))
    assert summary["counts"]["proven"] == 2
    assert (out / "p5_dynamic_analysis" / "formal-verification.json").is_file()


# ── Phase 5 review: formal-verify regressions ────────────────────────────


def test_folds_are_idempotent(tmp_path):
    # The checklist lists `halmos_check` AND `formal_verify` as separate must-run
    # items, and `formal_verify` runs halmos again — so following the phase's own
    # completeness contract doubled every formal violation and proven property
    # p7/p8 read (#2254). Re-running while tuning appended a fresh copy each time
    # (#2295). Folding the same run twice must be a no-op.
    from audit_core.phases.p5_dynamic_analysis.halmos_harness import (
        fold_into_test_results as fold_halmos,
    )

    result = {
        "violations": [{
            "property": "check_solvency", "method": "symbolic", "tool": "halmos",
            "counterexample": "p_x = 1", "severity": "high", "findingId": "",
        }],
        "provenProperties": [
            {"property": "check_supply", "tool": "halmos", "scope": "symbolic"}],
        "testRuns": [{
            "method": "symbolic", "tool": "halmos", "target": "Vault",
            "property": "check_supply", "result": "pass", "counterexample": "",
            "duration": "", "coverage": "", "notes": "",
        }],
    }
    once = fold_halmos(None, result)
    twice = fold_halmos(once, result)
    thrice = fold_halmos(twice, result)
    assert len(thrice["violations"]) == 1
    assert len(thrice["provenProperties"]) == 1
    assert len(thrice["testRuns"]) == 1


def test_distinct_observations_are_kept():
    from audit_core.dyn_dedupe import dedupe_dynamic_results

    data = dedupe_dynamic_results({"violations": [
        {"property": "a", "tool": "halmos", "counterexample": "x = 1"},
        {"property": "a", "tool": "halmos", "counterexample": "x = 2"},
        {"property": "a", "tool": "certora", "counterexample": "x = 1"},
    ]})
    assert len(data["violations"]) == 3


def test_tools_registry_is_an_ordered_tuple():
    # The registry was a `name -> callable` dict whose values were never
    # dereferenced, so adding a fifth entry silently never ran it and patching
    # `TOOLS["halmos"]` still ran the real halmos. (#2336)
    from audit_core.phases.p5_dynamic_analysis import formal_verify as fv

    assert isinstance(fv.TOOLS, tuple)
    assert fv.TOOLS == ("halmos", "certora", "scribble", "smtcheck")
    with pytest.raises(KeyError, match="no branch"):
        fv._call_tool(
            "nope", Path("."), invariants=[], engine="chc",
            output_dir=None, skip_tools=True)


# ── certora is primary, halmos is the fallback (#3313) ─────────────────


def _vacuous_certora() -> dict:
    """The shape observed on a real run: green, and it decided nothing.

    Certora emitted 47 CVL rules of which 46 were `assert true`, reporting
    ran/ok while discharging no property. Keying the escalation off `ok` alone
    would leave halmos switched off behind a prover that never proves anything.
    """
    return {
        "tool": "certora", "available": True, "ran": True, "ok": True,
        "skippedReason": "", "provenProperties": [], "violations": [],
        "testRuns": [],
    }


def _patch(monkeypatch, *, certora) -> None:
    monkeypatch.setattr(fv, "run_halmos", lambda *a, **k: _halmos_result())
    monkeypatch.setattr(fv, "run_certora", lambda *a, **k: certora)
    monkeypatch.setattr(fv, "run_scribble", lambda *a, **k: _scribble_result())
    monkeypatch.setattr(fv, "run_smtchecker", lambda *a, **k: _smtcheck_result())


class TestDefaultSelection:
    def test_halmos_is_not_in_the_default_set(self) -> None:
        assert fv.PRIMARY == "certora"
        assert fv.FALLBACK == "halmos"
        assert "halmos" not in fv.DEFAULT_TOOLS
        assert "certora" in fv.DEFAULT_TOOLS

    def test_registry_still_holds_all_four(self) -> None:
        # Held back is not removed: halmos stays callable by name.
        assert set(fv.TOOLS) == {"halmos", "certora", "scribble", "smtcheck"}

    def test_naming_halmos_runs_it_outright(self, monkeypatch, tmp_path) -> None:
        _patch(monkeypatch, certora=_certora_result())
        summary = fv.run_formal_verify(tmp_path, tools=["halmos"])
        assert [r["tool"] for r in summary["tools"]] == ["halmos"]


class TestEscalation:
    def test_a_healthy_certora_keeps_halmos_off(self, monkeypatch, tmp_path) -> None:
        _patch(monkeypatch, certora=_certora_result())
        summary = fv.run_formal_verify(tmp_path)
        assert summary["fallback"]["ran"] is False
        assert "halmos" not in {r["tool"] for r in summary["tools"]}

    def test_a_vacuous_certora_escalates(self, monkeypatch, tmp_path) -> None:
        # The whole point: green-but-decided-nothing must trigger the fallback.
        _patch(monkeypatch, certora=_vacuous_certora())
        summary = fv.run_formal_verify(tmp_path)
        assert summary["fallback"]["ran"] is True
        assert "discharged nothing" in summary["fallback"]["reason"]
        assert "halmos" in {r["tool"] for r in summary["tools"]}

    def test_an_unavailable_certora_escalates(self, monkeypatch, tmp_path) -> None:
        _patch(monkeypatch, certora={
            "tool": "certora", "available": False, "ran": False, "ok": False,
            "skippedReason": "CERTORAKEY not set",
            "provenProperties": [], "violations": [], "testRuns": []})
        summary = fv.run_formal_verify(tmp_path)
        assert summary["fallback"]["ran"] is True
        assert "CERTORAKEY" in summary["fallback"]["reason"]

    def test_a_refuting_certora_is_a_verdict(self, monkeypatch, tmp_path) -> None:
        # Refuting a property is evidence too; only silence is degraded.
        _patch(monkeypatch, certora={
            "tool": "certora", "available": True, "ran": True, "ok": False,
            "skippedReason": "", "provenProperties": [],
            "violations": [{"property": "rule_x", "file": "src/A.sol"}],
            "testRuns": []})
        summary = fv.run_formal_verify(tmp_path)
        assert summary["fallback"]["ran"] is True   # ok=False is still degraded

    def test_the_escalation_can_be_suppressed(self, monkeypatch, tmp_path) -> None:
        _patch(monkeypatch, certora=_vacuous_certora())
        summary = fv.run_formal_verify(tmp_path, fallback=False)
        assert summary["fallback"]["ran"] is False
        assert summary["fallback"]["enabled"] is False
        assert "halmos" not in {r["tool"] for r in summary["tools"]}

    def test_certora_is_not_run_twice_when_it_escalates(
        self, monkeypatch, tmp_path,
    ) -> None:
        calls = []
        monkeypatch.setattr(fv, "run_halmos", lambda *a, **k: _halmos_result())
        monkeypatch.setattr(fv, "run_scribble", lambda *a, **k: _scribble_result())
        monkeypatch.setattr(fv, "run_smtchecker", lambda *a, **k: _smtcheck_result())

        def _once(*a, **k):
            calls.append(1)
            return _vacuous_certora()

        monkeypatch.setattr(fv, "run_certora", _once)
        fv.run_formal_verify(tmp_path)
        assert len(calls) == 1


class TestDegradedReason:
    def test_a_proving_run_is_not_degraded(self) -> None:
        assert fv.degraded_reason(_certora_result()) == ""

    def test_silence_is_degraded(self) -> None:
        assert "discharged nothing" in fv.degraded_reason(_vacuous_certora())

    def test_unavailable_carries_its_own_reason(self) -> None:
        r = fv.degraded_reason({"available": False, "skippedReason": "no key"})
        assert r == "no key"

    def test_unavailable_without_a_reason_still_reports_one(self) -> None:
        assert fv.degraded_reason({"available": False}) == "not available"


class TestFormalLaneReadsConsolidatedInvariants:
    """The formal tools must read the artefact that carries expressions. (#3348)

    Every formal command loaded `p2_threat_modeling/invariants.json`, where
    `expression` is empty by construction because no p2 tool can write one. So
    certora_prep, scribble_arm, formal_verify and halmos_check each submitted
    nothing to a solver and reported success, while
    `p5_dynamic_analysis/invariants-consolidated.json` — merging p2 + p4-untested
    + p5-derived + p6-violated — sat next to them carrying real expressions.
    Only invariant_suite was reading it.
    """

    def _dirs(self, tmp_path):
        p2 = tmp_path / "p2_threat_modeling"
        p5 = tmp_path / "p5_dynamic_analysis"
        p2.mkdir(parents=True)
        p5.mkdir(parents=True)
        return p2, p5

    def test_prefers_consolidated_over_p2(self, tmp_path):
        from audit_core.cli import _load_formal_invariants
        p2, p5 = self._dirs(tmp_path)
        (p2 / "invariants.json").write_text(json.dumps(
            {"accounting": [{"id": "A-1", "description": "prose", "expression": ""}]}))
        (p5 / "invariants-consolidated.json").write_text(json.dumps(
            {"invariants": [{"id": "INV-001", "description": "solvency",
                             "expression": "totalAssets() >= 0"}]}))
        data = _load_formal_invariants(None, tmp_path, "certora-prep")
        assert data.get("invariants"), "must read the consolidated artefact"
        assert data["invariants"][0]["expression"] == "totalAssets() >= 0"

    def test_falls_back_to_p2_when_not_consolidated(self, tmp_path):
        from audit_core.cli import _load_formal_invariants
        p2, _ = self._dirs(tmp_path)
        (p2 / "invariants.json").write_text(json.dumps(
            {"accounting": [{"id": "A-1", "description": "prose", "expression": ""}]}))
        data = _load_formal_invariants(None, tmp_path, "certora-prep")
        assert data.get("accounting"), "must still degrade to the p2 artefact"

    def test_consolidated_shape_parses_into_invariants(self, tmp_path):
        """The flat list parses, and protocol notation is rebound onto `target`.

        p2 authors against the contract's own vocabulary so the threat model
        stays readable, but `_looks_checkable` requires a `target.` member
        access — so every such expression was blanked and the formal lane got
        nothing even when p2 had authored it. (#3348)
        """
        from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
            invariants_from_artefacts,
        )
        invs = invariants_from_artefacts(
            {"invariants": [{"id": "INV-001", "description": "solvency",
                             "expression": "totalAssets() >= 0"}]})
        assert [i.expression for i in invs] == ["target.totalAssets() >= 0"]

    def test_protocol_notation_survives_the_gate(self):
        """The custody idiom p2 actually writes must reach a solver."""
        from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
            invariants_from_artefacts,
        )
        invs = invariants_from_artefacts({"invariants": [
            {"id": "I-18", "description": "custody covers the ledger",
             "expression": "totalTokensCommitted() <= address(this).balance"}]})
        assert invs[0].expression == (
            "target.totalTokensCommitted() <= address(target).balance")

    def test_already_qualified_is_untouched(self):
        from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
            invariants_from_artefacts,
        )
        invs = invariants_from_artefacts({"invariants": [
            {"id": "I-1", "description": "d",
             "expression": "target.totalAssets() >= target.totalDebt()"}]})
        assert invs[0].expression == "target.totalAssets() >= target.totalDebt()"

    def test_prose_is_still_rejected(self):
        """Rebinding must not turn a sentence into a ParserError."""
        from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
            invariants_from_artefacts,
        )
        invs = invariants_from_artefacts({"invariants": [
            {"id": "I-2", "description": "d",
             "expression": "Only the admin can upgrade the target, see docs 4."}]})
        assert invs[0].expression == ""

    def test_empty_expressions_are_reported_not_passed(self, tmp_path):
        """A formal summary with no verdict must say UNDECIDED, not clean."""
        from audit_core.phases.p5_dynamic_analysis.formal_verify import (
            run_formal_verify,
        )
        repo = tmp_path / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / "src" / "V.sol").write_text(
            "pragma solidity 0.8.0;\ncontract V { uint256 public x; }\n")
        summary = run_formal_verify(
            repo, invariants_data={"accounting": [
                {"id": "A-1", "description": "prose only", "expression": ""}]},
            tools=("certora",), skip_tools=True, output_dir=None,
        )
        assert summary["counts"]["proven"] == 0
        assert "UNDECIDED" in summary["skippedReason"], (
            "0 proven / 0 violations from a prover must not read as a clean sheet"
        )


class TestHalmosIsHeldBackUntilCertoraDegrades:
    """The fallback policy has to hold however halmos is invoked. (#3348)

    run_formal_verify already leads with Certora and escalates to Halmos only
    when it fails to deliver. But halmos_check is ALSO a standalone MCP/CLI
    tool and an *expected* p5 tool in the phase ledger, so the completeness
    contract asked an agent to run it directly — and the policy was defeated by
    the surface rather than by a decision. Halmos duplicates much of Certora's
    coverage at a far higher wall-clock cost.
    """

    def _p5(self, tmp_path, **row):
        p5 = tmp_path / "p5_dynamic_analysis"
        p5.mkdir(exist_ok=True)
        base = {"tool": "certora", "available": True, "ran": True, "ok": True,
                "skippedReason": "", "provenCount": 3, "violationCount": 0}
        base.update(row)
        (p5 / "formal-verification.json").write_text(json.dumps({"tools": [base]}))
        return p5

    def _repo(self, tmp_path):
        repo = tmp_path / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / "src" / "V.sol").write_text(
            "pragma solidity 0.8.0;\ncontract V { uint256 public x; }\n")
        return repo

    def test_a_usable_certora_verdict_holds_halmos_back(self, tmp_path):
        from audit_core.phases.p5_dynamic_analysis.halmos_harness import run_halmos
        res = run_halmos(self._repo(tmp_path),
                         output_dir=self._p5(tmp_path))
        assert res["ran"] is False
        assert "fallback" in res["skippedReason"]
        assert "certora already delivered" in res["skippedReason"]

    def test_a_certora_run_that_discharged_nothing_escalates(self, tmp_path):
        """Exit code 0 is not a verdict — 46 of 47 `assert true` rules once
        passed. A prover that proves nothing must not switch the fallback off."""
        from audit_core.phases.p5_dynamic_analysis.formal_verify import (
            primary_verdict_reason,
        )
        p5 = self._p5(tmp_path, provenCount=0, violationCount=0)
        assert "discharged nothing" in primary_verdict_reason(p5)

    def test_an_unavailable_certora_escalates(self, tmp_path):
        from audit_core.phases.p5_dynamic_analysis.formal_verify import (
            primary_verdict_reason,
        )
        p5 = self._p5(tmp_path, available=False, ran=False, ok=False,
                      skippedReason="CERTORAKEY not set", provenCount=0)
        assert primary_verdict_reason(p5) == "CERTORAKEY not set"

    def test_certora_never_having_run_escalates(self, tmp_path):
        from audit_core.phases.p5_dynamic_analysis.formal_verify import (
            primary_verdict_reason,
        )
        assert primary_verdict_reason(tmp_path) == "certora has not run"
        assert primary_verdict_reason(None) == "certora has not run"

    def test_respect_primary_false_overrides(self, tmp_path):
        from audit_core.phases.p5_dynamic_analysis.halmos_harness import run_halmos
        res = run_halmos(self._repo(tmp_path), output_dir=self._p5(tmp_path),
                         respect_primary=False)
        assert "certora already delivered" not in (res.get("skippedReason") or "")

    def test_formal_verify_escalation_is_not_blocked_by_a_stale_summary(
            self, tmp_path, monkeypatch):
        """run_formal_verify IS the policy; re-deciding from the stored summary
        would consult a PREVIOUS run and could block the very escalation it is
        performing."""
        from audit_core.phases.p5_dynamic_analysis import formal_verify as fv
        seen = {}

        def _fake_halmos(repo, **kw):
            seen.update(kw)
            return {"tool": "halmos", "available": True, "ran": True, "ok": True,
                    "violations": [], "provenProperties": [], "testRuns": []}

        monkeypatch.setattr(fv, "run_halmos", _fake_halmos)
        fv._call_tool("halmos", self._repo(tmp_path), invariants=[],
                      engine="z3", output_dir=self._p5(tmp_path), skip_tools=False)
        assert seen.get("respect_primary") is False


class TestSmtCheckerIsAlsoAFallback:
    """SMTChecker follows the same Certora-first policy as Halmos. (#3348)

    It answers a bounded-model question about the *source*; a discharged CVL
    rule is a statement about the intended policy. Re-deriving a weaker form
    alongside a healthy Certora buys little and dilutes the merged verdict.
    """

    def _tree(self, tmp_path, **row):
        """An audit-output root with p5 and p3 siblings, as a real run has."""
        p5 = tmp_path / "p5_dynamic_analysis"
        p3 = tmp_path / "p3_automated_triage"
        p5.mkdir(exist_ok=True)
        p3.mkdir(exist_ok=True)
        (tmp_path / "src").mkdir(exist_ok=True)
        (tmp_path / "src" / "V.sol").write_text(
            "pragma solidity 0.8.0;\ncontract V { uint256 public x; }\n")
        base = {"tool": "certora", "available": True, "ran": True, "ok": True,
                "skippedReason": "", "provenCount": 3, "violationCount": 0}
        base.update(row)
        (p5 / "formal-verification.json").write_text(json.dumps({"tools": [base]}))
        return p5, p3

    def test_smtcheck_is_not_selected_by_default(self):
        from audit_core.phases.p5_dynamic_analysis.formal_verify import (
            DEFAULT_TOOLS,
            FALLBACKS,
        )
        assert "smtcheck" in FALLBACKS
        assert "smtcheck" not in DEFAULT_TOOLS
        assert "halmos" not in DEFAULT_TOOLS
        assert "certora" in DEFAULT_TOOLS

    def test_a_usable_certora_verdict_holds_smtchecker_back(self, tmp_path):
        from audit_core.phases.p5_dynamic_analysis.smtchecker import run_smtchecker
        _p5, p3 = self._tree(tmp_path)
        res = run_smtchecker(tmp_path, output_dir=p3)
        assert res["ran"] is False
        assert "already delivered" in res["skippedReason"]

    def test_the_verdict_resolves_from_a_non_p5_output_dir(self, tmp_path):
        """smtcheck is a *p3* tool and passes p3_automated_triage. Resolving only
        the literal path made the gate a silent no-op: it never found the
        summary, always read "has not run", and always escalated."""
        from audit_core.phases.p5_dynamic_analysis.formal_verify import (
            primary_verdict_reason,
        )
        p5, p3 = self._tree(tmp_path)
        assert primary_verdict_reason(p5) == ""      # its own dir
        assert primary_verdict_reason(p3) == ""      # sibling phase dir
        assert primary_verdict_reason(tmp_path) == ""  # audit-output root

    def test_a_degraded_certora_escalates_smtchecker(self, tmp_path):
        from audit_core.phases.p5_dynamic_analysis.formal_verify import (
            primary_verdict_reason,
        )
        _p5, p3 = self._tree(tmp_path, provenCount=0, violationCount=0)
        assert "discharged nothing" in primary_verdict_reason(p3)

    def test_respect_primary_false_overrides(self, tmp_path):
        from audit_core.phases.p5_dynamic_analysis.smtchecker import run_smtchecker
        _p5, p3 = self._tree(tmp_path)
        res = run_smtchecker(tmp_path, output_dir=p3, respect_primary=False)
        assert "already delivered" not in (res.get("skippedReason") or "")

    def test_formal_verify_escalation_bypasses_the_gate(self, tmp_path, monkeypatch):
        from audit_core.phases.p5_dynamic_analysis import formal_verify as fv
        seen = {}

        def _fake_smt(repo, **kw):
            seen.update(kw)
            return {"tool": "smtchecker", "available": True, "ran": True,
                    "ok": True, "violations": [], "provenProperties": [],
                    "testRuns": []}

        monkeypatch.setattr(fv, "run_smtchecker", _fake_smt)
        p5, _p3 = self._tree(tmp_path)
        fv._call_tool("smtcheck", tmp_path, invariants=[], engine="chc",
                      output_dir=p5, skip_tools=False)
        assert seen.get("respect_primary") is False


class TestAnExplicitFilterIsADecision:
    """A named `tools` filter must suppress the escalation outright.

    The escalation only checked whether the fallbacks were absent from
    `selected`, never whether the caller had *chosen* that set. So
    `formal_verify(tools="certora")` still ran Halmos the moment Certora
    degraded. On an engagement that excluded Halmos by instruction the tool ran
    it anyway, and the run then un-parked a Halmos harness that broke the
    target's `forge build`. A filter that does not filter cannot carry a
    constraint. (#3312)
    """

    def _degraded(self) -> dict:
        return {
            "tool": "certora", "available": True, "ran": True, "ok": False,
            "skippedReason": "certoraRun exited 1 and emitted no rule verdicts",
            "violations": [], "provenProperties": [], "testRuns": [],
        }

    def test_a_degraded_certora_does_not_pull_halmos_in_when_named(
        self, monkeypatch, tmp_path,
    ) -> None:
        _patch(monkeypatch, certora=self._degraded())
        summary = fv.run_formal_verify(tmp_path, tools=["certora"])
        assert "halmos" not in {r["tool"] for r in summary["tools"]}
        assert summary["fallback"]["ranTools"] == []

    def test_the_artefact_says_the_filter_suppressed_it(
        self, monkeypatch, tmp_path,
    ) -> None:
        """"Halmos did not run" has three meanings; name which one."""
        _patch(monkeypatch, certora=self._degraded())
        summary = fv.run_formal_verify(tmp_path, tools=["certora"])
        assert summary["fallback"]["suppressedByFilter"] is True
        assert "explicit tool filter" in summary["fallback"]["reason"]

    def test_smtcheck_is_suppressed_by_a_filter_too(
        self, monkeypatch, tmp_path,
    ) -> None:
        _patch(monkeypatch, certora=self._degraded())
        summary = fv.run_formal_verify(tmp_path, tools=["certora"])
        assert "smtcheck" not in {r["tool"] for r in summary["tools"]}

    def test_naming_a_fallback_still_runs_it(self, monkeypatch, tmp_path) -> None:
        """Suppression is about what was NOT named, not a blanket veto.

        Naming halmos runs halmos. smtcheck stays out because it was not named
        — which is the same rule applied to the other fallback, not an
        inconsistency.
        """
        _patch(monkeypatch, certora=self._degraded())
        summary = fv.run_formal_verify(tmp_path, tools=["certora", "halmos"])
        ran = {r["tool"] for r in summary["tools"]}
        assert "halmos" in ran
        assert "smtcheck" not in ran

    def test_the_default_selection_still_escalates(
        self, monkeypatch, tmp_path,
    ) -> None:
        """No filter means no decision was made, so the fallback logic stands."""
        _patch(monkeypatch, certora=self._degraded())
        summary = fv.run_formal_verify(tmp_path)
        assert "halmos" in {r["tool"] for r in summary["tools"]}
        assert summary["fallback"]["suppressedByFilter"] is False
