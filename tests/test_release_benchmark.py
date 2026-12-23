"""Release benchmark, token usage and the corpus converters. (AUDIT-212)"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from audit_core.bugbench import MATCH_LOCUS, LabelledBug, load_ground_truth, match_strength
from audit_core.cli import main
from audit_core.release_benchmark import (
    compare,
    format_result,
    load_history,
    record,
    run_release_benchmark,
    summarise,
)
from audit_core.token_usage import cost_usd, run_token_usage

ROOT = Path(__file__).resolve().parents[1]


def _write(path: Path, data: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))
    return path


GATES = {"lint": "pass", "counterfactual": "pass", "fork": "pass"}


def _run(root: Path, *, tokens: int | None = 1000, extra: list[dict] | None = None) -> Path:
    findings = [
        {"id": "C1", "sourceId": "F1", "title": "drain", "severity": "low",
         "finalSeverity": "High"},
        {"id": "C2", "sourceId": "F2", "title": "unrelated thing", "severity": "medium"},
        {"id": "C3", "sourceId": "F3", "title": "Vault.withdraw nit", "severity": "low"},
        *(extra or [])]
    _write(root / "p7_severity_triage/triaged-findings.json", {"findings": findings})
    _write(root / "p4_manual_review/findings.json", {"findings": [
        {"id": "F1", "file": "src/Vault.sol", "line": 12}]})
    if tokens is not None:
        _write(root / "token-usage.json", {"tokens": {"total": tokens}})
    return root


def _corpus(root: Path) -> Path:
    _write(root / "gt/t1.json", {"target": "t1", "bugs": [
        {"bugId": "H-01", "description": "shares are lost",
         "loci": [{"file": "Vault.sol", "start": 10, "end": 14}]},
        {"bugId": "H-02", "description": "Pool.sync can be skipped"}]})
    return root / "gt"


class TestLocus:
    BUG = LabelledBug("t", "H-01", "?", "H", "shares are lost", loci=(("Vault.sol", 10, 14),))

    @pytest.mark.parametrize(("file", "line", "hit"), [
        ("src/Vault.sol", 12, True), ("src/Vault.sol", 19, True),
        ("src/Vault.sol", 20, False), ("src/Other.sol", 12, False), ("src/Vault.sol", 0, False)])
    def test_line_decides(self, file, line, hit):
        strength, _ = match_strength(self.BUG, {"file": file, "line": line, "title": "x"})
        assert (strength == MATCH_LOCUS) is hit

    def test_a_shared_name_from_another_place_needs_a_reader(self):
        bug = LabelledBug("t", "H-01", "?", "H", "Vault.redeem loses shares",
                          loci=(("Vault.sol", 10, 14),))
        named = {"title": "Vault.redeem", "file": "src/Vault.sol", "function": "redeem"}
        assert match_strength(bug, {**named, "line": 90})[0] == "weak"
        assert match_strength(bug, {**named, "line": 12})[0] == "locus"
        # Without a line there is nothing to contradict the name.
        assert match_strength(bug, named)[0] == "locus"

    def test_every_line_of_a_grouped_finding_counts(self):
        bug = LabelledBug("t", "H-01", "?", "H", "x", loci=(("Vault.sol", 100, 110),))
        grouped = {"title": "x", "file": "Vault.sol", "line": 5, "otherLines": [50, 105]}
        assert match_strength(bug, grouped)[0] == MATCH_LOCUS

    def test_malformed_loci_are_ignored(self, tmp_path):
        p = _write(tmp_path / "t.json", {"bugs": [
            {"bugId": "H-1", "loci": [{"file": "A.sol"}, "x", {"file": "a/B.sol", "start": 1, "end": 2}]}]})
        assert load_ground_truth(p)[0].loci == (("B.sol", 1, 2),)


class TestReportSurface:
    def test_low_findings_are_not_reported_and_final_severity_wins(self, tmp_path):
        r = run_release_benchmark(_corpus(tmp_path), {"t1": _run(tmp_path / "run")}, release="1")
        row = r["perTarget"]["t1"]
        assert (row["findings"], row["matched"], row["hit"], row["labelled"]) == (2, 1, 1, 2)
        assert row["missed"] == ["H-02"]
        assert (r["metrics"]["recallPct"], r["metrics"]["precisionPct"]) == (50.0, 50.0)

    def test_cost_needs_a_gated_proof(self, tmp_path):
        run = _run(tmp_path / "run")
        proof = {"id": "C1", "severity": "High", "status": "validated"}
        _write(run / "p6_exploit_development/validated-findings.json", {"findings": [proof]})
        r = run_release_benchmark(_corpus(tmp_path), {"t1": run}, release="1")
        assert r["metrics"]["verifiedFindings"] == 0
        assert r["metrics"]["tokensPerVerifiedFinding"] is None

    def test_cost_per_verified(self, tmp_path, monkeypatch):
        monkeypatch.setattr("audit_core.release_benchmark.admission_error", lambda f: "")
        run = _run(tmp_path / "run", tokens=900)
        _write(run / "p6_exploit_development/validated-findings.json", {"findings": [
            {"id": "C1"}, {"id": "C2"}, {"id": "C3"}, {"id": "C2", "nonExploit": {"reason": "x"}}]})
        r = run_release_benchmark(_corpus(tmp_path), {"t1": run}, release="1")
        assert r["metrics"]["verifiedFindings"] == 2  # C3 is Low
        assert r["metrics"]["tokensPerVerifiedFinding"] == 450

    def test_unknown_tokens_are_not_zero(self, tmp_path):
        r = run_release_benchmark(
            _corpus(tmp_path), {"t1": _run(tmp_path / "run", tokens=None)}, release="1")
        assert r["metrics"]["tokens"] is None
        assert "not measured" in format_result(r)

    def test_unfinished_run_is_not_scored(self, tmp_path):
        (tmp_path / "run").mkdir()
        r = run_release_benchmark(_corpus(tmp_path), {"t1": tmp_path / "run"}, release="1")
        assert r["notScored"] == {"t1": "the run has no Phase 7 triage"}
        assert r["skippedReason"] and r["metrics"]["recallPct"] is None


class TestScanSurface:
    def _scan(self, root: Path, unknown: int) -> Path:
        _write(root / "p3_automated_triage/static-analysis.json", {
            "runs": [{"tool": "a", "findings": [{"file": "Vault.sol", "line": 11, "title": "x"}]
                      if not unknown else []}, {"tool": "b", "findings": []}],
            "coverageUnknownTools": ["a", "b"][:unknown]})
        return root

    def test_scored(self, tmp_path):
        r = run_release_benchmark(_corpus(tmp_path), {"t1": self._scan(tmp_path / "r", 0)},
                                  release="1", surface="scan")
        assert r["metrics"]["recallPct"] == 50.0

    def test_unread_target_is_not_zero_recall(self, tmp_path):
        r = run_release_benchmark(_corpus(tmp_path), {"t1": self._scan(tmp_path / "r", 2)},
                                  release="1", surface="scan")
        assert "read no source" in r["notScored"]["t1"]


def _entry(release: str, **targets: dict) -> dict:
    base = {"labelled": 10, "hit": 5, "pendingBugs": 0, "findings": 20, "matched": 10,
            "pendingFindings": 0, "missed": [], "verified": 2, "tokens": 1000, "labels": "d"}
    per = {t: {**base, **v} for t, v in targets.items()}
    return {"release": release, "surface": "report", "metrics": summarise(per), "perTarget": per}


class TestCompare:
    def test_first_release(self):
        assert compare(_entry("1", a={}), None)["status"] == "no-baseline"

    @pytest.mark.parametrize(("change", "metric"), [
        ({"hit": 4, "missed": ["H-3"]}, "recallPct"), ({"matched": 5}, "precisionPct"),
        ({"tokens": 1300}, "tokensPerVerifiedFinding")])
    def test_each_metric_can_regress(self, change, metric):
        c = compare(_entry("2", a=change), _entry("1", a={}))
        assert c["status"] == "regressed"
        assert [r["metric"] for r in c["regressions"]] == [metric]

    def test_within_tolerance(self):
        assert compare(_entry("2", a={"tokens": 1200}), _entry("1", a={}))["status"] == "pass"

    def test_only_shared_targets_count(self):
        now = _entry("2", a={"hit": 1}, easy={"hit": 10, "labelled": 10})
        assert compare(now, _entry("1", a={}))["regressions"][0]["now"] == 10.0

    def test_relabelled_target_is_not_shared(self):
        c = compare(_entry("2", a={"labels": "new"}), _entry("1", a={}))
        assert c["status"] == "not-comparable"

    def test_unmeasured_decides_nothing(self):
        c = compare(_entry("2", a={"tokens": None}), _entry("1", a={}))
        assert c["status"] == "pass" and c["notMeasured"] == ["tokensPerVerifiedFinding"]


class TestHistory:
    def test_same_release_is_replaced(self):
        doc = record([], _entry("1", a={}))
        doc = record(doc["releases"], _entry("1", a={"hit": 9}))
        assert len(doc["releases"]) == 1 and doc["releases"][0]["perTarget"]["a"]["hit"] == 9

    def test_damaged_history_is_an_error(self, tmp_path):
        with pytest.raises(ValueError):
            load_history(_write(tmp_path / "h.json", {"releases": []}))

    def test_shipped_history_loads(self):
        releases = load_history(ROOT / "benchmarks/history.json")
        assert releases and releases[0]["metrics"]["targets"] == 16

    def test_cli_check_fails_on_regression(self, tmp_path, monkeypatch):
        gt, history = _corpus(tmp_path), tmp_path / "h.json"
        _run(tmp_path / "runs/t1")

        def bench(release: str, *more: str) -> None:
            monkeypatch.setattr(sys, "argv", [
                "audit-core", "release-benchmark", str(gt), str(tmp_path / "runs"),
                "--release", release, "--history", str(history), *more])
            main()

        bench("1", "--record", "--check")
        bench("2", "--check")
        _write(tmp_path / "runs/t1/p7_severity_triage/triaged-findings.json", {"findings": []})
        with pytest.raises(SystemExit, match="regressed against 1"):
            bench("3", "--check")
        assert [r["release"] for r in load_history(history)] == ["1"]


def _line(ident: str, model: str = "m", when: str = "2026-01-02T00:00:00Z", **usage: int) -> str:
    return json.dumps({"timestamp": when, "message": {
        "id": ident, "model": model, "usage": usage, "content": "SECRET"}})


class TestTokenUsage:
    def _session(self, tmp_path: Path) -> Path:
        p = tmp_path / "s.jsonl"
        p.write_text("\n".join([
            _line("a", input_tokens=1, output_tokens=2),
            _line("a", input_tokens=1, output_tokens=50, cache_read_input_tokens=7),
            _line("b", when="2026-01-03T00:00:00Z", output_tokens=100),
            '{"broken "usage"', json.dumps({"usage": 1}), json.dumps([{"usage": 1}])]))
        sub = tmp_path / "s" / "subagents"
        sub.mkdir(parents=True)
        (sub / "x.jsonl").write_text(_line("c", model="n", output_tokens=1000))
        return p

    def test_message_counted_once_and_subagents_included(self, tmp_path):
        r = run_token_usage([self._session(tmp_path)])
        assert r["tokens"] == {"input": 1, "cacheWrite": 0, "cacheRead": 7, "output": 1150,
                               "total": 1158}
        assert "SECRET" not in json.dumps(r)

    def test_window(self, tmp_path):
        r = run_token_usage([self._session(tmp_path)], since="2026-01-02T12:00:00Z")
        assert r["tokens"]["output"] == 100

    def test_nothing_found_says_so(self, tmp_path):
        assert "skippedReason" in run_token_usage([tmp_path])

    def test_missing_price_is_unknown_not_free(self):
        used = {"m": {"input": 0, "cacheWrite": 0, "cacheRead": 0, "output": 2_000_000}}
        assert cost_usd(used, {"m": {"output": 3}}) == 6.0
        assert cost_usd(used, {"m": {"input": 3}}) is None
        assert cost_usd({**used, "n": used["m"]}, {"m": {"output": 3}}) is None


def _corpus_script():
    spec = importlib.util.spec_from_file_location("bench_corpus", ROOT / "benchmarks/corpus.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestCorpus:
    def test_evmbench_finding(self, tmp_path):
        sha = "b" * 40
        audit = tmp_path / "2024-01-x"
        (audit / "findings").mkdir(parents=True)
        (audit / "findings/H-02.md").write_text(
            "# [H-02] Vault loses shares\n\n"
            f"[a](https://github.com/o/v/blob/{sha}/src/Vault.sol#L5-L9)"
            "[b](https://github.com/c4/2024-01-x/blob/main/src/Pool.sol#L7C2-L8C1)"
            "[c](https://github.com/lido/dao/blob/master/Lido.sol#L946)\n"
            f"## Discussion\nhttps://github.com/o/v/blob/{sha}/src/Late.sol#L1\n")
        (audit / "findings/gold_audit.md").write_text("# all")
        bugs = _corpus_script().evmbench_labels(audit)["bugs"]
        assert [(b["bugId"], b["description"]) for b in bugs] == [("H-02", "Vault loses shares")]
        assert bugs[0]["loci"] == [{"file": "Vault.sol", "start": 5, "end": 9},
                                   {"file": "Pool.sol", "start": 7, "end": 8}]

    def test_copied_sources_hold_no_links(self, tmp_path):
        src = tmp_path / "a"
        src.mkdir()
        (src / "A.sol").write_text("contract A {}")
        (src / "B.sol").symlink_to("/etc/passwd")
        _corpus_script().copy_sources(src, tmp_path / "b")
        assert [p.name for p in (tmp_path / "b").iterdir()] == ["A.sol"]

    def test_every_pinned_target_has_a_commit(self):
        pins = json.loads((ROOT / "benchmarks/pins.json").read_text())
        assert set(pins["evmbench"]["slice"]) == set(pins["evmbench"]["sources"])


class TestLoci:
    """Where the bugs are that their corpus does not locate."""

    SOURCE = (
        "interface I { function f(uint a) external; }\n"
        "contract A {\n"
        "  // function f() { }\n"
        "  constructor() {\n    x = 1;\n  }\n"
        "  function f(uint a)\n    external\n  {\n    if (a > 0) { g(\"}\"); }\n  }\n"
        "  function f() external { }\n"
        "}\n")

    def test_every_body_of_the_function_and_no_declaration(self):
        ranges = _corpus_script().function_ranges
        assert ranges(self.SOURCE, "f") == [(7, 11), (12, 12)]
        assert ranges(self.SOURCE, "constructor") == [(4, 6)]

    def test_a_reference_may_name_the_folder(self, tmp_path):
        for d in ("v1", "v2"):
            (tmp_path / d).mkdir()
            (tmp_path / d / "A.sol").write_text(self.SOURCE)
        locate = _corpus_script().locate
        assert len(locate(tmp_path, ["A.sol:constructor"])) == 2
        assert locate(tmp_path, ["v1/A.sol:constructor"]) == [
            {"file": "A.sol", "start": 4, "end": 6}]

    def test_a_reference_to_nothing_stops_the_run(self, tmp_path):
        # A label that silently lost its place would be scored by name again.
        with pytest.raises(SystemExit, match="A.sol:gone"):
            _corpus_script().locate(tmp_path, ["A.sol:gone"])

    def test_a_place_from_the_corpus_is_kept(self, tmp_path):
        labels = {"target": "x", "bugs": [{"bugId": "H-01", "loci": [{"file": "B.sol"}]}]}
        assert _corpus_script().add_loci(labels, tmp_path)["bugs"][0]["loci"] == [{"file": "B.sol"}]

    def test_only_scored_targets_are_located(self):
        script = _corpus_script()
        assert set(script.LOCI) <= {
            *script.PINS["evmbench"]["slice"],
            *(f"web3bugs-{t}" for t in script.PINS["web3bugs"]["slice"])}
