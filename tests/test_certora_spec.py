"""Tests for the Certora CVL spec scaffolding + prover run (#675)."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p5_dynamic_analysis import certora_spec as cs
from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    EntryPoint,
    Invariant,
    extract_entry_points,
)

VAULT = """
pragma solidity ^0.8.19;
contract Vault {
    function deposit(uint256 assets, address receiver) public returns (uint256) {}
    function withdraw(uint256 assets) external returns (uint256) {}
    function totalAssets() public view returns (uint256) {}
}
"""

FAIL_OUTPUT = """
Certora Prover verification results
  solvency: SUCCESS
  no_free_withdraw: VIOLATED
"""

PASS_OUTPUT = """
[SUCCESS] solvency
"""


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Vault.sol").write_text(VAULT)
    return repo


def _with_invariants(out: Path) -> None:
    d = out / "p2_threat_modeling"
    d.mkdir(parents=True)
    (d / "invariants.json").write_text(json.dumps({
        "accounting": [
            {"id": "solvency",
             "expression": "target.totalAssets() >= 0",
             "description": "assets non-negative"},
            # A second declared rule, so the console fixtures below name rules
            # the generated spec really contains — only those may become
            # verdicts now. (#2293)
            {"id": "no_free_withdraw",
             "expression": "target.totalAssets() >= target.totalSupply()",
             "description": "withdrawals are not free"},
        ],
        "authorization": [], "lifecycle": [], "economic": [],
    }))


def _with_fingerprint(out: Path) -> None:
    d = out / "p1_fingerprinting"
    d.mkdir(parents=True)
    (d / "fingerprint.json").write_text(json.dumps({
        "compiler": {"versions": ["0.8.19"]},
    }))


# ── spec generation ────────────────────────────────────────────────────


class TestGenerateSpec:
    def test_invariant_with_expression_becomes_cvl_invariant(self):
        invs = [Invariant("solvency", "target.totalAssets() >= 0", "solvent")]
        eps = [EntryPoint("totalAssets", (), "view")]
        spec = cs.generate_cvl_spec(invs, "Vault", eps)
        assert "invariant solvency()" in spec
        # the "target." handle is stripped for CVL surface syntax.
        assert "totalAssets() >= 0;" in spec
        assert "target.totalAssets" not in spec
        # zero-arg view getter is declared envfree.
        assert "function totalAssets() external returns (uint256) envfree" in spec

    def test_expressionless_invariant_becomes_rule_stub(self):
        invs = [Invariant("mystery", "", "hard to encode")]
        spec = cs.generate_cvl_spec(invs, "Vault")
        assert "rule mystery()" in spec
        assert "// TODO: encode invariant: hard to encode" in spec

    def test_duplicate_ids_are_disambiguated(self):
        invs = [Invariant("dup", "a == b", ""), Invariant("dup", "c == d", "")]
        spec = cs.generate_cvl_spec(invs, "Vault")
        assert "invariant dup()" in spec
        assert "invariant dup_2()" in spec

    def test_getter_return_type_is_inferred_not_hardcoded_uint256(self):
        # #1136: getters were all declared `returns (uint256)`; real ABI types
        # (address/bool) must now be emitted so the methods block is well-typed.
        eps = [
            EntryPoint("owner", (), "view", ("address",)),
            EntryPoint("paused", (), "view", ("bool",)),
        ]
        spec = cs.generate_cvl_spec([], "Vault", eps)
        assert "function owner() external returns (address) envfree" in spec
        assert "function paused() external returns (bool) envfree" in spec
        assert "returns (uint256)" not in spec

    def test_arg_taking_getter_is_declared_envfree(self):
        # #1136: arg-taking getters (e.g. convertToAssets(uint256)) were dropped
        # from the methods block, so bare invariant calls were undeclared. They
        # must be declared with their params + return type and marked envfree.
        eps = [EntryPoint("convertToAssets", ("uint256",), "view", ("uint256",))]
        spec = cs.generate_cvl_spec([], "Vault", eps)
        assert (
            "function convertToAssets(uint256) external returns (uint256) envfree"
            in spec
        )

    def test_pure_getter_envfree_without_env_todo(self):
        # A pure getter provably cannot read env, so it is envfree with no
        # "reads env" caveat; a view getter carries the confirm TODO.
        eps = [
            EntryPoint("previewDeposit", ("uint256",), "pure", ("uint256",)),
            EntryPoint("balanceOf", ("address",), "view", ("uint256",)),
        ]
        spec = cs.generate_cvl_spec([], "Vault", eps)
        pure_line = next(
            ln for ln in spec.splitlines() if "previewDeposit" in ln)
        view_line = next(ln for ln in spec.splitlines() if "balanceOf" in ln)
        assert "envfree;" in pure_line and "block/msg env" not in pure_line
        assert "envfree;" in view_line and "block/msg env" in view_line

    def test_return_types_flow_from_source_to_spec(self):
        # extract_entry_points parses the `returns (...)` clause from source, so
        # the spec's methods block reflects the contract's real getter types.
        src = """
        contract Vault {
            function asset() external view returns (address) {}
            function totalAssets() public view returns (uint256) {}
        }
        """
        eps = extract_entry_points(src)
        by_name = {ep.name: ep for ep in eps}
        assert by_name["asset"].return_types == ("address",)
        spec = cs.generate_cvl_spec([], "Vault", eps)
        assert "function asset() external returns (address) envfree" in spec


# ── expression rewrite (#1138) ─────────────────────────────────────────


class TestCvlExpressionRewrite:
    def test_router_balance_binds_to_native_currentcontract(self):
        # #1138: `address(target).balance` survived the `target.` strip (the
        # `target` is followed by `)`, not `.`), leaving `target` undefined and
        # the CVL invariant ill-typed. It must resolve to CVL's native-balance
        # idiom over the defined `currentContract` symbol.
        out = cs._cvl_expression("address(target).balance == 0")
        assert out == "nativeBalances[currentContract] == 0"
        assert "target" not in out

    def test_address_this_holder_binds_to_currentcontract(self):
        # #1138: an `address(this)` holder in a seeded balance invariant has no
        # meaning in CVL; it must bind to `currentContract`, the verified
        # contract, while the `target.` getter handles are still stripped bare.
        out = cs._cvl_expression(
            "target.balanceOf(address(this)) <= target.totalSupply()")
        assert out == "balanceOf(currentContract) <= totalSupply()"
        assert "target" not in out and "address(this)" not in out

    def test_plain_handle_strip_is_unchanged(self):
        # The common case is untouched: a bare `target.` handle is still stripped.
        assert cs._cvl_expression("target.totalAssets() >= 0") == \
            "totalAssets() >= 0"

    def test_non_string_expression_degrades(self):
        # graceful degradation: a non-string expression must not crash.
        assert cs._cvl_expression(None) == ""
        assert cs._cvl_expression(123) == ""


# ── fragment safety (#1813) ────────────────────────────────────────────


class TestCvlFragmentSafety:
    def test_expression_newline_is_collapsed(self):
        # #1813: a newline in the expression would split the `invariant ...;`
        # statement across lines and malform the block. It must be collapsed so
        # the whole expression stays on the single statement line.
        invs = [Invariant("multiline", "a ==\n b", "")]
        spec = cs.generate_cvl_spec(invs, "Vault")
        assert "    a == b;" in spec
        # no dangling fragment line and the statement isn't broken.
        assert "\n b;" not in spec

    def test_quote_in_expression_is_escaped(self):
        # #1813: a stray double quote could open an unterminated CVL string.
        invs = [Invariant("quoted", 'x == "y"', "")]
        spec = cs.generate_cvl_spec(invs, "Vault")
        assert '    x == \\"y\\";' in spec
        assert '"y"' not in spec

    def test_id_newline_in_rule_todo_is_collapsed(self):
        # #1813: an expressionless invariant emits a rule stub whose TODO
        # interpolates the RAW id; a newline there breaks out of the `//` comment.
        invs = [Invariant("weird\nid", "", "")]
        spec = cs.generate_cvl_spec(invs, "Vault")
        # ident is sanitised for the rule header, id is collapsed in the comment.
        assert "rule weird_id()" in spec
        assert "// TODO: encode invariant: weird id" in spec
        # the comment isn't broken by the raw newline.
        assert "encode invariant: weird\nid" not in spec

    def test_description_newline_and_quote_are_neutralised(self):
        # #1813: a description with a newline (would break its `//` comment) and
        # a quote is collapsed to one line with quotes escaped.
        invs = [Invariant("d", "a == b", 'first\nsecond "q"')]
        spec = cs.generate_cvl_spec(invs, "Vault")
        assert '// first second \\"q\\"' in spec
        assert "// first\nsecond" not in spec

    def test_cvl_safe_non_string_degrades(self):
        # graceful degradation: non-string fragments become "".
        assert cs._cvl_safe(None) == ""
        assert cs._cvl_safe(42) == ""


# ── conf generation ────────────────────────────────────────────────────


class TestGenerateConf:
    def test_conf_binds_contract_to_spec(self, tmp_path):
        conf = cs.generate_certora_conf(
            tmp_path, "Vault", "0.8.19", source_rel="src/Vault.sol")
        assert conf["files"] == ["src/Vault.sol"]
        assert conf["verify"] == "Vault:certora/specs/Vault.spec"
        assert conf["solc"] == "solc8.19"
        assert "Vault" in conf["msg"]

    def test_solc_binary_mapping(self):
        assert cs._solc_binary("0.8.19") == "solc8.19"
        assert cs._solc_binary("0.7.6") == "solc7.6"
        assert cs._solc_binary("") == ""

    def test_solc_from_fingerprint(self):
        assert cs._solc_from_fingerprint(
            {"compiler": {"versions": ["0.8.19"]}}) == "0.8.19"
        assert cs._solc_from_fingerprint(None) == ""
        assert cs._solc_from_fingerprint({}) == ""


# ── parse ──────────────────────────────────────────────────────────────


class TestParse:
    def test_parses_proven_and_violation(self):
        parsed = cs.parse_certora_output(FAIL_OUTPUT)
        assert parsed["proven"] == ["solvency"]
        assert parsed["violations"][0]["name"] == "no_free_withdraw"

    def test_bracket_style_pass(self):
        parsed = cs.parse_certora_output(PASS_OUTPUT)
        assert parsed["proven"] == ["solvency"]
        assert parsed["violations"] == []


# ── structured JSON report (#1139) ─────────────────────────────────────


def _plant_report(repo: Path, rules: dict) -> None:
    d = repo / ".certora_internal" / "latest" / "Reports"
    d.mkdir(parents=True)
    (d / "output.json").write_text(json.dumps({"rules": rules}))


class TestStructuredReport:
    def test_json_report_is_authoritative_over_clean_console(self, tmp_path):
        # #1139: certoraRun's console is only a progress log + report URL; the
        # machine-readable output.json is the source of truth. A VIOLATED verdict
        # there must be reported even when the console names no failing rule.
        repo = tmp_path / "repo"
        repo.mkdir()
        _plant_report(
            repo, {"solvency": "VERIFIED", "no_free_withdraw": "VIOLATED"})
        parsed = cs.parse_certora_results(
            repo, "Compiling...\nVerification report: https://prover/output/1\n")
        assert parsed["proven"] == ["solvency"]
        assert [v["name"] for v in parsed["violations"]] == ["no_free_withdraw"]

    def test_unknown_json_verdict_is_not_read_as_clean(self):
        # An unrecognised verdict defaults to a violation, never proven, so an
        # ambiguous status can't be silently reported clean.
        parsed = cs._parse_certora_report_json(
            {"rules": {"weird": {"result": "SOMETHING_NEW"}}})
        assert parsed["proven"] == []
        assert parsed["violations"][0]["name"] == "weird"


# ── stale-report scoping (#1813) ───────────────────────────────────────


def _age_report(repo: Path, seconds_ago: float) -> Path:
    rep = repo / ".certora_internal" / "latest" / "Reports" / "output.json"
    ts = time.time() - seconds_ago
    os.utime(rep, (ts, ts))
    return rep


class TestStaleReportScoping:
    def test_find_report_respects_min_mtime(self, tmp_path):
        # #1813: a cutoff after the report's mtime hides it; before it, it's
        # found; with no cutoff the historical newest-wins behaviour holds.
        repo = tmp_path / "repo"
        repo.mkdir()
        _plant_report(repo, {"r": "VERIFIED"})
        rep = repo / ".certora_internal" / "latest" / "Reports" / "output.json"
        m = rep.stat().st_mtime
        assert cs._find_certora_report(repo, min_mtime=m + 100) is None
        assert cs._find_certora_report(repo, min_mtime=m - 100) == rep
        assert cs._find_certora_report(repo) == rep

    def test_parse_results_ignores_pre_run_report(self, tmp_path):
        # #1813: a report older than run-start must be ignored so console parsing
        # (here empty of verdicts) is used instead of the stale report.
        repo = tmp_path / "repo"
        repo.mkdir()
        _plant_report(repo, {"old_rule": "VIOLATED"})
        _age_report(repo, 3600)
        parsed = cs.parse_certora_results(repo, PASS_OUTPUT, min_mtime=time.time())
        assert parsed["proven"] == ["solvency"]
        assert all(v["name"] != "old_rule" for v in parsed["violations"])

    def test_stale_report_not_folded_into_failed_run(self, tmp_path, monkeypatch):
        # #1813 end-to-end: run B (this run) fails to emit its own report; the
        # surviving output.json belongs to a PREVIOUS run and must not be folded
        # into run B's proven/violations.
        repo = _repo(tmp_path)
        _plant_report(repo, {"stale_violation": "VIOLATED"})
        _age_report(repo, 3600)

        class _Proc:
            returncode = 0
            stdout = "Compiling...\nVerification report: https://prover/1\n"
            stderr = ""

        monkeypatch.setattr(cs.shutil, "which", lambda name: "/usr/bin/certoraRun")
        monkeypatch.setenv("CERTORAKEY", "secret")
        monkeypatch.setattr(cs, "run", lambda *a, **k: _Proc())
        res = cs.run_certora(repo)
        assert res["violations"] == []
        assert res["provenProperties"] == []
        assert res["ok"] is False
        assert res["skippedReason"]


# ── run integration ────────────────────────────────────────────────────


class TestRun:
    def test_skip_tools_writes_scaffold_but_does_not_run(self, tmp_path):
        repo = _repo(tmp_path)
        res = cs.run_certora(repo, skip_tools=True)
        assert res["available"] is False and res["ran"] is False
        assert res["skippedReason"] == "skipped (--skip-tools)"
        assert (repo / "certora" / "specs" / "Vault.spec").is_file()
        assert (repo / "certora" / "Vault.conf").is_file()

    def test_graceful_without_binary(self, tmp_path, monkeypatch):
        repo = _repo(tmp_path)
        monkeypatch.setattr(cs.shutil, "which", lambda name: None)
        monkeypatch.setenv("CERTORAKEY", "secret")
        res = cs.run_certora(repo)
        assert res["available"] is False and res["ran"] is False
        assert "not found" in res["skippedReason"]
        assert (repo / "certora" / "specs" / "Vault.spec").is_file()

    def test_graceful_without_certorakey(self, tmp_path, monkeypatch):
        repo = _repo(tmp_path)
        monkeypatch.setattr(cs.shutil, "which", lambda name: "/usr/bin/certoraRun")
        monkeypatch.delenv("CERTORAKEY", raising=False)
        res = cs.run_certora(repo)
        assert res["available"] is False and res["ran"] is False
        assert "CERTORAKEY" in res["skippedReason"]
        # scaffold is written even when the key is missing.
        assert (repo / "certora" / "specs" / "Vault.spec").is_file()

    def test_violation_folds_when_present(self, tmp_path, monkeypatch):
        repo = _repo(tmp_path)

        class _Proc:
            returncode = 1
            stdout = FAIL_OUTPUT
            stderr = ""

        monkeypatch.setattr(cs.shutil, "which", lambda name: "/usr/bin/certoraRun")
        monkeypatch.setenv("CERTORAKEY", "secret")
        monkeypatch.setattr(cs, "run", lambda *a, **k: _Proc())
        res = cs.run_certora(repo)
        assert res["available"] is True and res["ran"] is True and res["ok"] is False
        assert res["violations"][0]["property"] == "no_free_withdraw"
        assert res["violations"][0]["tool"] == "certora"
        assert res["violations"][0]["method"] == "formal"
        assert res["provenProperties"][0]["property"] == "solvency"

    def test_pass_becomes_proven_property(self, tmp_path, monkeypatch):
        repo = _repo(tmp_path)

        class _Proc:
            returncode = 0
            stdout = PASS_OUTPUT
            stderr = ""

        monkeypatch.setattr(cs.shutil, "which", lambda name: "/usr/bin/certoraRun")
        monkeypatch.setenv("CERTORAKEY", "secret")
        monkeypatch.setattr(cs, "run", lambda *a, **k: _Proc())
        res = cs.run_certora(repo)
        assert res["ok"] is True and res["violations"] == []
        assert res["provenProperties"][0]["property"] == "solvency"
        assert res["provenProperties"][0]["tool"] == "certora"
        assert res["testRuns"][0]["result"] == "pass"

    def test_returncode_zero_with_no_verdicts_is_not_clean(
            self, tmp_path, monkeypatch):
        # #1139 core: certoraRun exits 0 and the console names no rule verdicts
        # (just a progress log + report URL) — the console regexes match nothing.
        # Previously violations==[] and returncode==0 made ok=True, so a run with
        # genuinely VIOLATED rules read as clean. It must now be not-ok.
        repo = _repo(tmp_path)

        class _Proc:
            returncode = 0
            stdout = "Compiling contracts...\nVerification report: https://prover/1\n"
            stderr = ""

        monkeypatch.setattr(cs.shutil, "which", lambda name: "/usr/bin/certoraRun")
        monkeypatch.setenv("CERTORAKEY", "secret")
        monkeypatch.setattr(cs, "run", lambda *a, **k: _Proc())
        res = cs.run_certora(repo)
        assert res["ran"] is True
        assert res["ok"] is False
        assert res["violations"] == []
        assert res["skippedReason"]

    def test_no_target_degrades(self, tmp_path):
        repo = tmp_path / "empty"
        repo.mkdir()
        res = cs.run_certora(repo)
        assert res["skippedReason"] == "no suitable target contract found"

    def test_solc_from_fingerprint_reaches_conf(self, tmp_path):
        repo = _repo(tmp_path)
        res = cs.run_certora(
            repo, skip_tools=True, fingerprint={"compiler": {"versions": ["0.8.19"]}})
        conf = json.loads((repo / res["confPath"]).read_text())
        assert conf["solc"] == "solc8.19"


# ── CLI end-to-end ─────────────────────────────────────────────────────


def test_cli_folds_violation_into_test_results(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    _with_invariants(out)
    _with_fingerprint(out)

    class _Proc:
        returncode = 1
        stdout = FAIL_OUTPUT
        stderr = ""

    monkeypatch.setattr(cs.shutil, "which", lambda name: "/usr/bin/certoraRun")
    monkeypatch.setenv("CERTORAKEY", "secret")
    monkeypatch.setattr(cs, "run", lambda *a, **k: _Proc())
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "certora-prep", str(repo), "--output-dir", str(out)],
    )
    main()
    assert (repo / "certora" / "specs" / "Vault.spec").is_file()
    tr = json.loads((out / "p5_dynamic_analysis" / "test-results.json").read_text())
    assert any(v["property"] == "no_free_withdraw" for v in tr["violations"])
    assert any(p["property"] == "solvency" for p in tr["provenProperties"])


def test_cli_skip_tools_writes_scaffold(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    _with_invariants(out)
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "certora-prep", str(repo),
         "--output-dir", str(out), "--skip-tools"],
    )
    main()
    assert (repo / "certora" / "Vault.conf").is_file()


def test_mcp_tool_folds_results(tmp_path, monkeypatch):
    from audit_core.mcp_server import certora_prep

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    _with_invariants(out)

    class _Proc:
        returncode = 0
        stdout = PASS_OUTPUT
        stderr = ""

    monkeypatch.setattr(cs.shutil, "which", lambda name: "/usr/bin/certoraRun")
    monkeypatch.setenv("CERTORAKEY", "secret")
    monkeypatch.setattr(cs, "run", lambda *a, **k: _Proc())
    tr = asyncio.run(certora_prep(str(repo), str(out)))
    assert any(p["property"] == "solvency" for p in tr["provenProperties"])
    assert (repo / "certora" / "specs" / "Vault.spec").is_file()


# ── Phase 5 review: certora regressions ──────────────────────────────────


class TestPublicStateGettersAreDeclared2249:
    def test_public_variable_getter_reaches_the_methods_block(self):
        # `_methods_block` was built only from `extract_entry_points`, which
        # parses explicit `function` declarations — so `uint256 public
        # totalAssets;` was never declared, and a CVL invariant calling
        # `totalAssets()` bare (which requires `envfree`) made the Prover reject
        # the whole spec: the Certora lane produced nothing. (#2249)
        from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
            Invariant,
            extract_entry_points,
        )

        src = (
            "contract Vault {\n"
            "    uint256 public totalAssets;\n"
            "    address public owner;\n"
            "    mapping(address => uint256) public bal;\n"
            "    uint256[] public tranches;\n"
            "    function deposit(uint256 a) external {}\n"
            "}\n"
        )
        spec = cs.generate_cvl_spec(
            [Invariant("INV_1", "totalAssets() >= 0", "")], "Vault",
            extract_entry_points(src, "Vault"), src)
        assert "function totalAssets() external returns (uint256) envfree;" in spec
        assert "function owner() external returns (address) envfree;" in spec
        # a keyed getter's CVL signature is not derivable from the declaration,
        # and a wrong one is as fatal as a missing one — so it is not emitted.
        assert "function bal()" not in spec
        assert "function tranches()" not in spec


class TestSetupErrorsAreNotViolations2250:
    def test_compilation_error_is_inconclusive_not_a_high_finding(self):
        # `[ERROR]` matches anywhere in the console log, and ERROR was in the
        # FAIL set — so `[ERROR] Compilation failed: could not find solc8.19`
        # became a violated rule named `Compilation` with severity high. (#2250)
        out = "[ERROR] Compilation failed: could not find solc8.19 on PATH\n"
        parsed = cs.parse_certora_output(out)
        assert parsed["violations"] == []
        assert [u["name"] for u in parsed["inconclusive"]] == ["Compilation"]

    def test_timeout_is_inconclusive(self):
        parsed = cs.parse_certora_output("[TIMEOUT] solvency\n")
        assert parsed["violations"] == []
        assert parsed["inconclusive"] == [
            {"name": "solvency", "verdict": "timeout"}]

    def test_real_violation_is_still_a_violation(self):
        parsed = cs.parse_certora_output("[VIOLATED] solvency\n")
        assert [v["name"] for v in parsed["violations"]] == ["solvency"]
        assert parsed["inconclusive"] == []

    def test_report_json_error_verdict_is_inconclusive(self, tmp_path):
        repo = _repo(tmp_path)
        _plant_report(repo, {"solvency": "ERROR"})
        parsed = cs.parse_certora_results(repo, "")
        assert parsed["violations"] == []
        assert [u["name"] for u in parsed["inconclusive"]] == ["solvency"]


class TestProvenPropertiesAreRealRules2293:
    def test_json_progress_line_does_not_become_a_proof(self):
        # `_KV_RE` matched any `identifier: STATUS` line, so a JSON progress
        # payload containing `"status": "VERIFIED"` produced `proven: ["status"]`
        # — a fabricated proof that also satisfied the #1139 recognised-verdict
        # guard and let `ok: true` through. (#2293)
        out = '  "status": "VERIFIED"\n  solvency: SUCCESS\n'
        parsed = cs.parse_certora_output(out, known_rules={"solvency"})
        assert parsed["proven"] == ["solvency"]

    def test_no_known_rules_fails_open(self):
        out = "  solvency: SUCCESS\n"
        assert cs.parse_certora_output(out, known_rules=set())["proven"] == [
            "solvency"]


class TestConfPathsAreRepoRelative2331:
    def test_absolute_paths_are_re_expressed(self, tmp_path):
        # `repo` was accepted and never used, while the docstring said paths are
        # kept relative to it. (#2331)
        repo = tmp_path / "repo"
        repo.mkdir()
        conf = cs.generate_certora_conf(
            repo, "Vault",
            source_rel=str(repo / "src" / "Vault.sol"),
            spec_rel=str(repo / "certora" / "specs" / "Vault.spec"))
        assert conf["files"] == ["src/Vault.sol"]
        assert conf["verify"] == "Vault:certora/specs/Vault.spec"
