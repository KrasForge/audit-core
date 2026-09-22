"""Tests for the Certora CVL spec scaffolding + prover run (#675)."""

from __future__ import annotations

import asyncio
import json
import os
import re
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

FLATTENED = """
pragma solidity ^0.6.0;
contract Context {
    function _msgSender() internal view returns (address) { return msg.sender; }
}
contract Base is Context {
    function send(address to, uint256 amount) public {}
    function approve(address to, uint256 amount) public {}
    function transferFrom(address a, address b, uint256 c) public {}
}
contract MyToken is Base {
    function lock(uint256 amount) public {}
    function unlock(uint256 amount) public {}
    function totalSupply() public view returns (uint256) {}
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

    def test_expressionless_invariant_is_commented_out_not_asserted_true(self):
        """A rule body of `assert true` is discharged and reported as a PASS, so
        the stub counted an unwritten property as a proven one. On the reference
        target that was 46 of 47 rules. (#3313)"""
        invs = [Invariant("mystery", "", "hard to encode")]
        spec = cs.generate_cvl_spec(invs, "Vault")
        assert "assert true" not in spec
        # No LIVE rule declaration: every mention is inside a comment.
        assert not re.search(r"^\s*rule mystery\(", spec, re.M)
        # It is still reviewable, and says why it is commented out.
        assert "UNENCODED INVARIANT: hard to encode" in spec
        assert "// rule mystery()" in spec
        # ...and the spec states its own encoded ratio.
        assert "0 of 1 invariant(s) encoded" in spec

    def test_encoded_and_unencoded_are_counted_separately(self):
        invs = [
            Invariant("solvency", "target.totalAssets() >= 0", ""),
            Invariant("mystery", "", "hard to encode"),
        ]
        # `totalAssets` must be declared: since #3428 a rule whose identifiers
        # the methods block does not provide is commented out rather than
        # emitted, because one rule that cannot typecheck fails the whole spec.
        spec = cs.generate_cvl_spec(invs, "Vault", entry_points=[
            EntryPoint(name="totalAssets", param_types=(), mutability="view",
                       return_types=("uint256",))])
        assert "invariant solvency()" in spec
        assert "1 of 2 invariant(s) encoded" in spec
        assert cs.count_encoded_invariants(invs) == 1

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
        # caveat. With NO source there is no body to check, so a view getter
        # keeps envfree and is LABELLED as the guess it is.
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

    def test_a_view_getter_that_reads_block_is_not_envfree(self):
        """`certora_prep` declared EVERY view getter envfree and appended its
        own warning that this may be wrong, instead of checking the body it had
        in hand. `envfreeFuncsStaticCheck` is a hard gate that runs before rule
        verification, so one wrong envfree costs the whole spec rather than one
        rule -- and the TODO asking the auditor to fix it has to be actioned
        before the tool that wrote it can start. (#3655)"""
        src = ("contract Vault { uint256 e; "
               "function f() public view returns (uint256) "
               "{ return block.number < e ? block.number : e; } "
               "function g() public view returns (uint256) { return e; } }")
        eps = [
            EntryPoint("f", (), "view", ("uint256",)),
            EntryPoint("g", (), "view", ("uint256",)),
        ]
        spec = cs.generate_cvl_spec([], "Vault", eps, source_text=src)
        f_line = next(ln for ln in spec.splitlines() if "function f(" in ln)
        g_line = next(ln for ln in spec.splitlines() if "function g(" in ln)
        assert "envfree;" not in f_line
        assert "NOT envfree" in f_line and "aborts the prover" in f_line
        # ...and the fix must not blanket-drop envfree, which would make every
        # invariant take an env argument.
        assert "envfree;" in g_line

    def test_an_invariant_calling_a_non_envfree_getter_is_refused(self):
        """The generator contradicted itself inside one file, fatally. (#3697)

        `_methods_block` worked out that `totalAssets` reads `block.` and
        deliberately declared it WITHOUT `envfree` (#3655) -- and that result was
        then never consulted when deciding whether an invariant expression was
        bindable, because `unbound_identifiers` asks only whether the name is
        DECLARED. So the spec carried both `function totalAssets() external
        returns (uint256);  // NOT envfree` and `invariant INV_041()
        totalAssets() >= 0;`, and the typechecker rejected the whole file:
        "Missing environment parameter to non-envfree function". CVL
        typechecking is all-or-nothing, so that one block cost every rule.
        """
        src = ("contract Vault { uint256 e; "
               "function totalAssets() public view returns (uint256) "
               "{ return block.timestamp < e ? 0 : e; } "
               "function totalSupply() public view returns (uint256) "
               "{ return e; } }")
        eps = [
            EntryPoint("totalAssets", (), "view", ("uint256",)),
            EntryPoint("totalSupply", (), "view", ("uint256",)),
        ]
        invs = [
            Invariant("INV_041", "target.totalAssets() >= 0", "never reverts"),
            Invariant("INV_042", "target.totalSupply() >= 0", "supply sane"),
        ]
        spec = cs.generate_cvl_spec(invs, "Vault", eps, source_text=src)
        # Refused: commented out, with the reason, exactly like an UNBINDABLE.
        assert not re.search(r"^\s*invariant INV_041\(", spec, re.M)
        assert "ENV-DEPENDENT INVARIANT: never reverts" in spec
        assert "// invariant INV_041()" in spec
        # The refusal names the offending call, so the reader can rewrite it.
        assert "totalAssets() reads block/msg/tx" in spec
        # The refusal is targeted: an envfree getter still yields a live rule,
        # so this must not become a blanket ban on invariants.
        assert re.search(r"^invariant INV_042\(", spec, re.M)
        assert "1 of 2 invariant(s) encoded" in spec

    def test_env_dependent_calls_only_flags_calls(self):
        # A bare name that merely COLLIDES with a non-envfree method name is not
        # a call to it, and refusing it would lose a rule for nothing.
        assert cs.env_dependent_calls("totalAssets() >= 0", {"totalAssets"}) == [
            "totalAssets()"]
        assert cs.env_dependent_calls("totalAssets >= 0", {"totalAssets"}) == []
        assert cs.env_dependent_calls("totalSupply() >= 0", {"totalAssets"}) == []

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

    def test_id_newline_in_unencoded_block_is_collapsed(self):
        # #1813: an expressionless invariant interpolates the RAW id into a
        # comment; a newline there breaks out of the `//`. Still true now that
        # the whole block is commented out (#3313) — every line must stay a
        # comment, or the raw newline escapes into live CVL.
        invs = [Invariant("weird\nid", "", "")]
        spec = cs.generate_cvl_spec(invs, "Vault")
        # ident is sanitised for the rule header, id is collapsed in the comment.
        assert "// rule weird_id()" in spec
        assert "UNENCODED INVARIANT: weird id" in spec
        # the comment isn't broken by the raw newline.
        assert "UNENCODED INVARIANT: weird\nid" not in spec

    def test_description_newline_and_quote_are_neutralised(self):
        # #1813: a description with a newline (would break its `//` comment) and
        # a quote is collapsed to one line with quotes escaped.
        invs = [Invariant("d", "totalAssets() == 0", 'first\nsecond "q"')]
        spec = cs.generate_cvl_spec(invs, "Vault", entry_points=[
            EntryPoint(name="totalAssets", param_types=(), mutability="view",
                       return_types=("uint256",))])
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
        res = cs.run_certora(
            repo,
            # A real run reaches the prover with at least one encodable
            # invariant; without one the spec holds no live rule and the
            # run is now correctly reported as deciding nothing. These
            # tests are about verdict folding. (#3348)
            invariants=[
                Invariant("solvency", "totalAssets() >= 0", "solvent"),
                Invariant("no_free_withdraw", "totalAssets() >= 0",
                          "no free withdraw"),
            ],
        )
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
        res = cs.run_certora(
            repo,
            # A real run reaches the prover with at least one encodable
            # invariant; without one the spec holds no live rule and the
            # run is now correctly reported as deciding nothing. These
            # tests are about verdict folding. (#3348)
            invariants=[Invariant("solvency", "totalAssets() >= 0",
                                  "solvent")],
        )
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
        res = cs.run_certora(
            repo,
            # A real run reaches the prover with at least one encodable
            # invariant; without one the spec holds no live rule and the
            # run is now correctly reported as deciding nothing. These
            # tests are about verdict folding. (#3348)
            invariants=[Invariant("solvency", "totalAssets() >= 0",
                                  "solvent")],
        )
        assert res["ran"] is True
        assert res["ok"] is False
        assert res["violations"] == []
        assert res["skippedReason"]

    def test_no_target_degrades(self, tmp_path):
        repo = tmp_path / "empty"
        repo.mkdir()
        res = cs.run_certora(repo)
        assert res["skippedReason"] == "no suitable target contract found"

    def test_flattened_source_resolves_the_requested_contract_3721(
            self, tmp_path):
        # #3721: a FLATTENED file declares its vendored bases first, and the
        # selector resolved each file to `_primary_contract`'s single pick --
        # `Context`, zero entry points. So the file scored 0, the auto-pick
        # found no target at all, and an explicitly requested `MyToken` could
        # never match the comparison. The tool reported the requested contract
        # as "not declared anywhere in scope" and wrote NO scaffold.
        repo = tmp_path / "flat"
        (repo / "contracts").mkdir(parents=True)
        (repo / "contracts" / "flat.sol").write_text(FLATTENED)

        res = cs.run_certora(repo, target_name="MyToken", skip_tools=True)
        assert res["contract"] == "MyToken"
        assert (repo / res["specPath"]).is_file()
        assert (repo / res["confPath"]).is_file()

        # The auto-pick lands on the same contract: `Base` is state-changing
        # and busier, but a sibling in the file inherits it, so its surface is
        # re-exposed through the derived contract.
        assert cs.run_certora(repo, skip_tools=True)["contract"] == "MyToken"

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


# Verbatim tail of a real certoraRun 8.17.1 console log (Whitechain Bridge).
# Both properties are `invariant` blocks, which is what `generate_cvl_spec`
# emits, and their verdicts are printed in this MULTI-line shape. (#3860)
INVARIANT_VIOLATION_OUTPUT = """\
Finished verification request
ERROR: Prover found violations:

[rule] INV_044:\x20
    [func] bridgeTokens(((uint256,uint256,bytes32),(bytes32,bytes32,bytes32,uint64,uint8)))
    [func] upgradeToAndCall(address,bytes)
[rule] INV_073:\x20
    [func] bridgeTokens(((uint256,uint256,bytes32),(bytes32,bytes32,bytes32,uint64,uint8)))
    [func] upgradeToAndCall(address,bytes)
report url: https://prover.certora.com/output/7039446/5c1123fb5d2e4f2b889546ebca8325fc?anonymousKey=2546a43ccb3cd712a432f6bc4f38a592d37d5ac9

Violations were found
"""


class TestInvariantVerdictsAreMultiLine3860:
    def test_multi_line_invariant_violations_are_parsed(self):
        # Every single-line matcher needs the status token on the rule's own
        # line, and this shape has no status token at all, so BOTH violated
        # invariants were dropped and the run was recorded as "emitted no rule
        # verdicts ... UNDECIDED". (#3860)
        parsed = cs.parse_certora_output(
            INVARIANT_VIOLATION_OUTPUT, known_rules={"INV_044", "INV_073"})
        assert [v["name"] for v in parsed["violations"]] == ["INV_044", "INV_073"]
        assert parsed["proven"] == []
        assert parsed["inconclusive"] == []

    def test_violating_methods_are_kept_as_the_counterexample(self):
        parsed = cs.parse_certora_output(INVARIANT_VIOLATION_OUTPUT)
        ce = parsed["violations"][0]["counterexample"]
        assert "upgradeToAndCall(address,bytes)" in ce
        assert "bridgeTokens(" in ce

    def test_report_url_line_ends_the_report(self):
        # The `report url:` line is not a verdict; nothing after the report may
        # be folded into it.
        parsed = cs.parse_certora_output(INVARIANT_VIOLATION_OUTPUT)
        assert len(parsed["violations"]) == 2

    def test_block_with_no_func_lines_is_still_a_violation(self):
        # The `[func]` lines are an invariant's per-method breakdown, not the
        # verdict. The header already said these are violations, so a bare
        # block stays a violation rather than being demoted to silence.
        out = "ERROR: Prover found violations:\n\n[rule] solvency:\n\nreport url: x\n"
        parsed = cs.parse_certora_output(out, known_rules={"solvency"})
        assert [v["name"] for v in parsed["violations"]] == ["solvency"]

    def test_unknown_rule_name_is_still_cross_checked(self):
        # The #2293 guard still applies to the new shape.
        parsed = cs.parse_certora_output(
            INVARIANT_VIOLATION_OUTPUT, known_rules={"INV_044"})
        assert [v["name"] for v in parsed["violations"]] == ["INV_044"]

    def test_a_clean_run_gains_no_violations(self):
        # The parser only reads the region under the violations header, so it
        # can never invent a verdict for a run that printed none.
        assert cs.parse_certora_output("  solvency: SUCCESS\n")["violations"] == []

    def test_per_method_success_does_not_outrank_the_final_verdict(self):
        # An invariant that passes on most methods and fails on two IS violated;
        # the progress stream's SUCCESS lines must not win the `seen` race.
        out = (
            "Result for INV_044: INV_044: Induction base: SUCCESS\n"
            + INVARIANT_VIOLATION_OUTPUT
        )
        parsed = cs.parse_certora_output(out, known_rules={"INV_044", "INV_073"})
        assert parsed["proven"] == []
        assert [v["name"] for v in parsed["violations"]] == ["INV_044", "INV_073"]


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


class TestFlattenedConfResolution3721:
    """A flattened file's contract name and pragma set both differ from its stem.

    #3721: certoraRun derives an unqualified file entry's contract name from
    the file STEM and enforces EVERY pragma in the compilation unit. Both
    resolutions aborted the run before a rule was checked, and the artefact
    recorded a degraded, undecided prover run.
    """

    FLAT = (
        "pragma solidity ^0.6.0;\n"
        "contract Context { function _m() internal {} }\n"
        "pragma solidity ^0.6.2;\n"
        "pragma solidity 0.6.9;\n"
        "contract MyToken { function lock(uint256 a) public {} }\n"
    )

    def _repo(self, tmp_path):
        repo = tmp_path / "repo"
        (repo / "contracts").mkdir(parents=True)
        (repo / "contracts" / "flat.sol").write_text(self.FLAT)
        return repo

    def test_a_contract_that_is_not_the_file_stem_is_qualified(self, tmp_path):
        repo = self._repo(tmp_path)
        conf = cs.generate_certora_conf(
            repo, "MyToken", "0.6.9", source_rel="contracts/flat.sol",
            spec_rel="certora/specs/MyToken.spec")
        assert conf["files"] == ["contracts/flat.sol:MyToken"]

    def test_a_contract_named_like_its_file_is_left_unqualified(self, tmp_path):
        repo = tmp_path / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / "src" / "Vault.sol").write_text(VAULT)
        conf = cs.generate_certora_conf(
            repo, "Vault", "0.8.19", source_rel="src/Vault.sol",
            spec_rel="certora/specs/Vault.spec")
        assert conf["files"] == ["src/Vault.sol"]

    def test_every_pragma_in_the_file_constrains_the_compiler(self, tmp_path):
        repo = self._repo(tmp_path)
        src = repo / "contracts" / "flat.sol"
        # 0.6.12 satisfies the FIRST pragma (`^0.6.0`) and none of the others,
        # which is exactly what the conf used to pin.
        assert cs.solc_for_verified_file(src, "0.6.12") == "0.6.9"
        assert cs._pragma_specs(src) == ["^0.6.0", "^0.6.2", "0.6.9"]


class TestVacuousRuleGuard:
    """A rule the prover cannot fail is not evidence. (#3313)"""

    def test_tautological_rules_are_detected_in_a_spec_on_disk(self, tmp_path):
        # The generator no longer emits these, but a spec can be hand-edited or
        # left over from an older run, so the guard reads the file that was
        # actually verified.
        spec = tmp_path / "Vault.spec"
        spec.write_text(
            "rule vacuous() {\n"
            "    assert true;\n"
            "}\n"
            "rule alsoVacuous() {\n"
            "    assert 1 == 1, 'nope';\n"
            "}\n"
            # `assert totalAssets() >= 0` used to be this fixture's example of a
            # REAL assertion, which is the belief #3698 is about: on an unsigned
            # return it cannot fail. Swapped for a property that can. (#3698)
            "rule real() {\n"
            "    assert totalAssets() == totalSupply();\n"
            "}\n"
        )
        assert cs.vacuous_rule_names(spec) == {"vacuous", "alsoVacuous"}

    def test_a_rule_with_one_real_assertion_is_not_vacuous(self, tmp_path):
        spec = tmp_path / "Vault.spec"
        spec.write_text(
            "rule mixed() {\n"
            "    assert true;\n"
            "    assert totalAssets() == totalSupply();\n"
            "}\n"
        )
        assert cs.vacuous_rule_names(spec) == set()

    def test_missing_spec_file_is_not_an_error(self, tmp_path):
        assert cs.vacuous_rule_names(tmp_path / "nope.spec") == set()


class TestVacuitySeesInvariantsAndTypeTautologies3698:
    """The vacuity guard could not see the one construct the generator emits.

    On the reported target `certora_prep`'s only live proof obligation out of 236
    consolidated invariants was `invariant INV_041() totalAssets() >= 0;`, which
    the prover discharges as a PASS for every state. `vacuous_rule_names` missed
    it twice: `_RULE_HEAD` matched only `rule`, so every CVL `invariant` block was
    outside the filter, and `_VACUOUS_BODY` knew only the literal `assert true`
    family, so an unsigned-vs-zero comparison was not a tautology it recognised.
    The p4 invariant it came from (UI-006) says so itself: "The comparison is
    trivially true by type; the property under test is that the CALL completes."
    (#3698)
    """

    def test_an_invariant_body_that_cannot_fail_is_vacuous(self, tmp_path):
        spec = tmp_path / "Vault.spec"
        spec.write_text(
            "invariant INV_041()\n"
            "    totalAssets() >= 0;\n"
            "\n"
            "invariant INV_042()\n"
            "    totalAssets() >= totalPendingExitAssets();\n"
        )
        assert cs.vacuous_rule_names(spec) == {"INV_041"}

    def test_the_unsigned_tautology_family(self):
        for expr in (
            "totalAssets() >= 0",
            "0 <= totalAssets()",
            "  ( balanceOf(currentContract) >= 0 )  ",
            "totalSupply() <= max_uint256",
            "totalSupply() < 2^256",
        ):
            assert cs._is_type_tautology(expr), expr
        for expr in (
            "totalAssets() >= totalSupply()",
            "totalAssets() > 0",
            "totalAssets() >= 0 && totalSupply() == 1",
            # A mathint really can be negative, so this is a no-underflow
            # property rather than a tautology. Flagging it would discard work.
            "to_mathint(a) - to_mathint(b) >= 0",
        ):
            assert not cs._is_type_tautology(expr), expr

    def test_a_commented_out_invariant_is_not_counted(self, tmp_path):
        # The generator emits every refused invariant commented out, and those
        # bodies are full of `>= 0`. They never reach the prover, so they are not
        # vacuous PASSes and must not be reported as rules at all.
        spec = tmp_path / "Vault.spec"
        spec.write_text(
            "// UNBINDABLE INVARIANT: something\n"
            "// invariant INV_007()\n"
            "//     totalAssets() >= 0;\n"
        )
        assert cs.vacuous_rule_names(spec) == set()

    def test_a_rule_asserting_the_same_tautology_is_vacuous(self, tmp_path):
        # Same mistake, written as a rule instead of an invariant.
        spec = tmp_path / "Vault.spec"
        spec.write_text(
            'rule liveness() {\n'
            '    assert totalAssets() >= 0, "totalAssets must not revert";\n'
            '}\n'
        )
        assert cs.vacuous_rule_names(spec) == {"liveness"}


class TestConfResolution:
    def test_packages_are_limited_to_what_the_sources_import(self, tmp_path):
        """The remapping helper synthesises one entry per vendored directory,
        which on a Hardhat repo is every transitive npm package (869 against the
        2 the contracts import). (#3313)"""
        repo = tmp_path / "repo"
        (repo / "contracts").mkdir(parents=True)
        (repo / "contracts" / "V.sol").write_text(
            'import "@openzeppelin/contracts/token/ERC20/IERC20.sol";\n'
            'import "./Local.sol";\n'
            "contract V { function f() external {} }\n"
        )
        for pkg in ("@openzeppelin/contracts", "@babel/core", "lodash"):
            (repo / "node_modules" / pkg).mkdir(parents=True)
        conf = cs.generate_certora_conf(
            repo, "V", "0.8.19",
            source_rel="contracts/V.sol", spec_rel="certora/specs/V.spec")
        pkgs = conf.get("packages", [])
        assert pkgs == ["@openzeppelin/contracts=node_modules/@openzeppelin/contracts"]
        # a relative import is not a package, and unimported deps are excluded
        assert not any(p.startswith("@babel") or p.startswith("lodash") for p in pkgs)

    def test_a_dependencys_own_remapping_reaches_the_conf(
        self, tmp_path, monkeypatch,
    ):
        """A remapping declared by a DEPENDENCY never reached ``packages``.

        ``_certora_packages`` asked ``_dependency_remappings``, which reads only
        what the project itself declares. Arcadia's ``accounts-v2`` resolves
        ``@uniswap/v4-core/`` through ``lib/v4-periphery``'s own
        ``remappings.txt``, composed against the parent path by ``forge
        remappings`` and by nothing else, so the prefix was absent from the conf
        and certoraRun fell back to the ``package.json``/``remappings.txt``
        discovery this function exists to replace — aborting in build-config
        resolution with no rule reaching a solver. (#3849)
        """
        import subprocess

        from audit_core.phases.p3_automated_triage import (
            standard_static_analyzers as sa,
        )

        repo = tmp_path / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / "lib" / "v4-periphery" / "lib" / "v4-core" / "src").mkdir(
            parents=True)
        (repo / "foundry.toml").write_text(
            "[profile.default]\nsrc = 'src'\nlibs = ['lib']\n")
        # The mapping lives in the DEPENDENCY's file, not in the project's.
        (repo / "lib" / "v4-periphery" / "remappings.txt").write_text(
            "@uniswap/v4-core/=lib/v4-core/\n")
        (repo / "src" / "V.sol").write_text(
            'import "@uniswap/v4-core/src/types/PoolKey.sol";\n'
            "contract V { function f() external {} }\n"
        )

        def fake_run(cmd, cwd, timeout=600, **kwargs):
            assert cmd == ["forge", "remappings"]
            return subprocess.CompletedProcess(
                cmd, 0, "@uniswap/v4-core/=lib/v4-periphery/lib/v4-core/\n", "")

        monkeypatch.setattr(
            sa, "which", lambda name: "/usr/bin/forge" if name == "forge" else None)
        monkeypatch.setattr(sa, "run", fake_run)

        # What matters is that certoraRun receives it, not that a helper
        # returned it.
        conf = cs.generate_certora_conf(
            repo, "V", "0.8.19",
            source_rel="src/V.sol", spec_rel="certora/specs/V.spec")
        assert conf.get("packages") == [
            "@uniswap/v4-core=lib/v4-periphery/lib/v4-core"]

    def test_absent_compiler_is_reported_not_silently_emitted(self, tmp_path):
        """certoraRun resolves the compiler by name, so a conf naming a binary
        that is not on PATH aborts before any rule is checked."""
        conf = cs.generate_certora_conf(
            tmp_path, "V", "0.4.11",
            source_rel="V.sol", spec_rel="certora/specs/V.spec")
        # The note is real signal and is kept — but NOT inside the conf.
        # certora-cli validates conf keys against a closed set and refuses an
        # unknown one, aborting before solc runs, so 0 rules reached a solver on
        # every target. (#3426)
        assert "_auditCoreNotes" not in conf
        assert any("not on PATH" in n for n in cs.conf_notes("0.4.11"))


class TestANonZeroExitIsNotSilence:
    """certoraRun exiting non-zero with nothing parseable had NO branch at all.

    The run returned an empty result with an EMPTY `skippedReason` — a prover
    that never started, recorded as a prover that decided nothing. The usual
    cause is that certoraRun re-reads the repo's own package.json and
    remappings.txt and aborts on a key declared in both, printing no diagnostic;
    the audit-core Foundry harness makes that collision routine at a repo root.
    (#3312)
    """

    def test_conflicting_package_keys_are_detected(self, tmp_path) -> None:
        (tmp_path / "package.json").write_text(
            '{"dependencies": {"@openzeppelin/contracts": "^4.0.0"},'
            ' "devDependencies": {"hardhat": "^2.0.0"}}')
        (tmp_path / "remappings.txt").write_text(
            "@openzeppelin/contracts/=node_modules/@openzeppelin/contracts/\n"
            "forge-std/=lib/forge-std/src/\n")
        assert cs._conflicting_package_keys(tmp_path) == [
            "@openzeppelin/contracts"]

    def test_no_conflict_when_the_keys_are_disjoint(self, tmp_path) -> None:
        (tmp_path / "package.json").write_text(
            '{"dependencies": {"hardhat": "^2.0.0"}}')
        (tmp_path / "remappings.txt").write_text("forge-std/=lib/forge-std/src/\n")
        assert cs._conflicting_package_keys(tmp_path) == []

    def test_missing_files_are_not_a_conflict(self, tmp_path) -> None:
        assert cs._conflicting_package_keys(tmp_path) == []

    def test_malformed_package_json_does_not_raise(self, tmp_path) -> None:
        (tmp_path / "package.json").write_text("{not json")
        (tmp_path / "remappings.txt").write_text("a/=b/\n")
        assert cs._conflicting_package_keys(tmp_path) == []


class TestTheFailureCauseComesFromTheConsole3737:
    """A guessed cause must not be stated as the cause. (#3737)

    #3737: the non-zero-exit branch called `_conflicting_package_keys`, which
    reads only file contents, and asserted the collision as FACT without ever
    looking at `proc.stdout`. Nearly every Hardhat+Foundry repo has overlapping
    keys, so on DeltaPrime the artefact blamed remappings for a run whose
    console said "Contract IGmxV2Facet has no bytecode ... the contract is
    abstract". The wrong explanation sent the phase-5 follow-up chasing
    remappings and hid the real defect (#3736) behind it.
    """

    #: The DeltaPrime console, verbatim: an upgrade nag, a progress line, and
    #: the real abort -- which carries no `Error:` prefix to match on.
    CONSOLE = (
        "WARNING: You are using certora-cli version 8.17.1; however, version "
        "8.18.0 is available. It is recommended to upgrade by running: pip "
        "install certora-cli --upgrade\n"
        "or\n"
        "pip3 install certora-cli --upgrade\n"
        "Compiling contracts/interfaces/facets/IGmxV2Facet.sol...\n"
        "\n"
        "Contract IGmxV2Facet has no bytecode. It may be caused because the "
        "contract is \nabstract, or is missing constructor code. Please check "
        "the output of the \nSolidity compiler.\n"
    )

    def test_console_diagnostic_keeps_the_abort_and_drops_the_nag(self) -> None:
        diag = cs._console_diagnostic(self.CONSOLE)
        assert "has no bytecode" in diag
        assert "abstract" in diag
        assert "certora-cli version" not in diag
        assert "pip3 install" not in diag
        assert "Compiling contracts/" not in diag

    def test_console_diagnostic_is_empty_when_only_noise_was_printed(self) -> None:
        assert cs._console_diagnostic(
            "WARNING: upgrade available\nCompiling src/Vault.sol...\n") == ""
        assert cs._console_diagnostic("") == ""

    def _run_with(self, tmp_path, monkeypatch, console: str):
        repo = _repo(tmp_path)
        out = tmp_path / "out"
        _with_invariants(out)
        _with_fingerprint(out)
        # Overlapping keys in BOTH files: the static guess would fire.
        (repo / "package.json").write_text(
            '{"dependencies": {"@openzeppelin/contracts": "^4.0.0"}}')
        (repo / "remappings.txt").write_text(
            "@openzeppelin/contracts/=node_modules/@openzeppelin/contracts/\n")

        class _Proc:
            returncode = 1
            stdout = console
            stderr = ""

        monkeypatch.setattr(cs.shutil, "which", lambda name: "/usr/bin/certoraRun")
        monkeypatch.setenv("CERTORAKEY", "secret")
        monkeypatch.setattr(cs, "run", lambda *a, **k: _Proc())
        return cs.run_certora(
            repo, output_dir=out,
            invariants=[Invariant(
                id="solvency", expression="target.totalAssets() >= 0",
                description="assets non-negative")])

    def test_a_console_cause_wins_over_the_package_key_guess(
            self, tmp_path, monkeypatch) -> None:
        res = self._run_with(tmp_path, monkeypatch, self.CONSOLE)
        reason = res["skippedReason"]
        assert "UNDECIDED" in reason
        assert "has no bytecode" in reason
        # The unverified remappings story must not be asserted alongside it.
        assert "package.json and remappings.txt" not in reason

    def test_a_silent_abort_marks_the_package_key_cause_as_a_guess(
            self, tmp_path, monkeypatch) -> None:
        res = self._run_with(
            tmp_path, monkeypatch, "WARNING: upgrade available\n")
        reason = res["skippedReason"]
        assert "the console output names no cause" in reason
        assert "a likely candidate" in reason
        assert "@openzeppelin/contracts" in reason


# ── #3426-#3428: the generated spec has to reach a solver ───────────────────


class TestTheConfIsAcceptedByCertoraCli:
    def test_no_unknown_key_reaches_the_conf(self, tmp_path):
        # certora-cli 8.x validates conf keys against a closed set and refuses
        # an unknown one outright, aborting before solc runs: 0 rules reached a
        # solver, on every target, because the key was written unconditionally.
        conf = cs.generate_certora_conf(
            tmp_path, "Basket", "0.8.7",
            source_rel="contracts/Basket.sol",
            spec_rel="certora/specs/Basket.spec")
        assert not [k for k in conf if k.startswith("_")]

    def test_the_advisory_note_is_still_available(self, tmp_path):
        assert cs.conf_notes("0.4.11")
        assert cs.conf_notes("") == [] or isinstance(cs.conf_notes(""), list)


class TestScientificNotationIsExpanded:
    """CVL has no scientific-notation literal; the lowering copied Solidity's."""

    def test_a_literal_is_expanded(self):
        assert cs._expand_scientific("x >= 1e18") == "x >= 1000000000000000000"
        assert cs._expand_scientific("a * b >= 1e36").endswith("0" * 36)

    def test_an_underscored_mantissa_survives(self):
        assert cs._expand_scientific("1_000e3") == "1000000"

    def test_a_hex_literal_is_untouched(self):
        assert cs._expand_scientific("0xdeadbeef") == "0xdeadbeef"

    def test_the_lowering_applies_it(self):
        assert "e18" not in cs._cvl_expression("target.rate() >= 1e18")

    def test_the_emitted_spec_carries_no_sci_literal(self):
        inv = Invariant(id="INV-1", description="d",
                        expression="target.weights(0) * target.ibRatio() >= 1e36")
        spec = cs.generate_cvl_spec(
            [inv], "Basket",
            entry_points=[
                EntryPoint(name="weights", param_types=("uint256",),
                           mutability="view", return_types=("uint256",)),
                EntryPoint(name="ibRatio", param_types=(), mutability="view",
                           return_types=("uint256",)),
            ])
        assert "1e36" not in spec
        assert "1" + "0" * 36 in spec


class TestPublicOverrideStateVariables:
    SOURCE = """
    contract Basket {
        uint256 public override ibRatio;
        uint256 public override lastFee;
        uint256 public constant override cap = 10;
        address public immutable owner;
        uint256 private hidden;
    }
    """

    def test_public_override_declares_its_getter(self):
        # `uint256 public override ibRatio;` matched nothing, so `ibRatio()`
        # never reached the methods block and every rule calling it failed the
        # typechecker. INV_056 was the highest-value property in the file.
        names = {g.name for g in cs._public_state_getters(self.SOURCE, "Basket")}
        assert {"ibRatio", "lastFee", "cap", "owner"} <= names

    def test_a_private_variable_generates_no_getter(self):
        names = {g.name for g in cs._public_state_getters(self.SOURCE, "Basket")}
        assert "hidden" not in names

    def test_the_getter_reaches_the_methods_block(self):
        spec = cs.generate_cvl_spec(
            [Invariant(id="INV-056", description="ratio positive",
                       expression="target.ibRatio() > 0")],
            "Basket", entry_points=[], source_text=self.SOURCE)
        assert "ibRatio()" in spec
        assert "invariant INV_056()" in spec


class TestAnUnbindableRuleIsNeverEmitted:
    """One rule that cannot typecheck takes the whole spec with it."""

    def test_free_identifiers_are_reported(self):
        unbound = cs.unbound_identifiers(
            "token.allowance(currentContract, spender) == 0", {"allowance"})
        assert "token" in unbound
        assert "spender" in unbound

    def test_a_declared_getter_is_bound(self):
        assert cs.unbound_identifiers("ibRatio() > 0", {"ibRatio"}) == []

    def test_an_undeclared_getter_is_unbound(self):
        assert cs.unbound_identifiers("ibRatio() > 0", set()) == ["ibRatio()"]

    def test_cvl_builtins_are_bound(self):
        assert cs.unbound_identifiers(
            "nativeBalances[currentContract] == 0", set()) == []
        assert cs.unbound_identifiers("to_mathint(x) >= 0", {"x"}) == []

    def test_the_unbindable_rule_is_commented_out(self):
        spec = cs.generate_cvl_spec(
            [Invariant(id="fam-no-residual-allowance", description="no residual",
                       expression="token.allowance(target, spender) == 0")],
            "Basket", entry_points=[])
        assert "UNBINDABLE INVARIANT" in spec
        # …and nothing live references the unbound names.
        live = [ln for ln in spec.splitlines()
                if ln.strip() and not ln.strip().startswith("//")]
        assert not any("spender" in ln for ln in live)

    def test_a_bindable_rule_still_ships(self):
        spec = cs.generate_cvl_spec(
            [Invariant(id="INV-1", description="ratio", expression="target.ibRatio() > 0")],
            "Basket",
            entry_points=[EntryPoint(name="ibRatio", param_types=(),
                                     mutability="view", return_types=("uint256",))])
        assert "invariant INV_1()" in spec
        assert "UNBINDABLE" not in spec


# ── #3429: a decided property is not a proof obligation ─────────────────────


class TestPhase4VerdictsReachTheSpec:
    """`INV_035` (`weights(0) * ibRatio() >= 1e36`) had been hand-checked and
    recorded as NOT holding — the known rounding property, bounded at under one
    base unit per leg per transaction, explicitly refuted as a "free mint". It
    was re-submitted to the prover as something to prove, so a reachable prover
    would have burned budget re-deciding a decided question and returned a
    violation the audit already knew about.
    """

    FINDINGS = {"findings": [{
        "id": "F-012", "severity": "Low",
        "title": "INV-035 rounding does not permit a free mint",
        "description": "INV-035 does not hold: bounded at <1 base unit per leg.",
    }]}

    def _verdicts(self, findings=None, untested=None):
        from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
            p4_verdicts,
        )

        return p4_verdicts(findings, untested)

    def test_a_refuted_invariant_is_recognised(self):
        v = self._verdicts(self.FINDINGS)
        assert v.refuted_by("INV-035") == "F-012"
        assert v.refuted_by("INV-001") == ""

    def test_an_absent_p4_leaves_everything_provable(self):
        v = self._verdicts(None, None)
        assert v.refuted_by("INV-035") == ""

    def test_the_refuted_rule_is_not_emitted(self):
        spec = cs.generate_cvl_spec(
            [Invariant(id="INV-035", description="weights times ratio",
                       expression="target.ibRatio() >= 1")],
            "Basket",
            entry_points=[EntryPoint(name="ibRatio", param_types=(),
                                     mutability="view", return_types=("uint256",))],
            verdicts=self._verdicts(self.FINDINGS))
        assert "p4: REFUTED by F-012" in spec
        live = [ln for ln in spec.splitlines()
                if ln.strip().startswith("invariant ")]
        assert live == []

    def test_an_unadjudicated_rule_still_ships(self):
        spec = cs.generate_cvl_spec(
            [Invariant(id="INV-001", description="ratio positive",
                       expression="target.ibRatio() > 0")],
            "Basket",
            entry_points=[EntryPoint(name="ibRatio", param_types=(),
                                     mutability="view", return_types=("uint256",))],
            verdicts=self._verdicts(self.FINDINGS))
        assert "invariant INV_001()" in spec
        assert "REFUTED" not in spec

    def test_the_scribble_lane_agrees(self):
        from audit_core.phases.p5_dynamic_analysis import scribble_instrument as si

        man = si.generate_annotations(
            [Invariant("INV-035", "ibRatio > 0", "d")],
            [], "Basket", ["ibRatio"],
            "contract Basket { uint256 public ibRatio; }",
            self._verdicts(self.FINDINGS))
        assert man["annotations"][0]["kind"] == "todo"
        assert "p4: REFUTED by F-012" in man["annotations"][0]["text"]
        assert man["count"] == 0


class TestSolidityIsLoweredIntoCvl:
    """#3485 — a 999-line spec with 0 active rules and 248 commented out.

    The generator's `UNBINDABLE INVARIANT` diagnosis was correct and its refusal
    was correct: one rule that cannot typecheck takes every other rule in the
    file with it. What was missing is that the expressions were **Solidity**,
    and the output is **CVL**. Rejecting an untranslated input as a defective
    one is what made a missing pass look like a data problem.
    """

    #: The reported shape: an assert statement over interface-cast reads with a
    #: free `pool` address — valid Solidity-harness notation, not CVL.
    REPORTED = (
        "assert(ITempusPool(pool).totalFees() <= "
        "ITempusPool(pool).maxDepositFee());"
    )

    def test_assert_statements_are_unwrapped_by_the_lowering(self):
        assert cs._cvl_expression("assert(a > 0);") == "a > 0"
        assert cs._cvl_expression(
            "assert(a > 0); assert(b < 2);") == "(a > 0) && (b < 2)"

    def test_a_cast_to_the_verified_contracts_own_interface_reduces(self):
        declared = {"totalFees", "maxDepositFee"}
        assert cs.bind_to_current_contract(
            "ITempusPool(pool).totalFees() <= 1", declared,
        ) == "totalFees() <= 1"

    def test_a_cast_to_a_different_contract_is_left_unbindable(self):
        # It genuinely is unbindable in CVL, and arming it would fail
        # typechecking and take the whole file down.
        assert cs.bind_to_current_contract(
            "IOracle(feed).latestAnswer() > 0", {"totalFees"},
        ) == "IOracle(feed).latestAnswer() > 0"

    def test_the_reported_invariant_becomes_an_active_rule(self):
        eps = [
            EntryPoint("totalFees", (), "view", ("uint256",)),
            EntryPoint("maxDepositFee", (), "view", ("uint256",)),
        ]
        spec = cs.generate_cvl_spec(
            [Invariant(id="INV-006", description="fees within caps",
                       expression=self.REPORTED)],
            "TempusPool", entry_points=eps)
        assert "UNBINDABLE INVARIANT" not in spec
        live = [ln.strip() for ln in spec.splitlines()
                if ln.strip() and not ln.strip().startswith("//")]
        assert any(ln.startswith("invariant INV_006") for ln in live)
        assert any("totalFees() <= maxDepositFee()" in ln for ln in live)
        # And nothing live still names the Solidity-only handles.
        assert not any("ITempusPool" in ln or "pool" in ln for ln in live)


class TestTheConfNeverPinsSolcByBareName:
    """#3485 defect 2 — `"solc": "solc"` resolves to solc-select's global default.

    0.6.12 on the reported host, against a `pragma solidity 0.8.6` target, so
    the Prover would not have compiled the file however good the spec was. A
    present-but-wrong compiler is worse than an absent one: it fails at compile
    time rather than at argument validation.
    """

    @staticmethod
    def _repo(tmp_path):
        repo = tmp_path / "repo"
        (repo / "contracts").mkdir(parents=True)
        (repo / "contracts" / "Pool.sol").write_text(
            "pragma solidity 0.8.6;\ncontract Pool {}\n")
        return repo

    def test_the_pragma_supplies_the_version_when_the_fingerprint_does_not(
        self, tmp_path, monkeypatch,
    ):
        import audit_core.runner as runner

        repo = self._repo(tmp_path)
        monkeypatch.setattr(
            runner, "installed_solc_versions",
            lambda: [(0, 8, 30), (0, 8, 6), (0, 6, 12)])
        assert cs.solc_for_source(repo / "contracts" / "Pool.sol") == "0.8.6"

    def test_the_conf_pins_the_pragma_version_not_a_bare_name(
        self, tmp_path, monkeypatch,
    ):
        import audit_core.runner as runner

        repo = self._repo(tmp_path)
        monkeypatch.setattr(
            runner, "installed_solc_versions",
            lambda: [(0, 8, 30), (0, 8, 6), (0, 6, 12)])
        monkeypatch.setattr(cs.shutil, "which", lambda name: f"/usr/bin/{name}")
        conf = cs.generate_certora_conf(
            repo, "Pool", source_rel="contracts/Pool.sol")
        assert conf["solc"] == "solc8.6"

    def test_with_no_version_anywhere_it_still_refuses_a_silent_bare_name(
        self, tmp_path, monkeypatch,
    ):
        import audit_core.runner as runner

        binary = tmp_path / "solc-0.8.30"
        binary.write_text("#!/bin/sh\n")
        monkeypatch.setattr(
            runner, "installed_solc_versions", lambda: [(0, 8, 30)])
        monkeypatch.setattr(runner, "local_solc_binary", lambda v: binary)
        solc, note = cs._resolve_solc("")
        assert solc == str(binary)
        assert "bare 'solc'" in note and "global default" in note

    def test_nothing_installed_says_so_rather_than_pretending(self, monkeypatch):
        import audit_core.runner as runner

        monkeypatch.setattr(runner, "installed_solc_versions", lambda: [])
        monkeypatch.setattr(runner, "local_solc_binary", lambda v: None)
        solc, note = cs._resolve_solc("")
        assert solc == "solc"
        assert "pin it before running certoraRun" in note


class TestTheConfPinsTheVerifiedFilesOwnCompiler:
    """#3689 — the fingerprint's FIRST compiler is not the verified file's.

    On the reported target, hardhat.config.ts declares four compilers because
    the tree also builds vendored 0.4.x PancakeSwap mocks, so
    `compiler.versions[0] == "0.4.18"`. The contract under verification is
    `pragma solidity 0.8.27`, and the conf pinned `solc4.18`: certoraRun aborted
    with `attribute/flag 'solc': Cannot run solc4.18` and p5 recorded an
    undecided prover run with zero properties decided.
    """

    @staticmethod
    def _repo(tmp_path, pragma="0.8.27"):
        repo = tmp_path / "repo"
        (repo / "contracts").mkdir(parents=True)
        (repo / "contracts" / "Vault.sol").write_text(
            f"pragma solidity {pragma};\ncontract Vault {{}}\n")
        return repo

    @staticmethod
    def _installed(monkeypatch, versions):
        import audit_core.runner as runner

        monkeypatch.setattr(
            runner, "installed_solc_versions", lambda: list(versions))

    def test_a_multi_compiler_fingerprint_does_not_override_the_pragma(
        self, tmp_path, monkeypatch,
    ):
        repo = self._repo(tmp_path)
        self._installed(monkeypatch, [(0, 8, 27), (0, 6, 6), (0, 4, 18)])
        monkeypatch.setattr(cs.shutil, "which", lambda name: f"/usr/bin/{name}")
        fingerprint = {"compiler": {
            "versions": ["0.4.18", "0.5.16", "0.6.6", "0.8.27"]}}
        version = cs._solc_from_fingerprint(fingerprint)
        assert version == "0.4.18"  # the reported input, unchanged
        conf = cs.generate_certora_conf(
            repo, "Vault", version, source_rel="contracts/Vault.sol")
        assert conf["solc"] == "solc8.27"

    def test_a_fingerprint_version_the_pragma_admits_is_kept(
        self, tmp_path, monkeypatch,
    ):
        repo = self._repo(tmp_path, pragma="^0.8.0")
        self._installed(monkeypatch, [(0, 8, 27), (0, 8, 6)])
        monkeypatch.setattr(cs.shutil, "which", lambda name: f"/usr/bin/{name}")
        conf = cs.generate_certora_conf(
            repo, "Vault", "0.8.6", source_rel="contracts/Vault.sol")
        assert conf["solc"] == "solc8.6"

    def test_with_nothing_installed_it_names_the_pragmas_own_version(
        self, tmp_path, monkeypatch,
    ):
        repo = self._repo(tmp_path)
        self._installed(monkeypatch, [])
        assert cs.solc_for_verified_file(
            repo / "contracts" / "Vault.sol", "0.4.18") == "0.8.27"

    def test_the_conf_note_describes_the_compiler_the_conf_names(
        self, tmp_path, monkeypatch,
    ):
        repo = self._repo(tmp_path)
        self._installed(monkeypatch, [(0, 8, 27), (0, 4, 18)])
        monkeypatch.setattr(cs.shutil, "which", lambda name: None)
        manifest = cs.write_certora_scaffold(
            repo, "Vault", "contracts/Vault.sol", [], [], "0.4.18")
        assert "4.18" not in " ".join(manifest["confNotes"])
        assert "solc8.27" in " ".join(manifest["confNotes"])


class TestAnUnrunnableCompilerIsNotAProverRun:
    """#3689 — certoraRun rejects a compiler name it cannot run.

    The whole console output is one line, and it used to be recorded as a
    degraded, undecided prover run: indistinguishable from the prover failing to
    decide the properties.
    """

    def test_the_run_is_skipped_with_the_missing_compiler_named(
        self, tmp_path, monkeypatch,
    ):
        repo = tmp_path / "repo"
        (repo / "contracts").mkdir(parents=True)
        (repo / "contracts" / "Vault.sol").write_text(
            "pragma solidity 0.8.27;\n"
            "contract Vault {\n"
            "    uint256 public total;\n"
            "    function deposit(uint256 a) external { total += a; }\n"
            "}\n")
        monkeypatch.setenv("CERTORAKEY", "k")
        monkeypatch.setattr(
            cs.shutil, "which",
            lambda name: "/usr/bin/certoraRun" if name == "certoraRun" else None)
        monkeypatch.setattr(cs, "_solc_is_runnable", lambda solc: False)

        def _never_run(*args, **kwargs):  # pragma: no cover - must not be hit
            raise AssertionError("certoraRun was spawned with no usable compiler")

        monkeypatch.setattr(cs, "run", _never_run)
        result = cs.run_certora(
            repo,
            invariants=[Invariant(id="INV-001", description="total is tracked",
                                  expression="total() >= 0")],
        )
        assert result["ran"] is False
        assert result["skipReasonKind"] == "not-installed"
        assert "neither on PATH nor an executable file" in result["skippedReason"]


class TestEnvFreeIsTransitive:
    """#3801: the envfree check was own-body-only, so a getter that reached
    `block.timestamp` through a callee was still declared envfree, and
    `envfreeFuncsStaticCheck` -- which is all-or-nothing and runs BEFORE any
    rule -- aborted the whole verification. Nothing was decided for the target.
    """

    SRC = (
        "contract Vault { uint256 e; "
        "function totalAssets() public view returns (uint256) "
        "{ return block.timestamp - e; } "
        "function convertToAssets(uint256 s) public view returns (uint256) "
        "{ return s * totalAssets(); } "
        "function previewStartExit(uint256 s) external view returns (uint256) "
        "{ return convertToAssets(s); } "
        "function totalSupply() public view returns (uint256) { return e; } }"
    )

    def test_a_caller_two_hops_from_block_timestamp_is_not_envfree(self):
        readers = cs.env_reading_functions(self.SRC)
        assert "totalAssets" in readers          # direct, as before
        assert "convertToAssets" in readers      # one hop
        assert "previewStartExit" in readers     # two hops -- the reported miss
        # Still targeted: a getter that reaches no env member keeps envfree,
        # or the fix would trade one aborted run for a spec of env-taking rules.
        assert "totalSupply" not in readers

    def test_the_methods_block_withholds_envfree_from_the_caller(self):
        eps = [
            EntryPoint("previewStartExit", ("uint256",), "view", ("uint256",)),
            EntryPoint("totalSupply", (), "view", ("uint256",)),
        ]
        spec = cs.generate_cvl_spec([], "Vault", eps, source_text=self.SRC)
        preview = next(
            ln for ln in spec.splitlines() if "previewStartExit" in ln)
        supply = next(ln for ln in spec.splitlines() if "totalSupply" in ln)
        assert "envfree;" not in preview and "NOT envfree" in preview
        assert "envfree;" in supply

    def test_the_env_read_may_live_in_an_INHERITED_body(self, tmp_path):
        """Resolution is by name over the text handed in, so the scaffold
        writer has to hand it the bases too: on the reported target the hop
        that reaches `block.timestamp` (`convertToAssets`) is defined in
        ERC4626Upgradeable, not in the verified file."""
        (tmp_path / "src").mkdir(parents=True)
        (tmp_path / "src/Base.sol").write_text(
            "pragma solidity ^0.8.20;\n"
            "contract Base {\n"
            "  function totalAssets() public view virtual returns (uint256) "
            "{ return 1; }\n"
            "  function convertToAssets(uint256 s) public view returns (uint256) "
            "{ return s * totalAssets(); }\n"
            "}\n")
        (tmp_path / "src/Vault.sol").write_text(
            "pragma solidity ^0.8.20;\n"
            'import {Base} from "./Base.sol";\n'
            "contract Vault is Base {\n"
            "  uint256 e;\n"
            "  function totalAssets() public view override returns (uint256) "
            "{ return block.timestamp - e; }\n"
            "  function previewStartExit(uint256 s) external view "
            "returns (uint256) { return convertToAssets(s); }\n"
            "}\n")
        text = (tmp_path / "src/Vault.sol").read_text()
        eps = [EntryPoint("previewStartExit", ("uint256",), "view",
                          ("uint256",))]
        manifest = cs.write_certora_scaffold(
            tmp_path, "Vault", "src/Vault.sol", eps, [], source_text=text)
        spec = (tmp_path / manifest["specPath"]).read_text()
        preview = next(
            ln for ln in spec.splitlines() if "previewStartExit" in ln)
        assert "envfree;" not in preview, preview
        assert "NOT envfree" in preview
