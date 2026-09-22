"""Tests for the Scribble annotation instrumentation (#676)."""

from __future__ import annotations

import asyncio
import json
import shutil
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p5_dynamic_analysis import scribble_instrument as si
from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    EntryPoint,
    Invariant,
)

VAULT = """
pragma solidity ^0.8.19;
contract Vault {
    uint256 public totalSupply;
    mapping(address => uint256) public balances;

    function deposit(uint256 assets, address receiver) public returns (uint256) {}
    function withdraw(uint256 assets) external returns (uint256) {}
    function totalAssets() public view returns (uint256) {}
}
"""

ARM_OUTPUT = """
Found 2 annotations.
Instrumented 2 annotations in Vault.sol
"""

ERR_OUTPUT = """
error: could not parse annotation on line 5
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
        "accounting": [{"id": "solvency",
                        "expression": "target.totalAssets() >= 0",
                        "description": "assets non-negative"}],
        "authorization": [], "lifecycle": [], "economic": [],
    }))


# ── annotation generation ──────────────────────────────────────────────


class TestGenerateAnnotations:
    def test_global_invariant_becomes_contract_invariant(self):
        invs = [Invariant("solvency", "target.totalAssets() >= 0", "solvent")]
        eps = [EntryPoint("totalAssets", (), "view")]
        man = si.generate_annotations(invs, eps, "Vault")
        ann = man["annotations"][0]
        assert ann["kind"] == "invariant"
        assert ann["target"] == "Vault"
        # the "target." handle is stripped for the in-contract annotation.
        assert ann["text"] == '/// #invariant {:msg "solvency"} totalAssets() >= 0;'
        assert man["count"] == 1 and man["todoCount"] == 0

    def test_function_scoped_invariant_becomes_if_succeeds(self):
        # `totalSupply()`, not a free `a == b`: since #3430 an expression naming
        # something the contract does not declare degrades to a TODO, because
        # one unbindable annotation stops scribble instrumenting the file.
        invs = [Invariant("deposit_mints", "totalSupply() >= 0",
                          "deposit mints shares")]
        eps = [EntryPoint("deposit", ("uint256",), "nonpayable"),
               EntryPoint("totalSupply", (), "view")]
        man = si.generate_annotations(invs, eps, "Vault")
        ann = man["annotations"][0]
        assert ann["kind"] == "if_succeeds"
        assert ann["target"] == "deposit"
        assert ann["text"].startswith("/// #if_succeeds")

    def test_statevar_scoped_invariant_becomes_if_updated(self):
        invs = [Invariant("supply_cap", "totalSupply <= 1000", "totalSupply capped")]
        man = si.generate_annotations(invs, [], "Vault", ["totalSupply"])
        ann = man["annotations"][0]
        assert ann["kind"] == "if_updated"
        assert ann["target"] == "totalSupply"
        assert ann["text"].startswith("/// #if_updated")

    def test_expressionless_invariant_becomes_todo(self):
        invs = [Invariant("mystery", "", "hard to encode")]
        man = si.generate_annotations(invs, [], "Vault")
        ann = man["annotations"][0]
        assert ann["kind"] == "todo"
        assert ann["text"] == "// TODO: Scribble annotation for 'mystery': hard to encode"
        assert man["count"] == 0 and man["todoCount"] == 1

    def test_extract_state_vars(self):
        names = si.extract_state_vars(VAULT)
        assert "totalSupply" in names
        assert "balances" in names


# ── annotation escaping / normalization (#1831) ────────────────────────


class TestAnnotationEscaping:
    def test_quote_in_id_is_escaped(self):
        # #1831: an unescaped `"` in the id closed the {:msg "..."} tag early,
        # yielding a malformed `{:msg "foo"bar"}`. It must be backslash-escaped
        # so the tag stays a single well-formed string literal.
        text = si._annotation_text("invariant", 'foo"bar', "a == b")
        assert text == '/// #invariant {:msg "foo\\"bar"} a == b;'
        assert text.count("\n") == 0

    def test_backslash_in_id_is_escaped(self):
        # a lone backslash must be doubled so it does not escape the closing quote.
        text = si._annotation_text("invariant", "a\\b", "x")
        assert text == '/// #invariant {:msg "a\\\\b"} x;'

    def test_multiline_expr_collapsed_to_single_line(self):
        # a multi-line expression must not break the `///` annotation across lines.
        text = si._annotation_text("invariant", "id", "a\n  && b")
        assert text == '/// #invariant {:msg "id"} a && b;'
        assert text.count("\n") == 0

    def test_semicolon_in_expr_stripped(self):
        # a stray `;` inside the expr would terminate the annotation before the
        # trailing one; only the single template terminator must remain.
        text = si._annotation_text("if_succeeds", "id", "a; b")
        assert text == '/// #if_succeeds {:msg "id"} a b;'
        assert text.count(";") == 1

    def test_newline_in_id_collapsed_to_single_line(self):
        # symmetry with the certora fix: a newline embedded in the id must be
        # collapsed to a single space, or the `///` annotation spans two physical
        # lines and `scribble --arm` silently drops the property. Mirrors the
        # expr collapse.
        text = si._annotation_text("invariant", "we\nid", "a == b")
        assert "\n" not in text
        assert text == '/// #invariant {:msg "we id"} a == b;'

    def test_generate_annotations_sanitizes_end_to_end(self):
        # the sanitization survives the full manifest path, not just the helper.
        invs = [Invariant('bad"id', "totalSupply() >= 0;\n totalSupply()", "d")]
        man = si.generate_annotations(
            invs, [EntryPoint("totalSupply", (), "view")], "Vault")
        line = man["annotations"][0]["text"]
        assert line.count("\n") == 0
        assert line.endswith(";") and line.count(";") == 1
        assert '{:msg "bad\\"id"}' in line

    def test_clean_annotation_unchanged(self):
        # a benign id/expr must render byte-for-byte as before the fix.
        text = si._annotation_text("invariant", "solvency", "totalAssets() >= 0")
        assert text == '/// #invariant {:msg "solvency"} totalAssets() >= 0;'


# ── expression rewrite (#1138) ─────────────────────────────────────────


class TestScribbleExpressionRewrite:
    def test_router_balance_binds_to_address_this(self):
        # #1138: `address(target).balance` survived the `target.` strip (the
        # `target` is followed by `)`, not `.`), so `target` was undefined inside
        # the armed contract and `scribble --arm` failed to compile. It must
        # resolve to the contract's own address, `address(this)`.
        out = si._scribble_expression("address(target).balance == 0")
        assert out == "address(this).balance == 0"
        assert "target" not in out

    def test_existing_address_this_left_valid_and_handle_stripped(self):
        # An existing `address(this)` is already valid in-contract and is left
        # untouched; the `target.` getter handles are still stripped bare.
        out = si._scribble_expression(
            "target.balanceOf(address(this)) <= target.totalSupply()")
        assert out == "balanceOf(address(this)) <= totalSupply()"
        assert "target" not in out


# ── source rendering ───────────────────────────────────────────────────


class TestRenderAnnotatedSource:
    def test_contract_invariant_inserted_above_contract(self):
        man = si.generate_annotations(
            [Invariant("solvency", "target.totalAssets() >= 0", "s")],
            [EntryPoint("totalAssets", (), "view")], "Vault")
        out = si.render_annotated_source(VAULT, man)
        lines = out.splitlines()
        idx = next(i for i, ln in enumerate(lines) if ln.startswith("contract Vault"))
        assert lines[idx - 1].strip().startswith("/// #invariant")

    def test_if_succeeds_inserted_above_function(self):
        man = si.generate_annotations(
            [Invariant("deposit_ok", "totalSupply() >= 0", "deposit works")],
            [EntryPoint("deposit", ("uint256",), "nonpayable"),
             EntryPoint("totalSupply", (), "view")], "Vault")
        out = si.render_annotated_source(VAULT, man)
        lines = out.splitlines()
        idx = next(
            i for i, ln in enumerate(lines) if ln.strip().startswith("function deposit"))
        assert lines[idx - 1].strip().startswith("/// #if_succeeds")
        # indentation is preserved from the function line.
        assert lines[idx - 1].startswith("    ///")

    def test_if_updated_inserted_above_state_var(self):
        man = si.generate_annotations(
            [Invariant("supply_cap", "totalSupply <= 1000", "totalSupply capped")],
            [], "Vault", ["totalSupply"])
        out = si.render_annotated_source(VAULT, man)
        lines = out.splitlines()
        idx = next(
            i for i, ln in enumerate(lines) if "uint256 public totalSupply" in ln)
        assert lines[idx - 1].strip().startswith("/// #if_updated")

    def test_missing_anchor_is_skipped(self):
        man = {
            "contract": "Nope",
            "annotations": [
                {"kind": "if_succeeds", "target": "ghost", "id": "x", "expr": "a",
                 "text": "/// #if_succeeds a;"}],
        }
        # unresolved anchor leaves the source unchanged rather than corrupting it.
        assert si.render_annotated_source(VAULT, man) == VAULT


# ── parse ──────────────────────────────────────────────────────────────


class TestParse:
    def test_parses_instrumented_count(self):
        parsed = si.parse_scribble_output(ARM_OUTPUT)
        assert parsed["instrumented"] == 2 and parsed["errors"] == []

    def test_captures_errors(self):
        parsed = si.parse_scribble_output(ERR_OUTPUT)
        assert parsed["errors"]


# ── run integration ────────────────────────────────────────────────────


class TestRun:
    def test_skip_tools_writes_annotations_but_does_not_arm(self, tmp_path):
        repo = _repo(tmp_path)
        res = si.run_scribble(
            repo, invariants=[Invariant("cap", "totalSupply <= 1", "cap")],
            skip_tools=True)
        # `ran` is the claim this test makes: --skip-tools derives and writes
        # the annotations but never arms them.
        #
        # It used to also assert `available is False`, which #3603 deliberately
        # stopped meaning. `available` was reinitialised there as a fact about
        # the BINARY alone, decided once at the top of `run_scribble`, precisely
        # so it stops being a four-way "we did not reach the subprocess" flag
        # that sends an operator off installing a tool that is already there.
        # --skip-tools does not uninstall scribble, so this assertion only ever
        # held on a host that did not have it. (6cb6762d, 2026-08-07)
        assert res["ran"] is False
        assert res["available"] is (shutil.which("scribble") is not None)
        assert res["skippedReason"] == "skipped (--skip-tools)"
        # The annotated copy mirrors the source path so its relative
        # imports still resolve. (#2274)
        annotated = repo / "scribble" / "src" / "Vault.sol"
        assert annotated.is_file()
        assert "/// #" in annotated.read_text()

    def test_graceful_without_binary(self, tmp_path, monkeypatch):
        repo = _repo(tmp_path)
        monkeypatch.setattr(si.shutil, "which", lambda name: None)
        # An armable invariant, so this exercises the absent-binary path rather
        # than the nothing-armed one. It used to pass with neither: the copy was
        # written unconditionally, so 0 annotations still produced a
        # `scribble/` tree. (#3486)
        res = si.run_scribble(
            repo, invariants=[Invariant("cap", "totalSupply <= 1", "cap")])
        assert res["available"] is False and res["ran"] is False
        assert "not found" in res["skippedReason"]
        # The annotated copy IS written here: arming needs the binary, deriving
        # the annotation does not, and the file is what a reviewer reads.
        assert (repo / "scribble" / "src" / "Vault.sol").is_file()

    def test_arm_success_produces_instrumented_manifest(self, tmp_path, monkeypatch):
        repo = _repo(tmp_path)

        class _Proc:
            returncode = 0
            stdout = ARM_OUTPUT
            stderr = ""

        monkeypatch.setattr(si.shutil, "which", lambda name: "/usr/bin/scribble")
        monkeypatch.setattr(si, "run", lambda *a, **k: _Proc())
        res = si.run_scribble(
            repo, invariants=[Invariant("cap", "totalSupply <= 1", "cap")])
        assert res["available"] is True and res["ran"] is True and res["ok"] is True
        assert "scribble/src/Vault.sol" in res["instrumentedFiles"]
        assert res["annotationCount"] >= 1
        assert res["testRuns"][0]["tool"] == "scribble"
        assert res["testRuns"][0]["result"] == "pass"

    def test_arm_error_marks_not_ok(self, tmp_path, monkeypatch):
        repo = _repo(tmp_path)

        class _Proc:
            returncode = 1
            stdout = ERR_OUTPUT
            stderr = ""

        monkeypatch.setattr(si.shutil, "which", lambda name: "/usr/bin/scribble")
        monkeypatch.setattr(si, "run", lambda *a, **k: _Proc())
        res = si.run_scribble(
            repo,
            # Without an armable invariant the instrumented source asserts
            # nothing, which is now reported as deciding nothing. This test
            # is about the arm-error path. (#3348)
            invariants=[Invariant("solvency", "totalAssets() >= 0",
                                  "solvent")],
        )
        assert res["ran"] is True and res["ok"] is False

    def test_no_target_degrades(self, tmp_path):
        repo = tmp_path / "empty"
        repo.mkdir()
        res = si.run_scribble(repo)
        assert res["skippedReason"] == "no suitable target contract found"

    def test_explicit_invariants_override(self, tmp_path):
        repo = _repo(tmp_path)
        res = si.run_scribble(
            repo, invariants=[Invariant("cap", "totalSupply <= 1", "cap")],
            seed_library=False, skip_tools=True)
        ids = [a["id"] for a in res["annotations"]]
        assert ids == ["cap"]


# ── CLI end-to-end ─────────────────────────────────────────────────────


def test_cli_folds_scribble_into_test_results(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    _with_invariants(out)

    class _Proc:
        returncode = 0
        stdout = ARM_OUTPUT
        stderr = ""

    monkeypatch.setattr(si.shutil, "which", lambda name: "/usr/bin/scribble")
    monkeypatch.setattr(si, "run", lambda *a, **k: _Proc())
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "scribble-arm", str(repo), "--output-dir", str(out)],
    )
    main()
    assert (repo / "scribble" / "src" / "Vault.sol").is_file()
    tr = json.loads((out / "p5_dynamic_analysis" / "test-results.json").read_text())
    assert any(r["tool"] == "scribble" for r in tr["testRuns"])
    assert "scribble" in (tr.get("notes") or "")


def test_cli_skip_tools_writes_annotations(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    _with_invariants(out)
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "scribble-arm", str(repo),
         "--output-dir", str(out), "--skip-tools"],
    )
    main()
    assert (repo / "scribble" / "src" / "Vault.sol").is_file()


def test_mcp_tool_folds_results(tmp_path, monkeypatch):
    from audit_core.mcp_server import scribble_arm

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    _with_invariants(out)

    class _Proc:
        returncode = 0
        stdout = ARM_OUTPUT
        stderr = ""

    monkeypatch.setattr(si.shutil, "which", lambda name: "/usr/bin/scribble")
    monkeypatch.setattr(si, "run", lambda *a, **k: _Proc())
    tr = asyncio.run(scribble_arm(str(repo), str(out)))
    assert any(r["tool"] == "scribble" for r in tr["testRuns"])
    assert (repo / "scribble" / "src" / "Vault.sol").is_file()


# ── Phase 5 review: scribble regressions ─────────────────────────────────


class TestAnchorsAreContractScoped2272:
    def test_annotation_does_not_land_on_a_sibling_interface(self):
        # `_insert_above` searched the WHOLE source, so an `#if_succeeds` could
        # land on a bodyless `interface IERC20 { function transfer(...); }`
        # declared above the target — `scribble --arm` then errors or
        # instruments the wrong contract, and the property silently never guards
        # the target. (#2272)
        src = (
            "interface IERC20 {\n"
            "    function transfer(address to, uint256 v) external returns (bool);\n"
            "}\n"
            "contract Vault {\n"
            "    function transfer(address to, uint256 v) external returns (bool) {}\n"
            "}\n"
        )
        manifest = {
            "contract": "Vault",
            "annotations": [{
                "kind": "if_succeeds", "target": "transfer", "id": "x",
                "expr": "true", "text": "/// #if_succeeds {:msg \"x\"} true;",
            }],
        }
        out = si.render_annotated_source(src, manifest)
        lines = out.splitlines()
        anno = next(i for i, ln in enumerate(lines) if "#if_succeeds" in ln)
        # the annotation sits inside `contract Vault`, after its header
        header = next(i for i, ln in enumerate(lines) if ln.startswith("contract Vault"))
        assert anno > header

    def test_state_var_anchor_is_contract_scoped(self):
        src = (
            "contract Other {\n"
            "    uint256 public total;\n"
            "}\n"
            "contract Vault {\n"
            "    uint256 public total;\n"
            "}\n"
        )
        manifest = {
            "contract": "Vault",
            "annotations": [{
                "kind": "if_updated", "target": "total", "id": "x",
                "expr": "true", "text": "/// #if_updated {:msg \"x\"} true;",
            }],
        }
        out = si.render_annotated_source(src, manifest)
        lines = out.splitlines()
        anno = next(i for i, ln in enumerate(lines) if "#if_updated" in ln)
        vault = next(i for i, ln in enumerate(lines) if ln.startswith("contract Vault"))
        assert anno > vault


class TestPublicVariablesAreNotCalled2273:
    def test_erc20_public_variable_shape_is_rewritten_to_a_direct_read(self):
        # `_scribble_expression` strips the `target.` handle, so
        # `target.balanceOf(x)` becomes `balanceOf(x)` — a call. But a public
        # state variable is not callable in-contract, and the armed source fails
        # with `TypeError: This expression is not callable`. Since essentially
        # every ERC20 uses the public-variable form, the whole lane produced
        # nothing for the most common target shape. (#2273)
        #
        # #2273 detected this exactly and wrote a TODO telling the reader to
        # substitute the direct read. Doing the substitution is strictly better
        # than describing it, and it is what turns the commonest target shape
        # from prose back into an armed annotation. (#3486)
        src = (
            "contract Token {\n"
            "    mapping(address => uint256) public balanceOf;\n"
            "    uint256 public totalSupply;\n"
            "}\n"
        )
        manifest = si.generate_annotations(
            [Invariant("erc20_balance_within_supply",
                       "target.balanceOf(address(0xA11CE)) <= target.totalSupply()",
                       "")],
            [], "Token", [], src)
        assert {a["kind"] for a in manifest["annotations"]} == {"invariant"}
        assert manifest["count"] == 1
        # The mapping is indexed and the scalar is read bare — neither is called.
        assert manifest["annotations"][0]["expr"] == (
            "balanceOf[address(0xA11CE)] <= totalSupply")
        assert "balanceOf(" not in manifest["annotations"][0]["text"]

    def test_real_getter_functions_are_still_armed(self):
        src = (
            "contract Token {\n"
            "    function balanceOf(address a) public view returns (uint256) {}\n"
            "    function totalSupply() public view returns (uint256) {}\n"
            "}\n"
        )
        manifest = si.generate_annotations(
            [Invariant("erc20_balance_within_supply",
                       "target.balanceOf(address(0xA11CE)) <= target.totalSupply()",
                       "")],
            [], "Token", [], src)
        assert manifest["count"] == 1
        assert {a["kind"] for a in manifest["annotations"]} == {"invariant"}


class TestAnnotatedCopyMirrorsTheSourcePath2274:
    def test_nested_source_keeps_its_depth(self, tmp_path):
        # A copy flattened to `scribble/<Contract>.sol` broke every relative
        # import: `import "../interfaces/IFoo.sol"` resolved to
        # `/interfaces/IFoo.sol`, so `scribble --arm` failed to parse the file
        # and no annotation was ever instrumented. (#2274)
        repo = tmp_path / "repo"
        repo.mkdir()
        rel = si.write_annotated_source(
            repo, "Vault", "contract Vault {}\n", "src/vault/Vault.sol")
        assert rel == "scribble/src/vault/Vault.sol"
        assert (repo / rel).is_file()


# ── #3430: one unbindable annotation costs the whole file ───────────────────


class TestUnbindableAnnotationsDegradeToTodo:
    """Scribble derived ONE annotation from 59 invariants, and it was malformed.

    `scribble --arm` therefore instrumented nothing and reported `result:
    "skip"`. Scribble is the cheapest of the four formal tools and the only one
    needing no solver, so contributing zero properties is a large loss for a
    small defect.
    """

    SOURCE = (
        "// SPDX-License-Identifier: MIT\n"
        "pragma solidity ^0.8.0;\n"
        "contract Basket {\n"
        "    uint256 public override ibRatio;\n"
        "    function totalSupply() public view returns (uint256) {}\n"
        "    function mintTo(address to, uint256 amount) external {}\n"
        "    function burn(uint256 amount) external {}\n"
        "}\n"
    )

    def test_free_identifiers_are_reported(self):
        unbound = si.unbound_in_contract(
            "token.allowance(address(this), spender) == 0", {"allowance"})
        assert "token" in unbound
        assert "spender" in unbound

    def test_solidity_builtins_are_bound(self):
        assert si.unbound_in_contract(
            "address(this).balance >= msg.value", set()) == []
        assert si.unbound_in_contract("uint256(x) > 0", {"x"}) == []

    def test_a_declared_member_is_bound(self):
        assert si.unbound_in_contract("ibRatio > 0", {"ibRatio"}) == []

    def test_the_contract_surface_is_read_from_source(self):
        names = si.declared_member_names(self.SOURCE)
        assert {"ibRatio", "totalSupply"} <= names

    def test_an_unbindable_invariant_becomes_a_todo_with_the_reason(self):
        man = si.generate_annotations(
            [Invariant("fam-no-residual-allowance", "token.allowance(x, y) == 0",
                       "no residual allowance")],
            [], "Basket", [], self.SOURCE)
        ann = man["annotations"][0]
        assert ann["kind"] == "todo"
        assert "token" in ann["text"]
        assert man["count"] == 0

    def test_a_bindable_invariant_beside_it_still_arms(self):
        # The point: one malformed expression must not cost the others.
        man = si.generate_annotations(
            [Invariant("bad", "token.allowance(x, y) == 0", "d"),
             Invariant("good", "ibRatio > 0", "ratio positive")],
            [], "Basket", ["ibRatio"], self.SOURCE)
        kinds = {a["id"]: a["kind"] for a in man["annotations"]}
        assert kinds["bad"] == "todo"
        assert kinds["good"] != "todo"
        assert man["count"] == 1

    def test_the_derived_ratio_is_reported(self, tmp_path):
        # "armed 1" reads as a small run; "1 of 59" reads as the gap it is.
        (tmp_path / "contracts").mkdir()
        (tmp_path / "contracts" / "Basket.sol").write_text(self.SOURCE)
        result = si.run_scribble(
            tmp_path,
            invariants=[Invariant("good", "ibRatio > 0", "d"),
                        Invariant("bad", "token.allowance(x, y) == 0", "d")],
            target_name="Basket", seed_library=False, skip_tools=True)
        assert result["derivedRatio"] == "1 of 2"
        assert result["invariantsConsidered"] == 2


class TestSolidityIsLoweredIntoScribblesOwnLanguage:
    """#3486 — armed 0 of 111, and wrote a copy identical to the input.

    Every TODO carried an `Expression:` clause holding a concrete, checkable
    predicate. The work was done; it was in the wrong language, and nothing
    bridged the two. INV-006 on the reported target was independently proved by
    a hand-authored Certora spec, so the property was real and machine-checkable
    — scribble simply never received it in a form it could arm.
    """

    #: The reported shape: an assert statement over interface-cast reads.
    REPORTED = (
        "assert(ITempusPool(pool).depositPercent() <= "
        "ITempusPool(pool).maxDepositFee());"
    )
    POOL = (
        "contract TempusPool {\n"
        "    uint256 public depositPercent;\n"
        "    uint256 public maxDepositFee;\n"
        "}\n"
    )

    def test_the_reported_invariant_arms(self):
        manifest = si.generate_annotations(
            [Invariant("INV-006", self.REPORTED, "fee config within caps")],
            [], "TempusPool", [], self.POOL)
        assert manifest["count"] == 1 and manifest["todoCount"] == 0
        ann = manifest["annotations"][0]
        assert ann["expr"] == "depositPercent <= maxDepositFee"
        assert ann["text"].startswith("/// #invariant")
        assert "TODO" not in ann["text"]

    def test_assert_statements_become_one_boolean(self):
        # scribble evaluates one expression; a sequence holds iff all of them do.
        assert si.unwrap_assertions("assert(a > 0);") == "a > 0"
        assert si.unwrap_assertions(
            "assert(a > 0); assert(b < 2);") == "(a > 0) && (b < 2)"

    def test_a_string_that_is_not_a_pure_assert_sequence_is_left_alone(self):
        # Dropping the unwrapped part would silently weaken the property.
        mixed = "uint256 x = f(); assert(x > 0);"
        assert si.unwrap_assertions(mixed) == mixed
        assert si.unwrap_assertions("a > 0 && b < 2") == "a > 0 && b < 2"

    def test_a_cast_to_a_foreign_contract_is_not_rewritten(self):
        # Only a cast back to the armed contract's own members is redundant. A
        # genuine external call stays put and is caught as unbindable, which is
        # the correct verdict for it.
        members = {"totalFees"}
        assert si.strip_self_casts("IPool(p).totalFees()", members) == "totalFees()"
        assert si.strip_self_casts(
            "IOracle(o).latestAnswer()", members) == "IOracle(o).latestAnswer()"

    def test_an_unbindable_expression_is_still_a_todo(self):
        # The lowering must not paper over a genuinely unbindable property —
        # arming one that names something the contract lacks stops scribble
        # instrumenting the file at all. (#3430)
        manifest = si.generate_annotations(
            [Invariant("INV-9", "assert(IOracle(feed).latestAnswer() > 0);", "x")],
            [], "TempusPool", [], self.POOL)
        assert manifest["count"] == 0
        assert "does not declare" in manifest["annotations"][0]["text"]


class TestNoCopyWhenNothingArmed:
    """#3486 — `scribble/contracts/X.sol` was a verbatim copy of the input.

    `diff <(grep -v TODO armed.sol) original.sol` was empty on the reported run.
    A directory named `scribble/` implies instrumentation; producing one that
    asserts nothing is a claim, not an artifact.
    """

    def test_nothing_armed_writes_no_tree_and_says_why(
        self, tmp_path, monkeypatch,
    ):
        repo = _repo(tmp_path)
        monkeypatch.setattr(si.shutil, "which", lambda name: "/usr/bin/scribble")
        res = si.run_scribble(
            repo,
            invariants=[Invariant("INV-1", "IOracle(feed).answer() > 0", "x")])

        assert res["annotationsArmed"] == 0
        assert res["generatedFiles"] == []
        assert not (repo / "scribble").exists()
        assert res["ran"] is False
        assert "no instrumented source was written" in res["skippedReason"]
        # Names the dominant rejection: "none carried a machine-checkable
        # expression" was the only explanation offered, and it was false.
        assert "does not declare" in res["skippedReason"] or (
            "name members" in res["skippedReason"])

    def test_annotations_armed_is_reported_for_reconciliation(
        self, tmp_path, monkeypatch,
    ):
        repo = _repo(tmp_path)
        monkeypatch.setattr(si.shutil, "which", lambda name: None)
        res = si.run_scribble(
            repo, invariants=[Invariant("cap", "totalSupply <= 1", "cap")])
        assert res["annotationsArmed"] == 1 == res["annotationCount"]


class TestFailedArmIsNotAZeroCount3758:
    """#3758 — a scribble that died before parsing reported "armed 0 annotation(s)".

    On the reported run the annotated copy carried four correctly anchored
    annotations and the globally installed scribble exited 1 on
    ``EACCES: permission denied, mkdir '<node_modules>/solc-typed-ast/
    .compiler_cache'`` before it read any of them. The wrapper kept only the
    (absent) instrumented count, left ``skippedReason`` empty, and folded the
    run in with ``degraded: false`` — so "could not run" and "nothing to arm"
    were the same 0 in every summary layer a later phase reads.
    """

    EACCES = (
        "EACCES: permission denied, mkdir "
        "'/usr/local/lib/node_modules/eth-scribble/node_modules/"
        "solc-typed-ast/.compiler_cache'"
    )

    def _run(self, tmp_path, monkeypatch, stderr: str, returncode: int = 1):
        repo = _repo(tmp_path)

        class _Proc:
            pass

        _Proc.returncode = returncode
        _Proc.stdout = ""
        _Proc.stderr = stderr

        monkeypatch.setattr(si.shutil, "which", lambda name: "/usr/bin/scribble")
        monkeypatch.setattr(si, "run", lambda *a, **k: _Proc())
        return si.run_scribble(
            repo, invariants=[Invariant("cap", "totalSupply <= 1", "cap")])

    def test_pre_parse_failure_surfaces_the_tool_error(self, tmp_path, monkeypatch):
        res = self._run(tmp_path, monkeypatch, self.EACCES)

        # The annotation WAS derived and written; only the arm failed.
        assert res["annotationsArmed"] == 1
        assert res["ran"] is True and res["ok"] is False
        assert "EACCES: permission denied" in res["skippedReason"]
        assert res["skipReasonKind"] == "arm-failed"
        # The count of armed annotations is not the report of the failure.
        notes = res["testRuns"][0]["notes"]
        assert "armed 0 annotation(s)" not in notes
        assert "FAILED" in notes and "EACCES" in notes

    def test_failure_with_no_output_still_names_the_exit_code(
        self, tmp_path, monkeypatch,
    ):
        res = self._run(tmp_path, monkeypatch, "", returncode=127)
        assert "exited 127" in res["skippedReason"]

    def test_folded_result_is_degraded_and_names_the_lane(
        self, tmp_path, monkeypatch,
    ):
        res = self._run(tmp_path, monkeypatch, self.EACCES)
        data = si.fold_into_test_results(None, res)

        assert data["degraded"] is True
        lanes = [x for x in data["undecidedLanes"] if x["tool"] == "scribble"]
        assert lanes and "EACCES" in lanes[0]["reason"]

    def test_a_successful_arm_still_reports_its_count(self, tmp_path, monkeypatch):
        res = self._run(tmp_path, monkeypatch, ARM_OUTPUT, returncode=0)
        assert res["ok"] is True
        assert res["skippedReason"] == ""
        assert res["testRuns"][0]["notes"] == "armed 2 annotation(s)"
        assert si.fold_into_test_results(None, res)["undecidedLanes"] == []


# ── the annotation must land where scribble accepts it (#3771) ─────────


#: The shape that broke it: the variable an invariant names is declared in a
#: BASE file, so the only textual hits inside the target are a `return`
#: statement and a same-named local.
INHERITING = """// SPDX-License-Identifier: MIT
pragma solidity 0.8.15;

import "./Storage.sol";

contract LiquidCro is Storage {
    function stake(uint256 amount) external {
        totalPooledCro += amount;
    }

    function getTotalPooledCro() public view returns (uint256) {
        return totalPooledCro;
    }

    function convertToShare(uint256 croAmount) public view returns (uint256) {
        uint256 totalSupply = totalSupply();
        if (totalSupply == 0) return croAmount;
        return (croAmount * totalSupply) / totalPooledCro;
    }
}
"""

STORAGE = """// SPDX-License-Identifier: MIT
pragma solidity 0.8.15;

contract Storage {
    uint256 public totalPooledCro;

    function totalSupply() public view virtual returns (uint256) {
        return 0;
    }
}
"""


class TestMemberLevelAnchoring:
    """A statement is not a declaration, and an anchor is not any match.

    ``_STATE_VAR_RE`` matched ``return totalPooledCro;`` (reading ``return`` as
    the type token) and the local ``uint256 totalSupply = totalSupply();``. Both
    were then treated as state variables: they satisfied the bind check, made
    ``_classify`` pick ``if_updated``, and handed the renderer an anchor inside
    a ``view`` function's body. ``scribble --arm`` refused the file outright —
    ``UnsupportedByTargetError: The "if_updated" annotation is not applicable
    inside functions`` — so nothing at all was instrumented. (#3771)
    """

    def test_statements_and_locals_are_not_state_vars(self):
        names = si.extract_state_vars(INHERITING)
        assert "totalPooledCro" not in names   # a `return` statement
        assert "totalSupply" not in names      # a local declaration

    def test_state_vars_of_the_contract_itself_still_read(self):
        assert si.extract_state_vars(STORAGE) == ["totalPooledCro"]
        assert "totalPooledCro" in si._public_state_var_names(STORAGE)

    def test_member_spans_exclude_function_bodies(self):
        spans = si.contract_member_spans(INHERITING)
        body = INHERITING.index("return totalPooledCro;")
        decl = STORAGE.index("uint256 public totalPooledCro;")
        assert si.at_member_level(spans, body) is False
        assert si.at_member_level(
            si.contract_member_spans(STORAGE), decl) is True

    def test_annotation_is_never_placed_inside_a_function(self):
        man = si.generate_annotations(
            [Invariant("INV-090", "totalSupply() == 0 || totalPooledCro() > 0",
                       "totalPooledCro stays positive")],
            [EntryPoint("stake", ("uint256",), "nonpayable")],
            "LiquidCro", si.extract_state_vars(INHERITING), INHERITING,
            None, STORAGE)
        out = si.render_annotated_source(INHERITING, man)
        assert "/// #" in out
        # The one place it must not be: above the getter's `return`.
        assert "/// #if_updated" not in out
        assert "#invariant" in out.split("contract LiquidCro")[0]

    def test_an_anchor_inside_a_function_body_is_refused(self):
        out = si._insert_above(
            INHERITING, si._statevar_pattern("totalPooledCro"),
            ["/// #if_updated {:msg \"x\"} true;"],
            si._contract_span(INHERITING, "LiquidCro"), member_level=True)
        assert out == INHERITING


class TestInheritedVocabulary:
    """A member declared by a base is in scope, and was called undeclared.

    The vocabulary came from the target's own file, so ``totalSupply`` (from
    ``ERC20Upgradeable``) and ``totalPooledCro`` (from ``LiquidCroStorage``)
    both read as unbound: the bind check degraded the only derived property to
    a TODO, and an inherited public state variable stayed written as a call the
    armed source cannot compile. (#3772)
    """

    def test_inherited_members_bind_and_public_vars_read_directly(self):
        man = si.generate_annotations(
            [Invariant("INV-090", "totalSupply() == 0 || totalPooledCro() > 0",
                       "totalPooledCro stays positive")],
            [EntryPoint("stake", ("uint256",), "nonpayable")],
            "LiquidCro", si.extract_state_vars(INHERITING), INHERITING,
            None, STORAGE)
        assert man["count"] == 1 and man["todoCount"] == 0
        text = man["annotations"][0]["text"]
        # The inherited public variable is READ, not called.
        assert "totalPooledCro >" in text and "totalPooledCro()" not in text

    def test_without_the_base_the_property_is_still_refused(self):
        # The bind check is not loosened: with no base source, the names really
        # are unbindable and the TODO is the right answer.
        man = si.generate_annotations(
            [Invariant("INV-090", "totalSupply() == 0 || totalPooledCro() > 0",
                       "totalPooledCro stays positive")],
            [EntryPoint("stake", ("uint256",), "nonpayable")],
            "LiquidCro", si.extract_state_vars(INHERITING), INHERITING)
        assert man["count"] == 0 and man["todoCount"] == 1

    def test_bases_resolve_through_a_remapped_import(self, tmp_path):
        repo = tmp_path / "repo"
        (repo / "contracts").mkdir(parents=True)
        (repo / "lib" / "oz").mkdir(parents=True)
        (repo / "remappings.txt").write_text("@oz/=lib/oz/\n")
        (repo / "lib" / "oz" / "Storage.sol").write_text(STORAGE)
        (repo / "contracts" / "LiquidCro.sol").write_text(
            INHERITING.replace('"./Storage.sol"', '"@oz/Storage.sol"'))
        inherited = si.inherited_source_text(
            repo, "contracts/LiquidCro.sol", "LiquidCro")
        assert "uint256 public totalPooledCro;" in inherited


class TestContextScopedRemappings:
    """``context:prefix=target`` left the context glued to the prefix.

    No import specifier can start with ``harness/veno/:@openzeppelin/``, so on a
    monorepo whose every dependency mapping is context-scoped nothing resolved
    at all: the staged workspace held the contract's own files and no
    dependency. (#3773)
    """

    def test_context_is_split_off_the_prefix(self, tmp_path):
        repo = tmp_path / "repo"
        (repo / "harness" / "veno" / "lib" / "oz").mkdir(parents=True)
        (repo / "remappings.txt").write_text(
            "harness/veno/:@oz/=harness/veno/lib/oz/\n")
        pairs = dict(si._remap_pairs(repo))
        assert pairs["@oz/"] == "harness/veno/lib/oz"

    def test_an_unscoped_mapping_wins_over_a_scoped_one(self, tmp_path):
        repo = tmp_path / "repo"
        (repo / "harness" / "veno" / "lib" / "oz").mkdir(parents=True)
        (repo / "lib" / "oz").mkdir(parents=True)
        (repo / "remappings.txt").write_text(
            "harness/veno/:@oz/=harness/veno/lib/oz/\n@oz/=lib/oz/\n")
        pairs = dict(si._remap_pairs(repo))
        assert pairs["@oz/"] == "lib/oz"


class TestNestedDependencyRemappingsReachTheStagedWorkspace:
    """A remapping declared by a DEPENDENCY never reached the staged workspace.

    ``_remap_pairs`` asked ``_dependency_remappings``, which reads only what the
    project itself declares. Arcadia's ``accounts-v2`` resolves
    ``@uniswap/v4-core/`` through ``lib/v4-periphery``'s own ``remappings.txt``,
    composed against the parent path by ``forge remappings`` and by nothing
    else, so the closure staged no file for that prefix and ``scribble --arm``
    stopped at ``Couldn't find @uniswap/v4-core/src/types/PoolKey.sol`` — 0
    properties armed however many were derived. (#3849)
    """

    @staticmethod
    def _repo_with_nested_dep(tmp_path: Path) -> Path:
        repo = tmp_path / "repo"
        (repo / "src").mkdir(parents=True)
        core = repo / "lib" / "v4-periphery" / "lib" / "v4-core" / "src" / "types"
        core.mkdir(parents=True)
        (repo / "foundry.toml").write_text(
            "[profile.default]\nsrc = 'src'\nlibs = ['lib']\n")
        # The mapping lives in the DEPENDENCY's file, not in the project's.
        (repo / "lib" / "v4-periphery" / "remappings.txt").write_text(
            "@uniswap/v4-core/=lib/v4-core/\n")
        (core / "PoolKey.sol").write_text("struct PoolKey { uint256 x; }\n")
        (repo / "src" / "A.sol").write_text(
            'import { PoolKey } from "@uniswap/v4-core/src/types/PoolKey.sol";\n'
            "contract A { PoolKey k; }\n")
        return repo

    @staticmethod
    def _mock_forge(monkeypatch) -> None:
        import subprocess

        from audit_core.phases.p3_automated_triage import (
            standard_static_analyzers as sa,
        )

        def fake_run(cmd, cwd, timeout=600, **kwargs):
            assert cmd == ["forge", "remappings"]
            return subprocess.CompletedProcess(
                cmd, 0, "@uniswap/v4-core/=lib/v4-periphery/lib/v4-core/\n", "")

        monkeypatch.setattr(
            sa, "which", lambda name: "/usr/bin/forge" if name == "forge" else None)
        monkeypatch.setattr(sa, "run", fake_run)

    def test_the_mapping_forge_composes_stages_the_dependency(
        self, tmp_path, monkeypatch,
    ):
        repo = self._repo_with_nested_dep(tmp_path)
        self._mock_forge(monkeypatch)

        # What matters is what scribble is handed: the staged file, and the
        # workspace remappings.txt that resolves the prefix for it.
        staged, unresolved = si.stage_import_closure(repo, "src/A.sol")
        assert unresolved == []
        assert (
            "scribble/lib/v4-periphery/lib/v4-core/src/types/PoolKey.sol" in staged
        ), staged
        remaps = (repo / "scribble" / "remappings.txt").read_text()
        assert "@uniswap/v4-core/=lib/v4-periphery/lib/v4-core/\n" in remaps

    def test_the_mapping_reaches_the_arm_path_remapping(
        self, tmp_path, monkeypatch,
    ):
        repo = self._repo_with_nested_dep(tmp_path)
        self._mock_forge(monkeypatch)

        argv = si._arm_argv(repo, "scribble/src/A.sol")
        remap = argv[argv.index("--path-remapping") + 1]
        assert (
            "@uniswap/v4-core/=scribble/lib/v4-periphery/lib/v4-core/" in remap
        ), remap


class TestArmInvocation:
    """The argv, and the two files scribble refuses to run without. (#3774)"""

    def test_argv_carries_the_arguments_scribble_requires(self, tmp_path):
        repo = tmp_path / "repo"
        (repo / "lib" / "oz").mkdir(parents=True)
        (repo / "remappings.txt").write_text("@oz/=lib/oz/\n")
        argv = si._arm_argv(repo, "scribble/src/Vault.sol")

        # `--arm` is a no-op in the default `flat` output mode: it printed one
        # flattened source to stdout, wrote nothing, exited 0 — and the wrapper
        # reported `pass`.
        assert argv[argv.index("--output-mode") + 1] == "files"
        assert "--utils-output-path" in argv
        # Without it: "Unable to detect project root to place instrumentation
        # metadata file", before a single annotation is read.
        assert argv[argv.index("--instrumentation-metadata-file") + 1] == str(
            si.metadata_rel())
        # scribble does not read remappings.txt.
        assert "@oz/=scribble/lib/oz/" in argv[
            argv.index("--path-remapping") + 1].split(";")

    def test_remapping_points_at_the_staged_copy_not_the_target_tree(
        self, tmp_path,
    ):
        repo = tmp_path / "repo"
        (repo / "lib" / "oz").mkdir(parents=True)
        (repo / "remappings.txt").write_text("@oz/=lib/oz/\n")
        remap = si._arm_argv(repo, "x.sol")[-1]
        # `--arm` rewrites in place. The target's own tree is evidence.
        assert remap.startswith("@oz/=scribble/")

    def test_a_stale_metadata_file_is_cleared_before_arming(
        self, tmp_path, monkeypatch,
    ):
        repo = _repo(tmp_path)
        (repo / "scribble").mkdir(parents=True, exist_ok=True)
        meta = repo / si.metadata_rel()
        meta.write_text("{}")
        seen: dict = {}

        class _Proc:
            returncode = 0
            stdout = ARM_OUTPUT
            stderr = ""

        def _fake_run(cmd, **kwargs):
            seen["existed"] = meta.exists()
            seen["env"] = kwargs.get("env") or {}
            return _Proc()

        monkeypatch.setattr(si.shutil, "which", lambda name: "/usr/bin/scribble")
        monkeypatch.setattr(si, "run", _fake_run)
        si.run_scribble(
            repo, invariants=[Invariant("cap", "totalSupply <= 1", "cap")])
        # scribble refuses to arm over its own previous metadata, and audit-core
        # re-runs tools by design.
        assert seen["existed"] is False
        # solc-typed-ast caches compilers inside its own (root-owned) package
        # directory otherwise, and `child_env` drops any variable no tool
        # declared, so the operator cannot set it either. (#3775)
        assert seen["env"].get("SOL_AST_COMPILER_CACHE")


class TestArmedCountFromScribbleOutput:
    """scribble 0.7.x says "Found N annotations", never "Instrumented N".

    So a run that armed every property reported ``armed 0 annotation(s)`` —
    the sentence #3758 introduced to mean the opposite. (#3776)
    """

    def test_found_line_is_read_as_the_armed_count(self):
        out = "Found 1 annotations in 1 different files.\nScribble metadata"
        assert si.parse_scribble_output(out)["instrumented"] == 1

    def test_instrumented_line_still_wins_when_present(self):
        assert si.parse_scribble_output(ARM_OUTPUT)["instrumented"] == 2


class TestContractBlockIsContiguous:
    """A doc comment binds only as an unbroken ``///`` run. (#3777)

    TODO notes and ``#invariant`` lines were emitted interleaved in manifest
    order, so a ``// TODO`` between two annotations split the block and
    everything above the split was dropped — silently, with scribble exiting 0.
    """

    def test_todo_notes_are_emitted_before_the_annotations(self):
        man = {
            "contract": "Vault",
            "annotations": [
                {"kind": "invariant", "target": "Vault", "id": "a",
                 "text": '/// #invariant {:msg "a"} totalSupply <= 1;'},
                {"kind": "todo", "target": "Vault", "id": "b",
                 "text": "// TODO: Scribble annotation for 'b': prose"},
                {"kind": "invariant", "target": "Vault", "id": "c",
                 "text": '/// #invariant {:msg "c"} totalSupply >= 0;'},
            ],
        }
        out = si.render_annotated_source(VAULT, man)
        block = out.split("contract Vault")[0].strip().splitlines()
        # Nothing but `///` lines between the last TODO and the declaration.
        tail = block[-2:]
        assert all(line.startswith("/// #invariant") for line in tail)
        assert block[-3].startswith("// TODO")

    def test_a_dropped_annotation_is_reported_even_when_the_arm_exits_zero(
        self, tmp_path, monkeypatch,
    ):
        repo = _repo(tmp_path)

        class _Proc:
            returncode = 0
            stdout = "Found 0 annotations in 0 different files."
            stderr = ""

        monkeypatch.setattr(si.shutil, "which", lambda name: "/usr/bin/scribble")
        monkeypatch.setattr(si, "run", lambda *a, **k: _Proc())
        res = si.run_scribble(
            repo, invariants=[Invariant("cap", "totalSupply <= 1", "cap")])
        assert res["ok"] is True and res["annotationsArmed"] == 1
        assert "scribble read 0 of the 1 annotation(s)" in res[
            "coverageLimitation"]


class TestArmedCountComesFromTheMetadata:
    """scribble's stdout counts annotation COMMENTS, not properties. (#3777)

    Three ``#invariant`` lines in one doc block above a contract are reported as
    ``Found 1 annotations``, so a lane quoting stdout under-reports what it
    armed. The metadata's ``propertyMap`` is the per-property record.
    """

    def test_property_map_wins_over_the_stdout_count(self, tmp_path, monkeypatch):
        repo = _repo(tmp_path)

        class _Proc:
            returncode = 0
            stdout = "Found 1 annotations in 1 different files."
            stderr = ""

        def _fake_run(cmd, **kwargs):
            meta = repo / si.metadata_rel()
            meta.parent.mkdir(parents=True, exist_ok=True)
            meta.write_text(json.dumps(
                {"propertyMap": [{"id": 0}, {"id": 1}, {"id": 2}]}))
            return _Proc()

        monkeypatch.setattr(si.shutil, "which", lambda name: "/usr/bin/scribble")
        monkeypatch.setattr(si, "run", _fake_run)
        res = si.run_scribble(
            repo, invariants=[Invariant("cap", "totalSupply <= 1", "cap")])
        assert res["testRuns"][0]["notes"] == "armed 3 annotation(s)"

    def test_absent_metadata_falls_back_to_the_stdout_count(self, tmp_path):
        assert si.armed_property_count(tmp_path) is None


# ── the failure diagnostic names scribble's words, not the target's ──────

#: Captured verbatim from ``scribble --arm`` 0.7.10 on a source pinning
#: ``pragma solidity ^0.8.34`` (scribble's bundled solc-typed-ast tops out at
#: 0.8.29). scribble retries every compiler it bundles and, at 0.4.26, the
#: parser stops on the target's own file-level custom error and ECHOES the
#: declaration — which is what the wrapper reported as the cause. (#3883)
PARSER_ERROR_DUMP = """\
Compile errors encountered:
SolcJS 0.8.29:
ParserError: Source file requires different compiler version (current compiler \
is 0.8.29+commit.ab55807c.Linux.g++) - note that nightly builds are considered \
to be strictly less than the released version
 --> src/LendingPool.sol:2:1:
  |
2 | pragma solidity ^0.8.34;
  | ^^^^^^^^^^^^^^^^^^^^^^^^


SolcJS 0.4.26:
src/libraries/Errors.sol:5:27: ParserError: Expected ';' but got '('
    error AccountInAuction();
                          ^
src/libraries/Errors.sol:6:25: ParserError: Expected ';' but got '('
    error AuctionOngoing();
                        ^
"""


class TestArmFailureNamesScribbleNotTheTarget:
    """A failed arm reported the TARGET's own error declarations. (#3883)

    ``_ERROR_RE`` matched lines beginning with "error", and a Solidity
    file-level custom error is declared at column 0 as ``error Foo();`` — so on
    a target whose pragma scribble cannot parse, the harvested "errors" were
    two innocent lines of the audited contract, and they outranked the
    ``ParserError`` that was the actual cause. The recorded ``skippedReason``
    read as a finding about the target and gave the operator nothing to act on.
    """

    def test_solidity_error_declarations_are_not_read_as_scribble_errors(self):
        parsed = si.parse_scribble_output(PARSER_ERROR_DUMP)
        assert not [e for e in parsed["errors"] if "AccountInAuction" in e]
        assert not [e for e in parsed["errors"] if "AuctionOngoing" in e]

    def test_scribbles_own_error_line_still_matches(self):
        # The exclusion is only for a `error <Identifier>(` DECLARATION;
        # scribble's own `error: ...` prose must keep being captured. (#3758)
        assert si.parse_scribble_output(ERR_OUTPUT)["errors"]

    def test_the_diagnostic_quotes_the_parser_error(self):
        parsed = si.parse_scribble_output(PARSER_ERROR_DUMP)
        diag = si.arm_failure_diagnostic(PARSER_ERROR_DUMP, 1, parsed)
        # The compiler ceiling is the actionable half: an operator reading
        # "current compiler is 0.8.29" against a ^0.8.34 target knows why.
        assert "ParserError: Source file requires different compiler" in diag
        assert "0.8.29" in diag
        # Never the target's declarations, whichever branch produced the string.
        assert "AccountInAuction" not in diag and "AuctionOngoing" not in diag

    def test_a_compiler_diagnostic_outranks_a_loose_error_line(self):
        # Both present: the compile error is the cause, the loose line is not.
        text = "error: could not parse annotation on line 5\n" + PARSER_ERROR_DUMP
        parsed = si.parse_scribble_output(text)
        assert parsed["errors"], "the loose line is still captured"
        assert "ParserError" in si.arm_failure_diagnostic(text, 1, parsed)

    def test_repeated_compiler_diagnostics_are_deduplicated(self):
        lines = si.compile_error_lines(PARSER_ERROR_DUMP)
        assert len(lines) == len(set(lines))

    def test_output_with_no_recognised_error_still_falls_back_to_the_tail(self):
        # The #3758 behaviour: a scribble that dies before parsing says so in a
        # sentence no regex here matches, and the tail is the only record.
        text = "Unable to detect project root to place instrumentation metadata."
        assert "project root" in si.arm_failure_diagnostic(
            text, 1, si.parse_scribble_output(text))


class TestArmOutputIsPersisted:
    """``raw/scribble.txt`` is the only check on the recorded reason. (#3883)

    ``run_scribble`` declared an ``output_dir`` parameter, used it nowhere, and
    neither the CLI nor the MCP call site passed one — so the arm's console
    output never reached disk and a wrong ``skippedReason`` could not be
    contradicted by anything in the artefacts.
    """

    def _armed(self, repo: Path, monkeypatch, stderr: str, rc: int = 1):
        class _Proc:
            returncode = rc
            stdout = ""

        _Proc.stderr = stderr
        monkeypatch.setattr(si.shutil, "which", lambda name: "/usr/bin/scribble")
        monkeypatch.setattr(si, "run", lambda *a, **k: _Proc())

    def test_run_scribble_writes_the_raw_output(self, tmp_path, monkeypatch):
        repo = _repo(tmp_path)
        out = tmp_path / "out" / "p5_dynamic_analysis"
        self._armed(repo, monkeypatch, PARSER_ERROR_DUMP)
        res = si.run_scribble(
            repo, invariants=[Invariant("cap", "totalSupply <= 1", "cap")],
            output_dir=out)
        raw = (out / "raw" / "scribble.txt").read_text()
        assert "ParserError" in raw
        # And the recorded reason is a paraphrase the raw file supports.
        assert "ParserError" in res["skippedReason"]
        assert "AccountInAuction" not in res["skippedReason"]

    def test_cli_passes_the_phase_directory(self, tmp_path, monkeypatch):
        repo = _repo(tmp_path)
        out = tmp_path / "out"
        _with_invariants(out)
        self._armed(repo, monkeypatch, PARSER_ERROR_DUMP)
        monkeypatch.setattr(
            sys, "argv",
            ["audit-core", "scribble-arm", str(repo), "--output-dir", str(out)],
        )
        main()
        assert "ParserError" in (
            out / "p5_dynamic_analysis" / "raw" / "scribble.txt").read_text()

    def test_mcp_tool_passes_the_phase_directory(self, tmp_path, monkeypatch):
        from audit_core.mcp_server import scribble_arm

        repo = _repo(tmp_path)
        out = tmp_path / "out"
        _with_invariants(out)
        self._armed(repo, monkeypatch, PARSER_ERROR_DUMP)
        asyncio.run(scribble_arm(str(repo), str(out)))
        assert "ParserError" in (
            out / "p5_dynamic_analysis" / "raw" / "scribble.txt").read_text()
