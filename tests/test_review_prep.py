"""Tests for Phase 4A — Automated Review Prep."""

from __future__ import annotations

import json
from pathlib import Path
from subprocess import CompletedProcess
from types import SimpleNamespace
from unittest.mock import patch

from audit_core.models import (
    AuthEntry,
    CveFinding,
    GasPattern,
    ReviewPrep,
    TransferSite,
    UpgradeCheck,
)
from audit_core.phases.p4_manual_review.automated_review_prep import (
    _auth_py,
    _auth_slither,
    _dedup_sites,
    _gas_py,
    _osv_scan,
    _parse_rg_line,
    _resolve_functions,
    _resolve_is_soroban,
    _rg_failed,
    _scan_transfer_py,
    _sol_dirs,
    _state_vars_written,
    check_upgradeability,
    extract_auth_surface,
    run_automated_review_prep,
    scan_dependency_cves,
    scan_gas_patterns,
    scan_transfer_sites,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


# ── model tests ────────────────────────────────────────────────────────────


def test_transfer_site_defaults() -> None:
    t = TransferSite()
    assert t.file == ""
    assert t.line == 0
    assert t.function == ""
    assert t.transferType == ""
    assert t.snippet == ""


def test_auth_entry_defaults() -> None:
    a = AuthEntry()
    assert a.file == ""
    assert a.function == ""
    assert a.modifiers == []
    assert a.stateVarsWritten == []


def test_cve_finding_defaults() -> None:
    c = CveFinding()
    assert c.package == ""
    assert c.severity == ""
    assert c.source == ""


def test_upgrade_check_defaults() -> None:
    u = UpgradeCheck()
    assert u.tool == ""
    assert u.passed is False
    assert u.findings == []


def test_gas_pattern_defaults() -> None:
    g = GasPattern()
    assert g.file == ""
    assert g.line == 0
    assert g.pattern == ""


def test_review_prep_defaults() -> None:
    r = ReviewPrep()
    assert r.transferSites == []
    assert r.authSurface == []
    assert r.cveScan == []
    assert r.upgradeChecks == []
    assert r.gasPatterns == []
    assert r.notes == ""


def test_review_prep_to_dict() -> None:
    r = ReviewPrep(notes="test")
    d = r.to_dict()
    assert d["notes"] == "test"
    assert isinstance(d["transferSites"], list)
    assert isinstance(d["authSurface"], list)


def test_review_prep_roundtrip() -> None:
    r = ReviewPrep(
        transferSites=[TransferSite(file="a.sol", line=10, transferType="native-transfer")],
        authSurface=[AuthEntry(file="b.sol", function="foo", modifiers=["onlyOwner"])],
        notes="hello",
    )
    d = r.to_dict()
    assert len(d["transferSites"]) == 1
    assert d["transferSites"][0]["file"] == "a.sol"
    assert d["authSurface"][0]["modifiers"] == ["onlyOwner"]


# ── 4A.1 transfer sites ──────────────────────────────────────────────────


def test_parse_rg_line_valid() -> None:
    line = "src/Token.sol:42:    token.transfer(msg.sender, amount);"
    repo = Path("/repo")
    site = _parse_rg_line(line, "ERC20-transfer", repo)
    assert site is not None
    assert site.line == 42
    assert site.transferType == "ERC20-transfer"
    assert "transfer" in site.snippet


def test_parse_rg_line_invalid() -> None:
    assert _parse_rg_line("no-colon-here", "x", Path("/r")) is None


def test_scan_transfer_py_finds_transfers(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Vault.sol", """
pragma solidity ^0.8.0;
contract Vault {
    function withdraw() external {
        msg.sender.transfer(balance);
        IERC20(token).safeTransfer(msg.sender, amount);
    }
}
""")
    sites = _scan_transfer_py(tmp_path, [tmp_path / "src"])
    types = {s.transferType for s in sites}
    assert "native-transfer" in types
    assert "ERC20-safeTransfer" in types
    # Gap 3: function name should be populated
    for s in sites:
        assert s.function == "withdraw"


def test_scan_transfer_py_no_sources(tmp_path: Path) -> None:
    sites = _scan_transfer_py(tmp_path, [])
    assert sites == []


def test_scan_transfer_sites_skip_tools(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "T.sol", "msg.sender.transfer(1);")
    # skip_tools=True should still run py fallback
    sites = scan_transfer_sites(tmp_path, skip_tools=True)
    assert len(sites) >= 1


def test_dedup_sites() -> None:
    s1 = TransferSite(file="a.sol", line=1, transferType="native-transfer")
    s2 = TransferSite(file="a.sol", line=1, transferType="native-transfer")
    s3 = TransferSite(file="a.sol", line=2, transferType="native-transfer")
    out = _dedup_sites([s1, s2, s3])
    assert len(out) == 2


def test_scan_transfer_detects_call_value(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "P.sol", """
contract P {
    function pay() external {
        (bool ok,) = addr.call{value: 1 ether}("");
    }
}
""")
    sites = _scan_transfer_py(tmp_path, [tmp_path / "src"])
    assert any(s.transferType == "low-level-call-value" for s in sites)
    assert all(s.function == "pay" for s in sites)


def test_scan_transfer_detects_transferFrom(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "P.sol", """
contract P {
    function pull() external {
        token.transferFrom(from, to, amount);
    }
}
""")
    sites = _scan_transfer_py(tmp_path, [tmp_path / "src"])
    assert any(s.transferType == "ERC20-transferFrom" for s in sites)
    assert all(s.function == "pull" for s in sites)


def test_scan_transfer_py_multi_function(tmp_path: Path) -> None:
    """Transfer sites inside different functions get the correct function name."""
    _write(tmp_path / "src" / "Multi.sol", """
contract Multi {
    function deposit() external {
        token.transferFrom(msg.sender, address(this), amt);
    }
    function withdraw() external {
        msg.sender.transfer(balance);
    }
}
""")
    sites = _scan_transfer_py(tmp_path, [tmp_path / "src"])
    by_func = {s.function: s.transferType for s in sites}
    assert by_func.get("deposit") == "ERC20-transferFrom"
    assert by_func.get("withdraw") == "native-transfer"


def test_scan_transfer_matches_external_and_internal_mint_burn(tmp_path: Path) -> None:
    # #1101: mint/burn detection required the ``_mint``/``_burn`` underscore, so
    # external value-creation calls (``IToken(a).mint(...)``) and Soroban-style
    # one-line ``token.burn(...)`` sites were dropped. The pattern now also
    # matches the bare ``.mint(``/``.burn(`` method-call form, while keeping the
    # underscore form and not over-matching definitions or plain identifiers.
    _write(tmp_path / "src" / "Minter.sol", """
contract Minter {
    function issue() external {
        IToken(vault).mint(msg.sender, amount);
        token.burn(from, amount);
    }
    function internalOps() external {
        _mint(msg.sender, amount);
        _burn(from, amount);
    }
    function mint(address to, uint256 amt) internal {
        mintedTotal = mintedTotal + amt;
    }
}
""")
    sites = _scan_transfer_py(tmp_path, [tmp_path / "src"])
    mint_snips = [s.snippet for s in sites if s.transferType == "mint"]
    burn_snips = [s.snippet for s in sites if s.transferType == "burn"]

    # Soroban-style / external (non-underscore) sites are now mapped …
    assert any(s.startswith("IToken(vault).mint(") for s in mint_snips)
    assert any(s.startswith("token.burn(") for s in burn_snips)
    # … the existing internal ``_mint``/``_burn`` sites still match …
    assert any(s.startswith("_mint(") for s in mint_snips)
    assert any(s.startswith("_burn(") for s in burn_snips)
    # … and exactly those two each: the ``function mint(...)`` definition and the
    # ``mintedTotal`` identifier are not falsely matched.
    assert len(mint_snips) == 2
    assert len(burn_snips) == 2


def test_native_transfer_not_double_labeled_erc20(tmp_path: Path) -> None:
    # #1918: a 2-arg ERC20 `token.transfer(to, amount)` must be labelled only
    # ERC20-transfer, not ALSO native-transfer (native is single-arg). Pre-fix
    # the bare `\.transfer\(` native pattern matched any `.transfer(`.
    _write(tmp_path / "src" / "T.sol", """
contract T {
    function pay() external {
        token.transfer(to, amount);
    }
}
""")
    sites = _scan_transfer_py(tmp_path, [tmp_path / "src"])
    types = {s.transferType for s in sites}
    assert "ERC20-transfer" in types
    assert "native-transfer" not in types


def test_native_transfer_single_arg_still_detected(tmp_path: Path) -> None:
    # #1918: the single-argument native transfer form is still detected.
    _write(tmp_path / "src" / "N.sol", """
contract N {
    function pay() external {
        payable(msg.sender).transfer(amount);
    }
}
""")
    sites = _scan_transfer_py(tmp_path, [tmp_path / "src"])
    assert any(s.transferType == "native-transfer" for s in sites)


def test_native_transfer_nested_paren_arg_handling(tmp_path: Path) -> None:
    # #1918: the native-transfer pattern allows one level of nested parens in a
    # single arg, but a *top-level* comma still marks a 2-arg ERC20 transfer, so a
    # 2-arg call whose first arg is a nested call is not mis-bucketed as native.
    # Pre-fix `[^,)]+` stopped at the inner `)`, mis-matching `transfer(getR(),…)`.
    _write(tmp_path / "src" / "T.sol", """
contract T {
    function a() external { token.transfer(getR(), amount); }
    function b() external { payable(x).transfer(address(this).balance); }
    function c() external { to.transfer(amount); }
    function d() external { token.transfer(to, amount); }
}
""")
    sites = _scan_transfer_py(tmp_path, [tmp_path / "src"])
    by_func: dict[str, set[str]] = {}
    for s in sites:
        by_func.setdefault(s.function, set()).add(s.transferType)
    # (a) nested-call first arg of a 2-arg transfer → NOT native, but it IS an
    # ERC20 transfer. Only the negative half was pinned here, so the site
    # silently falling out of *both* buckets went unnoticed. (#2386, #2388)
    assert "native-transfer" not in by_func.get("a", set())
    assert "ERC20-transfer" in by_func.get("a", set())
    # (b) single arg with one nested-paren group → still native
    assert "native-transfer" in by_func.get("b", set())
    # (c) plain single-arg → still native
    assert "native-transfer" in by_func.get("c", set())
    # (d) 2-arg ERC20 → ERC20-transfer only, not native
    assert "native-transfer" not in by_func.get("d", set())
    assert "ERC20-transfer" in by_func.get("d", set())


def test_scan_transfer_py_ignores_commented_sites(tmp_path: Path) -> None:
    # #1918: the value path now strips comments, so a commented-out transfer
    # call is not reported as a real site (real code still is).
    _write(tmp_path / "src" / "T.sol", """
contract T {
    function f() external {
        // token.transferFrom(a, b, c);
        token.safeTransfer(to, amount);
    }
}
""")
    sites = _scan_transfer_py(tmp_path, [tmp_path / "src"])
    types = {s.transferType for s in sites}
    assert "ERC20-transferFrom" not in types  # commented → dropped
    assert "ERC20-safeTransfer" in types        # real code → kept


def test_strip_sol_comments_string_literal_aware() -> None:
    # #1918: _strip_sol_comments must be string-literal aware — a Solidity string
    # containing `/*` / `*/` must NOT blank the real code between the literals,
    # while a genuine signature-tail `/* onlyOwner */` is still blanked. Pre-fix
    # the naive regex treated the `"/*"` … `"*/"` literals as a block comment and
    # blanked `total = f` between them.
    from audit_core.phases.p4_manual_review.automated_review_prep import (
        _strip_sol_comments,
    )
    src = (
        'function setFee(uint f) external '
        '{ string memory a = "/*"; total = f; string memory b = "*/"; }'
    )
    stripped = _strip_sol_comments(src)
    assert "total = f" in stripped     # real code between the literals survives
    assert len(stripped) == len(src)   # length-preserving

    tail = "function g() external /* onlyOwner */ { x = 1; }"
    tail_stripped = _strip_sol_comments(tail)
    assert "onlyOwner" not in tail_stripped  # genuine sig-tail comment blanked
    assert "x = 1" in tail_stripped


# ── 4A.2 auth surface ────────────────────────────────────────────────────


def test_auth_py_finds_modifiers(tmp_path: Path) -> None:
    _write(tmp_path / "contracts" / "Admin.sol", """
pragma solidity ^0.8.0;
contract Admin {
    function setFee(uint f) external onlyOwner { fee = f; }
    function pause() external whenNotPaused { _pause(); }
    function open() external { x = 1; }
}
""")
    entries = _auth_py(tmp_path, [tmp_path / "contracts"])
    funcs = {e.function for e in entries}
    assert "setFee" in funcs
    assert "pause" in funcs
    # #1089: open() writes state (x) with no access modifier, so it is now
    # surfaced as an unguarded writer (empty modifiers) rather than dropped.
    assert "open" in funcs
    open_entry = next(e for e in entries if e.function == "open")
    assert open_entry.modifiers == []


def test_auth_py_surfaces_unguarded_state_writers(tmp_path: Path) -> None:
    # #1089: 4A.2's documented output is the set of unguarded state-writing
    # functions, but _MODIFIER_RE only matched functions that already carry a
    # modifier, so unguarded writers were never produced. An external/public
    # state-writer with no modifier must now appear with empty modifiers, while
    # a guarded writer and a view function must not be flagged as unguarded.
    _write(tmp_path / "contracts" / "Vault.sol", """
pragma solidity ^0.8.0;
contract Vault {
    uint256 public fee;
    address public owner;

    function setFee(uint256 f) external { fee = f; }
    function setOwner(address o) external onlyOwner { owner = o; }
    function getFee() external view returns (uint256) { return fee; }
}
""")
    entries = _auth_py(tmp_path, [tmp_path / "contracts"])
    by_func = {e.function: e for e in entries}

    # unguarded external state-writer is surfaced with empty modifiers …
    assert "setFee" in by_func
    assert by_func["setFee"].modifiers == []
    assert "fee" in by_func["setFee"].stateVarsWritten

    # … a guarded writer keeps its modifier (so 4B does not treat it unguarded) …
    assert by_func["setOwner"].modifiers == ["onlyOwner"]

    # … and a view function is never surfaced as an unguarded state-writer.
    assert "getFee" not in by_func


def test_auth_py_comment_in_signature_tail_not_a_modifier(tmp_path: Path) -> None:
    # #1918: a comment in a signature tail must NOT be read as a modifier —
    # pre-fix `_MODIFIER_RE` matched `external /* TODO onlyOwner */`, fabricating
    # a guard and hiding the unguarded writer. Comments are now stripped first.
    _write(tmp_path / "contracts" / "F.sol", """
contract F {
    uint256 public fee;
    function setFee(uint256 f) external /* TODO onlyOwner */ { fee = f; }
}
""")
    entries = _auth_py(tmp_path, [tmp_path / "contracts"])
    by_func = {e.function: e for e in entries}
    assert "setFee" in by_func
    # the /* onlyOwner */ comment is not a modifier …
    assert by_func["setFee"].modifiers == []
    # … so setFee is surfaced as an unguarded writer.
    assert "fee" in by_func["setFee"].stateVarsWritten


def test_sol_state_write_tuple_and_shift(tmp_path: Path) -> None:
    # #1918: tuple assignments `(reserve0, reserve1) = (...)` and shift-assign
    # `x <<= n` must count as state writes, so an unguarded AMM-style writer
    # whose only writes are tuple/shift form is surfaced (pre-fix it was missed).
    _write(tmp_path / "contracts" / "AMM.sol", """
contract AMM {
    uint112 reserve0;
    uint112 reserve1;
    uint256 flags;
    function sync(uint112 a, uint112 b) external {
        (reserve0, reserve1) = (a, b);
        flags <<= 1;
    }
}
""")
    entries = _auth_py(tmp_path, [tmp_path / "contracts"])
    by_func = {e.function: e for e in entries}
    assert "sync" in by_func
    assert by_func["sync"].modifiers == []
    written = set(by_func["sync"].stateVarsWritten)
    assert {"reserve0", "reserve1"} <= written
    assert "flags" in written


def test_sol_tuple_declaration_not_flagged_as_write(tmp_path: Path) -> None:
    # #1918: a tuple *declaration* with types `(bool ok, ) = ...` must NOT be
    # counted as a state write (only bare-identifier tuples are). Here the only
    # statement is a local declaration, so the function is not an unguarded writer.
    _write(tmp_path / "contracts" / "D.sol", """
contract D {
    function pay(address a) external {
        (bool ok, ) = a.call{value: 1}("");
        ok;
    }
}
""")
    entries = _auth_py(tmp_path, [tmp_path / "contracts"])
    assert all(e.function != "pay" for e in entries)


def test_auth_slither_gates_view_getters(tmp_path: Path) -> None:
    # #1918: the slither auth path must not emit an empty-modifiers entry for a
    # view/getter writing no state (which 4B.4 would flood into
    # unguardedStateWriters); a genuine unguarded writer and a guarded fn stay.
    slither_json = json.dumps({
        "results": {"printers": [{"additional_fields": {"elements": [
            {"name": "getBalance", "modifiers": [],
             "state_variables_written": [],
             "source_mapping": {"filename_relative": "src/V.sol"},
             "visibility": "external"},
            {"name": "setFee", "modifiers": [],
             "state_variables_written": [{"name": "fee"}],
             "source_mapping": {"filename_relative": "src/V.sol"},
             "visibility": "external"},
            {"name": "setOwner", "modifiers": [{"name": "onlyOwner"}],
             "state_variables_written": [{"name": "owner"}],
             "source_mapping": {"filename_relative": "src/V.sol"},
             "visibility": "external"},
        ]}}]},
    })

    # slither's report goes to the file named by --json, not to stdout: under
    # `--json -` it folded its own diagnostics into the payload, so a crash
    # before the payload existed left both streams empty. (#3311)
    # The `analyzed (N contracts)` line is how the multi-root sweep tells a
    # project root that compiled from one that did not; without it the sweep
    # correctly treats this as a root that produced nothing. (#3774)
    def fake_run(cmd, cwd=None, timeout=0, env=None, **kwargs):
        if "--json" in cmd:
            Path(cmd[cmd.index("--json") + 1]).write_text(slither_json)
        return CompletedProcess(
            cmd, returncode=0, stdout=". analyzed (1 contracts)", stderr="")

    with patch("audit_core.runner.run", side_effect=fake_run), \
         patch("audit_core.slither_multiroot.which", return_value=True), \
         patch("audit_core.slither_multiroot.slither_compile_flags",
               return_value=[]):
        entries = _auth_slither(tmp_path, [tmp_path])
    by_func = {e.function: e for e in entries}
    assert "getBalance" not in by_func            # view getter not flooded
    assert by_func["setFee"].modifiers == []       # unguarded writer surfaced
    assert by_func["setOwner"].modifiers == ["onlyOwner"]  # guarded kept


def test_auth_py_no_files(tmp_path: Path) -> None:
    entries = _auth_py(tmp_path, [])
    assert entries == []


def test_extract_auth_surface_skip_tools(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "G.sol", """
contract G {
    function init() external initializer { x = 1; }
}
""")
    entries = extract_auth_surface(tmp_path, skip_tools=True)
    assert len(entries) >= 1
    assert entries[0].function == "init"


# ── 4A.3 dependency CVE scan ─────────────────────────────────────────────


def test_scan_cves_skip_tools(tmp_path: Path) -> None:
    findings = scan_dependency_cves(tmp_path, skip_tools=True)
    assert findings == []


def test_scan_cves_no_package_json(tmp_path: Path) -> None:
    with patch("audit_core.phases.p4_manual_review.automated_review_prep.which", return_value=None):
        findings = scan_dependency_cves(tmp_path, skip_tools=False)
    assert findings == []


def test_osv_scan_null_database_specific(tmp_path: Path) -> None:
    # #1918: a present-but-null `database_specific` must not crash the scan
    # (`v.get("database_specific", {})` returned None, then `.get` blew up).
    osv_json = json.dumps({"results": [{"packages": [{
        "package": {"name": "left-pad", "version": "1.0.0"},
        "vulnerabilities": [
            {"id": "GHSA-x", "summary": "bad", "database_specific": None},
        ],
    }]}]})

    def fake_run(cmd, cwd, timeout=0, env=None):
        return CompletedProcess(cmd, returncode=0, stdout=osv_json, stderr="")

    # A declared manifest, because the scan is now scoped to the ones the
    # project states rather than recursing the tree into node_modules. (#3421)
    (tmp_path / "package.json").write_text('{"name": "t"}')
    with patch(f"{_MOD}.run", side_effect=fake_run):
        findings = _osv_scan(tmp_path)
    assert len(findings) == 1
    assert findings[0].package == "left-pad"
    assert findings[0].severity == ""


# ── 4A.4 upgradeability check ────────────────────────────────────────────


def test_check_upgradeability_skip_tools(tmp_path: Path) -> None:
    checks = check_upgradeability(tmp_path, skip_tools=True)
    assert checks == []


def test_check_upgradeability_no_slither(tmp_path: Path) -> None:
    """#2354: an absent slither/forge used to silently *omit* both EVM upgrade
    validators, leaving only the two graph/role checks — which default to
    passed=True with "no unsafe … found" text on empty input. review-prep.md
    then rendered two green rows for an entirely unvalidated upgradeable
    target. A validator that never ran is now recorded, not dropped."""
    # `tool_skip_reason` re-probes PATH through `runner.which`, so patching only
    # this module's `which` left the reason empty on a machine that really does
    # have slither — the check then read as a bare failure with no explanation.
    with patch("audit_core.phases.p4_manual_review.automated_review_prep.which", return_value=None), \
         patch("audit_core.runner.which", return_value=None):
        checks = check_upgradeability(tmp_path, skip_tools=False)
    by_tool = {c.tool: c for c in checks}
    assert {"slither-upgradeability", "forge-build"} <= set(by_tool)
    for tool in ("slither-upgradeability", "forge-build"):
        assert by_tool[tool].skippedReason, f"{tool} must record why it did not run"
        assert by_tool[tool].passed is False, f"{tool} must not read as a pass"
    assert "two-step-role-scan" in by_tool
    assert "graph-analysis-upgrade" in by_tool


def test_forge_build_check_runs_without_slither(tmp_path: Path) -> None:
    """#2356: the forge branch was nested inside `elif which("slither")`, so on
    a Foundry repo without slither it never ran at all."""
    def _which(name: str, *a, **k):
        return "/usr/bin/forge" if name == "forge" else None

    with patch("audit_core.phases.p4_manual_review.automated_review_prep.which", side_effect=_which), \
         patch("audit_core.phases.p4_manual_review.automated_review_prep.run") as mock_run:
        mock_run.return_value = SimpleNamespace(returncode=0, stdout="", stderr="")
        checks = check_upgradeability(tmp_path, skip_tools=False)
    forge = next(c for c in checks if c.tool == "forge-build")
    assert forge.skippedReason == ""
    assert forge.passed is True


def test_forge_check_does_not_claim_a_storage_layout_conclusion(tmp_path: Path) -> None:
    """#2356/#2358: it was named `forge-storage-layout` and its docstring
    claimed to run `forge inspect … storage-layout`, but it only ran
    `forge build` — so a genuine storage collision was reported as a *passed
    layout check*. No tool may now assert a layout conclusion it did not
    compute."""
    from audit_core.phases.p4_manual_review.automated_review_prep import (
        _forge_build_check,
    )
    with patch("audit_core.phases.p4_manual_review.automated_review_prep.run") as mock_run:
        mock_run.return_value = SimpleNamespace(returncode=0, stdout="", stderr="")
        check = _forge_build_check(tmp_path)
    assert check.tool == "forge-build"
    text = " ".join(check.findings)
    assert "not a storage-collision check" in text
    assert "layouts are extractable" in text

    with patch("audit_core.phases.p4_manual_review.automated_review_prep.run") as mock_run:
        mock_run.return_value = SimpleNamespace(returncode=1, stdout="", stderr="err")
        failed = _forge_build_check(tmp_path)
    assert failed.passed is False


def test_check_upgradeability_skips_when_no_upgrade_model(tmp_path: Path) -> None:
    # #1099: doc 4A.4 runs only when upgradeModel != "none".
    checks = check_upgradeability(tmp_path, fingerprint={"upgradeModel": "none"})
    assert checks == []


def test_check_upgradeability_runs_on_unknown_upgrade_model(tmp_path: Path) -> None:
    # An empty/unknown upgradeModel still runs (only literal "none" skips).
    with patch("audit_core.phases.p4_manual_review.automated_review_prep.which", return_value=None):
        checks = check_upgradeability(tmp_path, fingerprint={})
    assert {c.tool for c in checks} >= {"two-step-role-scan", "graph-analysis-upgrade"}


def test_two_step_role_missing_accept_flagged(tmp_path: Path) -> None:
    # #1269: read traitAnalysis.authGraph.entries[].node/authTraits (not the
    # non-existent authGraph.traits[].selectors).
    ga = {"traitAnalysis": {"authGraph": {"entries": [
        {"node": "Vault.transferOwnership", "authTraits": ["onlyOwner"]},
    ]}}}
    with patch("audit_core.phases.p4_manual_review.automated_review_prep.which", return_value=None):
        checks = check_upgradeability(tmp_path, skip_tools=False, graph_analysis=ga)
    two_step = next(c for c in checks if c.tool == "two-step-role-scan")
    assert two_step.passed is False
    assert any("two-step" in f.lower() for f in two_step.findings)


def test_two_step_role_with_accept_ok(tmp_path: Path) -> None:
    ga = {"traitAnalysis": {"authGraph": {"entries": [
        {"node": "Vault.transferOwnership", "authTraits": ["onlyOwner"]},
        {"node": "Vault.acceptOwnership", "authTraits": ["onlyPendingOwner"]},
    ]}}}
    with patch("audit_core.phases.p4_manual_review.automated_review_prep.which", return_value=None):
        checks = check_upgradeability(tmp_path, skip_tools=False, graph_analysis=ga)
    two_step = next(c for c in checks if c.tool == "two-step-role-scan")
    assert two_step.passed is True


def test_graph_delegatecall_boundary_flagged(tmp_path: Path) -> None:
    # #1269: delegatecall detection from externalCalls[].callType, using
    # fromFunction/toFunction (not isDelegateCall/from_name/to_name).
    ga = {"callGraph": {"externalCalls": [
        {"fromFunction": "Proxy.fallback", "toFunction": "Impl.exec",
         "callType": "delegatecall", "trustLevel": "untrusted"},
    ]}}
    with patch("audit_core.phases.p4_manual_review.automated_review_prep.which", return_value=None):
        checks = check_upgradeability(tmp_path, skip_tools=False, graph_analysis=ga)
    graph_check = next(c for c in checks if c.tool == "graph-analysis-upgrade")
    assert graph_check.passed is False
    assert any("delegatecall boundary" in f.lower()
               and "Proxy.fallback" in f for f in graph_check.findings)


# ── 4A.4 slither-check-upgradeability (#1087) ────────────────────────────

_MOD = "audit_core.phases.p4_manual_review.automated_review_prep"


def _only_slither(name: str) -> bool:
    # slither available, forge not — isolates the slither-check path.
    return name == "slither"


def test_slither_upgradeability_errored_run_not_passed(tmp_path: Path) -> None:
    # #1087: slither-check-upgradeability needs a ContractName. An argparse/tool
    # error must carry the contract name yet NOT be scored as passed (a run that
    # never executed says nothing about upgrade safety).
    calls: list[list[str]] = []

    def fake_run(cmd, cwd, timeout=0, env=None):
        calls.append(cmd)
        if cmd[0] == "slither-check-upgradeability":
            return CompletedProcess(
                cmd, returncode=2, stdout="",
                stderr="usage: slither-check-upgradeability ...\n"
                       "error: the following arguments are required: contract_name",
            )
        return CompletedProcess(cmd, returncode=0, stdout="INFO:Slither:done", stderr="")

    with patch(f"{_MOD}.which", side_effect=_only_slither), \
         patch(f"{_MOD}.run", side_effect=fake_run):
        checks = check_upgradeability(
            tmp_path, skip_tools=False,
            fingerprint={"scope": {"contracts": ["src/Vault.sol:Vault"]}},
        )

    upg = next(c for c in checks if c.tool == "slither-upgrade-patterns")
    scu = next(c for c in calls if c and c[0] == "slither-check-upgradeability")
    assert "Vault" in scu  # command carries a bare contract name
    assert upg.passed is False  # errored run is not passed
    assert any("inconclusive" in f for f in upg.findings)


def test_slither_upgradeability_clean_run_passed(tmp_path: Path) -> None:
    # #1087: a genuine clean execution (both tools rc 0, no error markers) is
    # reported as passed.
    def fake_run(cmd, cwd, timeout=0, env=None, **kwargs):
        return CompletedProcess(
            cmd, returncode=0,
            stdout="INFO:Slither:0 results\n. analyzed (1 contracts)", stderr="")

    # The detector run is a per-project-root sweep now (#3774), so it is the
    # sweep's `run` that has to be stood in for as well.
    with patch(f"{_MOD}.which", side_effect=_only_slither), \
         patch("audit_core.slither_multiroot.which", return_value=True), \
         patch("audit_core.slither_multiroot.slither_compile_flags",
               return_value=[]), \
         patch("audit_core.slither_multiroot.run", side_effect=fake_run), \
         patch(f"{_MOD}.run", side_effect=fake_run):
        checks = check_upgradeability(
            tmp_path, skip_tools=False,
            fingerprint={"scope": {"contracts": ["Vault"]}},
        )
    upg = next(c for c in checks if c.tool == "slither-upgrade-patterns")
    assert upg.passed is True


def test_slither_upgradeability_no_contract_skipped_not_passed(tmp_path: Path) -> None:
    # #1087: with no resolvable proxy/impl contract, skip (do not pass) and do
    # not invoke slither-check-upgradeability with a bare '.'.
    calls: list[list[str]] = []

    def fake_run(cmd, cwd, timeout=0, env=None):
        calls.append(cmd)
        return CompletedProcess(cmd, returncode=0, stdout="INFO:Slither:done", stderr="")

    with patch(f"{_MOD}.which", side_effect=_only_slither), \
         patch(f"{_MOD}.run", side_effect=fake_run):
        checks = check_upgradeability(tmp_path, skip_tools=False, fingerprint={})
    upg = next(c for c in checks if c.tool == "slither-upgrade-patterns")
    assert upg.passed is False
    assert any("skipped" in f for f in upg.findings)
    assert not any(c and c[0] == "slither-check-upgradeability" for c in calls)


def test_two_step_role_ignores_unrelated_transfer(tmp_path: Path) -> None:
    # #1918: a token-moving `batchTransfer` on an `onlyOwner` node must not be
    # mistaken for an ownership-transfer method by loose substring matching
    # (pre-fix `"transfer" in name and "owner" in name` flagged it).
    ga = {"traitAnalysis": {"authGraph": {"entries": [
        {"node": "Vault.batchTransfer", "authTraits": ["onlyOwner"]},
    ]}}}
    with patch(f"{_MOD}.which", return_value=None):
        checks = check_upgradeability(tmp_path, skip_tools=False, graph_analysis=ga)
    two_step = next(c for c in checks if c.tool == "two-step-role-scan")
    assert two_step.passed is True
    assert not any("two-step" in f.lower() for f in two_step.findings)


def test_two_step_role_accept_pending_owner_counts_as_accept(tmp_path: Path) -> None:
    # #1918: an accept step named `acceptPendingOwner` matches _ROLE_TRANSFER_RE's
    # pending branch (so it is seen as a transfer) but pre-fix _ROLE_ACCEPT_RE
    # required the noun immediately after `accept`, so it was NOT counted as an
    # accept — yielding a false-positive "transfer without a two-step accept".
    # `pending` is now optional between the verb and the noun.
    ga = {"traitAnalysis": {"authGraph": {"entries": [
        {"node": "Vault.transferOwnership", "authTraits": ["onlyOwner"]},
        {"node": "Vault.acceptPendingOwner", "authTraits": ["onlyPendingOwner"]},
    ]}}}
    with patch(f"{_MOD}.which", return_value=None):
        checks = check_upgradeability(tmp_path, skip_tools=False, graph_analysis=ga)
    two_step = next(c for c in checks if c.tool == "two-step-role-scan")
    assert two_step.passed is True
    assert not any("without a two-step accept" in f for f in two_step.findings)


def test_collect_slither_lines_reads_stderr(tmp_path: Path) -> None:
    # #1918: slither logs its detector output to stderr (Python logging), so
    # findings must be collected from stderr, not only stdout.
    def fake_run(cmd, cwd, timeout=0, env=None, **kwargs):
        if cmd and cmd[0] == "slither" and "--detect" in cmd:
            return CompletedProcess(
                cmd, returncode=0, stdout=". analyzed (1 contracts)",
                stderr="Contract.foo() is missing a modifier",
            )
        return CompletedProcess(cmd, returncode=0, stdout="INFO:Slither:done", stderr="")

    with patch(f"{_MOD}.which", side_effect=_only_slither), \
         patch("audit_core.slither_multiroot.which", return_value=True), \
         patch("audit_core.slither_multiroot.slither_compile_flags",
               return_value=[]), \
         patch("audit_core.slither_multiroot.run", side_effect=fake_run), \
         patch(f"{_MOD}.run", side_effect=fake_run):
        checks = check_upgradeability(
            tmp_path, skip_tools=False,
            fingerprint={"scope": {"contracts": ["Vault"]}},
        )
    upg = next(c for c in checks if c.tool == "slither-upgrade-patterns")
    assert any("missing a modifier" in f for f in upg.findings)


# ── 4A.5 gas patterns ───────────────────────────────────────────────────


def test_gas_py_finds_patterns(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Loop.sol", """
contract Loop {
    function process() external {
        for (uint i; i < arr.length; i++) {
            selfdestruct(payable(msg.sender));
        }
    }
    function hack() external {
        require(tx.origin == owner);
        addr.delegatecall(data);
    }
}
""")
    patterns = _gas_py(tmp_path, [tmp_path / "src"])
    labels = {p.pattern for p in patterns}
    assert "selfdestruct" in labels
    assert "tx-origin-usage" in labels
    assert "delegatecall" in labels


def test_gas_py_detects_gas_griefing_63_64(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "G.sol", """
contract G {
    function callWithGas(address target, bytes memory data) external {
        (bool ok, ) = target.call{gas: gasleft() * 63 / 64}(data);
    }
}
""")
    patterns = _gas_py(tmp_path, [tmp_path / "src"])
    assert any(p.pattern == "gas-griefing-63-64" for p in patterns)


def test_gas_py_detects_storage_slot_griefing(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "S.sol", """
contract S {
    mapping(address => uint256) public balances;
    function deposit(uint256 amount) external {
        balances[msg.sender] += amount;
    }
}
""")
    patterns = _gas_py(tmp_path, [tmp_path / "src"])
    labels = {p.pattern for p in patterns}
    assert "public-mapping-potential-griefing" in labels or "user-indexed-storage-potential-griefing" in labels


def test_gas_py_encodepacked(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "H.sol", """
contract H {
    function h() external {
        bytes32 x = keccak256(abi.encodePacked(a, b));
    }
}
""")
    patterns = _gas_py(tmp_path, [tmp_path / "src"])
    assert any(p.pattern == "hash-collision-risk-encodePacked" for p in patterns)


def test_gas_py_timestamp(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "T.sol", """
contract T {
    function t() external {
        require(block.timestamp > deadline);
    }
}
""")
    patterns = _gas_py(tmp_path, [tmp_path / "src"])
    assert any(p.pattern == "timestamp-dependency" for p in patterns)


def test_scan_gas_patterns_skip_tools(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "X.sol", "selfdestruct(payable(0));")
    patterns = scan_gas_patterns(tmp_path, skip_tools=True)
    assert len(patterns) >= 1


def test_gas_py_ignores_commented_patterns(tmp_path: Path) -> None:
    # #1918: the gas path now strips comments, so a `selfdestruct`/`delegatecall`
    # inside a comment is not reported; real code still is.
    _write(tmp_path / "src" / "C.sol", """
contract C {
    function f() external {
        // selfdestruct(payable(msg.sender));
        /* addr.delegatecall(data); */
        require(tx.origin == owner);
    }
}
""")
    patterns = _gas_py(tmp_path, [tmp_path / "src"])
    labels = {p.pattern for p in patterns}
    assert "selfdestruct" not in labels   # commented → dropped
    assert "delegatecall" not in labels    # commented (block) → dropped
    assert "tx-origin-usage" in labels     # real code → kept


def test_resolve_functions_aligns_on_newline_not_formfeed(tmp_path: Path) -> None:
    # Nit (#1918): _resolve_functions must split the file on "\n" only, like rg's
    # -n numbering — str.splitlines() also breaks on form-feed (\x0c)/vertical-tab,
    # shifting the numbering and misattributing a site to the wrong function.
    content = (
        "function a() external {\n"
        "    x = 1;\n"
        "}\n"
        "\x0c\n"
        "\x0c\n"
        "function b() external {\n"
        "    y.transfer(1);\n"   # rg line 7 → function b
        "}\n"
    )
    _write(tmp_path / "src" / "F.sol", content)
    site = TransferSite(file="src/F.sol", line=7, transferType="native-transfer")
    out = _resolve_functions([site], tmp_path)
    assert out[0].function == "b"


def test_missing_gas_cap_flags_only_uncapped_call(tmp_path: Path) -> None:
    # #1088: missing-gas-cap flags a value-block call with no gas cap, and must
    # NOT flag one that does set gas: (the rg engine can't express the old
    # look-around, so the exclusion moved into a post-filter shared by both paths).
    d = tmp_path / "src"
    _write(d / "C.sol", (
        "contract C {\n"
        "  function a() external { target.call{value: 1}(data); }\n"
        "  function b() external { target.call{gas: 5000, value: 1}(data); }\n"
        "}\n"
    ))
    hits = [g for g in _gas_py(tmp_path, [d]) if g.pattern == "missing-gas-cap"]
    assert len(hits) == 1
    assert "gas:" not in hits[0].snippet


def test_rg_failed_distinguishes_error_from_no_match() -> None:
    # #1090: rc 1 is "no match" (not a failure); rc >= 2 is a real rg error.
    assert _rg_failed(1, "pat") is False
    assert _rg_failed(0, "pat") is False
    assert _rg_failed(2, "pat") is True


def test_gas_rg_error_does_not_drop_silently(tmp_path: Path) -> None:
    # #1090: an rg error (rc 2) on one pattern must not be swallowed as "no
    # match". Mock run() to return rc=2; the scan degrades to [] without raising.
    from unittest.mock import MagicMock
    _write(tmp_path / "src" / "C.sol", "contract C {}")
    err = MagicMock(returncode=2, stdout="", stderr="regex parse error")
    mod = "audit_core.phases.p4_manual_review.automated_review_prep"
    with patch(f"{mod}.which", return_value=True), patch(f"{mod}.run", return_value=err):
        patterns = scan_gas_patterns(tmp_path)
    assert patterns == []


# ── orchestrator ─────────────────────────────────────────────────────────


def test_run_review_prep_minimal(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Token.sol", """
pragma solidity ^0.8.0;
contract Token {
    function transfer(address to, uint amt) external onlyOwner {
        to.transfer(amt);
    }
}
""")
    out = tmp_path / "out"
    result = run_automated_review_prep(tmp_path, output_dir=out, skip_tools=True)
    assert isinstance(result, ReviewPrep)
    assert len(result.transferSites) >= 1
    assert len(result.authSurface) >= 1
    d = result.to_dict()
    assert "transferSites" in d


def test_run_review_prep_empty_repo(tmp_path: Path) -> None:
    result = run_automated_review_prep(tmp_path, skip_tools=True)
    assert isinstance(result, ReviewPrep)
    assert result.transferSites == []
    assert result.authSurface == []


def test_run_review_prep_writes_raw_files(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "V.sol", """
contract V {
    function w() external {
        msg.sender.transfer(1);
    }
    function r() external onlyOwner { x = 1; }
}
""")
    out = tmp_path / "out"
    run_automated_review_prep(tmp_path, output_dir=out, skip_tools=True)
    raw_dir = out / "raw"
    # Should have written raw transfer-sites and auth-surface files
    raw_files = list(raw_dir.glob("*")) if raw_dir.exists() else []
    names = {f.name for f in raw_files}
    assert "transfer-sites.txt" in names
    assert "auth-surface.txt" in names


def test_run_review_prep_json_serializable(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "A.sol", """
contract A {
    function f() external {
        msg.sender.transfer(1);
        require(tx.origin == owner);
    }
}
""")
    result = run_automated_review_prep(tmp_path, skip_tools=True)
    # Must be JSON-serializable
    text = json.dumps(result.to_dict(), indent=2)
    parsed = json.loads(text)
    assert "transferSites" in parsed
    assert "gasPatterns" in parsed


def test_run_review_prep_all_subphases(tmp_path: Path) -> None:
    """End-to-end: all 5 subphases produce output."""
    _write(tmp_path / "src" / "Full.sol", """
pragma solidity ^0.8.0;
contract Full {
    function deposit() external onlyOwner {
        IERC20(token).safeTransferFrom(msg.sender, address(this), amount);
    }
    function exec() external {
        addr.delegatecall(data);
        require(block.timestamp > deadline);
    }
}
""")
    _write(tmp_path / "package.json", '{"name":"test","version":"1.0.0"}')
    result = run_automated_review_prep(tmp_path, skip_tools=True)
    assert len(result.transferSites) >= 1
    assert len(result.authSurface) >= 1
    # CVE scan and upgrade check are empty with skip_tools
    assert result.cveScan == []
    assert result.upgradeChecks == []
    assert len(result.gasPatterns) >= 1


def test_run_review_prep_emits_synthesis_leads(tmp_path: Path) -> None:
    """4A.6 — top reviewPriorityQueue entries are attached as synthesisLeads."""
    phase3_synthesis = {
        "reviewPriorityQueue": [
            {
                "entryPoint": "withdraw",
                "accessControl": "onlyOwner",
                "callChain": ["withdraw", "_transfer"],
                "finalPriority": 9.5,
                "boostReasons": ["value-custody"],
            },
            # duplicate entryPoint is deduplicated
            {"entryPoint": "withdraw", "finalPriority": 1.0},
            {"entryPoint": "deposit", "finalPriority": 5.0},
        ],
    }
    result = run_automated_review_prep(
        tmp_path, skip_tools=True, phase3_synthesis=phase3_synthesis,
    )
    # deduplicated by entryPoint, order preserved from the queue
    assert [lead["entryPoint"] for lead in result.synthesisLeads] == [
        "withdraw",
        "deposit",
    ]
    top = result.synthesisLeads[0]
    assert top["accessControl"] == "onlyOwner"
    assert top["callChain"] == ["withdraw", "_transfer"]
    assert top["finalPriority"] == 9.5
    assert top["boostReasons"] == ["value-custody"]


def test_run_review_prep_no_synthesis_leaves_leads_empty(tmp_path: Path) -> None:
    """4A.6 is a no-op when no phase3_synthesis is supplied."""
    result = run_automated_review_prep(tmp_path, skip_tools=True)
    assert result.synthesisLeads == []


def test_synthesis_leads_skip_non_dict_entries(tmp_path: Path) -> None:
    # #1918: a non-dict reviewPriorityQueue entry must be skipped, not crash
    # (`entry.get` on a str/None raised AttributeError pre-fix).
    phase3 = {"reviewPriorityQueue": [
        "not-a-dict",
        None,
        {"entryPoint": "withdraw", "finalPriority": 9.0},
    ]}
    result = run_automated_review_prep(
        tmp_path, skip_tools=True, phase3_synthesis=phase3,
    )
    assert [lead["entryPoint"] for lead in result.synthesisLeads] == ["withdraw"]


def test_synthesis_leads_coerce_non_list_queue(tmp_path: Path) -> None:
    # #1918: a non-list reviewPriorityQueue must be coerced to [], not iterated
    # as a dict (which yielded str keys and crashed).
    phase3 = {"reviewPriorityQueue": {"entryPoint": "x"}}
    result = run_automated_review_prep(
        tmp_path, skip_tools=True, phase3_synthesis=phase3,
    )
    assert result.synthesisLeads == []


# ── 4A.6 review-plan sequencing: fork-delta reviewOrder + reviewQueue (#1287) ──

# Priority queue is pre-sorted descending by finalPriority (as Phase 3 emits it),
# so the stable default order is deposit, swap, route.
_SYNTHESIS_SEQ = {
    "reviewPriorityQueue": [
        {"entryPoint": "Vault.deposit", "finalPriority": 9.0},
        {"entryPoint": "Pair.swap", "finalPriority": 8.0},
        {"entryPoint": "Router.route", "finalPriority": 7.0},
    ],
}


def _lead_order(result) -> list[str]:
    return [lead["entryPoint"] for lead in result.synthesisLeads]


def test_synthesis_leads_default_order_when_no_sequencing_signals(
    tmp_path: Path,
) -> None:
    """Absent fork-delta / reviewQueue, leads keep the Phase-3 finalPriority order."""
    result = run_automated_review_prep(
        tmp_path, skip_tools=True, phase3_synthesis=_SYNTHESIS_SEQ,
    )
    assert _lead_order(result) == ["Vault.deposit", "Pair.swap", "Router.route"]
    assert all(lead["forkChanged"] is False for lead in result.synthesisLeads)


def test_synthesis_leads_fork_changed_first_by_review_order(tmp_path: Path) -> None:
    """A lead touching a fork-changed file is pulled to the front per reviewOrder."""
    fork_delta = {"reviewOrder": ["src/Pair.sol:10-24", "src/Vault.sol:5-9"]}
    result = run_automated_review_prep(
        tmp_path, skip_tools=True, phase3_synthesis=_SYNTHESIS_SEQ,
        fork_delta=fork_delta,
    )
    # Pair (reviewOrder rank 0) then Vault (rank 1) lead; the un-forked Router
    # keeps its trailing default position.
    assert _lead_order(result) == ["Pair.swap", "Vault.deposit", "Router.route"]
    by_ep = {lead["entryPoint"]: lead for lead in result.synthesisLeads}
    assert by_ep["Pair.swap"]["forkChanged"] is True
    assert by_ep["Vault.deposit"]["forkChanged"] is True
    assert by_ep["Router.route"]["forkChanged"] is False


def test_synthesis_leads_honor_review_queue_order(tmp_path: Path) -> None:
    """With no fork signal, the threat-model reviewQueue order sequences the plan."""
    threat_model = {
        "reviewQueue": [
            {"entryPoint": "Router.route", "priority": 1},
            {"entryPoint": "Vault.deposit", "priority": 2},
            {"entryPoint": "Pair.swap", "priority": 3},
        ],
    }
    result = run_automated_review_prep(
        tmp_path, skip_tools=True, phase3_synthesis=_SYNTHESIS_SEQ,
        threat_model=threat_model,
    )
    assert _lead_order(result) == ["Router.route", "Vault.deposit", "Pair.swap"]


def test_synthesis_leads_fork_beats_review_queue(tmp_path: Path) -> None:
    """Fork-changed items lead even when the reviewQueue ranks them last."""
    fork_delta = {"reviewOrder": ["src/Pair.sol:10-24"]}
    threat_model = {
        "reviewQueue": [
            {"entryPoint": "Router.route", "priority": 1},
            {"entryPoint": "Vault.deposit", "priority": 2},
            {"entryPoint": "Pair.swap", "priority": 3},
        ],
    }
    result = run_automated_review_prep(
        tmp_path, skip_tools=True, phase3_synthesis=_SYNTHESIS_SEQ,
        fork_delta=fork_delta, threat_model=threat_model,
    )
    # Pair.swap is fork-changed → front, despite being last in the reviewQueue;
    # the rest follow reviewQueue order (route before deposit).
    assert _lead_order(result) == ["Pair.swap", "Router.route", "Vault.deposit"]


# ── Soroban / Rust tests ───────────────────────────────────────────────────

from audit_core.phases.p4_manual_review.automated_review_prep import (  # noqa: E402
    _cargo_audit,
    _rs_source_files,
    _wasm_upgrade_check,
)

_FP_SOROBAN: dict = {"framework": "soroban"}


class TestRsSourceFiles:
    def test_skips_target_and_test_dirs(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "lib.rs", "// lib")
        _write(tmp_path / "target" / "debug" / "foo.rs", "// skip")
        _write(tmp_path / "tests" / "test_foo.rs", "// skip")
        _write(tmp_path / "test" / "foo_test.rs", "// skip")
        files = _rs_source_files(tmp_path)
        names = {f.name for f in files}
        assert "lib.rs" in names
        assert "foo.rs" not in names
        assert "test_foo.rs" not in names
        assert "foo_test.rs" not in names


class TestResolveIsSoroban:
    # #1077: framework lives on environment.json / scope.target, not the
    # fingerprint — resolving it off the fingerprint alone always came back
    # False and the Soroban 4A paths never ran.
    def test_from_environment(self) -> None:
        assert _resolve_is_soroban(None, {"framework": "soroban"}) is True

    def test_from_scope_target(self) -> None:
        assert _resolve_is_soroban(
            None, None, {"target": {"framework": "Soroban"}}) is True

    def test_from_fingerprint_still_works(self) -> None:
        assert _resolve_is_soroban({"framework": "soroban"}) is True

    def test_environment_wins_over_empty_fingerprint(self) -> None:
        assert _resolve_is_soroban({}, {"framework": "soroban"}) is True

    def test_none_is_evm(self) -> None:
        assert _resolve_is_soroban(None, None, None) is False

    def test_evm_framework(self) -> None:
        assert _resolve_is_soroban(None, {"framework": "foundry"}) is False


class TestSorobanPathFromEnvironment:
    # #1077: the Soroban scan must activate when only environment/scope carry
    # the framework (the realistic case — fingerprint has no framework field).
    def test_transfer_sites_activate_from_environment(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "lib.rs", """
pub fn do_transfer(env: &Env, amount: i128) {
    token::Client::new(&env, &token_addr).transfer(&from, &to, &amount);
}
""")
        result = scan_transfer_sites(
            tmp_path, skip_tools=True, environment={"framework": "soroban"})
        assert any(s.transferType == "SEP41-transfer" for s in result)


class TestScanTransferSitesRust:
    def test_detects_sep41_transfer(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "lib.rs", """
pub fn do_transfer(env: &Env, amount: i128) {
    token::Client::new(&env, &token_addr).transfer(&from, &to, &amount);
}
""")
        result = scan_transfer_sites(tmp_path, skip_tools=True, fingerprint=_FP_SOROBAN)
        assert len(result) >= 1
        assert result[0].transferType == "SEP41-transfer"

    def test_detects_invoke_contract(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "lib.rs", """
pub fn proxy(env: &Env) {
    env.invoke_contract(&contract_id, &symbol_short!("transfer"), args);
}
""")
        result = scan_transfer_sites(tmp_path, skip_tools=True, fingerprint=_FP_SOROBAN)
        assert any(s.transferType == "invoke-contract" for s in result)

    def test_no_rs_files_returns_empty(self, tmp_path: Path) -> None:
        result = scan_transfer_sites(tmp_path, skip_tools=True, fingerprint=_FP_SOROBAN)
        assert result == []

    def test_evm_path_unchanged_without_fingerprint(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "A.sol", "contract A { function f() external { msg.sender.transfer(1); } }")
        result = scan_transfer_sites(tmp_path, skip_tools=True)
        assert len(result) >= 1


class TestExtractAuthSurfaceRust:
    def test_pub_fn_with_require_auth(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "lib.rs", """
pub fn deposit(env: Env, caller: Address, amount: i128) {
    caller.require_auth();
    env.storage().persistent().set(&KEY, &amount);
}
""")
        result = extract_auth_surface(tmp_path, skip_tools=True, fingerprint=_FP_SOROBAN)
        assert len(result) >= 1
        entry = result[0]
        assert entry.function == "deposit"
        assert "require_auth" in entry.modifiers

    def test_pub_fn_without_require_auth(self, tmp_path: Path) -> None:
        # #1918: a pub fn that writes Soroban storage WITHOUT require_auth is a
        # genuine unguarded writer, surfaced with empty modifiers (a read-only
        # getter is not surfaced — see test_getter_not_flagged_unguarded).
        _write(tmp_path / "src" / "lib.rs", """
pub fn set_balance(env: Env, addr: Address, amount: i128) {
    env.storage().persistent().set(&addr, &amount);
}
""")
        result = extract_auth_surface(tmp_path, skip_tools=True, fingerprint=_FP_SOROBAN)
        assert len(result) >= 1
        entry = result[0]
        assert entry.function == "set_balance"
        assert entry.modifiers == []

    def test_getter_not_flagged_unguarded(self, tmp_path: Path) -> None:
        # #1918: a read-only getter (no storage write, no require_auth) must NOT
        # be surfaced as an unguarded writer, or every Soroban getter floods
        # 4B.4's unguardedStateWriters. Pre-fix _auth_rs emitted every pub fn.
        _write(tmp_path / "src" / "lib.rs", """
pub fn get_balance(env: Env, addr: Address) -> i128 {
    env.storage().persistent().get(&addr).unwrap_or(0)
}
""")
        result = extract_auth_surface(tmp_path, skip_tools=True, fingerprint=_FP_SOROBAN)
        assert all(e.function != "get_balance" for e in result)

    def test_unguarded_storage_writer_surfaced(self, tmp_path: Path) -> None:
        # #1918: a pub fn writing Soroban storage with no require_auth is surfaced
        # as an unguarded writer with empty modifiers and a captured key.
        _write(tmp_path / "src" / "lib.rs", """
pub fn set_admin(env: Env, admin: Address) {
    env.storage().instance().set(&ADMIN, &admin);
}
""")
        result = extract_auth_surface(tmp_path, skip_tools=True, fingerprint=_FP_SOROBAN)
        by_func = {e.function: e for e in result}
        assert "set_admin" in by_func
        assert by_func["set_admin"].modifiers == []
        assert by_func["set_admin"].stateVarsWritten  # non-empty (the key)

    def test_neighbour_require_auth_not_credited(self, tmp_path: Path) -> None:
        # #1918: the forward auth window must clamp to the enclosing pub fn via
        # _rs_fn_end, so a guarded neighbour's require_auth is not miscredited to
        # an unguarded writer directly above it (same class as #1100). Pre-fix a
        # fixed 40-line window pulled set_admin's require_auth into withdraw.
        _write(tmp_path / "src" / "lib.rs", """
pub fn withdraw(env: Env, to: Address, amount: i128) {
    env.storage().persistent().set(&to, &amount);
}

pub fn set_admin(env: Env, admin: Address) {
    admin.require_auth();
    env.storage().instance().set(&ADMIN, &admin);
}
""")
        result = extract_auth_surface(tmp_path, skip_tools=True, fingerprint=_FP_SOROBAN)
        by_func = {e.function: e for e in result}
        assert "withdraw" in by_func
        # withdraw's window must NOT spill into set_admin's require_auth
        assert by_func["withdraw"].modifiers == []
        assert by_func["set_admin"].modifiers == ["require_auth"]

    def test_getter_then_private_writer_not_flagged(self, tmp_path: Path) -> None:
        # #1918: the forward window clamps to the next fn of ANY visibility, so a
        # PRIVATE `fn` that writes storage below a getter does not get its write
        # miscredited to the getter (which would then be wrongly surfaced as an
        # unguarded writer). Pre-fix the window ended only at the next `pub fn`,
        # so the private helper's storage().set() leaked into get_balance.
        _write(tmp_path / "src" / "lib.rs", """
pub fn get_balance(env: Env, addr: Address) -> i128 {
    env.storage().persistent().get(&addr).unwrap_or(0)
}

fn _touch(env: Env) {
    env.storage().instance().set(&FOO, &1);
}
""")
        result = extract_auth_surface(
            tmp_path, skip_tools=True, fingerprint=_FP_SOROBAN)
        # get_balance reads only → not an unguarded writer; the private _touch's
        # write must not be miscredited to it.
        assert all(e.function != "get_balance" for e in result)

    def test_no_rs_files_returns_empty(self, tmp_path: Path) -> None:
        result = extract_auth_surface(tmp_path, skip_tools=True, fingerprint=_FP_SOROBAN)
        assert result == []


class TestCargoAudit:
    def test_parses_json_output(self, tmp_path: Path) -> None:
        cargo_json = json.dumps({
            "vulnerabilities": {
                "found": True,
                "list": [
                    {
                        "advisory": {
                            "id": "RUSTSEC-2022-0001",
                            "package": "openssl",
                            "title": "Null pointer deref",
                            "cvss": None,
                        },
                        "package": {"name": "openssl", "version": "0.10.41"},
                        "versions": {"patched": [">= 0.10.55"]},
                    }
                ],
            }
        })
        _write(tmp_path / "Cargo.lock", "[package]\nname = \"openssl\"")
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = type("R", (), {
                "returncode": 1,
                "stdout": cargo_json,
                "stderr": "",
            })()
            findings = _cargo_audit(tmp_path)
        assert len(findings) == 1
        assert findings[0].package == "openssl"
        assert findings[0].cve == "RUSTSEC-2022-0001"

    def test_cvss_coerced_to_str(self, tmp_path: Path) -> None:
        # #1918: a numeric/None `cvss` must be coerced to str for the severity
        # field (typed str); pre-fix a float leaked straight through.
        cargo_json = json.dumps({
            "vulnerabilities": {"found": True, "list": [
                {"advisory": {"id": "RUSTSEC-2023-0001", "title": "x", "cvss": 7.5},
                 "package": {"name": "foo", "version": "1.0.0"}},
            ]},
        })
        _write(tmp_path / "Cargo.lock", "[package]")
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = type("R", (), {
                "returncode": 1, "stdout": cargo_json, "stderr": "",
            })()
            findings = _cargo_audit(tmp_path)
        assert findings[0].severity == "7.5"
        assert isinstance(findings[0].severity, str)

    def test_no_cargo_lock_returns_empty(self, tmp_path: Path) -> None:
        # Cargo.lock absent → scan_dependency_cves short-circuits, never calls _cargo_audit.
        # Simulate by patching which() so cargo-audit appears unavailable.
        with patch("audit_core.phases.p4_manual_review.automated_review_prep.which", return_value=None):
            result = scan_dependency_cves(tmp_path, skip_tools=False)
        assert result == []


class TestWasmUpgradeCheck:
    def test_unguarded_upgrade(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "lib.rs", """
pub fn upgrade(env: Env, new_wasm: BytesN<32>) {
    env.deployer().update_current_contract_wasm(new_wasm);
}
""")
        result = _wasm_upgrade_check(tmp_path)
        assert result.tool == "wasm-upgrade-scan"
        assert result.passed is False
        assert len(result.findings) >= 1

    def test_guarded_upgrade(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "lib.rs", """
pub fn upgrade(env: Env, admin: Address, new_wasm: BytesN<32>) {
    admin.require_auth();
    env.deployer().update_current_contract_wasm(new_wasm);
}
""")
        result = _wasm_upgrade_check(tmp_path)
        assert result.tool == "wasm-upgrade-scan"
        assert result.passed is True

    def test_no_upgrade_function_passes(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "lib.rs", """
pub fn get_balance(env: Env) -> i128 { 0 }
""")
        result = _wasm_upgrade_check(tmp_path)
        assert result.passed is True

    def test_prior_function_auth_not_credited(self, tmp_path: Path) -> None:
        # #1100: a require_auth in a NEIGHBOURING function within 40 lines must
        # not be miscredited as guarding the (unguarded) upgrade function.
        _write(tmp_path / "src" / "lib.rs", """
pub fn set_admin(env: Env, admin: Address) {
    admin.require_auth();
    env.storage().instance().set(&KEY, &admin);
}

pub fn upgrade(env: Env, new_wasm: BytesN<32>) {
    env.deployer().update_current_contract_wasm(new_wasm);
}
""")
        result = _wasm_upgrade_check(tmp_path)
        assert result.passed is False

    def test_private_upgrade_helper_not_credited(self, tmp_path: Path) -> None:
        # #1918: a private (non-`pub`) upgrade helper below a guarded pub fn must
        # not be credited the neighbour's require_auth. Pre-fix the backward
        # search only matched `pub … fn`, so it skipped past `fn do_upgrade` to
        # `pub fn set_admin` and pulled in its require_auth (false "OK").
        _write(tmp_path / "src" / "lib.rs", """
pub fn set_admin(env: Env, admin: Address) {
    admin.require_auth();
    env.storage().instance().set(&ADMIN, &admin);
}

fn do_upgrade(env: Env, new_wasm: BytesN<32>) {
    env.deployer().update_current_contract_wasm(new_wasm);
}
""")
        result = _wasm_upgrade_check(tmp_path)
        assert result.passed is False


class TestScanGasPatternsRust:
    def test_detects_unwrap(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "lib.rs", """
pub fn risky(env: Env) {
    let val = compute().unwrap();
}
""")
        result = scan_gas_patterns(tmp_path, skip_tools=True, fingerprint=_FP_SOROBAN)
        assert any(g.pattern == "unwrap-panic" for g in result)

    def test_detects_panic(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "lib.rs", """
pub fn fail() {
    panic!("oops");
}
""")
        result = scan_gas_patterns(tmp_path, skip_tools=True, fingerprint=_FP_SOROBAN)
        assert any(g.pattern == "explicit-panic" for g in result)

    def test_detects_unbounded_storage(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "lib.rs", """
pub fn store_all(env: Env) {
    env.storage().persistent().set(&KEY, &val);
}
""")
        result = scan_gas_patterns(tmp_path, skip_tools=True, fingerprint=_FP_SOROBAN)
        assert any(g.pattern == "persistent-storage-write" for g in result)


class TestRunAutomatedReviewPrepSoroban:
    def test_full_soroban_dispatch(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "lib.rs", """
pub fn transfer(env: Env, caller: Address, amount: i128) {
    caller.require_auth();
    token::Client::new(&env, &addr).transfer(&caller, &to, &amount);
    env.storage().persistent().set(&KEY, &val);
}
""")
        _write(tmp_path / "Cargo.lock", "[package]\nname=\"demo\"\nversion=\"0.1.0\"")
        result = run_automated_review_prep(tmp_path, skip_tools=True, fingerprint=_FP_SOROBAN)
        # Transfer sites detected via Rust scanner
        assert len(result.transferSites) >= 1
        # Auth surface detected via Rust scanner
        assert len(result.authSurface) >= 1
        # skip_tools suppresses cargo-audit and wasm-upgrade
        assert result.cveScan == []
        # Gas patterns detected via Rust scanner
        assert len(result.gasPatterns) >= 1


# ── #2346 / #2350 / #2352 — state-write detection ───────────────────────


class TestStateWriteDetection:
    """`_state_vars_written` matched `_SOL_STATE_WRITE_RE` only at the start of
    a line, so a write preceded on the same line by a braceless `if (...)`, a
    one-line `unchecked { … }`, `} else {` or a loop header was invisible — and
    since `_scan_unguarded_writers` only emits an AuthEntry when `written` is
    non-empty, the whole function disappeared from the auth surface. (#2346)"""

    def test_braceless_if_write_is_seen(self):
        assert _state_vars_written("if (a) fee = 1;") == ["fee"]

    def test_one_line_unchecked_write_is_seen(self):
        assert _state_vars_written("unchecked { rate = r; }") == ["rate"]
        assert _state_vars_written(
            "unchecked { balances[msg.sender] -= amt; }",
        ) == ["balances"]

    def test_else_block_write_is_seen(self):
        assert _state_vars_written("} else { fee = 1; }") == ["fee"]

    def test_loop_body_write_is_seen(self):
        assert _state_vars_written("for (uint i; i < n; ++i) total += 1;") == ["total"]

    def test_tuple_assignment_still_works(self):
        assert _state_vars_written("(reserve0, reserve1) = (a, b);") == [
            "reserve0", "reserve1",
        ]

    def test_local_declaration_is_not_a_write(self):
        assert _state_vars_written("uint256 x = 5;") == []


class TestLocalsAreNotStateWrites:
    """#2352: `_state_vars_written` had no notion of which identifiers are state
    variables, so locals and named returns were counted — and the enclosing
    external non-view function was emitted as an `unguardedStateWriters` entry
    on fabricated evidence."""

    def test_locals_and_named_returns_excluded(self, tmp_path: Path) -> None:
        _write(tmp_path / "contracts" / "D.sol", """
contract D {
    function quote(uint256 a, uint256 b) external returns (uint256) {
        uint256 r;
        r = a * b;
        uint256[] memory tmp = new uint256[](2);
        tmp[0] = a;
        return r;
    }
}
""")
        assert _auth_py(tmp_path, [tmp_path / "contracts"]) == []

    def test_inherited_state_write_is_still_surfaced(self, tmp_path: Path) -> None:
        # The sound direction is excluding *locals*, not requiring membership in
        # the contract's own state-var set — the latter would drop every genuine
        # unguarded writer on a contract that inherits its state.
        _write(tmp_path / "contracts" / "C.sol", """
contract C is Base {
    function open() external { inheritedVar = 1; }
}
""")
        entries = _auth_py(tmp_path, [tmp_path / "contracts"])
        assert [e.function for e in entries] == ["open"]
        assert entries[0].stateVarsWritten == ["inheritedVar"]


class TestFunctionBodyIsLiteralAware:
    """#2350: `_function_body` brace-matched over text whose string literals
    were intact, so an unbalanced brace inside a literal moved the computed end
    of the body — truncating it (losing the real write) or extending it into the
    next function (crediting a neighbour's write)."""

    def test_brace_in_string_literal_does_not_truncate(self, tmp_path: Path) -> None:
        _write(tmp_path / "contracts" / "P.sol", """
contract P {
    function pay(address a) external {
        require(a != address(0), "bad } addr");
        owner = a;
    }
}
""")
        entries = _auth_py(tmp_path, [tmp_path / "contracts"])
        assert [e.function for e in entries] == ["pay"]
        assert entries[0].stateVarsWritten == ["owner"]

    def test_brace_in_literal_does_not_credit_a_neighbour(self, tmp_path: Path) -> None:
        _write(tmp_path / "contracts" / "M.sol", """
contract M {
    function meta(uint256 id) external returns (string memory) {
        emit Log("{");
        return "x";
    }
    function setOwner(address o) external onlyOwner {
        owner = o;
    }
}
""")
        entries = _auth_py(tmp_path, [tmp_path / "contracts"])
        by_fn = {e.function: e for e in entries}
        # `meta` writes nothing; it must not be credited with setOwner's write.
        assert "meta" not in by_fn or by_fn["meta"].stateVarsWritten == []


def test_auth_rs_handles_rustfmt_wrapped_signatures(tmp_path: Path) -> None:
    """#2348: `fn_body_re` required the closing paren of the parameter list on
    the same line as `pub fn`, so every rustfmt-wrapped Soroban entry point was
    skipped entirely — emitted neither as guarded nor as an unguarded writer."""
    from audit_core.phases.p4_manual_review.automated_review_prep import _auth_rs

    (tmp_path / "src").mkdir(parents=True, exist_ok=True)
    (tmp_path / "src" / "lib.rs").write_text("""
pub fn set_admin(env: Env, new_admin: Address) {
    env.storage().instance().set(&DataKey::Admin, &new_admin);
}
pub fn set_admin_wrapped(
    env: Env,
    new_admin: Address,
) {
    env.storage().instance().set(&DataKey::Admin, &new_admin);
}
""")
    names = {e.function for e in _auth_rs(tmp_path)}
    assert "set_admin" in names
    assert "set_admin_wrapped" in names, "rustfmt-wrapped fn was dropped"


# ── #2386 / #2388 — ERC20 transfer with a parenthesised first argument ────


def test_erc20_transfer_with_parenthesised_first_arg(tmp_path: Path) -> None:
    # The ERC20 arm's first-arg class `[^)]+` could not cross the inner `)` of a
    # cast or call, and the native arm refuses a top-level comma — so an everyday
    # sweep/withdraw idiom (`token.transfer(address(this), bal)`,
    # `token.transfer(owner(), amount)`) produced NO transfer site at all, and the
    # value moved by those lines never reached 4A.1's value-flow map. (#2386, #2388)
    _write(tmp_path / "src" / "V.sol", """
contract V {
    function a() external { token.transfer(address(vault), amount); }
    function b() external { token.transfer(owner(), fee); }
    function c() external { IERC20(token).transfer(getRecipient(), amount); }
    function d() external { token.transfer(address(this), bal); }
}
""")
    sites = _scan_transfer_py(tmp_path, [tmp_path / "src"])
    by_func: dict[str, set[str]] = {}
    for s in sites:
        by_func.setdefault(s.function, set()).add(s.transferType)
    for fn in ("a", "b", "c", "d"):
        assert "ERC20-transfer" in by_func.get(fn, set()), fn
        assert "native-transfer" not in by_func.get(fn, set()), fn


def test_native_transfer_still_excludes_two_arg_forms(tmp_path: Path) -> None:
    # Guard the other direction of #2386/#2388: widening the ERC20 arm must not
    # let a single-argument native transfer (with or without a nested paren group)
    # fall into the ERC20 bucket, or every ETH payout would be mislabelled a token
    # move.
    _write(tmp_path / "src" / "N.sol", """
contract N {
    function a() external { payable(msg.sender).transfer(amount); }
    function b() external { to.transfer(address(this).balance); }
}
""")
    sites = _scan_transfer_py(tmp_path, [tmp_path / "src"])
    by_func: dict[str, set[str]] = {}
    for s in sites:
        by_func.setdefault(s.function, set()).add(s.transferType)
    for fn in ("a", "b"):
        assert by_func.get(fn) == {"native-transfer"}, fn


# ── #2391 / #2392 — Soroban clients bound to a local ─────────────────────


def test_soroban_bound_token_client_yields_transfer_sites(tmp_path: Path) -> None:
    # Every SEP-41 pattern required `token::Client` on the call's own line, so the
    # idiomatic two-statement form (bind the client, then call it) produced zero
    # transferSites — 4A.1's value-flow map and 4B's untracedTransferSites came
    # back empty for a contract that plainly moves value. (#2391, #2392)
    _write(tmp_path / "src" / "lib.rs", """
pub fn withdraw(env: Env, from: Address, to: Address, amount: i128) {
    let client = token::Client::new(&env, &get_token(&env));
    client.transfer(&from, &to, &amount);
    client.burn(&from, &amount);
    client.mint(&to, &amount);
}
""")
    sites = scan_transfer_sites(tmp_path, skip_tools=True, fingerprint=_FP_SOROBAN)
    types = {s.transferType for s in sites}
    assert "SEP41-transfer" in types
    assert "SEP41-burn" in types
    assert "SEP41-mint" in types
    assert all(s.function == "withdraw" for s in sites)


def test_soroban_bound_client_handles_sep41_arg_order(tmp_path: Path) -> None:
    # The only unanchored fallback was `.transfer(&env`, which requires the FIRST
    # argument to be the env — the real SEP-41 signature `transfer(&from, &to,
    # &amount)` never is, so a deposit into the contract was invisible. (#2392)
    from audit_core.phases.p4_manual_review.automated_review_prep import (
        _scan_transfer_rs,
    )
    _write(tmp_path / "src" / "lib.rs", """
pub fn deposit(env: Env, from: Address, amount: i128) {
    from.require_auth();
    let client = token::Client::new(&env, &Self::token_id(&env));
    client.transfer(&from, &env.current_contract_address(), &amount);
}
""")
    sites = _scan_transfer_rs(tmp_path)
    assert any(
        s.transferType == "SEP41-transfer" and s.function == "deposit"
        for s in sites
    )


def test_soroban_bound_client_scope_is_the_function(tmp_path: Path) -> None:
    # Soundness half of #2391: the binding is what makes a `.transfer(` a *token*
    # move, so a same-named local in another function — never bound to a token
    # client — must not be credited a SEP-41 site. A fabricated value-flow edge
    # costs an auditor as much as a missed one.
    from audit_core.phases.p4_manual_review.automated_review_prep import (
        _scan_transfer_rs,
    )
    _write(tmp_path / "src" / "lib.rs", """
pub fn moves(env: Env) {
    let client = token::Client::new(&env, &addr);
    client.transfer(&a, &b, &amount);
}
pub fn unrelated(env: Env) {
    client.transfer(&a, &b, &amount);
}
""")
    sites = _scan_transfer_rs(tmp_path)
    assert {s.function for s in sites} == {"moves"}


# ── #2395 / #2397 — rg fast paths must strip block comments too ──────────


def _fake_rg(repo: Path):
    """A ``run`` side-effect that emulates ``rg --no-heading -n -e PAT DIRS``."""
    import re as _re

    def _side_effect(cmd, *args, **kwargs):
        pattern = cmd[cmd.index("-e") + 1]
        regex = _re.compile(pattern)
        out: list[str] = []
        for d in cmd[cmd.index("-e") + 2:]:
            for sol in sorted(Path(d).rglob("*.sol")):
                lines = sol.read_text().split("\n")
                for i, line in enumerate(lines, 1):
                    if regex.search(line):
                        out.append(f"{sol}:{i}:{line}")
        return CompletedProcess(
            cmd, returncode=0 if out else 1, stdout="\n".join(out), stderr="",
        )

    return _side_effect


_BLOCK_COMMENT_SRC = """contract T {
    function f() external {
        /* token.transferFrom(a, b, c);
           selfdestruct(payable(owner)); */
        token.safeTransfer(to, amount);
        require(tx.origin == owner);
    }
}
"""


def test_scan_transfer_rg_drops_block_commented_sites(tmp_path: Path) -> None:
    # The rg path (the default whenever ripgrep is installed) re-checked a hit
    # with `_strip_line_comment`, which only knows `//` — so a transfer call
    # inside a `/* … */` block was emitted as a live site, while the Python
    # fallback dropped it. The same repo produced different transfer sites
    # depending only on whether rg happened to be on PATH. (#2395, #2397)
    from audit_core.phases.p4_manual_review.automated_review_prep import (
        _scan_transfer_rg,
    )
    _write(tmp_path / "src" / "T.sol", _BLOCK_COMMENT_SRC)
    dirs = [tmp_path / "src"]
    mod = "audit_core.phases.p4_manual_review.automated_review_prep"
    with patch(f"{mod}.run", side_effect=_fake_rg(tmp_path)):
        rg_sites = _scan_transfer_rg(tmp_path, dirs)
    py_sites = _scan_transfer_py(tmp_path, dirs)
    assert {(s.transferType, s.line) for s in rg_sites} == {
        (s.transferType, s.line) for s in py_sites
    }
    assert {s.transferType for s in rg_sites} == {"ERC20-safeTransfer"}


def test_gas_rg_drops_block_commented_patterns(tmp_path: Path) -> None:
    # Same divergence on 4A.5: a `selfdestruct(`/`delegatecall(` inside a
    # `/* … */` block was reported as a real gas/DoS site on the rg path and
    # dropped on the Python path. (#2395, #2397)
    from audit_core.phases.p4_manual_review.automated_review_prep import _gas_rg

    _write(tmp_path / "src" / "T.sol", _BLOCK_COMMENT_SRC)
    dirs = [tmp_path / "src"]
    mod = "audit_core.phases.p4_manual_review.automated_review_prep"
    with patch(f"{mod}.run", side_effect=_fake_rg(tmp_path)):
        rg_patterns = _gas_rg(tmp_path, dirs)
    py_patterns = _gas_py(tmp_path, dirs)
    assert {(p.pattern, p.line) for p in rg_patterns} == {
        (p.pattern, p.line) for p in py_patterns
    }
    assert "selfdestruct" not in {p.pattern for p in rg_patterns}


# ── #2398 / #2400 — _MODIFIER_RE must stop at a `;` ──────────────────────


def test_modifier_not_credited_to_a_declaration_only_function(
    tmp_path: Path,
) -> None:
    # `_MODIFIER_RE`'s `[^{]*` tail spanned the `;` of a body-less declaration and
    # took the NEXT function's modifier, so `pendingReward` was reported as
    # onlyOwner-guarded while `setFee` — the function actually carrying the guard
    # — disappeared from the auth surface (finditer matches are non-overlapping,
    # and `_scan_unguarded_writers` skips anything with a modifier). (#2398)
    _write(tmp_path / "src" / "C.sol", """
abstract contract C {
    function pendingReward(address u) external view returns (uint256);
    function setFee(uint256 f) external onlyOwner { fee = f; }
}
""")
    entries = _auth_py(tmp_path, [tmp_path / "src"])
    guarded = {e.function: e.modifiers for e in entries if e.modifiers}
    assert guarded == {"setFee": ["onlyOwner"]}
    assert "pendingReward" not in guarded


def test_abstract_declaration_does_not_absorb_the_next_guard(
    tmp_path: Path,
) -> None:
    # Same `[^{;]*` gap, upgrade flavour: an abstract `_authorizeUpgrade`
    # declaration absorbed `setImplementation`'s `onlyOwner`, so the Auth Surface
    # table rendered a fabricated guard on the declaration and showed no guard at
    # all on the function that upgrades the implementation. (#2400)
    _write(tmp_path / "src" / "B.sol", """
abstract contract Base {
    function _authorizeUpgrade(address n) internal virtual;

    function setImplementation(address n) external onlyOwner {
        impl = n;
    }
}
""")
    entries = _auth_py(tmp_path, [tmp_path / "src"])
    guarded = {e.function: e.modifiers for e in entries if e.modifiers}
    assert guarded == {"setImplementation": ["onlyOwner"]}


def test_modifier_on_a_body_less_declaration_is_still_recorded(
    tmp_path: Path,
) -> None:
    # An abstract function may legally carry a modifier on a `;`-terminated
    # declaration; tightening the tail to `[^{;]*` must not lose that guard.
    # (#2398, #2400)
    _write(tmp_path / "src" / "A.sol", """
abstract contract A {
    function sweep(address t) external virtual onlyOwner;
}
""")
    entries = _auth_py(tmp_path, [tmp_path / "src"])
    assert {e.function: e.modifiers for e in entries if e.modifiers} == {
        "sweep": ["onlyOwner"],
    }


# ── #2443 — .sol discovery: test/mock exclusion + non-standard layouts ────


def test_mock_and_test_sol_files_are_not_scanned(tmp_path: Path) -> None:
    # The `.sol` walkers applied no test/mock exclusion at all, so a Hardhat
    # repo's `contracts/test/mocks/MockToken.sol` contributed mock transfer sites
    # and mock unguarded writers to review-prep.json — sending the reviewer into
    # fixture code that ships to nobody. (#2443)
    _write(tmp_path / "contracts" / "Vault.sol", """
contract Vault {
    uint256 public fee;
    function sweep(address to, uint256 a) external {
        fee = a;
        token.safeTransfer(to, a);
    }
}
""")
    _write(tmp_path / "contracts" / "test" / "mocks" / "MockToken.sol", """
contract MockToken {
    uint256 public bal;
    function mockSweep(address to, uint256 a) external {
        bal = a;
        token.safeTransfer(to, a);
    }
}
""")
    sites = _scan_transfer_py(tmp_path, _sol_dirs(tmp_path))
    assert {s.file for s in sites} == {"contracts/Vault.sol"}

    entries = _auth_py(tmp_path, _sol_dirs(tmp_path))
    assert {e.file for e in entries} == {"contracts/Vault.sol"}


def test_sol_sources_found_outside_the_four_candidate_dirs(tmp_path: Path) -> None:
    # Only `src`/`contracts`/`solidity`/`protocol` were consulted, so a monorepo
    # laid out as `packages/*/contracts/` produced NO dirs: 4A.1/4A.2/4A.5 each
    # returned [] and a repo whose sources were never opened read exactly like a
    # clean scan. (#2443)
    _write(tmp_path / "packages" / "core" / "contracts" / "Vault.sol", """
contract Vault {
    uint256 public fee;
    function sweep(address to, uint256 a) external { token.safeTransfer(to, a); }
    function setFee(uint256 f) external { fee = f; }
}
""")
    sites = _scan_transfer_py(tmp_path, _sol_dirs(tmp_path))
    assert [s.file for s in sites] == ["packages/core/contracts/Vault.sol"]

    entries = _auth_py(tmp_path, _sol_dirs(tmp_path))
    assert {e.function for e in entries} == {"setFee"}


def test_vendored_lib_and_node_modules_excluded(tmp_path: Path) -> None:
    # The repo-root fallback must not drag in vendored dependencies: `lib/` and
    # `node_modules/` are somebody else's code, not the audit surface. (#2443)
    _write(tmp_path / "lib" / "openzeppelin" / "Ownable.sol",
           "contract Ownable { function f() external { t.safeTransfer(a, b); } }")
    _write(tmp_path / "node_modules" / "dep" / "Dep.sol",
           "contract Dep { function f() external { t.safeTransfer(a, b); } }")
    _write(tmp_path / "Root.sol",
           "contract Root { function f() external { t.safeTransfer(a, b); } }")
    assert [s.file for s in _scan_transfer_py(tmp_path, _sol_dirs(tmp_path))] == [
        "Root.sol",
    ]


# ── #2445 — _strip_line_comment must be string-literal aware ─────────────


def test_strip_line_comment_keeps_code_after_a_url_literal() -> None:
    # `line.find("//")` knew nothing about string literals, so a line carrying a
    # URL was truncated at the `//` INSIDE the literal and every genuine
    # transfer/gas hit after it was dropped from the rg re-check — on the default
    # (rg installed) path. (#2445)
    from audit_core.phases.p4_manual_review.automated_review_prep import (
        _strip_line_comment,
    )
    line = '        emit URI("https://api.x/"); selfdestruct(payable(o));'
    assert "selfdestruct(" in _strip_line_comment(line)

    # …while a real trailing line comment is still neutralised.
    assert "selfdestruct(" not in _strip_line_comment("    x = 1; // selfdestruct(o);")


def test_rg_hit_after_a_url_literal_survives_the_recheck(tmp_path: Path) -> None:
    # End to end on the rg path with the file unreadable at re-check time (the
    # `_strip_line_comment` fallback): the gas hit that follows a URL literal on
    # the same line must survive rather than be silently discarded. (#2445)
    from audit_core.phases.p4_manual_review.automated_review_prep import _gas_rg

    src = (
        "contract T {\n"
        '  function f() external { emit URI("https://a/b");'
        " selfdestruct(payable(o)); }\n"
        "}\n"
    )
    _write(tmp_path / "src" / "T.sol", src)
    mod = "audit_core.phases.p4_manual_review.automated_review_prep"
    with patch(f"{mod}.run", side_effect=_fake_rg(tmp_path)), \
         patch(f"{mod}._stripped_source_line", return_value=None):
        patterns = _gas_rg(tmp_path, [tmp_path / "src"])
    assert "selfdestruct" in {p.pattern for p in patterns}


# ── #2447 / #2449 — rg output order must not leak into the artifact ───────


def _fake_rg_unordered(repo: Path):
    """`_fake_rg`, but emitting matches in reverse path order.

    Stands in for ripgrep's parallel walk, which emits in thread-completion
    order — the real source of the run-to-run reordering.
    """
    ordered = _fake_rg(repo)

    def _side_effect(cmd, *args, **kwargs):
        result = ordered(cmd, *args, **kwargs)
        lines = result.stdout.split("\n") if result.stdout else []
        return CompletedProcess(
            cmd, result.returncode, "\n".join(reversed(lines)), result.stderr,
        )

    return _side_effect


_ORDER_SRC = """contract {name} {{
    function f(address to, uint256 a) external {{
        token.safeTransfer(to, a);
        selfdestruct(payable(to));
    }}
}}
"""


def test_transfer_sites_do_not_inherit_rg_emission_order(tmp_path: Path) -> None:
    # `_scan_transfer_rg` appended in ripgrep's unordered parallel-walk emission
    # order (no `--sort path`) and nothing downstream sorted, so review-prep.json
    # listed the same transferSites in a different order on every run — and in a
    # different order again from the sorted pure-Python fallback. An artifact that
    # churns on every run can't be diffed across an engagement. (#2447, #2449)
    from audit_core.phases.p4_manual_review.automated_review_prep import (
        _scan_transfer_rg,
    )
    for name in ("C48", "C21", "C90", "C7"):
        _write(tmp_path / "src" / f"{name}.sol", _ORDER_SRC.format(name=name))
    dirs = [tmp_path / "src"]
    mod = "audit_core.phases.p4_manual_review.automated_review_prep"
    with patch(f"{mod}.run", side_effect=_fake_rg_unordered(tmp_path)):
        rg_sites = _scan_transfer_rg(tmp_path, dirs)
    py_sites = _scan_transfer_py(tmp_path, dirs)

    key = [(s.file, s.line, s.transferType) for s in rg_sites]
    assert key == sorted(key)                       # deterministic, path-ordered
    assert key == [(s.file, s.line, s.transferType) for s in py_sites]  # rg == py


def test_gas_patterns_do_not_inherit_rg_emission_order(tmp_path: Path) -> None:
    # Same defect on 4A.5: `_gas_rg` consumed ripgrep's multi-threaded stdout
    # without `--sort` and never sorted, so `gasPatterns` was ordered
    # nondeterministically and disagreed with `_gas_py`. (#2447, #2449)
    from audit_core.phases.p4_manual_review.automated_review_prep import _gas_rg

    for name in ("C48", "C21", "C90", "C7"):
        _write(tmp_path / "src" / f"{name}.sol", _ORDER_SRC.format(name=name))
    dirs = [tmp_path / "src"]
    mod = "audit_core.phases.p4_manual_review.automated_review_prep"
    with patch(f"{mod}.run", side_effect=_fake_rg_unordered(tmp_path)):
        rg_patterns = _gas_rg(tmp_path, dirs)
    py_patterns = _gas_py(tmp_path, dirs)

    key = [(p.file, p.line, p.pattern) for p in rg_patterns]
    assert key == sorted(key)
    assert key == [(p.file, p.line, p.pattern) for p in py_patterns]


# ── #2452 / #2454 — line numbering must split on "\n", like rg ────────────


def test_scan_transfer_py_numbers_lines_like_rg(tmp_path: Path) -> None:
    # `_scan_transfer_py` numbered lines with `str.splitlines()`, which also
    # breaks on \f / \v / U+2028 — so on a source carrying one of those bytes
    # every reported TransferSite.line was shifted relative to the real file and
    # to the rg path, sending a reviewer to the wrong line. (#2452, #2454)
    src = (
        "contract T {\n"
        "\x0c\n"
        "    function f() external { token.safeTransfer(to, amt); }\n"
        "}\n"
    )
    _write(tmp_path / "src" / "T.sol", src)
    sites = _scan_transfer_py(tmp_path, [tmp_path / "src"])
    # The safeTransfer sits on real line 3 — what `rg -n` reports.
    assert [(s.file, s.line) for s in sites] == [("src/T.sol", 3)]


def test_gas_py_numbers_lines_like_rg(tmp_path: Path) -> None:
    # Same shift on 4A.5: with a form feed inside a string literal on line 2, the
    # `selfdestruct` on real line 4 was reported at line 5 by `_gas_py` while
    # `_gas_rg` reported 4 — the same file gave different line numbers depending
    # only on whether ripgrep happened to be installed. (#2452, #2454)
    src = (
        "contract T {\n"
        '    string s = "page\x0cbreak";\n'
        "    function f() external {\n"
        "        selfdestruct(payable(owner));\n"
        "    }\n"
        "}\n"
    )
    _write(tmp_path / "src" / "T.sol", src)
    hits = [g for g in _gas_py(tmp_path, [tmp_path / "src"])
            if g.pattern == "selfdestruct"]
    assert [h.line for h in hits] == [4]


def test_rust_scan_paths_number_lines_like_the_real_file(tmp_path: Path) -> None:
    # The Rust/Soroban scanners numbered with `splitlines()` too, so a \f in a
    # .rs source shifted every later transfer site / DoS pattern line. (#2452)
    from audit_core.phases.p4_manual_review.automated_review_prep import (
        _gas_rs,
        _scan_transfer_rs,
    )
    src = (
        "pub fn f(env: Env) {\n"
        "\x0c\n"
        "    let c = token::Client::new(&env, &t);\n"
        "    c.transfer(&a, &b, &amt);\n"
        "    let v = x.unwrap();\n"
        "}\n"
    )
    _write(tmp_path / "src" / "lib.rs", src)
    assert [s.line for s in _scan_transfer_rs(tmp_path)] == [4]
    assert [g.line for g in _gas_rs(tmp_path)
            if g.pattern == "unwrap-panic"] == [5]


# ── #2456 — every access-control modifier on a function is recorded ───────


def test_all_modifiers_on_a_function_are_recorded(tmp_path: Path) -> None:
    # The combined name+modifier regex backtracked to the rightmost alternation
    # hit, so `function pause() external onlyOwner whenNotPaused` was recorded as
    # `modifiers=['whenNotPaused']` — the auth surface under-reported the guard
    # set, hiding from the reviewer that an ownership guard sat alongside the
    # pause guard. (#2456)
    _write(tmp_path / "src" / "P.sol", """
contract P {
    bool public p;
    function pause() external onlyOwner whenNotPaused { p = true; }
}
""")
    entries = _auth_py(tmp_path, [tmp_path / "src"])
    assert {e.function: e.modifiers for e in entries} == {
        "pause": ["onlyOwner", "whenNotPaused"],
    }


def test_single_modifier_functions_are_unchanged(tmp_path: Path) -> None:
    # The multi-modifier fix must not change the single-modifier shape 4B keys
    # off, nor start reporting a function twice. (#2456)
    _write(tmp_path / "src" / "S.sol", """
contract S {
    address public owner;
    function setOwner(address o) external onlyOwner { owner = o; }
}
""")
    entries = _auth_py(tmp_path, [tmp_path / "src"])
    assert [(e.function, e.modifiers) for e in entries] == [("setOwner", ["onlyOwner"])]


# ── #2418 — two-step role check must not pass on an absent graph ──────────


def test_two_step_role_not_passed_without_graph_or_sources(tmp_path: Path) -> None:
    # `_two_step_role_check` derived its verdict solely from graph-analysis, so
    # with graph-analysis.json missing (4A run before graph analysis, or a
    # non-EVM target) it returned passed=True — an inconclusive check rendered as
    # a cleared one — and never used the `repo` it was handed. (#2418)
    from audit_core.phases.p4_manual_review.automated_review_prep import (
        _two_step_role_check,
    )
    check = _two_step_role_check(tmp_path, {})
    assert check.passed is False
    assert "graph-analysis.json unavailable" in check.skippedReason
    assert not check.findings


def test_two_step_role_falls_back_to_the_sources(tmp_path: Path) -> None:
    # With no graph facts, the already-passed `repo` is used: a one-step
    # transferOwnership with no accept step is the fat-finger risk this check
    # exists to surface, and must not be reported as a pass. (#2418)
    from audit_core.phases.p4_manual_review.automated_review_prep import (
        _two_step_role_check,
    )
    _write(tmp_path / "src" / "O.sol", """
contract O {
    address public owner;
    function transferOwnership(address n) external onlyOwner { owner = n; }
}
""")
    check = _two_step_role_check(tmp_path, {})
    assert check.passed is False
    assert check.skippedReason == ""
    assert any("without a two-step accept" in f for f in check.findings)


def test_two_step_role_source_fallback_accepts_a_two_step_pair(tmp_path: Path) -> None:
    # …and a genuine two-step pair found in the sources clears the check, so the
    # fallback is not a blanket fail. (#2418)
    from audit_core.phases.p4_manual_review.automated_review_prep import (
        _two_step_role_check,
    )
    _write(tmp_path / "src" / "O.sol", """
contract O {
    address public owner;
    address public pendingOwner;
    function transferOwnership(address n) external onlyOwner { pendingOwner = n; }
    function acceptOwnership() external { owner = pendingOwner; }
}
""")
    check = _two_step_role_check(tmp_path, {})
    assert check.passed is True
    assert check.skippedReason == ""


def test_malformed_graph_analysis_degrades_instead_of_raising(tmp_path: Path) -> None:
    # A present-but-wrongly-typed authGraph / callGraph (or a string element in
    # externalCalls) raised AttributeError straight out of 4A.4, aborting the
    # whole upgradeability check rather than degrading. `.get(k, default)` only
    # covers an ABSENT key. (#2418)
    from audit_core.phases.p4_manual_review.automated_review_prep import (
        _graph_analysis_upgrade_check,
        _two_step_role_check,
    )
    assert _two_step_role_check(
        tmp_path, {"traitAnalysis": {"authGraph": "oops"}},
    ).tool == "two-step-role-scan"
    assert _two_step_role_check(tmp_path, {"traitAnalysis": None}).passed is False
    assert _graph_analysis_upgrade_check(
        {"callGraph": {"externalCalls": ["bad"]}},
    ).passed is True
    assert _graph_analysis_upgrade_check({"callGraph": None}).passed is True
    assert _graph_analysis_upgrade_check(
        {"callGraph": {"externalCalls": None}},
    ).passed is True


# ── #2402 — wrapped Soroban storage chains ───────────────────────────────


def test_rs_state_write_sees_a_rustfmt_wrapped_storage_chain(
    tmp_path: Path,
) -> None:
    # `_rs_state_vars_written` applied `_RS_STATE_WRITE_RE` line by line, so a
    # rustfmt-wrapped `env.storage().instance().set(...)` matched nothing: the
    # `pub fn` registered zero state writes, `_auth_rs` classified it as a
    # read-only getter and dropped it — losing exactly the unguarded admin
    # setter 4A.2 exists to surface. (#2402)
    from audit_core.phases.p4_manual_review.automated_review_prep import _auth_rs

    _write(tmp_path / "src" / "lib.rs", """
pub fn set_admin_wrapped(env: Env, new_admin: Address) {
    env.storage()
        .instance()
        .set(&DataKey::Admin, &new_admin);
}
pub fn set_admin_inline(env: Env, a: Address) {
    env.storage().instance().set(&DataKey::Other, &a);
}
""")
    by_fn = {e.function: e for e in _auth_rs(tmp_path)}
    assert "set_admin_wrapped" in by_fn, "wrapped storage write was invisible"
    assert by_fn["set_admin_wrapped"].modifiers == []
    assert by_fn["set_admin_wrapped"].stateVarsWritten == ["DataKey"]
    # The inline equivalent — the only one the per-line scan ever saw — is
    # unchanged, so the joined scan is a strict superset.
    assert by_fn["set_admin_inline"].stateVarsWritten == ["DataKey"]


def test_rs_wrapped_read_chain_is_still_not_a_state_write(tmp_path: Path) -> None:
    # Joining the window must not widen the detector onto read accessors: a
    # wrapped `.get(...)` getter still registers no write, so it stays out of
    # 4B.4's unguardedStateWriters. (#2402)
    from audit_core.phases.p4_manual_review.automated_review_prep import _auth_rs

    _write(tmp_path / "src" / "lib.rs", """
pub fn get_balance(env: Env, a: Address) -> i128 {
    env.storage()
        .persistent()
        .get(&a)
        .unwrap_or(0)
}
""")
    assert _auth_rs(tmp_path) == []


def test_rs_balance_compound_write_target_survives_the_joined_scan(
    tmp_path: Path,
) -> None:
    # The `balance +=` branch carries its own target inside the match; joining
    # the window must not let a later `.set(` argument be read as its key. (#2402)
    from audit_core.phases.p4_manual_review.automated_review_prep import (
        _rs_state_vars_written,
    )

    window = [
        "pub fn credit(env: Env, amount: i128) {",
        "    balance_of_user += amount;",
        "    env.storage().instance().set(&DataKey::Total, &total);",
        "}",
    ]
    assert _rs_state_vars_written(window) == ["balance_of_user", "DataKey"]


# ── #2410 — an unscanned dependency lane is not a clean one ──────────────


def test_dependency_cve_skips_records_every_absent_scanner(tmp_path: Path) -> None:
    # 4A.3 returned [] identically for "no scanner installed" and "no
    # vulnerabilities", and nothing downstream could tell the two apart, so an
    # entirely unscanned dependency lane could not be reconciled as skipped.
    # (#2410)
    from audit_core.phases.p4_manual_review.automated_review_prep import (
        dependency_cve_skips,
    )

    _write(tmp_path / "package.json", '{"dependencies": {"lodash": "4.17.4"}}')
    _write(tmp_path / "Cargo.lock", "[package]")
    with patch("audit_core.runner.which", return_value=None):
        skips = dependency_cve_skips(tmp_path)
    assert [s.split(":")[0] for s in skips] == ["npm", "cargo-audit", "osv-scanner"]
    assert all("not found on PATH" in s for s in skips)


def test_dependency_cve_skips_stays_silent_without_a_manifest(
    tmp_path: Path,
) -> None:
    # No dependency manifest at all means there is nothing to scan — genuinely
    # N/A, not a skip, so it must not add coverage noise. (#2410)
    from audit_core.phases.p4_manual_review.automated_review_prep import (
        dependency_cve_skips,
    )

    with patch("audit_core.runner.which", return_value=None):
        assert dependency_cve_skips(tmp_path) == []


def test_review_prep_notes_distinguish_a_skipped_cve_scan_from_a_clean_one(
    tmp_path: Path,
) -> None:
    # With no scanner on PATH, `cveScan == []` used to render exactly like a
    # clean dependency tree — no CVE section, no note. The skip now travels in
    # `ReviewPrep.notes`, which `_render_review_prep` prints. (#2410)
    _write(tmp_path / "package.json", '{"dependencies": {"lodash": "4.17.4"}}')
    with patch(f"{_MOD}.which", return_value=None), \
            patch("audit_core.runner.which", return_value=None):
        prep = run_automated_review_prep(tmp_path)
    assert prep.cveScan == []
    assert "4A.3 dependency CVE scan incomplete" in prep.notes
    assert "npm: npm not found on PATH" in prep.notes
    assert "NOT a clean dependency tree" in prep.notes


def test_review_prep_notes_empty_when_every_cve_scanner_ran(tmp_path: Path) -> None:
    # The contrast case: every applicable scanner ran and found nothing, so the
    # empty `cveScan` really is clean and must carry no skip note. (#2410)
    _write(tmp_path / "package.json", '{"dependencies": {}}')

    def fake_run(cmd, cwd=None, timeout=0, env=None):
        return CompletedProcess(cmd, returncode=0, stdout="{}", stderr="")

    with patch(f"{_MOD}.which", return_value="/usr/bin/x"), \
            patch("audit_core.runner.which", return_value="/usr/bin/x"), \
            patch(f"{_MOD}.run", side_effect=fake_run):
        prep = run_automated_review_prep(tmp_path, skip_tools=False)
    assert prep.cveScan == []
    assert "dependency CVE scan incomplete" not in prep.notes


# ── #2412 — _npm_audit null/odd `via` handling ───────────────────────────


def _npm_payload(via: object) -> str:
    return json.dumps({"vulnerabilities": {"lodash": {
        "range": "<4.17.21", "severity": "high", "via": via,
    }}})


def test_npm_audit_null_via_does_not_raise(tmp_path: Path) -> None:
    # `info.get("via", [])` returns None for a present-but-null `via` — the
    # default only covers an ABSENT key — so iterating it raised TypeError out
    # of `scan_dependency_cves`, losing every other scanner's findings. (#2412)
    from audit_core.phases.p4_manual_review.automated_review_prep import _npm_audit

    def fake_run(cmd, cwd=None, timeout=0, env=None):
        return CompletedProcess(cmd, returncode=1, stdout=_npm_payload(None), stderr="")

    with patch(f"{_MOD}.run", side_effect=fake_run):
        assert _npm_audit(tmp_path) == []


def test_npm_audit_parses_a_realistic_payload(tmp_path: Path) -> None:
    # `_npm_audit` had no test at all, unlike `_osv_scan`/`_cargo_audit`. (#2412)
    from audit_core.phases.p4_manual_review.automated_review_prep import _npm_audit

    payload = _npm_payload([{
        "url": "https://github.com/advisories/GHSA-x",
        "severity": "high",
        "title": "Prototype Pollution",
    }])

    def fake_run(cmd, cwd=None, timeout=0, env=None):
        return CompletedProcess(cmd, returncode=1, stdout=payload, stderr="")

    with patch(f"{_MOD}.run", side_effect=fake_run):
        findings = _npm_audit(tmp_path)
    assert len(findings) == 1
    assert findings[0].package == "lodash"
    assert findings[0].version == "<4.17.21"
    assert findings[0].cve == "https://github.com/advisories/GHSA-x"
    assert findings[0].severity == "high"
    assert findings[0].source == "npm-audit"


def test_npm_audit_string_via_and_malformed_json_degrade(tmp_path: Path) -> None:
    # A `via` list of package-name strings carries no advisory, and malformed
    # JSON must degrade to [] rather than raise. (#2412)
    from audit_core.phases.p4_manual_review.automated_review_prep import _npm_audit

    for stdout in (_npm_payload(["other-pkg"]), "not json at all"):
        def fake_run(cmd, cwd=None, timeout=0, env=None, _s=stdout):
            return CompletedProcess(cmd, returncode=1, stdout=_s, stderr="")

        with patch(f"{_MOD}.run", side_effect=fake_run):
            assert _npm_audit(tmp_path) == []


# ── #2414 / #2416 — 4A.5 labels that need whole-file context ─────────────


_PAYOUT_SRC = """contract P {
    address[] public users;
    mapping(address => uint256) balances;
    function payAll() external {
        for (uint256 i = 0; i < users.length; i++) {
            payable(users[i]).transfer(1 ether);
        }
    }
    function payOne() external {
        for (uint256 i; i < 1; ++i) payable(msg.sender).send(1);
    }
    function clearAll() external { delete users; }
    function clearOne(address a) external { delete balances[a]; }
    function payOnce() external { payable(msg.sender).transfer(1); }
}
"""


def test_push_over_pull_payout_fires_on_a_multi_line_loop(tmp_path: Path) -> None:
    # The label only fired when the `for` header and the `.transfer(` shared a
    # physical line, so an idiomatic multi-line push-payment loop was reported
    # only under the generic `unbounded-loop-over-length` label and the specific
    # push-over-pull signal never reached the reviewer. (#2414)
    _write(tmp_path / "src" / "P.sol", _PAYOUT_SRC)
    hits = {
        g.line for g in _gas_py(tmp_path, [tmp_path / "src"])
        if g.pattern == "push-over-pull-payout"
    }
    assert 6 in hits, "multi-line payout loop was not labelled push-over-pull"
    assert 10 in hits, "one-line payout loop regressed"
    # A payout outside any loop is not push-over-pull.
    assert 14 not in hits


def test_push_over_pull_payout_ignores_a_string_literal(tmp_path: Path) -> None:
    # Loop bodies are brace-matched over a literal-blanked copy, so a
    # `.transfer(` inside a string cannot fabricate a payout site. (#2414)
    _write(tmp_path / "src" / "L.sol", """
contract L {
    function g() external { emit Log("for (x) y.transfer(1);"); }
}
""")
    labels = {g.pattern for g in _gas_py(tmp_path, [tmp_path / "src"])}
    assert "push-over-pull-payout" not in labels


def test_storage_array_delete_fires_on_a_real_delete_statement(
    tmp_path: Path,
) -> None:
    # `\\bdelete\\b.*\\[\\s*\\]` required a literal empty `[]` after `delete`, a
    # form no valid Solidity `delete` statement produces — `delete users;` and
    # `delete arr[i];` both failed it — so the heuristic was a dead detector.
    # (#2416)
    _write(tmp_path / "src" / "P.sol", _PAYOUT_SRC)
    hits = [
        g for g in _gas_py(tmp_path, [tmp_path / "src"])
        if g.pattern == "storage-array-delete"
    ]
    assert [g.line for g in hits] == [12], "whole-array clear was not detected"


def test_storage_array_delete_withholds_on_non_array_targets(
    tmp_path: Path,
) -> None:
    # Widening the statement pattern must not flood the reviewer: an element
    # delete on a mapping and a delete of a non-array state var are both O(1)
    # and are withheld, which is why the identifier is cross-checked against the
    # file's `[]`-typed state variables. (#2416)
    _write(tmp_path / "src" / "N.sol", """
contract N {
    mapping(address => uint256) balances;
    uint256 fee;
    function f(address a) external {
        uint256[] memory tmp = new uint256[](3);
        delete balances[a];
        delete fee;
        delete tmp;
    }
}
""")
    labels = {g.pattern for g in _gas_py(tmp_path, [tmp_path / "src"])}
    assert "storage-array-delete" not in labels


def test_context_gas_labels_agree_between_the_rg_and_python_paths(
    tmp_path: Path,
) -> None:
    # Both context labels are computed from whole files, which ripgrep's
    # line-oriented scan cannot do; both paths must still report one set, as
    # every other 4A.5 label does. (#2414, #2416, #2447)
    from audit_core.phases.p4_manual_review.automated_review_prep import _gas_rg

    _write(tmp_path / "src" / "P.sol", _PAYOUT_SRC)
    dirs = [tmp_path / "src"]
    with patch(f"{_MOD}.run", side_effect=_fake_rg(tmp_path)):
        rg_patterns = _gas_rg(tmp_path, dirs)
    py_patterns = _gas_py(tmp_path, dirs)
    assert [(p.pattern, p.line) for p in rg_patterns] == [
        (p.pattern, p.line) for p in py_patterns
    ]
    assert "push-over-pull-payout" in {p.pattern for p in rg_patterns}
    assert "storage-array-delete" in {p.pattern for p in rg_patterns}


def test_auth_py_scans_receive_and_fallback_bodies(tmp_path: Path) -> None:
    # #2457: `_FUNC_SIG_RE` required the `function` keyword, so `receive()` and
    # `fallback()` — the most attacker-reachable entry points a contract has —
    # were never inspected. A contract whose only state writes live in those two
    # bodies produced an empty auth surface, hiding two unguarded writers from
    # the reviewer.
    _write(tmp_path / "contracts" / "Sink.sol", """
pragma solidity ^0.8.0;
contract Sink {
    uint256 public fee;
    uint256 public cap;

    receive() external payable { fee = msg.value; }

    fallback() external payable { cap = 1; }
}
""")
    entries = _auth_py(tmp_path, [tmp_path / "contracts"])
    by_func = {e.function: e for e in entries}

    assert by_func["receive"].modifiers == []
    assert "fee" in by_func["receive"].stateVarsWritten
    assert by_func["fallback"].modifiers == []
    assert "cap" in by_func["fallback"].stateVarsWritten


def test_auth_py_records_modifiers_on_receive_and_fallback(tmp_path: Path) -> None:
    # #2457: the guarded half of the auth surface missed them too — a
    # `fallback()` carrying an access-control modifier never appeared, so 4B
    # could not tell a guarded fallback from an absent one.
    _write(tmp_path / "contracts" / "Guarded.sol", """
pragma solidity ^0.8.0;
contract Guarded {
    uint256 public cap;

    fallback() external payable onlyOwner whenNotPaused { cap = 1; }
}
""")
    entries = _auth_py(tmp_path, [tmp_path / "contracts"])
    by_func = {e.function: e for e in entries}
    assert by_func["fallback"].modifiers == ["onlyOwner", "whenNotPaused"]


def test_auth_py_receive_call_is_not_read_as_a_declaration(tmp_path: Path) -> None:
    # #2457: widening `_FUNC_SIG_RE` must not turn a *call* into a declaration —
    # `_fallback();`, `other.receive(x)` and `if (receive(a)) { … }` would each
    # otherwise fabricate an unguarded `receive`/`fallback` writer that does not
    # exist, which costs a reviewer as much as the missed one did.
    _write(tmp_path / "contracts" / "Proxy.sol", """
pragma solidity ^0.8.0;
contract Proxy {
    uint256 public fee;

    function poke(address other) external {
        if (receive(1)) { fee = 2; }
        _fallback();
        Sink(other).receive(3);
    }

    function _fallback() internal { fee = 3; }
}
""")
    entries = _auth_py(tmp_path, [tmp_path / "contracts"])
    funcs = {e.function for e in entries}
    assert "receive" not in funcs
    assert "fallback" not in funcs
    # the real external writer is still surfaced
    assert "poke" in funcs


# ── 4A.7 review-lane routing (#2415) ─────────────────────────────────────────


def test_review_prep_records_the_routed_review_lanes(tmp_path: Path) -> None:
    # The Datalog lane router was dead code: no CLI, MCP tool or phase module
    # called `route_from_artifacts`, so no audit ever recorded a `LaneDecision`,
    # the routing rules were never evaluated on real pipeline data, and the p4
    # fan-out stayed procedural prose in the agent file — the auditable
    # why-provenance the module exists to provide never reached an artifact.
    # This is the wiring: review-prep.json carries each selected lane next to
    # the signals that selected it. (#2415)
    from audit_core.models import Fingerprint

    fp = Fingerprint()
    fp.scope.contracts = ["Vault.sol"]
    fp.ercsDetected = ["ERC4626"]
    fp.category = "lending vault priced off a chainlink oracle feed"

    prep = run_automated_review_prep(
        tmp_path, skip_tools=True, fingerprint=fp.to_dict(),
    )
    assert prep.laneRouting.skippedReason == ""
    lanes = {le.lane for le in prep.laneRouting.lanes}
    assert {"business-logic", "accounting", "oracle-pricing"} <= lanes
    assert "oracle" in prep.laneRouting.signals
    oracle = next(le for le in prep.laneRouting.lanes if le.lane == "oracle-pricing")
    assert oracle.because, "a routed lane must carry the signals that selected it"

    # …and it survives the artifact round-trip a p4 reader actually consumes.
    routing = prep.to_dict()["laneRouting"]
    assert {e["lane"] for e in routing["lanes"]} == lanes
    assert routing["skippedReason"] == ""


def test_review_prep_lane_routing_without_upstream_is_skipped_not_clean(
        tmp_path: Path) -> None:
    # Run with no p1/p2 artifact the router selects nothing, and a bare empty
    # lane list would tell a p4 reader "no review lane applies to this target" —
    # the opposite of the truth, which is that lane selection never ran. (#2415)
    prep = run_automated_review_prep(tmp_path, skip_tools=True)
    assert prep.laneRouting.lanes == []
    assert "not routed" in prep.laneRouting.skippedReason


def test_review_prep_markdown_shows_the_lanes_and_their_provenance(
        tmp_path: Path) -> None:
    # Routing that only lands in JSON is routing the reviewer never sees. (#2415)
    from audit_core.models import Fingerprint
    from audit_core.render import render

    fp = Fingerprint()
    fp.scope.contracts = ["Vault.sol"]
    fp.category = "lending vault priced off a chainlink oracle feed"
    prep = run_automated_review_prep(
        tmp_path, skip_tools=True, fingerprint=fp.to_dict(),
    )
    md = render("review-prep.json", prep.to_dict())
    assert "Review Lanes" in md
    assert "oracle-pricing" in md
    assert "**Signals:**" in md

    skipped = render("review-prep.json", run_automated_review_prep(
        tmp_path, skip_tools=True).to_dict())
    assert "Not routed" in skipped


# ── #3421: cveScan sees the project, and an empty field says why ────────────


def test_osv_scan_reads_declared_manifests_not_the_tree(tmp_path: Path) -> None:
    # `--recursive <repo>` walked node_modules: a 6-file, 520-LoC target came
    # back with 1134 CVE entries — the dependency tree of the dependency tree,
    # unusable as a review input.
    from audit_core.phases.p4_manual_review.automated_review_prep import _osv_scan

    (tmp_path / "package.json").write_text('{"name": "t"}')
    (tmp_path / "node_modules" / "hardhat").mkdir(parents=True)
    (tmp_path / "node_modules" / "hardhat" / "package.json").write_text("{}")
    seen: dict = {}

    def fake_run(cmd, cwd, timeout=0, env=None):
        seen["cmd"] = list(cmd)
        return CompletedProcess(cmd, returncode=0, stdout="", stderr="")

    with patch(f"{_MOD}.run", side_effect=fake_run):
        _osv_scan(tmp_path)

    assert "--recursive" not in seen["cmd"]
    lockfiles = [c for c in seen["cmd"] if str(c).startswith("--lockfile=")]
    assert lockfiles == [f"--lockfile={tmp_path / 'package.json'}"]
    assert not any("node_modules" in str(c) for c in seen["cmd"])


def test_osv_scan_with_no_manifest_scans_nothing(tmp_path: Path) -> None:
    from audit_core.phases.p4_manual_review.automated_review_prep import _osv_scan

    with patch(f"{_MOD}.run") as runner:
        assert _osv_scan(tmp_path) == []
    runner.assert_not_called()


def test_the_cve_scan_follows_a_nested_project(tmp_path: Path) -> None:
    # The manifests sit beside the build config, which a contest snapshot puts
    # one level down. (#3406, #3421)
    from audit_core.phases.p4_manual_review.automated_review_prep import (
        _cve_project_root,
        _declared_manifests,
    )

    (tmp_path / "contracts").mkdir()
    (tmp_path / "contracts" / "hardhat.config.ts").write_text("export default {}")
    (tmp_path / "contracts" / "package.json").write_text('{"name": "t"}')
    root = _cve_project_root(tmp_path)
    assert root == tmp_path / "contracts"
    assert [m.name for m in _declared_manifests(root)] == ["package.json"]


class TestAnEmptySynthesisLeadsSaysWhy:
    """`prepare_finding_proposals` takes its whole work-queue from this field."""

    def _note(self, synthesis, leads):
        from audit_core.phases.p4_manual_review.automated_review_prep import (
            _synthesis_lead_note,
        )

        return _synthesis_lead_note(synthesis, leads)

    def test_a_populated_field_needs_no_note(self):
        assert self._note({"reviewPriorityQueue": [1]}, [{"entryPoint": "f"}]) == ""

    def test_an_absent_upstream_names_the_producer(self):
        note = self._note(None, [])
        assert "phase3-synthesis.json" in note
        # `triage-output`, the command that actually writes it. The note used
        # to name `triage-synthesis`, which was neither a subcommand nor an MCP
        # tool -- and nothing else produced the artifact either, so this branch
        # fired on every run and the instruction led nowhere. (#3482)
        assert "triage-output" in note
        assert "triage-synthesis" not in note
        assert "UNKNOWN" in note

    def test_an_empty_queue_is_distinguished_from_a_wiring_break(self):
        note = self._note({"reviewPriorityQueue": []}, [])
        assert "ranked no locus" in note

    def test_a_queue_that_does_not_join_is_called_a_wiring_break(self):
        # The failure that mattered: 19 ranked loci upstream, 76 findings
        # downstream, and 0 leads — with `notes: ""`, indistinguishable from a
        # legitimate zero.
        note = self._note(
            {"reviewPriorityQueue": [{"finalPriority": 9}, {"finalPriority": 8}]},
            [])
        assert "2 entry/entries" in note
        assert "wiring break" in note


# ═══════════════════════════════════════════════════════════════════════
#  #3697 / #3773 — 4A .sol selection: npm-scope trees, and the engagement
#  scope Phase 0 established
# ═══════════════════════════════════════════════════════════════════════

from audit_core.phases.p4_manual_review.automated_review_prep import (  # noqa: E402
    _is_excluded_sol,
    _sol_files,
)


def test_npm_scope_dirs_are_not_first_party_sources(tmp_path: Path) -> None:
    # #3697: `_SOL_EXCLUDE_DIRS` is a set of literal directory NAMES that knew
    # only `lib`/`node_modules`, but an npm scope is a SHAPE. On an
    # explorer-sourced target whose standard-json unpacks under its own import
    # paths, 14 stock OpenZeppelin files reached review-prep.json as first-party
    # source and 13 of its rows were anchored in them — a reviewer sent into
    # battle-tested upstream library code.
    _write(tmp_path / "contracts" / "VaultNFT" / "src" / "Vault.sol",
           "contract Vault { function f() external { t.safeTransfer(a, b); } }")
    _write(tmp_path / "contracts" / "VaultNFT" / "@openzeppelin" / "contracts"
           / "token" / "ERC20.sol",
           "contract ERC20 { function f() external { t.safeTransfer(a, b); } }")
    _write(tmp_path / "contracts" / "VaultNFT" / "lib" / "dep" / "D.sol",
           "contract D { function f() external { t.safeTransfer(a, b); } }")

    assert [p.name for p in _sol_files(tmp_path, _sol_dirs(tmp_path))] == ["Vault.sol"]
    assert [s.file for s in _scan_transfer_py(tmp_path, _sol_dirs(tmp_path))] == [
        "contracts/VaultNFT/src/Vault.sol",
    ]


def test_npm_scope_is_a_component_not_a_prefix(tmp_path: Path) -> None:
    # The predicate matches a whole path COMPONENT of the form `@name`: a bare
    # `@` directory, a `@@doubled` one and a *file* merely named `@Weird.sol`
    # are all first-party source and must survive. (#3697)
    _write(tmp_path / "contracts" / "@" / "Odd.sol", "contract Odd {}")
    _write(tmp_path / "contracts" / "@@doubled" / "Two.sol", "contract Two {}")
    _write(tmp_path / "contracts" / "@Weird.sol", "contract Weird {}")
    _write(tmp_path / "contracts" / "@uniswap" / "v3" / "Pool.sol",
           "contract Pool {}")

    kept = {str(p.relative_to(tmp_path)) for p in _sol_files(tmp_path,
                                                             _sol_dirs(tmp_path))}
    assert kept == {
        "contracts/@/Odd.sol",
        "contracts/@@doubled/Two.sol",
        "contracts/@Weird.sol",
    }


def test_sol_selection_honours_scope_out_of_scope(tmp_path: Path) -> None:
    # #3773: 4A walked `contracts/` under a directory-name heuristic and never
    # consulted scope.json, so its file set could silently disagree with the
    # scope Phase 0 established and the client signed off. 4B has resolved from
    # `scope` since #2376; 4A took the same dict and used it only to choose the
    # Soroban-vs-EVM path.
    _write(tmp_path / "contracts" / "Vault.sol", "contract Vault {}")
    _write(tmp_path / "contracts" / "Legacy.sol", "contract Legacy {}")
    scope = {"outOfScope": ["contracts/Legacy.sol -- deprecated, not deployed"]}

    assert [p.name for p in _sol_files(tmp_path, _sol_dirs(tmp_path), scope)] == [
        "Vault.sol",
    ]
    # …and with no scope in hand the heuristic still decides, unchanged.
    assert len(_sol_files(tmp_path, _sol_dirs(tmp_path))) == 2


def test_sol_selection_honours_the_in_scope_allowlist(tmp_path: Path) -> None:
    # An inScope list that names paths states the whole audited surface, so a
    # file it does not name is not reviewed. (#3773)
    _write(tmp_path / "contracts" / "Vault.sol", "contract Vault {}")
    _write(tmp_path / "contracts" / "Other.sol", "contract Other {}")
    scope = {"inScope": ["contracts/Vault.sol"]}
    assert [p.name for p in _sol_files(tmp_path, _sol_dirs(tmp_path), scope)] == [
        "Vault.sol",
    ]


def test_prose_in_scope_narrows_nothing_rather_than_blanking_review(
    tmp_path: Path,
) -> None:
    # scope.json is untrusted upstream input. An engagement that writes its
    # inScope as prose ("all contracts in the repo") names no path, so the
    # allowlist rule must not fire: dropping every file would trade a leak for
    # a blackout, and a blank 4A reads as a target with nothing to review.
    # A non-dict scope is ignored for the same reason. (#3773, #3723)
    _write(tmp_path / "contracts" / "Vault.sol", "contract Vault {}")
    _write(tmp_path / "contracts" / "Other.sol", "contract Other {}")
    for scope in ({"inScope": ["all contracts in the repo"]},
                  {"inScope": ["Vault"]},          # a contract name, not a path
                  {"inScope": [None, 7]},
                  {},
                  None):
        assert len(_sol_files(tmp_path, _sol_dirs(tmp_path), scope)) == 2


def test_auth_slither_results_honour_the_same_exclusions(tmp_path: Path) -> None:
    # 4A.2 is the one 4A path that never applied `_is_excluded_sol`: slither is
    # pointed at the whole project, and its elements went into authSurface
    # unfiltered. It is also the PREFERRED path whenever slither is installed,
    # so the vendored, mock and out-of-scope functions the fallback drops were
    # carried on exactly the runs that used the better tool. (#3773)
    slither_json = json.dumps({
        "results": {"printers": [{"additional_fields": {"elements": [
            {"name": "setFee", "modifiers": [{"name": "onlyOwner"}],
             "state_variables_written": [{"name": "fee"}],
             "source_mapping": {"filename_relative": "contracts/V.sol"},
             "visibility": "external"},
            {"name": "transferOwnership", "modifiers": [{"name": "onlyOwner"}],
             "state_variables_written": [{"name": "_owner"}],
             "source_mapping": {"filename_relative":
                                "contracts/@openzeppelin/access/Ownable.sol"},
             "visibility": "public"},
            {"name": "mockSet", "modifiers": [{"name": "onlyOwner"}],
             "state_variables_written": [{"name": "x"}],
             "source_mapping": {"filename_relative":
                                "contracts/test/MockVault.sol"},
             "visibility": "external"},
            {"name": "oldSet", "modifiers": [{"name": "onlyOwner"}],
             "state_variables_written": [{"name": "y"}],
             "source_mapping": {"filename_relative": "contracts/Legacy.sol"},
             "visibility": "external"},
        ]}}]},
    })

    def fake_run(cmd, cwd=None, timeout=0, env=None, **kwargs):
        if "--json" in cmd:
            Path(cmd[cmd.index("--json") + 1]).write_text(slither_json)
        return CompletedProcess(
            cmd, returncode=0, stdout=". analyzed (1 contracts)", stderr="")

    scope = {"outOfScope": ["contracts/Legacy.sol"]}
    with patch("audit_core.runner.run", side_effect=fake_run), \
         patch("audit_core.slither_multiroot.which", return_value=True), \
         patch("audit_core.slither_multiroot.slither_compile_flags",
               return_value=[]):
        entries = _auth_slither(tmp_path, [tmp_path], scope)
    assert [e.function for e in entries] == ["setFee"]


def test_is_excluded_sol_reports_each_reason(tmp_path: Path) -> None:
    # The single decision point every 4A walker and rg post-filter shares.
    repo = tmp_path
    assert _is_excluded_sol(repo / "contracts" / "@openzeppelin" / "A.sol", repo)
    assert _is_excluded_sol(repo / "contracts" / "lib" / "A.sol", repo)
    assert _is_excluded_sol(repo / "contracts" / "MockA.sol", repo)
    assert not _is_excluded_sol(repo / "contracts" / "A.sol", repo)
    assert _is_excluded_sol(repo / "contracts" / "A.sol", repo,
                            {"outOfScope": ["contracts/A.sol"]})
    assert not _is_excluded_sol(repo / "contracts" / "A.sol", repo,
                                {"outOfScope": ["contracts/B.sol"]})
