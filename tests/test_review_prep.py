"""Tests for Phase 4A — Automated Review Prep."""

from __future__ import annotations

import json
from pathlib import Path
from subprocess import CompletedProcess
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
    _dedup_sites,
    _gas_py,
    _parse_rg_line,
    _resolve_is_soroban,
    _rg_failed,
    _scan_transfer_py,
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


# ── 4A.4 upgradeability check ────────────────────────────────────────────


def test_check_upgradeability_skip_tools(tmp_path: Path) -> None:
    checks = check_upgradeability(tmp_path, skip_tools=True)
    assert checks == []


def test_check_upgradeability_no_slither(tmp_path: Path) -> None:
    with patch("audit_core.phases.p4_manual_review.automated_review_prep.which", return_value=None):
        checks = check_upgradeability(tmp_path, skip_tools=False)
    assert len(checks) == 2
    assert checks[0].tool == "two-step-role-scan"
    assert checks[1].tool == "graph-analysis-upgrade"


def test_check_upgradeability_skips_when_no_upgrade_model(tmp_path: Path) -> None:
    # #1099: doc 4A.4 runs only when upgradeModel != "none".
    checks = check_upgradeability(tmp_path, fingerprint={"upgradeModel": "none"})
    assert checks == []


def test_check_upgradeability_runs_on_unknown_upgrade_model(tmp_path: Path) -> None:
    # An empty/unknown upgradeModel still runs (only literal "none" skips).
    with patch("audit_core.phases.p4_manual_review.automated_review_prep.which", return_value=None):
        checks = check_upgradeability(tmp_path, fingerprint={})
    assert len(checks) == 2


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
    def fake_run(cmd, cwd, timeout=0, env=None):
        return CompletedProcess(cmd, returncode=0, stdout="INFO:Slither:0 results", stderr="")

    with patch(f"{_MOD}.which", side_effect=_only_slither), \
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
        _write(tmp_path / "src" / "lib.rs", """
pub fn get_balance(env: Env, addr: Address) -> i128 {
    env.storage().persistent().get(&addr).unwrap_or(0)
}
""")
        result = extract_auth_surface(tmp_path, skip_tools=True, fingerprint=_FP_SOROBAN)
        assert len(result) >= 1
        entry = result[0]
        assert entry.function == "get_balance"
        assert entry.modifiers == []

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
