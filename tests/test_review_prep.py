"""Tests for Phase 4A — Automated Review Prep."""

from __future__ import annotations

import json
from pathlib import Path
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
    assert "open" not in funcs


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
    assert checks == []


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
