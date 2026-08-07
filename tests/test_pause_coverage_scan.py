"""Tests for the pause-coverage (advisory) detector (#3.1.56).

This pass is an opt-in standalone advisory (not folded into the ``scan_all``
zero-false-positive aggregate — see ``scan_all._INTENTIONALLY_UNREGISTERED``):
whether a permissionless value path *should* stay live while paused is a design
call, so it flags the inconsistency for an auditor to eyeball rather than
asserting a bug.

Positives cover a ``withdraw`` / ``redeem`` that omits the guard the contract
uses elsewhere. Negatives cover every case the pass must stay quiet on: the guard
present (modifier or inline), no pause mechanism at all, an access-controlled
admin path, an exempt (unpause / rescue / emergency) name, and a view function.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.pause_coverage_scan import (
    find_pause_coverage_issues,
    fold_into_static_analysis,
    scan_findings,
)

# ── positives ──────────────────────────────────────────────────────────────

WITHDRAW_UNGUARDED = """
contract Vault {
    mapping(address => uint256) balance;
    bool public paused;
    modifier whenNotPaused() { require(!paused, "paused"); _; }
    function deposit(uint256 a) external whenNotPaused { balance[msg.sender] += a; }
    function drain(address to, uint256 a) external {
        balance[msg.sender] -= a;
        IERC20(token).transfer(to, a);
    }
    address token;
}
"""

REDEEM_UNGUARDED_OZ = """
contract Vault is Pausable {
    IERC20 asset;
    function mintShares(uint256 a) external whenNotPaused {
        asset.transferFrom(msg.sender, address(this), a);
    }
    function redeem(address to, uint256 s) external {
        asset.transfer(to, s);
    }
}
"""

# ── negatives ──────────────────────────────────────────────────────────────

GUARDED_MODIFIER = """
contract Vault {
    mapping(address => uint256) balance;
    bool public paused;
    modifier whenNotPaused() { require(!paused, "paused"); _; }
    function deposit(uint256 a) external whenNotPaused { balance[msg.sender] += a; }
    function drain(address to, uint256 a) external whenNotPaused {
        balance[msg.sender] -= a;
        IERC20(token).transfer(to, a);
    }
    address token;
}
"""

GUARDED_INLINE = """
contract Vault {
    IERC20 token;
    bool public paused;
    function deposit(uint256 a) external { require(!paused()); token.transferFrom(msg.sender, address(this), a); }
    function drain(address to, uint256 a) external { require(!paused()); token.transfer(to, a); }
}
"""

NO_PAUSE_MECHANISM = """
contract Vault {
    mapping(address => uint256) balance;
    IERC20 token;
    function deposit(uint256 a) external { balance[msg.sender] += a; }
    function drain(address to, uint256 a) external { balance[msg.sender] -= a; token.transfer(to, a); }
}
"""

ADMIN_PATH = """
contract Vault {
    IERC20 token;
    bool public paused;
    modifier whenNotPaused() { require(!paused, "paused"); _; }
    function deposit(uint256 a) external whenNotPaused { token.transferFrom(msg.sender, address(this), a); }
    function rescueTokens(address to, uint256 a) external onlyOwner { token.transfer(to, a); }
}
"""

EXEMPT_NAME = """
contract Vault {
    IERC20 token;
    bool public paused;
    modifier whenNotPaused() { require(!paused, "paused"); _; }
    function deposit(uint256 a) external whenNotPaused { token.transferFrom(msg.sender, address(this), a); }
    function emergencyExit(uint256 a) external { token.transfer(msg.sender, a); }
}
"""

VIEW_ONLY = """
contract Vault {
    bool public paused;
    modifier whenNotPaused() { require(!paused, "paused"); _; }
    function deposit() external whenNotPaused {}
    function quote(uint256 a) external view returns (uint256) { return a * 2; }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_pause_coverage_issues([("T.sol", src)])}


class TestPositives:
    def test_withdraw_unguarded_flagged(self):
        assert _shapes(WITHDRAW_UNGUARDED) == {"unpausable-value-path"}

    def test_redeem_unguarded_oz_flagged(self):
        assert _shapes(REDEEM_UNGUARDED_OZ) == {"unpausable-value-path"}

    def test_rationale_names_the_function(self):
        issue = find_pause_coverage_issues([("T.sol", WITHDRAW_UNGUARDED)])[0]
        assert "drain" in issue.rationale


class TestNegatives:
    def test_safe_idioms_are_silent(self):
        for label, src in [
            ("guarded-modifier", GUARDED_MODIFIER),
            ("guarded-inline", GUARDED_INLINE),
            ("no-pause-mechanism", NO_PAUSE_MECHANISM),
            ("admin-path", ADMIN_PATH),
            ("exempt-name", EXEMPT_NAME),
            ("view-only", VIEW_ONLY),
        ]:
            assert find_pause_coverage_issues([(f"{label}.sol", src)]) == [], label


class TestFindingMetadata:
    def test_severity_confidence_tag_line(self):
        f = next(
            f for f in scan_findings([("m.sol", WITHDRAW_UNGUARDED)])
            if f.detector == "unpausable-value-path")
        assert f.severity == "medium"
        assert f.confidence == "low"
        assert f.description.startswith("[pause-coverage]")
        assert f.line > 0


class TestFold:
    def test_fold_appends_a_run(self):
        data = fold_into_static_analysis(
            None, scan_findings([("m.sol", WITHDRAW_UNGUARDED)]))
        run = next(r for r in data["runs"] if r["tool"] == "pause-coverage-scan")
        assert run["findings"]


# ── delegated value moves (internal-helper resolution) ─────────────────────

# The public entrypoint holds no ``.transfer`` of its own — it delegates to an
# internal ``_withdraw`` — so a body-only match misses it (the #1878 nit).
WITHDRAW_VIA_HELPER = """
contract Vault {
    IERC20 token;
    bool public paused;
    modifier whenNotPaused() { require(!paused, "paused"); _; }
    function deposit(uint256 a) external whenNotPaused { token.transferFrom(msg.sender, address(this), a); }
    function withdraw(address to, uint256 a) external {
        _withdraw(to, a);
    }
    function _withdraw(address to, uint256 a) internal {
        token.transfer(to, a);
    }
}
"""

# Two hops deep: withdraw -> _withdraw -> _send.
WITHDRAW_VIA_HELPER_DEPTH2 = """
contract Vault {
    IERC20 token;
    bool public paused;
    modifier whenNotPaused() { require(!paused, "paused"); _; }
    function deposit(uint256 a) external whenNotPaused { token.transferFrom(msg.sender, address(this), a); }
    function withdraw(address to, uint256 a) external { _withdraw(to, a); }
    function _withdraw(address to, uint256 a) internal { _send(to, a); }
    function _send(address to, uint256 a) internal { token.transfer(to, a); }
}
"""

# Delegated transfer, but the helper itself carries the pause modifier — the
# path *is* pause-covered, so resolving the chain must stay silent (no new FP).
WITHDRAW_VIA_GUARDED_HELPER_MOD = """
contract Vault {
    IERC20 token;
    bool public paused;
    modifier whenNotPaused() { require(!paused, "paused"); _; }
    function deposit(uint256 a) external whenNotPaused { token.transferFrom(msg.sender, address(this), a); }
    function withdraw(address to, uint256 a) external { _withdraw(to, a); }
    function _withdraw(address to, uint256 a) internal whenNotPaused { token.transfer(to, a); }
}
"""

# Same, but the helper enforces the pause inline instead of via a modifier.
WITHDRAW_VIA_GUARDED_HELPER_INLINE = """
contract Vault {
    IERC20 token;
    bool public paused;
    modifier whenNotPaused() { require(!paused, "paused"); _; }
    function deposit(uint256 a) external whenNotPaused { token.transferFrom(msg.sender, address(this), a); }
    function withdraw(address to, uint256 a) external { _withdraw(to, a); }
    function _withdraw(address to, uint256 a) internal { require(!paused, "p"); token.transfer(to, a); }
}
"""

# Delegated transfer through a helper that enforces owner-only — an admin path,
# so resolving the chain must attribute the auth check and stay silent.
WITHDRAW_VIA_ADMIN_HELPER = """
contract Vault {
    IERC20 token;
    address owner;
    bool public paused;
    modifier whenNotPaused() { require(!paused, "paused"); _; }
    function deposit(uint256 a) external whenNotPaused { token.transferFrom(msg.sender, address(this), a); }
    function withdraw(address to, uint256 a) external { _doTransfer(to, a); }
    function _doTransfer(address to, uint256 a) internal { require(msg.sender == owner); token.transfer(to, a); }
}
"""

# Mutually recursive helpers — the chain walk must terminate, not hang.
MUTUAL_RECURSION = """
contract Vault {
    IERC20 token;
    bool public paused;
    modifier whenNotPaused() { require(!paused, "paused"); _; }
    function deposit(uint256 a) external whenNotPaused { token.transferFrom(msg.sender, address(this), a); }
    function ping(address to, uint256 a) external { pong(to, a); }
    function pong(address to, uint256 a) internal { if (a > 0) ping2(to, a); token.transfer(to, a); }
    function ping2(address to, uint256 a) internal { pong(to, a); }
}
"""


class TestDelegatedValueMoves:
    def test_transfer_via_internal_helper_flagged(self):
        # Before the fix the value move hid in ``_withdraw`` and nothing fired.
        issues = find_pause_coverage_issues([("T.sol", WITHDRAW_VIA_HELPER)])
        assert {i.shape for i in issues} == {"unpausable-value-path"}
        # Only the public entrypoint is reported, not the internal helper.
        assert [i.line for i in issues] and "withdraw" in issues[0].rationale
        assert len(issues) == 1

    def test_transfer_two_hops_deep_flagged(self):
        issues = find_pause_coverage_issues(
            [("T.sol", WITHDRAW_VIA_HELPER_DEPTH2)])
        assert {i.shape for i in issues} == {"unpausable-value-path"}
        assert len(issues) == 1

    def test_guarded_helper_modifier_is_silent(self):
        assert find_pause_coverage_issues(
            [("T.sol", WITHDRAW_VIA_GUARDED_HELPER_MOD)]) == []

    def test_guarded_helper_inline_is_silent(self):
        assert find_pause_coverage_issues(
            [("T.sol", WITHDRAW_VIA_GUARDED_HELPER_INLINE)]) == []

    def test_admin_helper_is_silent(self):
        assert find_pause_coverage_issues(
            [("T.sol", WITHDRAW_VIA_ADMIN_HELPER)]) == []

    def test_mutual_recursion_terminates(self):
        # Regression guard: the chain walk must not loop forever.
        issues = find_pause_coverage_issues([("T.sol", MUTUAL_RECURSION)])
        assert {i.shape for i in issues} == {"unpausable-value-path"}


# -- scan_repo wiring (#2583) ------------------------------------------------
# The `scan_repo` shell — the entire CLI/MCP entry path for this detector — had
# every body statement missed by the full suite, so a regression in how the repo
# is read (a changed gather_sources signature, a lost in-scope filter) would have
# reached a real audit with the detector silently finding nothing. "Empty" would
# have read as "clean". (#2583)


def test_scan_repo_reads_repo_sources(tmp_path):
    from audit_core.phases.p3_automated_triage.pause_coverage_scan import scan_repo

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Sample.sol").write_text(WITHDRAW_UNGUARDED)
    findings = scan_repo(tmp_path)
    assert findings, "scan_repo found nothing in a repo the pure core flags"
    assert {f.detector for f in findings} == {
        f.detector for f in scan_findings([("src/Sample.sol", WITHDRAW_UNGUARDED)])
    }


def test_scan_repo_on_an_empty_repo_is_quiet(tmp_path):
    from audit_core.phases.p3_automated_triage.pause_coverage_scan import scan_repo

    (tmp_path / "src").mkdir()
    assert scan_repo(tmp_path) == []


def test_scan_repo_folds_into_static_analysis(tmp_path):
    from audit_core.phases.p3_automated_triage.pause_coverage_scan import scan_repo

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Sample.sol").write_text(WITHDRAW_UNGUARDED)
    data = fold_into_static_analysis(None, scan_repo(tmp_path))
    assert data["runs"], "the scan_repo path must reach static-analysis.json"
    assert data["runs"][-1]["findings"]


# -- privilege is an entrypoint property (#2652) -----------------------------
# ``_chain_privileged`` used to demand that *every* value-moving function in the
# chain carry its own access check, ignoring the entrypoint's own modifier. An
# ``onlyOwner`` entrypoint that delegates the transfer to an internal helper was
# therefore reported as a permissionless value path — precisely the delegation
# shape ``_call_chain`` exists to see through, and a false alarm an auditor pays
# for. (#2652)

ADMIN_ENTRYPOINT_VIA_HELPER = """
contract Vault is Pausable, Ownable {
    IERC20 token;
    function deposit(uint256 a) external whenNotPaused {
        token.safeTransferFrom(msg.sender, address(this), a);
    }
    function adminWithdraw(address to, uint256 a) external onlyOwner {
        _doWithdraw(to, a);
    }
    function _doWithdraw(address to, uint256 a) internal { token.safeTransfer(to, a); }
}
"""

# Same shape, but the entrypoint asserts ownership inline rather than via an
# ``only*`` modifier — still an admin path.
ADMIN_ENTRYPOINT_INLINE_VIA_HELPER = """
contract Vault {
    IERC20 token;
    address owner;
    bool public paused;
    modifier whenNotPaused() { require(!paused, "paused"); _; }
    function deposit(uint256 a) external whenNotPaused {
        token.transferFrom(msg.sender, address(this), a);
    }
    function adminWithdraw(address to, uint256 a) external {
        require(msg.sender == owner);
        _doWithdraw(to, a);
    }
    function _doWithdraw(address to, uint256 a) internal { token.transfer(to, a); }
}
"""

# The guard rail on the other side: a genuinely permissionless entrypoint that
# delegates to an unguarded helper must still be reported, so the entrypoint
# check must not blanket-suppress everything that delegates.
OPEN_ENTRYPOINT_VIA_HELPER = """
contract Vault is Pausable {
    IERC20 token;
    function deposit(uint256 a) external whenNotPaused {
        token.safeTransferFrom(msg.sender, address(this), a);
    }
    function claim(address to, uint256 a) external { _doWithdraw(to, a); }
    function _doWithdraw(address to, uint256 a) internal { token.safeTransfer(to, a); }
}
"""


class TestPrivilegedEntrypoint:
    def test_only_owner_entrypoint_delegating_the_transfer_is_silent(self):
        # ``adminWithdraw`` is onlyOwner and only its helper moves value, so the
        # old per-value-mover all(...) saw no auth check anywhere and flagged an
        # admin rescue path as a permissionless drain. (#2652)
        assert find_pause_coverage_issues(
            [("T.sol", ADMIN_ENTRYPOINT_VIA_HELPER)]) == []

    def test_inline_owner_check_on_the_entrypoint_is_silent(self):
        # An inline ``require(msg.sender == owner)`` on the entrypoint is the
        # same privilege claim as an ``only*`` modifier. (#2652)
        assert find_pause_coverage_issues(
            [("T.sol", ADMIN_ENTRYPOINT_INLINE_VIA_HELPER)]) == []

    def test_open_entrypoint_delegating_the_transfer_is_still_flagged(self):
        # Counterpart to the two above: crediting the entrypoint's auth check
        # must not silence a permissionless entrypoint that delegates. (#2652)
        issues = find_pause_coverage_issues(
            [("T.sol", OPEN_ENTRYPOINT_VIA_HELPER)])
        assert {i.shape for i in issues} == {"unpausable-value-path"}
        assert "claim" in issues[0].rationale


# ── #3419: a zero that means "out of scope by construction" says so ─────────


_NO_PAUSE_AT_ALL = """
pragma solidity 0.8.7;

contract Basket {
    mapping(address => uint256) public balances;

    function mintTo(address to, uint256 amount) external {
        balances[to] += amount;
        IERC20(token).transferFrom(msg.sender, address(this), amount);
    }

    function burn(uint256 amount) external {
        IERC20(token).transfer(msg.sender, amount);
        balances[msg.sender] -= amount;
    }
}
"""

_PAUSES_SOMETHING = """
pragma solidity 0.8.7;

contract Vault {
    bool public paused;

    function deposit(uint256 a) external whenNotPaused {
        IERC20(token).transferFrom(msg.sender, address(this), a);
    }

    function withdraw(uint256 a) external whenNotPaused {
        IERC20(token).transfer(msg.sender, a);
    }
}
"""


class TestTheGatedZeroIsReadable:
    def test_a_contract_with_no_pause_is_named_as_out_of_scope(self):
        # The gate is right: "you have no pause button" is a design opinion, not
        # an inconsistency. What was wrong is that it short-circuited in
        # silence, so `pause-coverage-scan: 0` read as "pause coverage is fine"
        # for a target with no pause, no rescue and no recovery of any kind.
        from audit_core.phases.p3_automated_triage.pause_coverage_scan import (
            coverage_limitation,
        )

        note = coverage_limitation([("contracts/Basket.sol", _NO_PAUSE_AT_ALL)])
        assert "no pause mechanism" in note
        assert "contracts/Basket.sol" in note
        assert "UNKNOWN, not clean" in note

    def test_a_pausable_contract_leaves_no_limitation(self):
        from audit_core.phases.p3_automated_triage.pause_coverage_scan import (
            coverage_limitation,
        )

        assert coverage_limitation([("contracts/Vault.sol", _PAUSES_SOMETHING)]) == ""

    def test_the_reason_reaches_the_run(self):
        from audit_core.phases.p3_automated_triage.pause_coverage_scan import (
            fold_into_static_analysis,
        )

        sources = [("contracts/Basket.sol", _NO_PAUSE_AT_ALL)]
        data = fold_into_static_analysis(None, [], sources)
        run = next(r for r in data["runs"] if r["tool"] == "pause-coverage-scan")
        assert "no pause mechanism" in run["coverageLimitation"]

    def test_the_hook_is_stamped_onto_the_producers_row(self, tmp_path):
        from audit_core.phases.p3_automated_triage._sa_merge import (
            stamp_coverage_limitation,
        )

        runs = [{"tool": "slither", "findings": []},
                {"tool": "pause-coverage-scan", "findings": []}]
        out = stamp_coverage_limitation(runs, "pause-coverage-scan", "because")
        assert out[0].get("coverageLimitation", "") == ""
        assert out[1]["coverageLimitation"] == "because"

    def test_the_hook_resolves_from_a_repo(self, tmp_path):
        from audit_core.phases.p3_automated_triage.pause_coverage_scan import (
            coverage_limitation_for,
        )

        (tmp_path / "contracts").mkdir()
        (tmp_path / "contracts" / "Basket.sol").write_text(_NO_PAUSE_AT_ALL)
        assert "no pause mechanism" in coverage_limitation_for(tmp_path)

    def test_an_empty_limitation_stamps_nothing(self):
        from audit_core.phases.p3_automated_triage._sa_merge import (
            stamp_coverage_limitation,
        )

        runs = [{"tool": "pause-coverage-scan", "findings": []}]
        assert stamp_coverage_limitation(runs, "pause-coverage-scan", "") == runs

    def test_malformed_sources_do_not_crash(self):
        from audit_core.phases.p3_automated_triage.pause_coverage_scan import (
            coverage_limitation,
            unpausable_contracts,
        )

        assert unpausable_contracts(None) == []      # type: ignore[arg-type]
        assert unpausable_contracts([("a.sol", None)]) == []  # type: ignore[list-item]
        assert unpausable_contracts([42]) == []      # type: ignore[list-item]
        assert coverage_limitation([]) == ""
