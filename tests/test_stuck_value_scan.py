"""Golden good/bad tests for the stuck-value ("sink with no drain") detector. (#1980)"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.stuck_value_scan import (
    fold_into_static_analysis,
    scan_findings,
)

# ── BAD: credited value with no reachable outflow (must flag) ────────────────

BAD_MAPPING = """\
// LEND H-2: protocolReward accrues but no withdrawal function exists.
contract Fees {
    mapping(address => uint256) public protocolReward;

    function takeFee(address token, uint256 amount) external {
        uint256 fee = amount / 100;
        protocolReward[token] += fee;
    }
    // no function ever reads protocolReward to pay it out
}
"""

BAD_SCALAR = """\
contract Vault {
    uint256 public accumulatedFees;

    function charge(uint256 amt) external {
        accumulatedFees += amt;
    }
}
"""

BAD_MANUAL_INCREMENT = """\
contract Rewards {
    mapping(address => uint256) internal owedTo;

    function credit(address u, uint256 x) external {
        owedTo[u] = owedTo[u] + x;
    }
}
"""

# ── GOOD: an egress exists somewhere — must stay quiet ───────────────────────

GOOD_RESET_AND_TRANSFER = """\
contract Payouts {
    mapping(address => uint256) public rewards;

    function accrue(address u, uint256 x) external { rewards[u] += x; }

    function claim() external {
        uint256 amt = rewards[msg.sender];
        rewards[msg.sender] = 0;             // reset drain
        payable(msg.sender).transfer(amt);
    }
}
"""

GOOD_DECREMENT = """\
contract Escrow {
    mapping(address => uint256) public escrowed;
    function deposit(address u, uint256 x) external { escrowed[u] += x; }
    function release(address u, uint256 x) external { escrowed[u] -= x; }
}
"""

GOOD_DELETE = """\
contract Refunds {
    mapping(address => uint256) public refundOwed;
    function add(address u, uint256 x) external { refundOwed[u] += x; }
    function withdraw(address u) external {
        uint256 a = refundOwed[u];
        delete refundOwed[u];
        payable(u).transfer(a);
    }
}
"""

GOOD_TRANSFERRED_INLINE = """\
contract Direct {
    mapping(address => uint256) public feeOwed;
    function accrue(address u, uint256 x) external { feeOwed[u] += x; }
    // paid out in one statement that references feeOwed -> treated as a drain
    function pay(address u) external { token.transfer(u, feeOwed[u]); }
}
"""

GOOD_ACCUMULATOR = """\
contract MasterChef {
    // a per-share accumulator is monotonic by design, not a recoverable balance
    uint256 public accRewardPerShare;
    function update(uint256 x) external { accRewardPerShare += x; }
}
"""

GOOD_NON_VALUE_NAME = """\
contract Nonces {
    mapping(address => uint256) public nonces;   // not value-holding
    function bump(address u) external { nonces[u] += 1; }
}
"""

GOOD_NO_INFLOW = """\
contract ReadOnly {
    mapping(address => uint256) public rewards;   // never incremented
    function view_(address u) external view returns (uint256) { return rewards[u]; }
}
"""


def _flags(src: str) -> int:
    return len(scan_findings([("T.sol", src)]))


def test_bad_fixture_flags():
    assert _flags(BAD_MAPPING) >= 1
    assert _flags(BAD_SCALAR) >= 1
    assert _flags(BAD_MANUAL_INCREMENT) >= 1


def test_good_fixtures_quiet():
    for src in (
        GOOD_RESET_AND_TRANSFER, GOOD_DECREMENT, GOOD_DELETE,
        GOOD_TRANSFERRED_INLINE, GOOD_ACCUMULATOR, GOOD_NON_VALUE_NAME,
        GOOD_NO_INFLOW,
    ):
        assert _flags(src) == 0, src


def test_finding_shape_and_tag():
    findings = scan_findings([("Fees.sol", BAD_MAPPING)])
    f = findings[0]
    assert f.detector == "value-sink-no-drain"
    assert f.description.startswith("[stuck-value]")
    assert "protocolReward" in f.description
    assert f.confidence == "low"
    assert f.file == "Fees.sol"


def test_folds_into_static_analysis():
    findings = scan_findings([("Fees.sol", BAD_MAPPING)])
    data = fold_into_static_analysis(None, findings)
    assert data["runs"][-1]["tool"] == "stuck-value-scan"
    assert len(data["runs"][-1]["findings"]) >= 1


def test_malformed_input_does_not_crash():
    assert scan_findings(None) == []                      # type: ignore[arg-type]
    assert scan_findings([("only-one-element",)]) == []   # type: ignore[list-item]
    assert scan_findings([("T.sol", None)]) == []         # type: ignore[list-item]
    assert fold_into_static_analysis(None, [])["runs"][-1]["findings"] == []
    assert fold_into_static_analysis({"not": "runs"}, [])["runs"][-1]["tool"] == "stuck-value-scan"


# -- review-defect regressions (#2575, #2680) --------------------------------


def _found(sources):
    from audit_core.phases.p3_automated_triage.stuck_value_scan import (
        find_stuck_value_issues,
    )
    return [(i.file, i.snippet, i.line) for i in find_stuck_value_issues(sources)]


# The credited-vs-drained decision was evaluated per *source file*, so an
# outflow living in another file — the ubiquitous base-contract/derived-contract
# split — was invisible and `value-sink-no-drain` fired on the base. A
# high-severity false positive on the most common inheritance shape in Solidity.
# (#2575)
BASE = """
abstract contract EscrowBase {
    mapping(address => uint256) internal deposits;
    function _credit(address u, uint256 a) internal { deposits[u] += a; }
}
"""

CHILD = """
contract Escrow is EscrowBase {
    function withdraw() external {
        uint256 a = deposits[msg.sender];
        deposits[msg.sender] = 0;
        payable(msg.sender).transfer(a);
    }
}
"""


def test_drain_in_a_derived_file_silences_the_base():
    assert _found([("Base.sol", BASE), ("Escrow.sol", CHILD)]) == []


def test_base_alone_is_still_reported():
    """Without the derived contract there really is no drain — the closure must
    not silence a genuine sink. (#2575)"""
    assert [s for _, s, _ in _found([("Base.sol", BASE)])] == ["deposits"]


def test_unrelated_contract_in_the_same_file_does_not_silence():
    """The symmetric error: two unrelated contracts sharing a file used to share
    egress signals, so a real stuck sink was silenced by the neighbour's
    unrelated withdraw. (#2575)"""
    src = """
contract Sink {
    mapping(address => uint256) public pendingRewards;
    function credit(address u, uint256 a) external { pendingRewards[u] += a; }
}
contract Unrelated {
    mapping(address => uint256) public pendingRewards;
    function withdraw() external {
        uint256 a = pendingRewards[msg.sender];
        pendingRewards[msg.sender] = 0;
        payable(msg.sender).transfer(a);
    }
}
"""
    assert [s for _, s, _ in _found([("Both.sol", src)])] == ["pendingRewards"]


def test_drain_reaches_across_a_multi_level_hierarchy():
    """A → B → C: the drain three levels down still belongs to A's sink. (#2575)"""
    a = "abstract contract A { mapping(address => uint256) internal owed; }"
    b = ("abstract contract B is A {\n"
         "  function _credit(address u, uint256 x) internal { owed[u] += x; }\n}")
    c = ("contract C is B {\n"
         "  function claim() external {\n"
         "    uint256 x = owed[msg.sender]; owed[msg.sender] = 0;\n"
         "    payable(msg.sender).transfer(x);\n  }\n}")
    assert _found([("A.sol", a), ("B.sol", b), ("C.sol", c)]) == []


# The declaration anchor required a bare `<type> NAME ;`, so a state variable
# declared with an initializer never matched and the finding fell back to the
# *first* value-holding declaration anywhere in the file — pointing the auditor
# at an unrelated variable's line. (#2680)
INITIALISED_DECL = """pragma solidity 0.8.26;
contract C {
    mapping(address => uint256) public balances;
    uint256 public escrowTotal = 1;
    function credit(uint256 a) external { escrowTotal += a; }
}
"""


def test_initialised_state_var_anchors_to_its_own_declaration():
    found = [(s, ln) for _, s, ln in _found([("C.sol", INITIALISED_DECL)])]
    assert ("escrowTotal", 4) in found


def test_uninitialised_state_var_still_anchors_correctly():
    src = """pragma solidity 0.8.26;
contract C {
    mapping(address => uint256) public balances;
    uint256 public escrowTotal;
    function credit(uint256 a) external { escrowTotal += a; }
}
"""
    found = [(s, ln) for _, s, ln in _found([("C.sol", src)])]
    assert ("escrowTotal", 4) in found


def test_mapping_sink_anchors_to_its_own_declaration():
    src = """pragma solidity 0.8.26;
contract C {
    uint256 public unrelatedFeeTotal;
    mapping(address => uint256) public pendingRewards;
    function credit(address u, uint256 a) external { pendingRewards[u] += a; }
}
"""
    found = {s: ln for _, s, ln in _found([("C.sol", src)])}
    assert found.get("pendingRewards") == 4


# -- scan_repo wiring (#2583) ------------------------------------------------
# The `scan_repo` shell — the entire CLI/MCP entry path for this detector — had
# every body statement missed by the full suite, so a regression in how the repo
# is read (a changed gather_sources signature, a lost in-scope filter) would have
# reached a real audit with the detector silently finding nothing. "Empty" would
# have read as "clean". (#2583)


def test_scan_repo_reads_repo_sources(tmp_path):
    from audit_core.phases.p3_automated_triage.stuck_value_scan import scan_repo

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Sample.sol").write_text(BAD_MAPPING)
    findings = scan_repo(tmp_path)
    assert findings, "scan_repo found nothing in a repo the pure core flags"
    assert {f.detector for f in findings} == {
        f.detector for f in scan_findings([("src/Sample.sol", BAD_MAPPING)])
    }


def test_scan_repo_on_an_empty_repo_is_quiet(tmp_path):
    from audit_core.phases.p3_automated_triage.stuck_value_scan import scan_repo

    (tmp_path / "src").mkdir()
    assert scan_repo(tmp_path) == []


def test_scan_repo_folds_into_static_analysis(tmp_path):
    from audit_core.phases.p3_automated_triage.stuck_value_scan import scan_repo

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Sample.sol").write_text(BAD_MAPPING)
    data = fold_into_static_analysis(None, scan_repo(tmp_path))
    assert data["runs"], "the scan_repo path must reach static-analysis.json"
    assert data["runs"][-1]["findings"]
