"""Linear/affine asset-conservation checker (#2105)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.conservation_scan import (
    find_conservation_issues,
    fold_into_static_analysis,
    scan_findings,
)

# BAD: credits totalSupply with no inflow / debit → inflation.
INFLATE = """
contract Token {
    uint256 public totalSupply;
    function inflate(uint256 a) external {
        totalSupply += a;
    }
}
"""

# GOOD: the credit is sourced by a transferFrom inflow.
DEPOSIT = """
contract Vault {
    uint256 public totalSupply;
    function deposit(uint256 a) external {
        token.transferFrom(msg.sender, address(this), a);
        totalSupply += a;
    }
}
"""

# GOOD: payable function sources the credit with msg.value.
PAYABLE = """
contract Vault {
    uint256 public totalSupply;
    function mint() external payable {
        totalSupply += msg.value;
    }
}
"""


class TestDetection:
    def test_inflation_flagged(self):
        issues = find_conservation_issues([("Token.sol", INFLATE)])
        assert len(issues) == 1
        assert issues[0].kind == "inflation"
        assert issues[0].function == "inflate"

    def test_transferfrom_inflow_is_clean(self):
        assert find_conservation_issues([("Vault.sol", DEPOSIT)]) == []

    def test_payable_inflow_is_clean(self):
        assert find_conservation_issues([("Vault.sol", PAYABLE)]) == []

    def test_no_credit_is_clean(self):
        src = "contract C { uint x; function f() external view returns (uint) { return x; } }"
        assert find_conservation_issues([("C.sol", src)]) == []


class TestFindings:
    def test_scan_findings(self):
        findings = scan_findings([("Token.sol", INFLATE)])
        assert findings and findings[0].detector == "asset-conservation"
        assert findings[0].severity == "high"

    def test_fold(self):
        data = fold_into_static_analysis(None, scan_findings([("Token.sol", INFLATE)]))
        assert data["runs"][-1]["tool"] == "conservation-scan"


# BAD: a value-shaped mapping slot credited with nothing sourcing it. Only
# reachable once mapping state vars are visible to the lowering (#2741).
MAP_INFLATE = """
contract Token {
    mapping(address => uint256) public balanceOf;
    function grab(uint256 a) external {
        balanceOf[msg.sender] += a;
    }
}
"""

# GOOD: the credit is sourced by a debit written to another mapping slot.
MAP_DEBIT = """
contract Escrow {
    mapping(address => uint256) public balanceOf;
    mapping(address => uint256) public claimable;
    function settle(uint256 a) external {
        claimable[msg.sender] -= a;
        balanceOf[msg.sender] += a;
    }
}
"""

# GOOD: plain non-value counters — `++`/`+=` on a nonce or a proposal count is
# not a value credit at all.
COUNTERS = """
contract Registry {
    uint256 public nonce;
    uint256 public proposalCount;
    function propose() external {
        nonce += 1;
        proposalCount++;
    }
}
"""


class TestCounterCredits:
    def test_plain_counters_are_not_value_credits(self):
        # Any `++`/`+=` on any state var used to count as a value credit, so
        # ordinary counters (`nonce += 1`, `proposalCount++`) were reported as
        # HIGH `asset-conservation` inflation. (#2685)
        assert find_conservation_issues([("Registry.sol", COUNTERS)]) == []

    def test_value_shaped_credit_still_flagged(self):
        # The value-bearing gate must narrow, not disable, the check: a credit
        # to a supply/balance slot with no source stays a finding. (#2685)
        issues = find_conservation_issues([("Token.sol", INFLATE)])
        assert [i.function for i in issues] == ["inflate"]


class TestMappingSlots:
    def test_mapping_debit_sources_the_credit(self):
        # `contract.state_vars` never contains mapping variables, so a debit
        # written to a mapping was invisible and the credit beside it read as
        # unsourced — a bogus HIGH inflation. (#2741)
        assert find_conservation_issues([("Escrow.sol", MAP_DEBIT)]) == []

    def test_mapping_credit_is_visible(self):
        # The same blindness hid real inflation: a credit to a mapping balance
        # with no source was never lowered as a credit at all. (#2741)
        issues = find_conservation_issues([("Token.sol", MAP_INFLATE)])
        assert [i.function for i in issues] == ["grab"]

    def test_clean_corpus_is_quiet(self):
        # The checker fired a HIGH `inflation` on the repo's own clean ERC-7540
        # fixture (AsyncVault.deposit), whose debit lives in a mapping. (#2741)
        from tests.evm_clean import CLEAN

        for i, src in enumerate(CLEAN):
            assert find_conservation_issues([(f"clean{i}.sol", src)]) == []


class TestWithheldSources:
    def test_internal_helper_is_withheld(self):
        # An internal helper is credited on behalf of its caller, which holds
        # the debit; the intra-procedural check cannot see that source, so it
        # must withhold rather than emit a guess. (#2741)
        src = """
        contract Vault {
            mapping(address => uint256) public shareBalance;
            function _mint(address to, uint256 amount) internal {
                shareBalance[to] += amount;
            }
        }
        """
        assert find_conservation_issues([("Vault.sol", src)]) == []

    def test_trusted_caller_credit_is_withheld(self):
        # A credit gated to a trusted caller (here a bridge endpoint) is
        # permissioned issuance — a trust-model property, not unsourced value
        # duplication. (#2741)
        src = """
        contract Receiver {
            address public endpoint;
            mapping(address => uint256) public credited;
            function lzReceive(address to, uint256 amount) external {
                require(msg.sender == endpoint, "not endpoint");
                credited[to] += amount;
            }
        }
        """
        assert find_conservation_issues([("Receiver.sol", src)]) == []


def test_findings_carry_their_source_file():
    """A finding with no ``file`` is unroutable. (#3348)

    Every conservation finding shipped with ``file: ""``, so the locus survived
    only in the description prose: `validate` errored on it, the cross-tier
    dedup could not key it, and the p8 renderer had nothing to anchor.
    """
    findings = scan_findings([("contracts/Token.sol", INFLATE)])
    assert findings, "expected an inflation finding on this fixture"
    for f in findings:
        assert f.file == "contracts/Token.sol", (
            f"finding must name its source file, got {f.file!r}"
        )
