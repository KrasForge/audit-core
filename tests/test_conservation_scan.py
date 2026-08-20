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


# A call-style credit: the whole issuance surface of every OpenZeppelin
# ERC-20/721/777 token, and of the reported target's reward mint. The typed IR
# carries a resource op only on a state write, so nothing here lowers to a MINT.
CALL_MINT = """
contract Rewards {
    mapping(address => uint256) public lockedAmount;
    function mintToAddress(address target, uint256 blockNo) public {
        require(blockNo <= block.number, "future block");
        uint256 mintAmount = getMintAmount(target, blockNo);
        _mint(target, mintAmount, "", "");
    }
}
"""

# The same credit written in Solidity rather than inherited: `_mint` is defined
# here, so the lowering does recover a MINT and the law was really evaluated.
WRITE_MINT = """
contract Rewards {
    mapping(address => uint256) public balanceOf;
    function _mint(address to, uint256 amount) internal {
        balanceOf[to] += amount;
    }
    function issue(uint256 a) external {
        _mint(msg.sender, a);
    }
}
"""


class TestCallStyleCreditsAreDeclaredUncovered:
    """A credit the lowering cannot see must not read as a verified credit. (#3728)"""

    def test_call_style_mint_stays_silent(self):
        # Not a regression to fix by widening the credit side: lowering
        # `_mint(` as a credit took this pass from 37 to 179 hits over the
        # 104-repo Web3Bugs corpus, dominated by legitimate issuance the
        # intra-procedural law cannot source. The silence is deliberate.
        assert find_conservation_issues([("Rewards.sol", CALL_MINT)]) == []

    def test_call_style_mint_is_reported_as_uncovered(self, tmp_path):
        # The defect: the run row read `status: ok, findings: 0,
        # coverageLimitation: ""` on a mint/burn protocol whose every credit is
        # a `_mint(...)` call, which is indistinguishable from "conservation
        # verified" for a contract on which nothing was checked.
        from audit_core.phases.p3_automated_triage.conservation_scan import (
            coverage_limitation_for,
        )

        (tmp_path / "contracts").mkdir()
        (tmp_path / "contracts" / "Rewards.sol").write_text(CALL_MINT)
        note = coverage_limitation_for(tmp_path)
        assert "Rewards" in note, note
        assert "not evaluated" in note, note
        assert "UNKNOWN" in note, note

    def test_state_write_credit_carries_no_limitation(self, tmp_path):
        # The limitation names the blindness, so a contract the lowering *can*
        # read must not carry it -- otherwise it degrades to boilerplate.
        from audit_core.phases.p3_automated_triage.conservation_scan import (
            coverage_limitation_for,
        )

        (tmp_path / "contracts").mkdir()
        (tmp_path / "contracts" / "Rewards.sol").write_text(WRITE_MINT)
        assert coverage_limitation_for(tmp_path) == ""

    def test_clean_corpus_carries_no_limitation(self, tmp_path):
        # The limitation is a caveat, not noise: it must stay off the repo's own
        # clean fixtures.
        from audit_core.phases.p3_automated_triage.conservation_scan import (
            coverage_limitation_for,
        )
        from tests.evm_clean import CLEAN

        (tmp_path / "contracts").mkdir()
        for i, src in enumerate(CLEAN):
            (tmp_path / "contracts" / f"clean{i}.sol").write_text(src)
        assert coverage_limitation_for(tmp_path) == ""


# `LiquidCro`'s shape: the credited slot is declared in a base contract, so the
# contract's own file carries no state variable at all.
INHERITED_STATE = """
contract Pooled is PoolStorage, ERC20 {
    function stake() external payable {
        totalPooledCro += msg.value;
        _mint(msg.sender, msg.value);
    }
}
"""

# `Vault`'s shape: a value ledger credited in the desugared compound form.
DESUGARED_CREDIT = """
contract Vault {
    mapping(address => uint256) public poolAmounts;
    function fund(address t, uint256 a) external {
        poolAmounts[t] = poolAmounts[t] + a;
        _mint(msg.sender, a);
    }
}
"""


class TestBlindnessReasonIsMeasured:
    """The limitation asserted ONE cause and was wrong about every contract. (#3731)

    "Each credits value only by calling a mint function" was a fixed string. On
    the reported target it named a contract whose credits are plain
    state-variable writes in the desugared form, and one whose slots live in a
    base contract -- so a reader looked for a mint call that was not the reason,
    and the real (fixable) cause stayed invisible.
    """

    def test_inherited_state_is_named_as_such(self, tmp_path):
        from audit_core.phases.p3_automated_triage.conservation_scan import (
            coverage_limitation_for,
        )

        (tmp_path / "contracts").mkdir()
        (tmp_path / "contracts" / "Pooled.sol").write_text(INHERITED_STATE)
        note = coverage_limitation_for(tmp_path)
        assert "Pooled" in note, note
        assert "base contract" in note, note
        assert "only by calling a mint function" not in note, note

    def test_call_style_keeps_its_own_reason(self, tmp_path):
        from audit_core.phases.p3_automated_triage.conservation_scan import (
            coverage_limitation_for,
        )

        (tmp_path / "contracts").mkdir()
        (tmp_path / "contracts" / "Rewards.sol").write_text(CALL_MINT)
        note = coverage_limitation_for(tmp_path)
        assert "only by calling a mint function" in note, note

    def test_two_causes_are_reported_separately(self, tmp_path):
        from audit_core.phases.p3_automated_triage.conservation_scan import (
            coverage_limitation_for,
        )

        (tmp_path / "contracts").mkdir()
        (tmp_path / "contracts" / "Pooled.sol").write_text(INHERITED_STATE)
        (tmp_path / "contracts" / "Rewards.sol").write_text(CALL_MINT)
        note = coverage_limitation_for(tmp_path)
        assert "2 contract(s)" in note, note
        assert "1 (Pooled)" in note and "1 (Rewards)" in note, note

    def test_desugared_credit_is_evaluated_not_declared_blind(self, tmp_path):
        # The #3730 half, from the consumer's side: a ledger credited with
        # `m[k] = m[k] + a` is now lowered, so the law WAS evaluated there and
        # the contract must not be named as uncovered.
        from audit_core.phases.p3_automated_triage.conservation_scan import (
            coverage_limitation_for,
        )

        (tmp_path / "contracts").mkdir()
        (tmp_path / "contracts" / "Vault.sol").write_text(DESUGARED_CREDIT)
        assert coverage_limitation_for(tmp_path) == ""
