"""Effect-ordered CEI / reentrancy checker (#2106)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.effect_scan import (
    find_effect_violations,
    fold_into_static_analysis,
    scan_findings,
)

# BAD: external call then a state write, no guard → CEI violation.
BAD = """
contract Pool {
    uint256 private _reserve;
    function withdraw(uint256 a) external {
        (bool ok,) = msg.sender.call{value: a}("");
        require(ok);
        _reserve -= a;
    }
}
"""

# GOOD: state write BEFORE the external call (checks-effects-interactions).
GOOD = """
contract Pool {
    uint256 private _reserve;
    function withdraw(uint256 a) external {
        _reserve -= a;
        (bool ok,) = msg.sender.call{value: a}("");
        require(ok);
    }
}
"""

# GUARDED: same as BAD but a nonReentrant modifier discharges the rule.
GUARDED = """
contract Pool {
    uint256 private _reserve;
    function withdraw(uint256 a) external nonReentrant {
        (bool ok,) = msg.sender.call{value: a}("");
        _reserve -= a;
    }
}
"""


# MAPPING_BAD: the flagship reentrancy shape — a *mapping* debit after the
# external call. Mapping declarations used to be dropped by the frontend, so
# `bal[msg.sender] -= amt` never classified as a state write and the textbook
# violation read as clean; the frontend now parses them (#2578). Pinned so a
# regression in mapping parsing surfaces here as a miss, not as silence. (#2743)
MAPPING_BAD = """
contract Vault {
    mapping(address => uint256) public balances;
    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0);
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        balances[msg.sender] = 0;
    }
}
"""

# NESTED_MAPPING_BAD: the same shape debited through a nested mapping.
NESTED_MAPPING_BAD = """
contract Vault {
    mapping(address => mapping(address => uint256)) public allowance;
    function pull(address src, uint256 a) external {
        (bool ok,) = msg.sender.call{value: a}("");
        require(ok);
        allowance[src][msg.sender] -= a;
    }
}
"""

# MAPPING_GOOD: mapping debit *before* the call — CEI honoured, must stay clean
# so the mapping support above cannot be satisfied by flagging every mapping.
MAPPING_GOOD = """
contract Vault {
    mapping(address => uint256) public balances;
    function withdraw(uint256 a) external {
        balances[msg.sender] -= a;
        (bool ok,) = msg.sender.call{value: a}("");
        require(ok);
    }
}
"""


class TestDetection:
    def test_bad_is_flagged(self):
        violations = find_effect_violations([("Pool.sol", BAD)])
        assert len(violations) == 1
        assert violations[0].function == "withdraw"

    def test_good_cei_is_clean(self):
        assert find_effect_violations([("Pool.sol", GOOD)]) == []

    def test_guarded_is_discharged(self):
        assert find_effect_violations([("Pool.sol", GUARDED)]) == []

    def test_no_external_call_is_clean(self):
        src = "contract C { uint x; function f(uint a) external { x = a; } }"
        assert find_effect_violations([("C.sol", src)]) == []


class TestMappingStateWrites:
    def test_mapping_debit_after_call_is_flagged(self):
        # The flagship CEI violation — `balances[msg.sender] = 0` after
        # `msg.sender.call` — must be reported. When mapping state vars were
        # invisible to the typed IR the write was classified PURE, so
        # `extcall_before_write()` returned False and the textbook reentrancy
        # bug read as a clean function. (#2743)
        violations = find_effect_violations([("Vault.sol", MAPPING_BAD)])
        assert [v.function for v in violations] == ["withdraw"]

    def test_nested_mapping_debit_after_call_is_flagged(self):
        # Same miss through a nested mapping (`allowance[src][msg.sender]`),
        # the shape an allowance/accounting contract actually uses. (#2743)
        violations = find_effect_violations([("Vault.sol", NESTED_MAPPING_BAD)])
        assert [v.function for v in violations] == ["pull"]

    def test_mapping_write_before_call_is_clean(self):
        # Mapping support must not become "any function touching a mapping" —
        # a correct checks-effects-interactions ordering stays clean, or the
        # detector trades a missed bug for a false alarm. (#2743)
        assert find_effect_violations([("Vault.sol", MAPPING_GOOD)]) == []


class TestFindings:
    def test_scan_findings_shape(self):
        findings = scan_findings([("Pool.sol", BAD)])
        assert findings
        f = findings[0]
        assert f.detector == "effect-ordering-cei"
        assert f.severity == "high"
        assert "CEI violation" in f.description

    def test_fold_into_static_analysis(self):
        findings = scan_findings([("Pool.sol", BAD)])
        data = fold_into_static_analysis(None, findings)
        assert data["runs"][-1]["tool"] == "effect-scan"


def test_findings_carry_their_source_file():
    """A finding with no ``file`` is unroutable. (#3348)

    Every effect-scan finding shipped with ``file: ""``, so the locus survived
    only inside the description prose: `validate` errored on it, the cross-tier
    dedup could not key it, and the p8 per-finding renderer had nothing to
    anchor. ``SourceUnit.path`` carried it all along.
    """
    src = """
    pragma solidity 0.8.0;
    contract Vault {
        mapping(address => uint256) public balance;
        function withdraw(uint256 amt) external {
            (bool ok, ) = msg.sender.call{value: amt}("");
            require(ok);
            balance[msg.sender] -= amt;
        }
    }
    """
    findings = scan_findings([("contracts/Vault.sol", src)])
    assert findings, "expected a CEI violation on this fixture"
    for f in findings:
        assert f.file == "contracts/Vault.sol", (
            f"finding must name its source file, got {f.file!r}"
        )


# ── #3647: the pass reported a clean CEI result it never computed ───────────

INTERPROCEDURAL = """
pragma solidity ^0.8.0;
interface IERC20 { function transfer(address, uint256) external returns (bool); }
contract C {
    uint256 public total;
    bool locked;
    IERC20 t;

    modifier onlyOwner() {
        _;
    }

    modifier nonReentrant() {
        locked = true;
        _;
        locked = false;
    }

    function _pay(address to, uint256 a) internal {
        t.transfer(to, a);
    }

    function withdraw(uint256 a) external {
        _pay(msg.sender, a);
        total -= a;
    }

    function adminWithdraw(uint256 a) external onlyOwner {
        _pay(msg.sender, a);
        total -= a;
    }

    function guarded(uint256 a) external nonReentrant {
        _pay(msg.sender, a);
        total -= a;
    }
}
"""


def _flagged(src: str) -> set[str]:
    from audit_core.phases.p3_automated_triage.effect_scan import (
        find_effect_violations,
    )
    return {v.function for v in find_effect_violations([("C.sol", src)])}


def test_the_transfer_effect_crosses_an_internal_call():
    """`lower_function` lowers ONE body, so a contract that routes all token
    movement through internal helpers had TRANSFER trapped in the helper and
    stripped from every caller — and the `EXTCALL not in effects()` guard then
    discarded the callers as call-free. On a 27-function staking contract not
    one function reached `extcall_before_write()`. (#3647)"""
    assert "withdraw" in _flagged(INTERPROCEDURAL)


def test_only_owner_is_not_a_reentrancy_guard():
    """`if fn.modifiers` exempted any modifier at all. `onlyOwner` restricts
    WHO may call, not whether the call may re-enter — it discharges nothing
    about CEI, and it exempted the two functions that move tokens under admin
    control. (#3647)"""
    assert "adminWithdraw" in _flagged(INTERPROCEDURAL)


def test_the_access_modifier_is_named_so_triage_can_downgrade_it():
    from audit_core.phases.p3_automated_triage.effect_scan import (
        find_effect_violations,
    )
    v = next(v for v in find_effect_violations([("C.sol", INTERPROCEDURAL)])
             if v.function == "adminWithdraw")
    assert "onlyOwner" in v.detail
    assert "does not prevent re-entry" in v.detail


def test_a_real_mutex_still_discharges_it():
    """The half of the old rule that was right. A modifier that assigns the
    same slot on both sides of its `_;` placeholder is holding a lock across
    the call, and that is structural evidence rather than a name list."""
    assert "guarded" not in _flagged(INTERPROCEDURAL)


def test_a_mutex_is_recognised_by_its_body_not_only_its_name():
    from audit_core.phases.p3_automated_triage.effect_scan import (
        _modifier_is_mutex,
    )
    assert _modifier_is_mutex("require(!entered); entered = true; _; entered = false;")
    assert _modifier_is_mutex("_status = 2; _; _status = 1;")
    assert not _modifier_is_mutex("require(msg.sender == owner); _;")
    assert not _modifier_is_mutex("uint256 x = 1;")


def test_an_unresolved_interface_call_is_an_external_call():
    """`_classify` knows `.call` / `.transfer` / `safeTransfer` and nothing
    else, so `oracle.latestRoundData()` read as PURE and the write after it was
    not a CEI violation at all. (#3647)"""
    src = """
    pragma solidity ^0.8.0;
    interface IOracle { function latestRoundData() external returns (uint256); }
    contract C {
        uint256 public price;
        IOracle oracle;
        function poke() external {
            price = oracle.latestRoundData();
        }
    }
    """
    assert "poke" in _flagged(src)


def test_recursion_does_not_hang_the_inline_walk():
    src = """
    pragma solidity ^0.8.0;
    contract C {
        uint256 public n;
        function a(uint256 x) internal {
            b(x);
        }
        function b(uint256 x) internal {
            a(x);
            n = x;
        }
        function go(uint256 x) external {
            a(x);
        }
    }
    """
    assert _flagged(src) == set()


def test_curated_clean_contracts_raise_no_cei_alarm():
    """The clean corpus is the repo's false-positive floor. Propagating a
    `view` helper's external call would flag every correctly-ordered vault:
    `_sharesFromAssets()` -> `totalAssets()` -> `asset.balanceOf(this)` is a
    STATICCALL by compiler enforcement and cannot re-enter. (#3647)"""
    from tests.evm_clean import CLEAN

    for idx, src in enumerate(CLEAN):
        alarms = scan_findings([(f"Clean{idx}.sol", src)])
        assert alarms == [], f"CLEAN[{idx}] tripped effect_scan: {alarms}"


def test_a_contract_that_moves_value_with_no_recovered_effect_says_so(tmp_path):
    """A clean CEI result that was never computed. (#3647)"""
    from audit_core.phases.p3_automated_triage.effect_scan import (
        coverage_limitation_for,
    )

    (tmp_path / "contracts").mkdir()
    (tmp_path / "contracts" / "T.sol").write_text(
        "pragma solidity ^0.8.0;\n"
        "contract Blind {\n"
        "    uint256 public total;\n"
        "    function f() external {\n"
        "        total = 1;\n"
        "    }\n"
        "}\n")
    assert coverage_limitation_for(tmp_path) == ""

    # `Address.sendValue` moves ether and `_classify` reads it as PURE, so the
    # contract's whole effect signature comes back call-free and the CEI rule
    # is never evaluated. That is UNKNOWN, not clean.
    (tmp_path / "contracts" / "T.sol").write_text(
        "pragma solidity ^0.8.0;\n"
        "contract Blind {\n"
        "    uint256 public total;\n"
        "    function f(address to) external {\n"
        "        Address.sendValue(payable(to), 1);\n"
        "        total = 1;\n"
        "    }\n"
        "}\n")
    note = coverage_limitation_for(tmp_path)
    assert "Blind" in note
    assert "UNKNOWN rather than clean" in note


# ---------------------------------------------------------------------------
# #3745 — the inherited mover → own-override hook edge
# ---------------------------------------------------------------------------

#: A vote-tracking ERC-20 that appends an external call to its `_update`
#: override. `_burn` is declared in the OZ base, so it is absent from the
#: contract's own function table and the inline walk stopped there — while
#: virtual dispatch sends it straight into `_update`. The sibling `directExit`
#: is the control: same violation, call written in its own body, always caught.
_HOOK_TOKEN = """\
pragma solidity ^0.8.20;

interface IVotes {
    function transferVotingUnits(address from, address to, uint256 v) external;
}

contract HookToken {
    IVotes public gaugeVotes;
    uint256 public totalPendingExitAssets;

    function startExit(uint256 shares) external {
        _burn(msg.sender, shares);
        totalPendingExitAssets += shares;
    }

    function directExit(uint256 shares) external {
        gaugeVotes.transferVotingUnits(msg.sender, address(0), shares);
        totalPendingExitAssets += shares;
    }

    function _update(address from, address to, uint256 value) internal {
        gaugeVotes.transferVotingUnits(from, to, value);
    }
}
"""


def test_burn_reaches_an_external_call_through_the_update_override():
    """A CEI violation behind `_burn` is caught, like its in-body sibling. (#3745)

    Reported from a Phase 4 reentrancy lane on a 4626 vault: this detector
    flagged the two CEI violations whose external call was written in the
    function body and missed the two reached through an overridden `_update`.
    Same detector, same run — the only discriminator was whether the call was
    syntactically local.
    """
    hits = {
        f.description.split(".")[1].split(":")[0]
        for f in scan_findings([("HookToken.sol", _HOOK_TOKEN)])
    }
    assert hits == {"startExit", "directExit"}


def test_the_hook_edge_is_inert_without_an_external_call_in_the_hook():
    """No widening: the edge splices a real body, so a quiet hook stays quiet.

    The failure mode this guards against is treating every `_mint`/`_burn` in a
    hook-overriding contract as an external-call site regardless of what the
    override does. (#3745)
    """
    quiet = _HOOK_TOKEN.replace(
        "        gaugeVotes.transferVotingUnits(from, to, value);\n",
        "        totalPendingExitAssets = value;\n",
    ).replace(
        "        gaugeVotes.transferVotingUnits(msg.sender, address(0), shares);\n",
        "        totalPendingExitAssets = shares;\n",
    )
    assert scan_findings([("Quiet.sol", quiet)]) == []


def test_no_hook_edge_without_a_hook_override():
    """A contract that calls `_burn` but overrides no hook gains nothing. (#3745)"""
    no_override = _HOOK_TOKEN.replace("_update", "_settle")
    hits = {
        f.description.split(".")[1].split(":")[0]
        for f in scan_findings([("NoOverride.sol", no_override)])
    }
    assert hits == {"directExit"}
