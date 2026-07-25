"""Tests for the Phase-1 value-flow completeness (negative-space) producer. (#1980)"""

from __future__ import annotations

import json

from audit_core.phases.p1_fingerprinting.value_flow_completeness import (
    run_value_flow_completeness,
)

_LEND = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Lend {
    mapping(address => uint256) public protocolReward;   // credited, never drained
    mapping(address => uint256) public userReward;        // credited AND drained -> OK
    mapping(bytes32 => uint256) private _ledgerFee;        // written, never read
    bool private locked;                                   // set true, never cleared
    uint256 public burnReserve;                            // no drain, but intentional

    function accrue(address u, uint256 a) external {
        protocolReward[u] += a;
        userReward[u] += a;
        burnReserve += a;
        _ledgerFee[keccak256(abi.encode(u))] = a;
    }

    function claim(address u, uint256 a) external {
        userReward[u] -= a;
        payable(u).transfer(a);
    }

    function enter() external {
        require(!locked, "reentrant");
        locked = true;
    }
}
"""

# A clean contract: every credited node is drained, the lock is released, the
# mapping is read. Must stay completely quiet (zero-false-positive discipline).
_CLEAN = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Clean {
    mapping(address => uint256) public pendingReward;
    bool private locked;

    function credit(address u, uint256 a) external {
        pendingReward[u] += a;
    }

    function claim(uint256 a) external {
        require(!locked, "x");
        locked = true;
        pendingReward[msg.sender] -= a;
        payable(msg.sender).transfer(a);
        locked = false;
    }
}
"""


def _write(tmp_path, name, body):
    (tmp_path / "src").mkdir(exist_ok=True)
    (tmp_path / "src" / name).write_text(body)
    return tmp_path


class TestNegativeSpace:
    def test_sink_no_drain_flagged(self, tmp_path):
        r = run_value_flow_completeness(_write(tmp_path, "Lend.sol", _LEND))
        sinks = [f for f in r["findings"] if f["template"] == "sink-no-drain"]
        nodes = {f["node"] for f in sinks}
        assert "protocolReward" in nodes
        # a drained node is NOT a sink
        assert "userReward" not in nodes

    def test_sink_records_inflow_function(self, tmp_path):
        r = run_value_flow_completeness(_write(tmp_path, "Lend.sol", _LEND))
        pr = next(f for f in r["findings"] if f["node"] == "protocolReward")
        assert any("accrue" in i for i in pr["inflows"])
        assert pr["outflows"] == []
        assert pr["severity"] == "high"

    def test_lock_never_cleared_flagged(self, tmp_path):
        r = run_value_flow_completeness(_write(tmp_path, "Lend.sol", _LEND))
        locks = [f for f in r["findings"] if f["template"] == "lock-never-cleared"]
        assert {f["node"] for f in locks} == {"locked"}

    def test_write_only_mapping_flagged(self, tmp_path):
        r = run_value_flow_completeness(_write(tmp_path, "Lend.sol", _LEND))
        wo = [f for f in r["findings"] if f["template"] == "write-only-mapping"]
        assert {f["node"] for f in wo} == {"_ledgerFee"}

    def test_clean_contract_is_quiet(self, tmp_path):
        # Every mechanism present -> no negative-space gaps at all.
        r = run_value_flow_completeness(_write(tmp_path, "Clean.sol", _CLEAN))
        assert r["findingCount"] == 0
        assert r["findings"] == []


class TestIntentSuppression:
    def test_policy_suppresses_intentional_sink(self, tmp_path):
        ep = {"policies": [{
            "statement": "burnReserve accumulates burned fees and is a permanent "
                         "one-way sink, never paid out.",
        }]}
        r = run_value_flow_completeness(
            _write(tmp_path, "Lend.sol", _LEND), expected_policies=ep,
        )
        assert all(f["node"] != "burnReserve" for f in r["findings"])
        supp = {f["node"] for f in r["suppressed"]}
        assert "burnReserve" in supp
        assert next(f for f in r["suppressed"]
                    if f["node"] == "burnReserve")["intentSuppressed"] is True

    def test_without_policy_intentional_sink_is_flagged(self, tmp_path):
        r = run_value_flow_completeness(_write(tmp_path, "Lend.sol", _LEND))
        assert any(f["node"] == "burnReserve" for f in r["findings"])
        assert r["suppressed"] == []


class TestCrossContract:
    def test_drain_in_sibling_contract_clears_sink(self, tmp_path):
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "Vault.sol").write_text(
            "contract Vault { mapping(address=>uint256) public pendingReward;\n"
            "  function add(address u, uint256 a) external { pendingReward[u] += a; } }"
        )
        # a different file drains the same-named node
        (tmp_path / "src" / "Payer.sol").write_text(
            "contract Payer { mapping(address=>uint256) public pendingReward;\n"
            "  function pay(address u, uint256 a) external { pendingReward[u] -= a; "
            "payable(u).transfer(a); } }"
        )
        r = run_value_flow_completeness(tmp_path)
        # cross-contract egress on the same node name clears the sink
        assert all(f["template"] != "sink-no-drain" for f in r["findings"])


_ONE_WAY = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Launch {
    bool public unlocked;      // one-way launch switch: set once, never cleared
    bool private locked;       // a genuine reentrancy lock, set but never cleared

    function openTrading() external { unlocked = true; }
    function trade() external { require(unlocked, "closed"); }
    function enter() external { require(!locked, "reentrant"); locked = true; }
}
"""

_FEES = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Fees {
    uint256 public protocolFees;

    function accrue(uint256 a) external { protocolFees += a; }
}
"""


class TestNegatedLockNames:
    def test_one_way_unlock_flag_is_not_a_stuck_lock(self, tmp_path):
        # `bool public unlocked`, a one-way trading-enable switch that is set true
        # once and by design never cleared, was reported as `lock-never-cleared`
        # at severity high — "a permanent lock/freeze" — the exact opposite of
        # what the code does, on correct code. (#2956)
        r = run_value_flow_completeness(_write(tmp_path, "Launch.sol", _ONE_WAY))
        locks = {f["node"] for f in r["findings"]
                 if f["template"] == "lock-never-cleared"}
        assert "unlocked" not in locks
        # the exclusion stays narrow: a real never-cleared lock still fires
        assert "locked" in locks

    def test_negated_paused_flag_is_not_a_stuck_lock(self, tmp_path):
        # Same inversion for the `unpaused` / `notPaused` spellings. (#2956)
        src = ("contract P { bool public unpaused; bool private notPaused;\n"
               "  function go() external { unpaused = true; notPaused = true; } }")
        r = run_value_flow_completeness(_write(tmp_path, "P.sol", src))
        assert [f for f in r["findings"]
                if f["template"] == "lock-never-cleared"] == []


class TestIntentBinding:
    def test_unrelated_burn_mention_does_not_suppress_a_real_sink(self, tmp_path):
        # A policy statement whose *other* clause merely mentions a burn was
        # tokenised whole, so every 4+-char word became a suppression key and
        # `protocolFees` — credited with no drain, and which the same sentence
        # says MUST be withdrawable — was moved to `suppressed` and never
        # reached the auditor. (#2960)
        ep = {"policies": [{
            "statement": "The burn() function destroys tokens; protocolFees "
                         "accrue to the treasury and MUST be withdrawable by "
                         "the owner.",
        }]}
        r = run_value_flow_completeness(
            _write(tmp_path, "Fees.sol", _FEES), expected_policies=ep,
        )
        assert "protocolFees" in {f["node"] for f in r["findings"]}
        assert r["suppressed"] == []

    def test_same_clause_policy_still_suppresses(self, tmp_path):
        # Control for the narrowing above: intent stated about the node itself,
        # in the node's own clause, must still suppress. (#2960)
        ep = {"policies": [{
            "statement": "protocolFees are permanently burned and never paid out.",
        }]}
        r = run_value_flow_completeness(
            _write(tmp_path, "Fees.sol", _FEES), expected_policies=ep,
        )
        assert all(f["node"] != "protocolFees" for f in r["findings"])
        assert "protocolFees" in {f["node"] for f in r["suppressed"]}

    def test_policy_word_that_is_not_a_declared_node_suppresses_nothing(self,
                                                                       tmp_path):
        # Only a real declared value node can be suppressed — a sink policy
        # naming something else must not silence an unrelated node. (#2960)
        ep = {"policies": [{
            "statement": "Dust below one wei is burned permanently.",
        }]}
        r = run_value_flow_completeness(
            _write(tmp_path, "Fees.sol", _FEES), expected_policies=ep,
        )
        assert "protocolFees" in {f["node"] for f in r["findings"]}


class TestAnonymousBodies:
    def test_receive_credit_is_a_sink(self, tmp_path):
        # `receive() external payable { pendingFees += msg.value; }` is the
        # canonical stuck-ETH sink, but the function-only body parser saw no
        # inflow, so the node was dropped as "never credited" and the run
        # reported nothing — while the same body written as a named function was
        # flagged. (#2966)
        src = ("contract Vault { uint256 public pendingFees;\n"
               "  receive() external payable { pendingFees += msg.value; } }")
        r = run_value_flow_completeness(_write(tmp_path, "Vault.sol", src))
        sink = next(f for f in r["findings"] if f["template"] == "sink-no-drain")
        assert sink["node"] == "pendingFees"
        assert any("receive" in i for i in sink["inflows"])

    def test_constructor_credit_is_a_sink(self, tmp_path):
        # Same silent drop for value credited in a constructor. (#2966)
        src = ("contract Seed { uint256 public pendingFees;\n"
               "  constructor(uint256 a) { pendingFees += a; } }")
        r = run_value_flow_completeness(_write(tmp_path, "Seed.sol", src))
        assert {f["node"] for f in r["findings"]
                if f["template"] == "sink-no-drain"} == {"pendingFees"}

    def test_modifier_credit_is_a_sink(self, tmp_path):
        # ...and for value credited inside a modifier body. (#2966)
        src = ("contract Mod { uint256 public pendingFees;\n"
               "  modifier bill(uint256 a) { pendingFees += a; _; }\n"
               "  function use(uint256 a) external bill(a) {} }")
        r = run_value_flow_completeness(_write(tmp_path, "Mod.sol", src))
        sink = next(f for f in r["findings"] if f["template"] == "sink-no-drain")
        assert any("bill" in i for i in sink["inflows"])


def test_function_bodies_parsed_once_per_source(tmp_path, monkeypatch):
    # The brace parse used to sit inside the per-candidate loop, so the whole
    # corpus was re-parsed once per candidate node — measurably quadratic (96 s
    # on a 1 MB / 600-candidate target, i.e. tens of minutes for a real
    # engagement). It must be parsed once per source file. (#2963)
    from audit_core.phases.p1_fingerprinting import value_flow_completeness as vfc

    calls: list[str] = []
    original = vfc._func_bodies

    def counting(text: str):
        calls.append(text)
        return original(text)

    monkeypatch.setattr(vfc, "_func_bodies", counting)
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "A.sol").write_text(
        "contract A { uint256 public pendingFees; uint256 public protocolReward;\n"
        "  function credit(uint256 a) external { pendingFees += a; "
        "protocolReward += a; } }"
    )
    (tmp_path / "src" / "B.sol").write_text(
        "contract B { uint256 public escrowTotal;\n"
        "  function hold(uint256 a) external { escrowTotal += a; } }"
    )
    vfc.run_value_flow_completeness(tmp_path)
    assert len(calls) == 2   # once per source, not once per (candidate x source)


def test_writes_artifact(tmp_path):
    out = tmp_path / "out"
    run_value_flow_completeness(
        _write(tmp_path, "Lend.sol", _LEND), output_dir=out,
    )
    data = json.loads((out / "value-flow-completeness.json").read_text())
    assert data["status"] == "run"
    assert data["findingCount"] >= 3
