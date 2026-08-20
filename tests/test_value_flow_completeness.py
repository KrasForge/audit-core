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


class TestDefaultVisibilityLock:
    def test_default_visibility_lock_is_flagged(self, tmp_path):
        # Solidity state variables default to `internal`, so `bool locked;` — the
        # most common reentrancy-guard declaration there is — carries no
        # visibility keyword. The lock pattern demanded one, so a guard that is
        # set and never released (permanent DoS: every call after the first
        # reverts) produced zero findings, while `bool private locked;` with the
        # identical body was flagged. (#3188)
        src = ("contract G {\n"
               "    bool locked;\n"
               "    modifier nonReentrant() { require(!locked); locked = true; _; }\n"
               "    function f() external nonReentrant { }\n"
               "}\n")
        r = run_value_flow_completeness(_write(tmp_path, "G.sol", src))
        assert {f["node"] for f in r["findings"]
                if f["template"] == "lock-never-cleared"} == {"locked"}

    def test_local_and_struct_bool_are_not_locks(self, tmp_path):
        # The visibility keyword used to exclude in-function locals and struct
        # members by accident; making it optional must not turn them into lock
        # candidates — only contract-level declaration space is scanned. (#3188)
        src = ("contract H {\n"
               "    struct P { bool locked; }\n"
               "    mapping(uint256 => P) private ps;\n"
               "    function f(uint256 i) external {\n"
               "        bool paused = true;\n"
               "        ps[i].locked = paused;\n"
               "    }\n"
               "}\n")
        r = run_value_flow_completeness(_write(tmp_path, "H.sol", src))
        assert [f for f in r["findings"]
                if f["template"] == "lock-never-cleared"] == []


_NESTED_KEY = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract L {
    mapping(uint256 => address) public owners;
    mapping(address => uint256) private _ledger;   // written, NEVER read

    function set(uint256 id, uint256 a) external { _ledger[owners[id]] = a; }
}
"""


class TestNestedIndexKeys:
    def test_nested_index_write_is_a_write_not_a_read(self, tmp_path):
        # `[^\]]*` stops at the first `]`, so `_ledger[owners[id]] = a` matched
        # only `_ledger[owners[id]`: the next character was `]`, not `=`, so a
        # pure write was classified as a *read* and no write fact was asserted
        # at all. (#3190)
        from audit_core.phases.p1_fingerprinting import value_flow_completeness as vfc

        assert vfc._reads_mapping(_NESTED_KEY, "_ledger") is False
        assert vfc._writes_mapping(_NESTED_KEY, "_ledger") is True

    def test_write_only_mapping_with_nested_key_is_flagged(self, tmp_path):
        # End-to-end: the mis-keyed dead write the template exists to catch went
        # completely unreported whenever the key was itself an index expression,
        # though the identical flat-key spelling was reported. (#3190)
        r = run_value_flow_completeness(_write(tmp_path, "L.sol", _NESTED_KEY))
        assert {f["node"] for f in r["findings"]
                if f["template"] == "write-only-mapping"} == {"_ledger"}

    def test_nested_index_read_still_clears_the_mapping(self, tmp_path):
        # Control for the widening: a mapping genuinely read through a nested key
        # must stay quiet. (#3190)
        src = ("contract R { mapping(uint256 => address) public owners;\n"
               "  mapping(address => uint256) private _ledger;\n"
               "  function set(uint256 i, uint256 a) external "
               "{ _ledger[owners[i]] = a; }\n"
               "  function get(uint256 i) external view returns (uint256) "
               "{ return _ledger[owners[i]]; } }")
        r = run_value_flow_completeness(_write(tmp_path, "R.sol", src))
        assert [f for f in r["findings"]
                if f["template"] == "write-only-mapping"] == []


def _two_contract_repo(tmp_path):
    (tmp_path / "src" / "core").mkdir(parents=True)
    (tmp_path / "src" / "vendor").mkdir(parents=True)
    (tmp_path / "src" / "core" / "Vault.sol").write_text(
        "contract Vault { uint256 public protocolFees;\n"
        "  function accrue(uint256 a) external { protocolFees += a; } }"
    )
    (tmp_path / "src" / "vendor" / "Payer.sol").write_text(
        "contract Payer { uint256 public protocolFees;\n"
        "  function pay(uint256 a) external { protocolFees -= a; "
        "payable(msg.sender).transfer(a); } }"
    )
    return tmp_path


class TestScopeIsHonoured:
    def test_out_of_scope_drain_no_longer_clears_an_in_scope_sink(self, tmp_path):
        # `scope` was loaded from disk by both the CLI (`--scope`) and the MCP
        # tool and then never read, so vendored code excluded from the engagement
        # was still analysed — and its drain cleared the in-scope sink through
        # the corpus-level egress backstop, hiding a real permanent fund lock.
        # (#3192)
        repo = _two_contract_repo(tmp_path)
        assert run_value_flow_completeness(repo)["findings"] == []
        r = run_value_flow_completeness(
            repo, scope={"outOfScope": ["src/vendor"]},
        )
        assert {f["node"] for f in r["findings"]} == {"protocolFees"}

    def test_in_scope_list_restricts_the_corpus(self, tmp_path):
        # Same for the positive form of the constraint. (#3192)
        r = run_value_flow_completeness(
            _two_contract_repo(tmp_path), scope={"inScope": ["src/core"]},
        )
        assert {f["node"] for f in r["findings"]} == {"protocolFees"}

    def test_malformed_scope_degrades_to_no_constraint(self, tmp_path):
        # A JSON `null` / wrong-typed scope must not raise or silently drop every
        # source — it degrades to "no constraint". (#3192)
        r = run_value_flow_completeness(
            _write(tmp_path, "Fees.sol", _FEES), scope={"inScope": None},
        )
        assert "protocolFees" in {f["node"] for f in r["findings"]}


class TestEmptyIsNotClean:
    def test_source_outside_src_and_contracts_is_now_analysed(self, tmp_path):
        # `gather_sources` used to look only under <repo>/src and <repo>/contracts,
        # so a monorepo laid out as packages/core/contracts/ read no source at all
        # — yet the artifact still said status "run", findingCount 0 and "no
        # negative-space gaps found", an affirmative clean verdict for code never
        # opened. #3194 made that empty corpus *degrade* instead of reading clean.
        #
        # #3341 fixes the cause rather than the symptom: a root with no src/ or
        # contracts/ now falls back to searching for nested project roots, so this
        # layout is genuinely covered. The degrade stamp is therefore no longer the
        # right assertion here — being *analysed* is strictly better than being
        # honestly skipped. The "empty is not clean" guarantee #3194 established is
        # still enforced, by the two cases below.
        d = tmp_path / "packages" / "core" / "contracts"
        d.mkdir(parents=True)
        (d / "Vault.sol").write_text(_FEES)
        r = run_value_flow_completeness(tmp_path)
        assert r["status"] == "run"
        assert "UNKNOWN" not in r["notes"]
        assert r["findings"], "the nested monorepo source must actually be analysed"
        assert any(
            "packages/core/contracts/Vault.sol" in str(f.get("file", ""))
            for f in r["findings"]
        ), "findings must keep the sub-project path prefix"

    def test_no_solidity_anywhere_still_degrades(self, tmp_path):
        # The #3194 guarantee, for a root where the fallback also finds nothing:
        # an empty corpus is UNKNOWN, never an affirmative clean verdict. (#3341)
        (tmp_path / "docs").mkdir()
        r = run_value_flow_completeness(tmp_path)
        assert r["status"] == "degraded"
        assert "UNKNOWN" in r["notes"]

    def test_scope_excluding_everything_degrades(self, tmp_path):
        # Same guarantee when the scope filter, not the layout, empties the
        # corpus. (#3194)
        r = run_value_flow_completeness(
            _write(tmp_path, "Fees.sol", _FEES), scope={"inScope": ["contracts/"]},
        )
        assert r["status"] == "degraded"
        assert r["findings"] == []
        assert "UNKNOWN" in r["notes"]


class TestDeclarationAnchor:
    def test_sink_is_anchored_to_the_declaration_not_a_usage(self, tmp_path):
        # The declaration locator matched *any* statement of word/whitespace/
        # `()=>,` characters, so an earlier `return protocolFees;` in an
        # unrelated abstract contract won the search: the finding pointed at a
        # pure function that does not declare the node, and the `contract` field
        # consumed downstream for lane routing named the wrong contract. (#3196)
        src = ("// SPDX-License-Identifier: MIT\n"
               "pragma solidity ^0.8.0;\n"
               "\n"
               "abstract contract Base {\n"
               "    function _read(uint256 protocolFees) internal pure "
               "returns (uint256) {\n"
               "        return protocolFees;\n"
               "    }\n"
               "}\n"
               "\n"
               "contract Impl is Base {\n"
               "    uint256 public protocolFees;\n"
               "    function accrue(uint256 a) external { protocolFees += a; }\n"
               "}\n")
        r = run_value_flow_completeness(_write(tmp_path, "X.sol", src))
        f = next(x for x in r["findings"] if x["node"] == "protocolFees")
        assert f["contract"] == "Impl"
        assert src.splitlines()[f["line"] - 1].strip() == "uint256 public protocolFees;"


class TestNodesAnalyzed:
    def test_lock_nodes_count_towards_nodes_analyzed(self, tmp_path):
        # `nodes_seen` was populated only in the sink loop, so a run that flagged
        # a stuck lock reported "1 negative-space gap(s) across 0 value node(s)"
        # — a self-contradictory artifact that a coverage dashboard reads as zero
        # coverage for a run that did examine and flag something. (#3199)
        src = ("contract T { bool private locked;\n"
               "  function enter() external { require(!locked); locked = true; } }")
        r = run_value_flow_completeness(_write(tmp_path, "T.sol", src))
        assert r["findingCount"] == 1
        assert r["nodesAnalyzed"] == 1
        assert "across 0 value node(s)" not in r["notes"]

    def test_mapping_nodes_count_towards_nodes_analyzed(self, tmp_path):
        # Same omission for the write-only-mapping template. (#3199)
        src = ("contract M { mapping(address => uint256) private _ledger;\n"
               "  function set(address u, uint256 a) external { _ledger[u] = a; } }")
        r = run_value_flow_completeness(_write(tmp_path, "M.sol", src))
        assert r["nodesAnalyzed"] >= 1

    def test_never_credited_candidates_do_not_inflate_nodes_analyzed(self, tmp_path):
        # The counter incremented *above* the "never credited" guard, so
        # candidates dropped as not-a-value-sink still inflated the reported
        # coverage. (#3199)
        src = ("contract N { uint256 public pendingReward;\n"
               "  function read() external view returns (uint256) "
               "{ return pendingReward; } }")
        r = run_value_flow_completeness(_write(tmp_path, "N.sol", src))
        assert r["findings"] == []
        assert r["nodesAnalyzed"] == 0


class TestZeroNodesIsNotClean:
    """A zero computed over zero inputs is the absence of a result. (#3311)"""

    _CUSTODY = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

// A bridge-shaped contract: it custodies ERC20s but keeps no internal ledger,
// so solvency lives in balanceOf(address(this)) and every negative-space
// template here has no subject.
contract Custody {
    bytes32 public checkpointHash;

    function deposit(IERC20 t, uint256 a) external {
        t.safeTransferFrom(msg.sender, address(this), a);
    }

    function payOut(IERC20 t, address to, uint256 a) external {
        t.safeTransfer(to, a);
    }
}
"""

    _NO_STATE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Pure {
    function double(uint256 a) external pure returns (uint256) { return a * 2; }
}
"""

    def test_no_internal_ledger_is_undecided_not_clean(self, tmp_path):
        r = run_value_flow_completeness(_write(tmp_path, "Custody.sol", self._CUSTODY))
        assert r["status"] == "undecided"
        assert r["nodesAnalyzed"] == 0
        assert r["findingCount"] == 0
        # It must not read as an all-clear...
        assert "no negative-space gaps found" not in r["notes"]
        assert "UNKNOWN, not clean" in r["notes"]
        # ...and it must name where the value actually is.
        assert "external custody" in r["notes"]
        assert "address(this)" in r["notes"]

    def test_undecided_without_custody_evidence_still_says_unknown(self, tmp_path):
        r = run_value_flow_completeness(_write(tmp_path, "Pure.sol", self._NO_STATE))
        assert r["status"] == "undecided"
        assert "UNKNOWN, not clean" in r["notes"]
        assert "external custody" not in r["notes"]

    def test_a_real_survey_still_reports_run(self, tmp_path):
        # The guard must not swallow a genuine clean result.
        r = run_value_flow_completeness(_write(tmp_path, "Clean.sol", _CLEAN))
        assert r["status"] == "run"
        assert r["nodesAnalyzed"] > 0


class TestStructLedgerAcrossFiles:
    """A struct declared in the imported interface is still a ledger. (#3766)

    The ERC-4337 EntryPoint keeps its whole native-ETH accounting in
    ``mapping(address => DepositInfo) private deposits``, with ``DepositInfo``
    declared in ``IStakeManager.sol``. Struct types were resolved against the
    declaring file alone, so the mapping was not a value node at all and the
    funnel reported ``declarationsSeen: 14, nodesKept: 0`` over a corpus whose
    centre is that ledger. The byte-identical contract with the struct inlined
    was seen.
    """

    _IFACE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

interface IStakeManagerLike {
    struct DepositInfo {
        uint256 deposit;
        bool staked;
        uint112 stake;
    }
}
"""

    _MANAGER = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "./IStakeManagerLike.sol";

abstract contract StakeManagerLike is IStakeManagerLike {
    mapping(address => DepositInfo) private deposits;

    function balanceOf(address account) public view returns (uint256) {
        return deposits[account].deposit;
    }
}
"""

    def test_imported_struct_resolves_to_a_value_node(self, tmp_path):
        (tmp_path / "src").mkdir(exist_ok=True)
        (tmp_path / "src" / "IStakeManagerLike.sol").write_text(self._IFACE)
        (tmp_path / "src" / "StakeManagerLike.sol").write_text(self._MANAGER)
        r = run_value_flow_completeness(tmp_path)
        # The ledger reaches the funnel: it is a declaration the pass has seen,
        # not a variable it was blind to.
        assert r["nodeFunnel"]["declarationsSeen"] >= 1
        # ...and it is still not KEPT, because every credit goes through a
        # storage pointer no name-keyed pattern can attribute. Widening the
        # node vocabulary must not manufacture a finding.
        assert r["findings"] == []


class TestUndecidedNoteClaimsOnlyWhatItCanSupport:
    """The note must not convict the target of keeping no ledger. (#3767)

    Everything counted in ``declarationsSeen`` has already passed the
    value-node type filter; the only drop before ``nodesKept`` is the
    never-credited guard. "This contract keeps no internal accounting state in
    scope (N declaration(s) seen, none kept)" therefore contradicted itself,
    and on the ERC-4337 EntryPoint it was false — as was the follow-on claim
    that "its value surface is external custody".
    """

    _LEDGER_PLUS_EXTERNAL_READ = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

interface IEntryPointLike {
    function balanceOf(address account) external view returns (uint256);
}

contract Paymasterish {
    IEntryPointLike public entryPoint;
    uint256 private totalDeposits;

    function getDeposit() public view returns (uint256) {
        return entryPoint.balanceOf(address(this));
    }

    function total() external view returns (uint256) {
        return totalDeposits;
    }
}
"""

    def test_seen_but_uncredited_declarations_do_not_convict_the_target(
            self, tmp_path):
        r = run_value_flow_completeness(
            _write(tmp_path, "Paymasterish.sol", self._LEDGER_PLUS_EXTERNAL_READ))
        assert r["status"] == "undecided"
        assert r["nodeFunnel"]["declarationsSeen"] >= 1
        assert r["nodeFunnel"]["nodesKept"] == 0
        notes = r["notes"]
        assert "keeps no internal accounting state" not in notes
        assert "UNDETERMINED here" in notes
        assert "UNKNOWN, not clean" in notes
        # The custody read is real evidence, but it is no longer asserted to BE
        # the target's value surface once declarations were seen.
        assert "its value surface is external custody" not in notes
        assert "externally-held value" in notes
