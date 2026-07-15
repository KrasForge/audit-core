"""Tests for Phase 2.11 — State Machine Analysis."""

from __future__ import annotations

from pathlib import Path

import pytest

from audit_core.models import (
    StateMachine,
    StateMachineReport,
    StateMachineRisk,
    StateMachineTransition,
)
from audit_core.phases.p2_threat_modeling.state_machine_analysis import (
    _analyze_access_control,
    _analyze_backward_transitions,
    _analyze_cross_contract_coupling,
    _analyze_missing_transitions,
    _analyze_temporal_ordering,
    _analyze_unguarded_transitions,
    _assemble_machines,
    _collect_sol_files,
    _discover_enums,
    _discover_state_vars,
    _enrich_from_graph,
    _extract_guards,
    _extract_modifier_guards,
    _extract_transitions,
    _generate_mermaid,
    _has_external_call,
    correlate_state_machine_risks_with_triage,
    run_state_machine_analysis,
)

# ── Fixtures ───────────────────────────────────────────────────────────────

_BASIC_CONTRACT = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Auction {
    enum Status { Created, Active, Paused, Closed }

    Status public status;

    modifier onlyActive() {
        require(status == Status.Active, "not active");
        _;
    }

    function start() external onlyOwner {
        require(status == Status.Created, "already started");
        status = Status.Active;
    }

    function pause() external onlyOwner onlyActive {
        status = Status.Paused;
    }

    function resume() external onlyOwner {
        require(status == Status.Paused, "not paused");
        status = Status.Active;
    }

    function close() external onlyOwner onlyActive {
        status = Status.Closed;
    }

    function emergencyClose() external {
        status = Status.Closed;
    }
}
"""

_TWO_ENUM_CONTRACT = """\
pragma solidity ^0.8.0;

contract Market {
    enum OrderStatus { Open, Filled, Cancelled }
    enum MarketState { Pending, Live, Settled }

    OrderStatus public orderStatus;
    MarketState private _marketState;

    function openOrder() external {
        orderStatus = OrderStatus.Open;
    }

    function fillOrder() external {
        require(orderStatus == OrderStatus.Open, "not open");
        orderStatus = OrderStatus.Filled;
    }

    function goLive() external onlyAdmin {
        require(_marketState == MarketState.Pending, "not pending");
        _marketState = MarketState.Live;
    }

    function settle() external onlyAdmin {
        require(_marketState == MarketState.Live, "not live");
        _marketState = MarketState.Settled;
    }
}
"""

_EXT_CALL_CONTRACT = """\
pragma solidity ^0.8.0;

contract Bridge {
    enum BridgeState { Idle, Pending, Completed }
    BridgeState public state;

    function initBridge() external {
        require(state == BridgeState.Idle, "not idle");
        oracle.requestData();
        state = BridgeState.Pending;
    }

    function completeBridge() external {
        require(state == BridgeState.Pending, "not pending");
        if (block.timestamp > deadline) {
            revert("too late");
        }
        state = BridgeState.Completed;
    }
}
"""

_IF_GUARD_CONTRACT = """\
pragma solidity ^0.8.0;

contract Vault {
    enum VaultState { Open, Locked, Emergency }
    VaultState public vaultState;

    function lock() external {
        if (vaultState == VaultState.Open) {
            vaultState = VaultState.Locked;
        }
    }

    function emergency() external {
        vaultState = VaultState.Emergency;
    }
}
"""


@pytest.fixture
def basic_repo(tmp_path: Path) -> Path:
    """Repo with one contract and one state enum."""
    contracts = tmp_path / "contracts"
    contracts.mkdir()
    (contracts / "Auction.sol").write_text(_BASIC_CONTRACT)
    return tmp_path


@pytest.fixture
def two_enum_repo(tmp_path: Path) -> Path:
    contracts = tmp_path / "contracts"
    contracts.mkdir()
    (contracts / "Market.sol").write_text(_TWO_ENUM_CONTRACT)
    return tmp_path


@pytest.fixture
def ext_call_repo(tmp_path: Path) -> Path:
    contracts = tmp_path / "contracts"
    contracts.mkdir()
    (contracts / "Bridge.sol").write_text(_EXT_CALL_CONTRACT)
    return tmp_path


@pytest.fixture
def if_guard_repo(tmp_path: Path) -> Path:
    contracts = tmp_path / "contracts"
    contracts.mkdir()
    (contracts / "Vault.sol").write_text(_IF_GUARD_CONTRACT)
    return tmp_path


@pytest.fixture
def empty_repo(tmp_path: Path) -> Path:
    return tmp_path


@pytest.fixture
def no_enum_repo(tmp_path: Path) -> Path:
    contracts = tmp_path / "contracts"
    contracts.mkdir()
    (contracts / "NoEnum.sol").write_text("pragma solidity ^0.8.0;\ncontract Empty {}\n")
    return tmp_path


# ── File collection ────────────────────────────────────────────────────────


class TestCollectSolFiles:
    def test_finds_files(self, basic_repo: Path):
        files = _collect_sol_files(basic_repo)
        assert len(files) == 1
        assert files[0].name == "Auction.sol"

    def test_empty_repo(self, empty_repo: Path):
        assert _collect_sol_files(empty_repo) == []

    def test_excludes_test_files(self, tmp_path: Path):
        contracts = tmp_path / "contracts"
        contracts.mkdir()
        (contracts / "Good.sol").write_text("contract Good {}")
        test_dir = tmp_path / "test"
        test_dir.mkdir()
        (test_dir / "Bad.t.sol").write_text("contract Test {}")
        files = _collect_sol_files(tmp_path)
        names = [f.name for f in files]
        assert "Good.sol" in names
        assert "Bad.t.sol" not in names

    def test_excludes_lib(self, tmp_path: Path):
        lib = tmp_path / "lib" / "dep"
        lib.mkdir(parents=True)
        (lib / "Dep.sol").write_text("contract Dep {}")
        src = tmp_path / "src"
        src.mkdir()
        (src / "Main.sol").write_text("contract Main {}")
        files = _collect_sol_files(tmp_path)
        names = [f.name for f in files]
        assert "Main.sol" in names
        assert "Dep.sol" not in names


# ── Pass 1: Enum discovery ─────────────────────────────────────────────────


class TestDiscoverEnums:
    def test_basic_enum(self, basic_repo: Path):
        files = _collect_sol_files(basic_repo)
        enums = _discover_enums(files, basic_repo)
        assert len(enums) == 1
        e = enums[0]
        assert e["name"] == "Status"
        assert e["members"] == ["Created", "Active", "Paused", "Closed"]
        assert e["contract"] == "Auction"

    def test_two_enums(self, two_enum_repo: Path):
        files = _collect_sol_files(two_enum_repo)
        enums = _discover_enums(files, two_enum_repo)
        assert len(enums) == 2
        names = {e["name"] for e in enums}
        assert names == {"OrderStatus", "MarketState"}

    def test_empty(self, no_enum_repo: Path):
        files = _collect_sol_files(no_enum_repo)
        enums = _discover_enums(files, no_enum_repo)
        assert enums == []


# ── Pass 2: State variable discovery ───────────────────────────────────────


class TestDiscoverStateVars:
    def test_basic_var(self, basic_repo: Path):
        files = _collect_sol_files(basic_repo)
        enums = _discover_enums(files, basic_repo)
        enum_names = {e["name"] for e in enums}
        svars = _discover_state_vars(files, basic_repo, enum_names)
        assert len(svars) == 1
        assert svars[0]["varName"] == "status"
        assert svars[0]["enumName"] == "Status"

    def test_two_vars(self, two_enum_repo: Path):
        files = _collect_sol_files(two_enum_repo)
        enums = _discover_enums(files, two_enum_repo)
        enum_names = {e["name"] for e in enums}
        svars = _discover_state_vars(files, two_enum_repo, enum_names)
        var_names = {sv["varName"] for sv in svars}
        assert "orderStatus" in var_names
        assert "_marketState" in var_names


# ── Pass 3: Transition extraction ──────────────────────────────────────────


class TestExtractTransitions:
    def test_basic_transitions(self, basic_repo: Path):
        files = _collect_sol_files(basic_repo)
        enums = _discover_enums(files, basic_repo)
        enum_names = {e["name"] for e in enums}
        svars = _discover_state_vars(files, basic_repo, enum_names)
        var_names = {sv["varName"] for sv in svars}
        trans = _extract_transitions(files, basic_repo, var_names, enum_names)
        assert len(trans) >= 4  # start, pause, resume, close, emergencyClose
        to_states = {t["toState"] for t in trans}
        assert "Active" in to_states
        assert "Paused" in to_states
        assert "Closed" in to_states

    def test_functions_captured(self, basic_repo: Path):
        files = _collect_sol_files(basic_repo)
        enums = _discover_enums(files, basic_repo)
        enum_names = {e["name"] for e in enums}
        svars = _discover_state_vars(files, basic_repo, enum_names)
        var_names = {sv["varName"] for sv in svars}
        trans = _extract_transitions(files, basic_repo, var_names, enum_names)
        funcs = {t["function"] for t in trans}
        assert "start" in funcs
        assert "pause" in funcs
        assert "close" in funcs

    def test_external_call_detected(self, ext_call_repo: Path):
        files = _collect_sol_files(ext_call_repo)
        enums = _discover_enums(files, ext_call_repo)
        enum_names = {e["name"] for e in enums}
        svars = _discover_state_vars(files, ext_call_repo, enum_names)
        var_names = {sv["varName"] for sv in svars}
        trans = _extract_transitions(files, ext_call_repo, var_names, enum_names)
        init_trans = [t for t in trans if t["function"] == "initBridge"]
        assert len(init_trans) >= 1
        assert init_trans[0]["hasExternalCall"] is True

    def test_timestamp_detected(self, ext_call_repo: Path):
        files = _collect_sol_files(ext_call_repo)
        enums = _discover_enums(files, ext_call_repo)
        enum_names = {e["name"] for e in enums}
        svars = _discover_state_vars(files, ext_call_repo, enum_names)
        var_names = {sv["varName"] for sv in svars}
        trans = _extract_transitions(files, ext_call_repo, var_names, enum_names)
        complete_trans = [t for t in trans if t["function"] == "completeBridge"]
        assert len(complete_trans) >= 1
        assert complete_trans[0]["hasTimestamp"] is True


# ── Pass 4: Guard extraction ──────────────────────────────────────────────


class TestExtractGuards:
    def test_require_guards(self, basic_repo: Path):
        files = _collect_sol_files(basic_repo)
        enums = _discover_enums(files, basic_repo)
        svars = _discover_state_vars(files, basic_repo, {e["name"] for e in enums})
        var_names = {sv["varName"] for sv in svars}
        guards = _extract_guards(files, basic_repo, var_names)
        assert len(guards) >= 2
        guard_states = {g["fromState"] for g in guards}
        assert "Created" in guard_states
        assert "Paused" in guard_states

    def test_if_guard(self, if_guard_repo: Path):
        files = _collect_sol_files(if_guard_repo)
        enums = _discover_enums(files, if_guard_repo)
        svars = _discover_state_vars(files, if_guard_repo, {e["name"] for e in enums})
        var_names = {sv["varName"] for sv in svars}
        guards = _extract_guards(files, if_guard_repo, var_names)
        if_guards = [g for g in guards if g["type"] == "if-check"]
        assert len(if_guards) >= 1
        assert if_guards[0]["fromState"] == "Open"


# ── Pass 5: Modifier guard detection ──────────────────────────────────────


class TestExtractModifierGuards:
    def test_modifier_guard(self, basic_repo: Path):
        files = _collect_sol_files(basic_repo)
        enums = _discover_enums(files, basic_repo)
        svars = _discover_state_vars(files, basic_repo, {e["name"] for e in enums})
        var_names = {sv["varName"] for sv in svars}
        mod_guards = _extract_modifier_guards(files, basic_repo, var_names)
        assert "onlyActive" in mod_guards
        assert mod_guards["onlyActive"] == "Active"


# ── Graph assembly ─────────────────────────────────────────────────────────


class TestAssembleMachines:
    def test_basic_assembly(self, basic_repo: Path):
        files = _collect_sol_files(basic_repo)
        enums = _discover_enums(files, basic_repo)
        enum_names = {e["name"] for e in enums}
        svars = _discover_state_vars(files, basic_repo, enum_names)
        var_names = {sv["varName"] for sv in svars}
        trans = _extract_transitions(files, basic_repo, var_names, enum_names)
        guards = _extract_guards(files, basic_repo, var_names)
        mod_guards = _extract_modifier_guards(files, basic_repo, var_names)
        machines = _assemble_machines(enums, svars, trans, guards, mod_guards)
        assert len(machines) == 1
        sm = machines[0]
        assert sm.enumName == "Status"
        assert sm.entryState == "Created"
        assert len(sm.transitions) >= 4

    def test_two_machines(self, two_enum_repo: Path):
        files = _collect_sol_files(two_enum_repo)
        enums = _discover_enums(files, two_enum_repo)
        enum_names = {e["name"] for e in enums}
        svars = _discover_state_vars(files, two_enum_repo, enum_names)
        var_names = {sv["varName"] for sv in svars}
        trans = _extract_transitions(files, two_enum_repo, var_names, enum_names)
        guards = _extract_guards(files, two_enum_repo, var_names)
        mod_guards = _extract_modifier_guards(files, two_enum_repo, var_names)
        machines = _assemble_machines(enums, svars, trans, guards, mod_guards)
        assert len(machines) == 2
        names = {sm.enumName for sm in machines}
        assert names == {"OrderStatus", "MarketState"}


# ── Analysis A1: Unguarded transitions ─────────────────────────────────────


class TestAnalyzeUnguardedTransitions:
    def test_detects_unguarded(self):
        sm = StateMachine(
            enumName="S",
            enumMembers=["A", "B"],
            stateVariable="s",
            contract="C",
            transitions=[
                StateMachineTransition(fromState="", toState="B", function="doThing"),
            ],
        )
        risks = _analyze_unguarded_transitions([sm])
        assert len(risks) == 1
        assert risks[0].category == "unguarded-transition"

    def test_guarded_is_ok(self):
        sm = StateMachine(
            enumName="S",
            enumMembers=["A", "B"],
            stateVariable="s",
            contract="C",
            transitions=[
                StateMachineTransition(
                    fromState="A", toState="B", function="doThing",
                    guard="require(s == A)",
                ),
            ],
        )
        risks = _analyze_unguarded_transitions([sm])
        assert len(risks) == 0


# ── Analysis A2: Missing transitions ──────────────────────────────────────


class TestAnalyzeMissingTransitions:
    def test_unused_state(self):
        sm = StateMachine(
            enumName="S",
            enumMembers=["A", "B", "C"],
            stateVariable="s",
            contract="X",
            entryState="A",
            transitions=[
                StateMachineTransition(fromState="A", toState="B", function="f1"),
            ],
        )
        risks = _analyze_missing_transitions([sm])
        cats = {r.category for r in risks}
        assert "unused-state" in cats


# ── Analysis A3: Backward transitions ─────────────────────────────────────


class TestAnalyzeBackwardTransitions:
    def test_backward(self):
        sm = StateMachine(
            enumName="S",
            enumMembers=["A", "B", "C"],
            stateVariable="s",
            contract="X",
            transitions=[
                StateMachineTransition(fromState="C", toState="A", function="reset"),
            ],
        )
        risks = _analyze_backward_transitions([sm])
        assert len(risks) == 1
        assert risks[0].category == "backward-transition"
        assert "C" in risks[0].fromState
        assert "A" in risks[0].toState

    def test_forward_is_ok(self):
        sm = StateMachine(
            enumName="S",
            enumMembers=["A", "B"],
            stateVariable="s",
            contract="X",
            transitions=[
                StateMachineTransition(fromState="A", toState="B", function="go"),
            ],
        )
        risks = _analyze_backward_transitions([sm])
        assert len(risks) == 0


# ── Analysis A4: Access control ────────────────────────────────────────────


class TestAnalyzeAccessControl:
    def test_no_access_flagged(self):
        sm = StateMachine(
            enumName="S",
            enumMembers=["A", "B"],
            stateVariable="s",
            contract="X",
            transitions=[
                StateMachineTransition(fromState="A", toState="B", function="f", accessRole=""),
            ],
        )
        risks = _analyze_access_control([sm])
        assert len(risks) == 1
        assert risks[0].category == "no-access-control"

    def test_has_access_ok(self):
        sm = StateMachine(
            enumName="S",
            enumMembers=["A", "B"],
            stateVariable="s",
            contract="X",
            transitions=[
                StateMachineTransition(
                    fromState="A", toState="B", function="f",
                    accessRole="restricted",
                ),
            ],
        )
        risks = _analyze_access_control([sm])
        assert len(risks) == 0

    def test_constructor_and_initializer_not_flagged(self):
        # #970: constructors/initializers run once at deploy and are not
        # externally-callable transitions afterward — A4 must skip them.
        sm = StateMachine(
            enumName="S",
            enumMembers=["A", "B", "C"],
            stateVariable="s",
            contract="X",
            transitions=[
                StateMachineTransition(
                    fromState="", toState="A", function="constructor", accessRole=""),
                StateMachineTransition(
                    fromState="", toState="B", function="initialize", accessRole=""),
                StateMachineTransition(
                    fromState="", toState="C", function="__Vault_init", accessRole=""),
            ],
        )
        assert _analyze_access_control([sm]) == []

    def test_pausable_only_setter_still_flagged(self, tmp_path: Path):
        # #970: whenNotPaused gates *when* not *who* — a permissionless-but-
        # pausable setter must still surface its A4 no-access-control finding.
        contracts = tmp_path / "contracts"
        contracts.mkdir()
        (contracts / "Vault.sol").write_text("""\
pragma solidity ^0.8.0;
contract Vault {
    enum Status { Active, Frozen }
    Status public status;
    function freeze() external whenNotPaused {
        status = Status.Frozen;
    }
}
""")
        report = run_state_machine_analysis(tmp_path)
        a4 = [r for r in report.risks
              if r.category == "no-access-control" and r.function == "freeze"]
        assert a4, "pausable-but-permissionless setter must surface an A4 finding"


# ── Analysis A5: Temporal ordering ─────────────────────────────────────────


class TestAnalyzeTemporalOrdering:
    def test_timestamp_flagged(self):
        sm = StateMachine(
            enumName="S",
            enumMembers=["A", "B"],
            stateVariable="s",
            contract="X",
            transitions=[
                StateMachineTransition(fromState="A", toState="B", function="f"),
            ],
        )
        raw = [{"contract": "X", "function": "f", "hasTimestamp": True}]
        risks = _analyze_temporal_ordering([sm], raw)
        assert len(risks) == 1
        assert risks[0].category == "temporal-ordering"

    def test_same_name_function_in_other_contract_not_cross_attributed(self):
        # Two contracts in one file each with a `f`; only Y's f has a timestamp.
        sm_x = StateMachine(enumName="S", enumMembers=["A", "B"], stateVariable="s",
                            contract="X", file="a.sol",
                            transitions=[StateMachineTransition(fromState="A", toState="B", function="f")])
        raw = [{"contract": "Y", "function": "f", "file": "a.sol", "hasTimestamp": True}]
        risks = _analyze_temporal_ordering([sm_x], raw)
        assert risks == []  # X.f must not inherit Y.f's timestamp flag


# ── Analysis A6: Cross-contract coupling ───────────────────────────────────


class TestAnalyzeCrossContractCoupling:
    def test_ext_call_flagged(self):
        sm = StateMachine(
            enumName="S",
            enumMembers=["A", "B"],
            stateVariable="s",
            contract="X",
            transitions=[
                StateMachineTransition(fromState="A", toState="B", function="f"),
            ],
        )
        raw = [{"contract": "X", "function": "f", "hasExternalCall": True}]
        risks = _analyze_cross_contract_coupling([sm], raw)
        assert len(risks) == 1
        assert risks[0].category == "cross-contract-coupling"

    def test_same_name_function_in_other_contract_not_cross_attributed(self):
        sm_x = StateMachine(enumName="S", enumMembers=["A", "B"], stateVariable="s",
                            contract="X", file="a.sol",
                            transitions=[StateMachineTransition(fromState="A", toState="B", function="f")])
        raw = [{"contract": "Y", "function": "f", "file": "a.sol", "hasExternalCall": True}]
        risks = _analyze_cross_contract_coupling([sm_x], raw)
        assert risks == []  # X.f must not inherit Y.f's external-call flag


# ── Mermaid diagram ────────────────────────────────────────────────────────


class TestGenerateMermaid:
    def test_basic_diagram(self):
        sm = StateMachine(
            enumName="Status",
            enumMembers=["A", "B", "C"],
            stateVariable="s",
            contract="Foo",
            entryState="A",
            terminalStates=["C"],
            transitions=[
                StateMachineTransition(fromState="A", toState="B", function="go"),
                StateMachineTransition(fromState="B", toState="C", function="done"),
            ],
        )
        mermaid = _generate_mermaid(sm)
        assert "stateDiagram-v2" in mermaid
        assert "[*] --> A" in mermaid
        assert "A --> B : go" in mermaid
        assert "B --> C : done" in mermaid
        assert "C --> [*]" in mermaid

    def test_guard_label(self):
        sm = StateMachine(
            enumName="S",
            enumMembers=["A", "B"],
            stateVariable="s",
            contract="X",
            entryState="A",
            transitions=[
                StateMachineTransition(
                    fromState="A", toState="B", function="go",
                    guard="require(s == A)",
                ),
            ],
        )
        mermaid = _generate_mermaid(sm)
        assert "[require(s == A)]" in mermaid


# ── Full orchestrator ──────────────────────────────────────────────────────


class TestRunStateMachineAnalysis:
    def test_basic_run(self, basic_repo: Path):
        report = run_state_machine_analysis(basic_repo)
        assert isinstance(report, StateMachineReport)
        assert report.totalEnumsFound == 1
        assert report.totalTransitionsExtracted >= 4
        assert len(report.machines) == 1
        assert len(report.diagrams) == 1
        assert len(report.risks) > 0

    def test_two_enum_run(self, two_enum_repo: Path):
        report = run_state_machine_analysis(two_enum_repo)
        assert report.totalEnumsFound == 2
        assert len(report.machines) == 2

    def test_empty_repo(self, empty_repo: Path):
        report = run_state_machine_analysis(empty_repo)
        assert report.totalEnumsFound == 0
        assert report.machines == []

    def test_no_enum_repo(self, no_enum_repo: Path):
        report = run_state_machine_analysis(no_enum_repo)
        assert report.totalEnumsFound == 0

    def test_to_dict(self, basic_repo: Path):
        report = run_state_machine_analysis(basic_repo)
        d = report.to_dict()
        assert "machines" in d
        assert "risks" in d
        assert "diagrams" in d
        assert isinstance(d["machines"], list)
        assert isinstance(d["risks"], list)

    def test_output_dir(self, basic_repo: Path, tmp_path: Path):
        out = tmp_path / "output"
        out.mkdir()
        run_state_machine_analysis(basic_repo, output_dir=out)
        raw = out / "raw" / "state-machine-analysis.txt"
        assert raw.exists()
        content = raw.read_text()
        assert "Auction" in content

    def test_ext_call_risks(self, ext_call_repo: Path):
        report = run_state_machine_analysis(ext_call_repo)
        cats = {r.category for r in report.risks}
        assert "cross-contract-coupling" in cats
        assert "temporal-ordering" in cats

    def test_unguarded_detected(self, basic_repo: Path):
        report = run_state_machine_analysis(basic_repo)
        # emergencyClose has no guard and no access control
        unguarded = [r for r in report.risks if r.category == "unguarded-transition"]
        assert len(unguarded) >= 1

    def test_if_guard_works(self, if_guard_repo: Path):
        report = run_state_machine_analysis(if_guard_repo)
        # lock() has if-guard — should still find emergency() as unguarded
        unguarded = [r for r in report.risks if r.category == "unguarded-transition"]
        assert any("emergency" in r.function for r in unguarded)

    def test_backward_transition(self, basic_repo: Path):
        report = run_state_machine_analysis(basic_repo)
        # resume: Paused → Active is backward (Active=1, Paused=2)
        backward = [r for r in report.risks if r.category == "backward-transition"]
        assert len(backward) >= 1


# ── Model tests ────────────────────────────────────────────────────────────


class TestModels:
    def test_transition_defaults(self):
        t = StateMachineTransition()
        assert t.fromState == ""
        assert t.toState == ""
        assert t.line == 0

    def test_risk_defaults(self):
        r = StateMachineRisk()
        assert r.category == ""
        assert r.severity == ""

    def test_machine_defaults(self):
        sm = StateMachine()
        assert sm.enumMembers == []
        assert sm.transitions == []
        assert sm.terminalStates == []
        assert sm.unreachableStates == []

    def test_report_to_dict(self):
        r = StateMachineReport(totalEnumsFound=3, notes="test")
        d = r.to_dict()
        assert d["totalEnumsFound"] == 3
        assert d["notes"] == "test"
        assert d["machines"] == []


# ── Constructor / receive / fallback ───────────────────────────────────────

_CONSTRUCTOR_CONTRACT = """\
pragma solidity ^0.8.0;

contract Token {
    enum Phase { Uninitialized, Active, Paused }
    Phase public phase;

    constructor() {
        phase = Phase.Active;
    }

    function pause() external onlyOwner {
        require(phase == Phase.Active, "not active");
        phase = Phase.Paused;
    }
}
"""


class TestConstructorSupport:
    def test_constructor_transition_detected(self, tmp_path: Path):
        contracts = tmp_path / "contracts"
        contracts.mkdir()
        (contracts / "Token.sol").write_text(_CONSTRUCTOR_CONTRACT)
        report = run_state_machine_analysis(tmp_path)
        assert report.totalEnumsFound == 1
        funcs = {t.function for t in report.machines[0].transitions}
        assert "constructor" in funcs

    def test_constructor_sets_entry(self, tmp_path: Path):
        contracts = tmp_path / "contracts"
        contracts.mkdir()
        (contracts / "Token.sol").write_text(_CONSTRUCTOR_CONTRACT)
        report = run_state_machine_analysis(tmp_path)
        sm = report.machines[0]
        # Constructor sets to Active, and there is a guard from Active
        active_targets = [t for t in sm.transitions if t.toState == "Active"]
        assert len(active_targets) >= 1


# ── Negative require guards ───────────────────────────────────────────────

_NEG_GUARD_CONTRACT = """\
pragma solidity ^0.8.0;

contract Escrow {
    enum EscrowState { Open, Locked, Released, Refunded }
    EscrowState public state;

    function lock() external {
        require(state != EscrowState.Locked, "already locked");
        state = EscrowState.Locked;
    }

    function release() external onlyOwner {
        require(state == EscrowState.Locked, "not locked");
        state = EscrowState.Released;
    }

    function refund() external onlyOwner {
        require(state == EscrowState.Locked, "not locked");
        state = EscrowState.Refunded;
    }
}
"""


class TestNegativeGuards:
    def test_neg_guard_detected(self, tmp_path: Path):
        contracts = tmp_path / "contracts"
        contracts.mkdir()
        (contracts / "Escrow.sol").write_text(_NEG_GUARD_CONTRACT)
        files = _collect_sol_files(tmp_path)
        enums = _discover_enums(files, tmp_path)
        svars = _discover_state_vars(files, tmp_path, {e["name"] for e in enums})
        var_names = {sv["varName"] for sv in svars}
        guards = _extract_guards(files, tmp_path, var_names)
        neg_guards = [g for g in guards if g["type"] == "require-neg"]
        assert len(neg_guards) >= 1
        assert neg_guards[0]["fromState"] == "Locked"


# ── Terminal and unreachable state correctness ─────────────────────────────


class TestTerminalStates:
    def test_closed_is_terminal(self, basic_repo: Path):
        report = run_state_machine_analysis(basic_repo)
        sm = report.machines[0]
        # Closed has incoming but no outgoing → terminal
        assert "Closed" in sm.terminalStates

    def test_entry_not_terminal(self, basic_repo: Path):
        report = run_state_machine_analysis(basic_repo)
        sm = report.machines[0]
        assert "Created" not in sm.terminalStates


class TestUnreachableStates:
    def test_no_unreachable_in_basic(self, basic_repo: Path):
        report = run_state_machine_analysis(basic_repo)
        sm = report.machines[0]
        # All states have transitions (Created→Active, Active→Paused/Closed, Paused→Active)
        assert sm.unreachableStates == []


# ── Missing outgoing transition ────────────────────────────────────────────


class TestMissingOutgoingTransition:
    def test_dead_end_detected(self):
        sm = StateMachine(
            enumName="S",
            enumMembers=["A", "B", "C", "D"],
            stateVariable="s",
            contract="X",
            entryState="A",
            terminalStates=[],  # No declared terminals
            transitions=[
                StateMachineTransition(fromState="A", toState="B", function="f1"),
                StateMachineTransition(fromState="B", toState="C", function="f2"),
                # C has incoming but no outgoing, D has nothing
            ],
        )
        risks = _analyze_missing_transitions([sm])
        cats = {(r.category, r.fromState) for r in risks}
        assert ("missing-outgoing-transition", "C") in cats
        assert ("unused-state", "D") in cats


# ── Modifier guard propagation ─────────────────────────────────────────────


class TestModifierGuardPropagation:
    def test_modifier_guard_flows_to_transition(self, basic_repo: Path):
        """pause() uses onlyActive modifier → transition should have modifierGuard."""
        report = run_state_machine_analysis(basic_repo)
        sm = report.machines[0]
        pause_trans = [t for t in sm.transitions if t.function == "pause"]
        assert len(pause_trans) >= 1
        t = pause_trans[0]
        assert t.modifierGuard != ""
        assert "Active" in t.modifierGuard

    def test_modifier_guard_sets_fromState(self, basic_repo: Path):
        """When a function has no inline require but has a modifier guard, fromState should be set."""
        report = run_state_machine_analysis(basic_repo)
        sm = report.machines[0]
        pause_trans = [t for t in sm.transitions if t.function == "pause"]
        if pause_trans:
            t = pause_trans[0]
            assert t.fromState != "" or t.modifierGuard != ""

    def test_guarded_via_modifier_not_reported_unguarded(self, basic_repo: Path):
        """Modifier-guarded transitions should NOT appear in unguarded analysis."""
        report = run_state_machine_analysis(basic_repo)
        sm = report.machines[0]
        unguarded = _analyze_unguarded_transitions([sm])
        unguarded_funcs = {r.function for r in unguarded}
        # pause and close use onlyActive modifier
        assert "pause" not in unguarded_funcs
        assert "close" not in unguarded_funcs


# ── Graph enrichment ──────────────────────────────────────────────────────


class TestEnrichFromGraph:
    def test_marks_external_call(self):
        raw = [{"function": "foo", "hasExternalCall": False}]
        ga = {
            "callGraph": {
                "crossContractChains": [
                    [{"function": "foo", "contract": "A"}, {"function": "bar", "contract": "B"}],
                ],
            },
        }
        _enrich_from_graph(raw, ga)
        assert raw[0]["hasExternalCall"] is True

    def test_no_match_unchanged(self):
        raw = [{"function": "baz", "hasExternalCall": False}]
        ga = {
            "callGraph": {
                "crossContractChains": [
                    [{"function": "foo", "contract": "A"}],
                ],
            },
        }
        _enrich_from_graph(raw, ga)
        assert raw[0]["hasExternalCall"] is False

    def test_flat_fallback(self):
        raw = [{"function": "foo", "hasExternalCall": False}]
        ga = {
            "crossContractChains": [
                [{"function": "foo", "contract": "A"}],
            ],
        }
        _enrich_from_graph(raw, ga)
        assert raw[0]["hasExternalCall"] is True

    def test_empty_graph(self):
        raw = [{"function": "foo", "hasExternalCall": False}]
        _enrich_from_graph(raw, {})
        assert raw[0]["hasExternalCall"] is False

    def test_graph_analysis_wired_in_orchestrator(self, basic_repo: Path):
        ga = {
            "callGraph": {
                "crossContractChains": [
                    [{"function": "start", "contract": "Auction"}],
                ],
            },
        }
        report = run_state_machine_analysis(basic_repo, graph_analysis=ga)
        # start should now be flagged as cross-contract coupling
        coupling = [r for r in report.risks if r.category == "cross-contract-coupling"]
        funcs = {r.function for r in coupling}
        assert "start" in funcs


# ── Mermaid dedup ──────────────────────────────────────────────────────────


class TestMermaidDedup:
    def test_duplicate_edges_deduped(self):
        sm = StateMachine(
            enumName="S",
            enumMembers=["A", "B"],
            stateVariable="s",
            contract="X",
            entryState="A",
            transitions=[
                StateMachineTransition(fromState="A", toState="B", function="go"),
                StateMachineTransition(fromState="A", toState="B", function="go"),
            ],
        )
        mermaid = _generate_mermaid(sm)
        assert mermaid.count("A --> B : go") == 1


# ── Library / abstract contract enums ──────────────────────────────────────


class TestLibraryEnums:
    def test_library_enum(self, tmp_path: Path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Lib.sol").write_text("""\
pragma solidity ^0.8.0;
library StateLib {
    enum Status { None, Active, Done }
}
""")
        files = _collect_sol_files(tmp_path)
        enums = _discover_enums(files, tmp_path)
        assert len(enums) == 1
        assert enums[0]["contract"] == "StateLib"

    def test_abstract_contract_enum(self, tmp_path: Path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Base.sol").write_text("""\
pragma solidity ^0.8.0;
abstract contract Base {
    enum Phase { Init, Running, Stopped }
}
""")
        files = _collect_sol_files(tmp_path)
        enums = _discover_enums(files, tmp_path)
        assert len(enums) == 1
        assert enums[0]["contract"] == "Base"


# ── Threat outputs integration ─────────────────────────────────────────────


class TestThreatOutputsIntegration:
    def test_state_machine_hypotheses(self):
        from audit_core.phases.p2_threat_modeling.threat_outputs import (
            _generate_state_machine_hypotheses,
        )

        sm = {
            "risks": [
                {
                    "category": "unguarded-transition",
                    "function": "doThing",
                    "description": "No guard",
                    "severity": "medium",
                },
                {
                    "category": "no-access-control",
                    "function": "setAdmin",
                    "description": "No access",
                    "severity": "high",
                },
            ],
        }
        hypos = _generate_state_machine_hypotheses(sm)
        assert len(hypos) == 2
        assert hypos[0].riskCluster == "state-machine"
        assert "doThing" in hypos[0].hypothesis
        assert "fuzz" in hypos[0].testStrategy

    def test_empty_state_machine(self):
        from audit_core.phases.p2_threat_modeling.threat_outputs import (
            _generate_state_machine_hypotheses,
        )

        assert _generate_state_machine_hypotheses({}) == []


# ── Scenario harness integration ───────────────────────────────────────────


class TestHarnessIntegration:
    def test_state_machine_harnesses(self):
        from audit_core.models import ScenarioHarnessInput
        from audit_core.phases.p2_threat_modeling.scenario_harness_generator import (
            _gen_from_state_machine,
        )

        artifacts = [
            {
                "risks": [
                    {
                        "category": "unguarded-transition",
                        "severity": "medium",
                        "function": "emergencyClose",
                        "contract": "Auction",
                        "fromState": "*",
                        "toState": "Closed",
                        "description": "No guard on emergencyClose",
                    },
                    {
                        "category": "no-access-control",
                        "severity": "high",
                        "function": "setAdmin",
                        "contract": "Auction",
                        "fromState": "Active",
                        "toState": "Paused",
                        "description": "No access control",
                    },
                ],
            },
        ]
        inp = ScenarioHarnessInput(framework="foundry")
        harnesses = _gen_from_state_machine(artifacts, inp)
        assert len(harnesses) == 2
        assert harnesses[0].category == "state-machine"
        assert harnesses[0].sourcePhase == "state-machine-analysis"
        assert harnesses[0].framework == "foundry"
        assert "emergencyClose" in harnesses[0].title

    def test_empty_artifacts(self):
        from audit_core.models import ScenarioHarnessInput
        from audit_core.phases.p2_threat_modeling.scenario_harness_generator import (
            _gen_from_state_machine,
        )

        assert _gen_from_state_machine([], ScenarioHarnessInput()) == []
        assert _gen_from_state_machine([{}], ScenarioHarnessInput()) == []


# ── Extraction-correctness regressions (#984, #985, #986) ──────────────────


def _machines_for(repo: Path):
    files = _collect_sol_files(repo)
    enums = _discover_enums(files, repo)
    enum_names = {e["name"] for e in enums}
    svars = _discover_state_vars(files, repo, enum_names)
    var_names = {sv["varName"] for sv in svars}
    trans = _extract_transitions(files, repo, var_names, enum_names)
    guards = _extract_guards(files, repo, var_names)
    mod_guards = _extract_modifier_guards(files, repo, var_names)
    return _assemble_machines(enums, svars, trans, guards, mod_guards)


class TestStateMachineExtractionRegressions:
    def test_local_enum_var_not_a_transition(self, tmp_path):
        # #986: a local `Status s = Status.Active;` is not a state transition.
        c = tmp_path / "contracts"
        c.mkdir()
        (c / "C.sol").write_text(
            "pragma solidity ^0.8.0;\n"
            "contract C {\n"
            "    enum Status { Created, Active, Closed }\n"
            "    Status public status;\n"
            "    function go() external {\n"
            "        Status s = Status.Active;\n"
            "        status = Status.Closed;\n"
            "    }\n"
            "}\n"
        )
        files = _collect_sol_files(tmp_path)
        enums = _discover_enums(files, tmp_path)
        enum_names = {e["name"] for e in enums}
        svars = _discover_state_vars(files, tmp_path, enum_names)
        var_names = {sv["varName"] for sv in svars}
        trans = _extract_transitions(files, tmp_path, var_names, enum_names)
        assert all(t["varName"] == "status" for t in trans)
        assert any(t["toState"] == "Closed" for t in trans)
        assert not any(t["toState"] == "Active" for t in trans)

    def test_negative_guard_not_recorded_as_from_state(self, tmp_path):
        # #984: require(state != Paused) must not become fromState=Paused.
        c = tmp_path / "contracts"
        c.mkdir()
        (c / "C.sol").write_text(
            "pragma solidity ^0.8.0;\n"
            "contract C {\n"
            "    enum St { Open, Paused, Closed }\n"
            "    St public state;\n"
            "    function shut() external {\n"
            "        require(state != St.Paused, \"paused\");\n"
            "        state = St.Closed;\n"
            "    }\n"
            "}\n"
        )
        machines = _machines_for(tmp_path)
        assert len(machines) == 1
        closed = [t for t in machines[0].transitions if t.toState == "Closed"]
        assert closed
        t = closed[0]
        assert t.fromState != "Paused"
        assert "!=" in t.guard and "Paused" in t.guard

    def test_shared_enum_across_contracts_not_merged(self, tmp_path):
        # #985: two contracts sharing `enum Phase` yield two distinct machines.
        c = tmp_path / "contracts"
        c.mkdir()
        (c / "A.sol").write_text(
            "pragma solidity ^0.8.0;\n"
            "contract A {\n"
            "    enum Phase { Open, Settled }\n"
            "    Phase public phase;\n"
            "    function settleA() external { phase = Phase.Settled; }\n"
            "}\n"
        )
        (c / "B.sol").write_text(
            "pragma solidity ^0.8.0;\n"
            "contract B {\n"
            "    enum Phase { Open, Settled }\n"
            "    Phase public phase;\n"
            "    function settleB() external { phase = Phase.Settled; }\n"
            "}\n"
        )
        machines = _machines_for(tmp_path)
        assert {m.contract for m in machines} == {"A", "B"}
        by_contract = {m.contract: m for m in machines}
        a_funcs = {t.function for t in by_contract["A"].transitions}
        b_funcs = {t.function for t in by_contract["B"].transitions}
        assert "settleA" in a_funcs and "settleB" not in a_funcs
        assert "settleB" in b_funcs and "settleA" not in b_funcs


# ── Issue #1815 regressions ────────────────────────────────────────────────


def _write(repo: Path, name: str, body: str) -> None:
    c = repo / "contracts"
    c.mkdir(exist_ok=True)
    (c / name).write_text(body)


class TestModifierWindowOverrun:
    """HIGH: modifier-guard window must be brace-bounded to the modifier body,
    not bleed into the following function and invent a phantom state guard."""

    _SRC = """\
pragma solidity ^0.8.0;
contract Sale {
    enum Status { Created, Active, Closed }
    Status public status;
    address owner;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function activate() external onlyOwner {
        require(status == Status.Created, "bad");
        status = Status.Active;
    }

    function forceClose() external onlyOwner {
        status = Status.Closed;
    }
}
"""

    def test_access_modifier_gets_no_phantom_state(self, tmp_path: Path):
        # Before the fix the 500-char window ran past onlyOwner's `}` into
        # activate()'s `require(status == Status.Created)`, attributing
        # "Created" to onlyOwner.
        _write(tmp_path, "Sale.sol", self._SRC)
        files = _collect_sol_files(tmp_path)
        enums = _discover_enums(files, tmp_path)
        svars = _discover_state_vars(files, tmp_path, {e["name"] for e in enums})
        var_names = {sv["varName"] for sv in svars}
        mod_guards = _extract_modifier_guards(files, tmp_path, var_names)
        assert "onlyOwner" not in mod_guards

    def test_unguarded_transition_not_masked_by_phantom_modifier(self, tmp_path: Path):
        # forceClose() is genuinely unguarded; the phantom onlyOwner→Created
        # guard used to mask it as a false negative.
        _write(tmp_path, "Sale.sol", self._SRC)
        report = run_state_machine_analysis(tmp_path)
        unguarded = {r.function for r in report.risks
                     if r.category == "unguarded-transition"}
        assert "forceClose" in unguarded


class TestIfCheckNegation:
    """MEDIUM: `if (state != X)` must be recorded as a negated guard, not an
    inverted positive `== X` guard."""

    _SRC = """\
pragma solidity ^0.8.0;
contract Gate {
    enum St { Open, Active, Closed }
    St public state;

    function activate() external {
        if (state != St.Closed) {
            state = St.Active;
        }
    }
}
"""

    def test_neg_if_check_marked_negated(self, tmp_path: Path):
        _write(tmp_path, "Gate.sol", self._SRC)
        files = _collect_sol_files(tmp_path)
        enums = _discover_enums(files, tmp_path)
        svars = _discover_state_vars(files, tmp_path, {e["name"] for e in enums})
        var_names = {sv["varName"] for sv in svars}
        guards = _extract_guards(files, tmp_path, var_names)
        if_guards = [g for g in guards if g["type"] == "if-check"]
        assert len(if_guards) == 1
        assert if_guards[0]["negated"] is True

    def test_neg_if_check_no_positive_from_state_or_backward(self, tmp_path: Path):
        _write(tmp_path, "Gate.sol", self._SRC)
        machines = _machines_for(tmp_path)
        assert len(machines) == 1
        t = [t for t in machines[0].transitions if t.toState == "Active"][0]
        # Must not claim fromState == Closed (the opposite of `!= Closed`).
        assert t.fromState != "Closed"
        assert "!=" in t.guard and "Closed" in t.guard
        report = run_state_machine_analysis(tmp_path)
        # No fabricated Closed→Active backward transition.
        assert not [r for r in report.risks
                    if r.category == "backward-transition"]

    def test_positive_if_check_still_sets_from_state(self, if_guard_repo: Path):
        # Regression guard: `if (state == Open)` must still be a positive guard.
        files = _collect_sol_files(if_guard_repo)
        enums = _discover_enums(files, if_guard_repo)
        svars = _discover_state_vars(files, if_guard_repo, {e["name"] for e in enums})
        var_names = {sv["varName"] for sv in svars}
        guards = _extract_guards(files, if_guard_repo, var_names)
        pos = [g for g in guards if g["type"] == "if-check"]
        assert pos and pos[0]["negated"] is False
        assert pos[0]["fromState"] == "Open"


class TestInitializedStateVar:
    """MEDIUM: a state variable with an inline initializer must still be
    discovered (whole machine was dropped before), while an *initialized*
    enum-typed local must not be mistaken for a state variable."""

    _SRC = """\
pragma solidity ^0.8.0;
contract Sale {
    enum Status { Created, Active, Closed }
    Status public status = Status.Created;

    function go() external {
        Status tmp = Status.Active;
        require(status == Status.Created, "bad");
        status = Status.Closed;
    }
}
"""

    def test_initialized_state_var_discovered(self, tmp_path: Path):
        _write(tmp_path, "Sale.sol", self._SRC)
        files = _collect_sol_files(tmp_path)
        enums = _discover_enums(files, tmp_path)
        svars = _discover_state_vars(files, tmp_path, {e["name"] for e in enums})
        var_names = {sv["varName"] for sv in svars}
        # The contract-level `status` is discovered; the function-local `tmp`
        # (also initialized) is not.
        assert var_names == {"status"}

    def test_machine_not_dropped(self, tmp_path: Path):
        _write(tmp_path, "Sale.sol", self._SRC)
        report = run_state_machine_analysis(tmp_path)
        assert report.totalEnumsFound == 1
        assert len(report.machines) == 1
        sm = report.machines[0]
        assert sm.stateVariable == "status"
        to_states = {t.toState for t in sm.transitions}
        assert "Closed" in to_states
        # `tmp = Status.Active` is a local, not a transition.
        assert "Active" not in to_states


class TestExternalCallClassification:
    """MEDIUM: builtin/library member calls (abi.*, SafeMath.*) are not external
    cross-contract calls and must not raise A6; a real instance call still does."""

    _SRC = """\
pragma solidity ^0.8.0;
contract Mix {
    enum St { A, B, C }
    St public state;

    function libStuff() external {
        bytes memory d = abi.encode(state);
        uint256 z = SafeMath.add(1, 2);
        bytes memory e = string.concat("x", "y");
        state = St.B;
    }

    function realCall() external {
        oracle.ping();
        state = St.C;
    }
}
"""

    def test_helper_excludes_builtin_and_library(self):
        assert _has_external_call("bytes memory d = abi.encode(x, y);") is False
        assert _has_external_call("uint z = SafeMath.add(1, 2);") is False
        assert _has_external_call('string.concat("a", "b");') is False
        assert _has_external_call("Library.func(a);") is False

    def test_helper_flags_instance_and_cast_calls(self):
        assert _has_external_call("oracle.requestData();") is True
        assert _has_external_call("IERC20(addr).transfer(to, amt);") is True

    def test_transitions_external_flag(self, tmp_path: Path):
        _write(tmp_path, "Mix.sol", self._SRC)
        files = _collect_sol_files(tmp_path)
        enums = _discover_enums(files, tmp_path)
        svars = _discover_state_vars(files, tmp_path, {e["name"] for e in enums})
        var_names = {sv["varName"] for sv in svars}
        trans = _extract_transitions(files, tmp_path, var_names, {e["name"] for e in enums})
        by_func = {t["function"]: t for t in trans}
        assert by_func["libStuff"]["hasExternalCall"] is False
        assert by_func["realCall"]["hasExternalCall"] is True

    def test_a6_only_for_real_call(self, tmp_path: Path):
        _write(tmp_path, "Mix.sol", self._SRC)
        report = run_state_machine_analysis(tmp_path)
        coupling = {r.function for r in report.risks
                    if r.category == "cross-contract-coupling"}
        assert "realCall" in coupling
        assert "libStuff" not in coupling


class TestCrossContractSameNameScoping:
    """LOW: A5/A6 must key on (file, function) so a same-named function in a
    different contract doesn't inherit another's external-call/timestamp flag."""

    def test_a6_not_cross_attributed(self, tmp_path: Path):
        _write(tmp_path, "A.sol", """\
pragma solidity ^0.8.0;
contract A {
    enum St { Open, Settled }
    St public state;
    function settle() external {
        oracle.ping();
        state = St.Settled;
    }
}
""")
        _write(tmp_path, "B.sol", """\
pragma solidity ^0.8.0;
contract B {
    enum St { Open, Settled }
    St public state;
    function settle() external {
        state = St.Settled;
    }
}
""")
        report = run_state_machine_analysis(tmp_path)
        coupling_contracts = {r.contract for r in report.risks
                              if r.category == "cross-contract-coupling"}
        # Only A.settle() makes an external call; B.settle() must not inherit it.
        assert coupling_contracts == {"A"}

    def test_a5_not_cross_attributed(self, tmp_path: Path):
        _write(tmp_path, "A.sol", """\
pragma solidity ^0.8.0;
contract A {
    enum St { Open, Settled }
    St public state;
    function settle() external {
        if (block.timestamp > 0) { state = St.Settled; }
    }
}
""")
        _write(tmp_path, "B.sol", """\
pragma solidity ^0.8.0;
contract B {
    enum St { Open, Settled }
    St public state;
    function settle() external {
        state = St.Settled;
    }
}
""")
        report = run_state_machine_analysis(tmp_path)
        temporal_contracts = {r.contract for r in report.risks
                              if r.category == "temporal-ordering"}
        assert temporal_contracts == {"A"}


class TestEnrichFromGraphScoping:
    """LOW: graph enrichment must scope by (contract, function) when the
    transition carries a contract, not mark same-named functions everywhere."""

    def test_same_name_other_contract_not_marked(self):
        raw = [
            {"function": "update", "contract": "A", "hasExternalCall": False},
            {"function": "update", "contract": "B", "hasExternalCall": False},
        ]
        ga = {
            "callGraph": {
                "crossContractChains": [
                    [{"function": "update", "contract": "A"}],
                ],
            },
        }
        _enrich_from_graph(raw, ga)
        assert raw[0]["hasExternalCall"] is True
        assert raw[1]["hasExternalCall"] is False

    def test_contactless_step_still_matches_by_name(self):
        # A chain step without a contract still marks a same-named transition.
        raw = [{"function": "foo", "contract": "A", "hasExternalCall": False}]
        ga = {"callGraph": {"crossContractChains": [[{"function": "foo"}]]}}
        _enrich_from_graph(raw, ga)
        assert raw[0]["hasExternalCall"] is True


class TestCorrelateFilter:
    """LOW: correlate_state_machine_risks_with_triage must drop both `low`
    AND `info` — previously `info` slipped through."""

    def test_info_dropped_low_dropped_medium_kept(self):
        sm = {
            "risks": [
                {"category": "unused-state", "severity": "info",
                 "contract": "Foo", "function": ""},
                {"category": "missing-outgoing-transition", "severity": "low",
                 "contract": "Foo", "function": ""},
                {"category": "unguarded-transition", "severity": "medium",
                 "contract": "Foo", "function": "go"},
            ],
        }
        triage = {"confirmedLeads": [
            {"file": "src/Foo.sol", "detector": "slither", "line": 10, "reason": ""},
        ]}
        results = correlate_state_machine_risks_with_triage(sm, triage)
        sevs = {r["severity"] for r in results}
        assert sevs == {"medium"}
        assert len(results) == 1


class TestEnumMemberComments:
    """LOW: commas inside `//` / `/* */` comments must not create phantom
    enum members."""

    def test_commas_in_comments_ignored(self, tmp_path: Path):
        _write(tmp_path, "C.sol", """\
pragma solidity ^0.8.0;
contract C {
    enum Status {
        Created,   // first, the initial state
        Active,    /* live, running now */
        Closed
    }
    Status public status;
    function act() external { status = Status.Active; }
}
""")
        files = _collect_sol_files(tmp_path)
        enums = _discover_enums(files, tmp_path)
        assert len(enums) == 1
        assert enums[0]["members"] == ["Created", "Active", "Closed"]


def test_initialized_state_var_after_function_is_discovered(tmp_path):
    """Regression (#1815 re-review): an initialized enum state var declared AFTER
    a function must not be misclassified as a local (func-span overrun) and dropped."""
    from audit_core.phases.p2_threat_modeling.state_machine_analysis import (
        _discover_state_vars,
    )
    sol = tmp_path / "C.sol"
    sol.write_text(
        "enum St { A, B }\n"
        "contract C {\n"
        "    function f() public { uint256 x = 1; }\n"
        "    St public s = St.A;\n"
        "}\n"
    )
    svs = _discover_state_vars([sol], tmp_path, {"St"})
    assert any(sv.get("varName") == "s" for sv in svs)
