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
    _analyze_lifecycle_cycles,
    _analyze_missing_transitions,
    _analyze_permanent_lock,
    _analyze_self_transitions,
    _analyze_temporal_ordering,
    _analyze_unguarded_transitions,
    _analyze_unreachable_states,
    _assemble_machines,
    _collect_sol_files,
    _discover_enums,
    _discover_state_vars,
    _enrich_from_graph,
    _extract_guards,
    _extract_modifier_guards,
    _extract_transitions,
    _generate_mermaid,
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
        raw = [{"function": "f", "hasTimestamp": True}]
        risks = _analyze_temporal_ordering([sm], raw)
        assert len(risks) == 1
        assert risks[0].category == "temporal-ordering"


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
        raw = [{"function": "f", "hasExternalCall": True}]
        risks = _analyze_cross_contract_coupling([sm], raw)
        assert len(risks) == 1
        assert risks[0].category == "cross-contract-coupling"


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


# ── Analysis A7: Unreachable states ───────────────────────────────────────


class TestAnalyzeUnreachableStates:
    def test_unreachable_active_state(self):
        # Paused has an outgoing edge (resume) but nothing transitions into it.
        sm = StateMachine(
            enumName="S",
            enumMembers=["Setup", "Active", "Paused", "Closed"],
            stateVariable="s",
            contract="C",
            entryState="Setup",
            unreachableStates=["Paused"],
            transitions=[
                StateMachineTransition(fromState="Setup", toState="Active", function="open"),
                StateMachineTransition(fromState="Paused", toState="Active", function="resume"),
            ],
        )
        risks = _analyze_unreachable_states([sm])
        assert len(risks) == 1
        assert risks[0].category == "unreachable-state"
        assert risks[0].fromState == "Paused"

    def test_fully_unused_state_not_flagged_here(self):
        # A state with neither incoming nor outgoing is A2's job, not A7.
        sm = StateMachine(
            enumName="S",
            enumMembers=["Setup", "Active", "Ghost"],
            stateVariable="s",
            contract="C",
            entryState="Setup",
            unreachableStates=["Ghost"],
            transitions=[
                StateMachineTransition(fromState="Setup", toState="Active", function="open"),
            ],
        )
        assert _analyze_unreachable_states([sm]) == []


# ── Analysis A8: Unprivileged permanent lock ──────────────────────────────


class TestAnalyzePermanentLock:
    def test_unprivileged_terminal_transition_flagged(self):
        sm = StateMachine(
            enumName="S",
            enumMembers=["Active", "Closed"],
            stateVariable="s",
            contract="C",
            entryState="Active",
            terminalStates=["Closed"],
            transitions=[
                StateMachineTransition(
                    fromState="Active", toState="Closed",
                    function="emergencyClose", accessRole="",
                ),
            ],
        )
        risks = _analyze_permanent_lock([sm])
        assert len(risks) == 1
        assert risks[0].category == "unprivileged-permanent-lock"
        assert risks[0].severity == "high"

    def test_access_controlled_terminal_not_flagged(self):
        sm = StateMachine(
            enumName="S",
            enumMembers=["Active", "Closed"],
            stateVariable="s",
            contract="C",
            entryState="Active",
            terminalStates=["Closed"],
            transitions=[
                StateMachineTransition(
                    fromState="Active", toState="Closed",
                    function="close", accessRole="restricted",
                ),
            ],
        )
        assert _analyze_permanent_lock([sm]) == []

    def test_non_terminal_transition_not_flagged(self):
        sm = StateMachine(
            enumName="S",
            enumMembers=["Active", "Paused"],
            stateVariable="s",
            contract="C",
            entryState="Active",
            terminalStates=[],
            transitions=[
                StateMachineTransition(fromState="Active", toState="Paused", function="pause"),
            ],
        )
        assert _analyze_permanent_lock([sm]) == []


# ── Analysis A9: Self-transitions ─────────────────────────────────────────


class TestAnalyzeSelfTransitions:
    def test_self_loop_flagged(self):
        sm = StateMachine(
            enumName="S",
            enumMembers=["Active"],
            stateVariable="s",
            contract="C",
            transitions=[
                StateMachineTransition(fromState="Active", toState="Active", function="ping"),
            ],
        )
        risks = _analyze_self_transitions([sm])
        assert len(risks) == 1
        assert risks[0].category == "self-transition"

    def test_distinct_states_not_flagged(self):
        sm = StateMachine(
            enumName="S",
            enumMembers=["A", "B"],
            stateVariable="s",
            contract="C",
            transitions=[
                StateMachineTransition(fromState="A", toState="B", function="go"),
            ],
        )
        assert _analyze_self_transitions([sm]) == []


class TestNewAnalysesIntegration:
    def test_all_three_categories_from_run(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Sale.sol").write_text(
            "pragma solidity ^0.8.0;\n"
            "contract Sale {\n"
            "    enum Phase { Setup, Active, Paused, Closed }\n"
            "    Phase public phase;\n"
            "    address owner;\n"
            "    modifier onlyOwner(){ require(msg.sender==owner); _; }\n"
            "    function open() external onlyOwner { require(phase == Phase.Setup); phase = Phase.Active; }\n"
            "    function emergencyClose() external { phase = Phase.Closed; }\n"
            "    function ping() external { require(phase == Phase.Active); phase = Phase.Active; }\n"
            "    function resume() external onlyOwner { require(phase == Phase.Paused); phase = Phase.Active; }\n"
            "}\n"
        )
        report = run_state_machine_analysis(tmp_path)
        cats = {r.category for r in report.risks}
        assert "unprivileged-permanent-lock" in cats
        assert "self-transition" in cats
        assert "unreachable-state" in cats


# ── A10: Lifecycle cycles + true reachability (hub integration) ────────────


class TestLifecycleCycles:
    def test_two_state_cycle(self):
        sm = StateMachine(
            enumName="S",
            enumMembers=["Active", "Paused"],
            stateVariable="s",
            contract="C",
            entryState="Active",
            transitions=[
                StateMachineTransition(fromState="Active", toState="Paused", function="pause"),
                StateMachineTransition(fromState="Paused", toState="Active", function="resume"),
            ],
        )
        risks = _analyze_lifecycle_cycles([sm])
        assert len(risks) == 1
        assert risks[0].category == "lifecycle-cycle"
        assert set([risks[0].fromState, risks[0].toState]) == {"Active", "Paused"}

    def test_acyclic_lifecycle_no_cycle(self):
        sm = StateMachine(
            enumName="S",
            enumMembers=["A", "B", "C"],
            stateVariable="s",
            contract="C",
            entryState="A",
            transitions=[
                StateMachineTransition(fromState="A", toState="B", function="f"),
                StateMachineTransition(fromState="B", toState="C", function="g"),
            ],
        )
        assert _analyze_lifecycle_cycles([sm]) == []

    def test_wildcard_transition_does_not_fabricate_cycle(self):
        # An unguarded (empty from) transition to the entry must not create a
        # spurious cycle through the entry.
        sm = StateMachine(
            enumName="S",
            enumMembers=["Idle", "Busy"],
            stateVariable="s",
            contract="C",
            entryState="Idle",
            transitions=[
                StateMachineTransition(fromState="Idle", toState="Busy", function="start"),
                StateMachineTransition(fromState="", toState="Idle", function="reset"),
            ],
        )
        assert _analyze_lifecycle_cycles([sm]) == []


class TestTrueReachabilityIsland:
    def test_island_flagged_unreachable(self, tmp_path: Path):
        # Frozen<->Thawed are mutually linked (each has an incoming edge) but
        # unreachable from the entry (Setup) — the in-degree heuristic missed
        # this; true reachability catches it.
        src = tmp_path / "src"
        src.mkdir()
        (src / "C.sol").write_text(
            "pragma solidity ^0.8.0;\n"
            "contract C {\n"
            "    enum S { Setup, Active, Frozen, Thawed }\n"
            "    S public s;\n"
            "    function go() external { require(s==S.Setup); s = S.Active; }\n"
            "    function freeze() external { require(s==S.Thawed); s = S.Frozen; }\n"
            "    function thaw() external { require(s==S.Frozen); s = S.Thawed; }\n"
            "}\n"
        )
        report = run_state_machine_analysis(tmp_path)
        sm = report.machines[0]
        assert "Frozen" in sm.unreachableStates
        assert "Thawed" in sm.unreachableStates
        cats = {r.category for r in report.risks}
        assert "lifecycle-cycle" in cats
        assert "unreachable-state" in cats
