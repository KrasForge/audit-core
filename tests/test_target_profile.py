"""Tests for Phase 0.3 — Target Profile."""

from __future__ import annotations

from pathlib import Path

from audit_core.models import SelectionCriteria, TargetProfile
from audit_core.phases.p0_scoping.target_profile import (
    detect_protocol_type,
    detect_selection_criteria,
    map_priority_objectives,
    run_target_profile,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


# ── model tests ────────────────────────────────────────────────────────────


def test_target_profile_defaults() -> None:
    tp = TargetProfile()
    assert tp.protocolType == ""
    assert tp.priorityObjectives == []
    assert tp.competitiveEdge == []
    assert tp.notes == ""
    assert isinstance(tp.selection, SelectionCriteria)


def test_target_profile_to_dict() -> None:
    tp = TargetProfile(protocolType="vault", notes="test")
    d = tp.to_dict()
    assert d["protocolType"] == "vault"
    assert d["notes"] == "test"
    assert isinstance(d["selection"], dict)


def test_selection_criteria_defaults() -> None:
    sc = SelectionCriteria()
    assert sc.zkOrMathHeavy is False
    assert sc.prizePool == 0
    assert sc.durationDays == 0
    assert sc.previousAuditsAvailable is False
    assert sc.forkedFromKnown == ""
    assert sc.scannerAlignment == ""


# ── protocol-type detection ────────────────────────────────────────────────


def test_detect_vault(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Vault.sol", """
        import {IERC4626} from "openzeppelin/token/ERC20/extensions/ERC4626.sol";
        function convertToShares(uint256 assets) external view returns (uint256) {}
        function totalAssets() external view returns (uint256) {}
    """)
    scope = {"target": {"framework": "foundry"}, "inScope": ["src/Vault.sol"]}
    assert detect_protocol_type(tmp_path, scope) == "vault"


def test_detect_yield_tokenization(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "PrincipalToken.sol", """
        import {IStandardizedYield} from "./IStandardizedYield.sol";
        contract PrincipalToken {
            function pyIndexCurrent() external returns (uint256) {}
            function mintPY(address receiver) external {}
        }
    """)
    scope = {"target": {"framework": "foundry"}, "inScope": ["src/PrincipalToken.sol"]}
    assert detect_protocol_type(tmp_path, scope) == "yield-tokenization"


def test_detect_aggregator_router(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Router.sol", """
        import {IAggregationExecutor} from "./IAggregationExecutor.sol";
        contract AggregationRouter {
            struct SwapDescription { address srcToken; uint256 minReturnAmount; }
            function unoswap(address srcToken, uint256 amount) external {}
            function swap(IAggregationExecutor executor, SwapDescription calldata desc)
                external returns (uint256) {}
        }
    """)
    scope = {"target": {"framework": "foundry"}, "inScope": ["src/Router.sol"]}
    assert detect_protocol_type(tmp_path, scope) == "aggregator-router"


def test_detect_prediction_market(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "ConditionalTokens.sol", """
        contract ConditionalTokens {
            function splitPosition(bytes32 conditionId, uint256[] calldata partition) external {}
            function mergePositions(bytes32 conditionId, uint256[] calldata partition) external {}
            function redeemPositions(bytes32 conditionId, uint256[] calldata indexSets) external {}
            function reportPayouts(bytes32 questionId, uint256[] calldata payouts) external {}
        }
    """)
    scope = {"target": {"framework": "foundry"},
             "inScope": ["src/ConditionalTokens.sol"]}
    assert detect_protocol_type(tmp_path, scope) == "prediction-market"


def test_detect_lending(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Pool.sol", """
        function borrow(address asset, uint256 amount) external {}
        function liquidate(address user) external {}
        function healthFactor(address user) external view returns (uint256) {}
    """)
    scope = {"target": {"framework": "foundry"}, "inScope": ["src/Pool.sol"]}
    assert detect_protocol_type(tmp_path, scope) == "lending"


def test_detect_bridge(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Bridge.sol", """
        import {IBridge} from "./IBridge.sol";
        function sendMessage(uint256 chainId, bytes calldata message) external {}
        function receiveMessage(bytes calldata message) external {}
    """)
    scope = {"target": {"framework": "foundry"}, "inScope": ["src/Bridge.sol"]}
    assert detect_protocol_type(tmp_path, scope) == "bridge"


def test_detect_amm(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Hook.sol", """
        function beforeSwap(address sender) external {}
        function afterSwap(address sender) external {}
        function getAmountOut(uint256 amountIn) external view returns (uint256) {}
    """)
    scope = {"target": {"framework": "foundry"}, "inScope": ["src/Hook.sol"]}
    assert detect_protocol_type(tmp_path, scope) == "amm"


def test_detect_governance(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Gov.sol", """
        import {IGovernor} from "openzeppelin/governance/IGovernor.sol";
        function propose(address[] memory targets) external {}
        function castVote(uint256 proposalId, uint8 support) external {}
    """)
    scope = {"target": {"framework": "foundry"}, "inScope": ["src/Gov.sol"]}
    assert detect_protocol_type(tmp_path, scope) == "governance"


def test_detect_zk(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Verifier.sol", """
        function verifyProof(bytes calldata proof) external returns (bool) {}
        // groth16 verification
    """)
    scope = {"target": {"framework": "foundry"}, "inScope": ["src/Verifier.sol"]}
    assert detect_protocol_type(tmp_path, scope) == "zk"


def test_detect_empty_repo(tmp_path: Path) -> None:
    scope: dict = {"target": {"framework": ""}, "inScope": []}
    assert detect_protocol_type(tmp_path, scope) == ""


def test_detect_no_scope_scans_src(tmp_path: Path) -> None:
    """When inScope is empty, scan src/ directory."""
    _write(tmp_path / "src" / "Vault.sol", """
        function convertToShares(uint256 assets) external view returns (uint256) {}
        function totalAssets() external view returns (uint256) {}
    """)
    scope: dict = {"target": {"framework": "foundry"}, "inScope": []}
    assert detect_protocol_type(tmp_path, scope) == "vault"


# ── objective mapping ──────────────────────────────────────────────────────


def test_map_objectives_vault() -> None:
    assert map_priority_objectives("vault") == [1, 5, 6, 7]


def test_map_objectives_bridge() -> None:
    assert map_priority_objectives("bridge") == [1, 2, 3, 11]


def test_map_objectives_yield_tokenization() -> None:
    assert map_priority_objectives("yield-tokenization") == [1, 3, 5, 7]


def test_map_objectives_aggregator_router() -> None:
    assert map_priority_objectives("aggregator-router") == [1, 4, 7, 9]


def test_map_objectives_prediction_market() -> None:
    assert map_priority_objectives("prediction-market") == [1, 3, 5, 6]


def test_map_objectives_unknown() -> None:
    assert map_priority_objectives("unknown") == []


def test_map_objectives_empty() -> None:
    assert map_priority_objectives("") == []


# ── selection criteria detection ───────────────────────────────────────────


def test_criteria_previous_audits(tmp_path: Path) -> None:
    scope = {"previousAudits": [{"auditor": "Trail of Bits", "date": "2024-01"}]}
    crit = detect_selection_criteria(tmp_path, scope)
    assert crit.previousAuditsAvailable is True


def test_criteria_no_previous_audits(tmp_path: Path) -> None:
    scope: dict = {"previousAudits": []}
    crit = detect_selection_criteria(tmp_path, scope)
    assert crit.previousAuditsAvailable is False


def test_criteria_zk_math_heavy(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Math.sol", """
        function mulDiv(uint256 x, uint256 y, uint256 d) internal pure returns (uint256) {}
    """)
    crit = detect_selection_criteria(tmp_path, {})
    assert crit.zkOrMathHeavy is True


def test_criteria_not_zk(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Simple.sol", """
        function transfer(address to, uint256 amount) external {}
    """)
    crit = detect_selection_criteria(tmp_path, {})
    assert crit.zkOrMathHeavy is False


# ── orchestrator ───────────────────────────────────────────────────────────


def test_run_target_profile_auto_detect(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Vault.sol", """
        import {IERC4626} from "openzeppelin/token/ERC20/extensions/ERC4626.sol";
        function totalAssets() external view returns (uint256) {}
        function convertToShares(uint256 x) external view returns (uint256) {}
    """)
    scope = {
        "target": {"framework": "foundry"},
        "inScope": ["src/Vault.sol"],
        "previousAudits": [{"auditor": "Cyfrin"}],
    }
    profile = run_target_profile(tmp_path, scope)
    assert profile.protocolType == "vault"
    assert profile.priorityObjectives == ["1", "5", "6", "7"]
    assert profile.selection.previousAuditsAvailable is True


def test_run_target_profile_override(tmp_path: Path) -> None:
    profile = run_target_profile(tmp_path, {}, protocol_type="bridge")
    assert profile.protocolType == "bridge"
    assert profile.priorityObjectives == ["1", "2", "3", "11"]


def test_run_target_profile_empty_repo(tmp_path: Path) -> None:
    profile = run_target_profile(tmp_path, {})
    assert profile.protocolType == ""
    assert profile.priorityObjectives == []


def test_run_target_profile_to_dict(tmp_path: Path) -> None:
    profile = run_target_profile(tmp_path, {}, protocol_type="governance")
    d = profile.to_dict()
    assert d["protocolType"] == "governance"
    assert d["priorityObjectives"] == ["4", "6", "7", "8"]
    assert "selection" in d
    assert isinstance(d["selection"], dict)


# ── render ─────────────────────────────────────────────────────────────────


def test_render_target_profile() -> None:
    from audit_core.render import render

    data = {
        "protocolType": "vault",
        "priorityObjectives": ["1", "5", "6", "7"],
        "selection": {
            "zkOrMathHeavy": False,
            "prizePool": 75000,
            "durationDays": 14,
            "previousAuditsAvailable": True,
        },
        "notes": "test notes",
    }
    md = render("target-profile.json", data)
    assert "Target Profile" in md
    assert "vault" in md
    assert "prizePool" in md
    assert "75000" in md
    assert "test notes" in md


def test_render_scope() -> None:
    from audit_core.render import render

    data = {
        "engagement": {"client": "Acme"},
        "target": {"repository": "https://github.com/a/b", "commit": "abc123",
                    "branch": "main", "framework": "foundry"},
        "inScope": ["src/A.sol", "src/B.sol"],
        "upgradeModel": "UUPS",
        "dependencies": [{"name": "forge-std", "version": "", "type": "git-submodule"}],
        "previousAudits": [],
        "assumptions": ["no flash loans"],
    }
    md = render("scope.json", data)
    assert "Scope" in md
    assert "Acme" in md
    assert "abc123" in md
    assert "UUPS" in md
    assert "src/A.sol" in md
    assert "no flash loans" in md
