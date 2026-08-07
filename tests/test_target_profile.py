"""Tests for Phase 0.3 — Target Profile."""

from __future__ import annotations

from pathlib import Path

from audit_core.models import SelectionCriteria, TargetProfile
from audit_core.phases.p0_scoping import target_profile as tp_mod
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


# ── #1749: inScope-respecting detection + untrusted-input robustness ────────


def test_criteria_respects_in_scope_no_false_zk(tmp_path: Path) -> None:
    """Medium: an out-of-scope math lib must not force zkOrMathHeavy=True.

    Pre-fix ``detect_selection_criteria`` rglob'd *all* sources and ignored
    inScope, so ``src/lib/FullMath.sol`` flipped the flag and doubled effort.
    """
    _write(tmp_path / "src" / "SimpleToken.sol",
           "function transfer(address to, uint256 amount) external {}")
    _write(tmp_path / "src" / "lib" / "FullMath.sol",
           "library FullMath { function mulDiv(uint256 x) internal {} }")
    scope = {"target": {"framework": "foundry"},
             "inScope": ["src/SimpleToken.sol"]}
    crit = detect_selection_criteria(tmp_path, scope)
    assert crit.zkOrMathHeavy is False


def test_criteria_in_scope_math_true(tmp_path: Path) -> None:
    """Positive: when the math lib *is* in scope the flag still fires."""
    _write(tmp_path / "src" / "FullMath.sol",
           "library FullMath { function mulDiv(uint256 x) internal {} }")
    scope = {"target": {"framework": "foundry"},
             "inScope": ["src/FullMath.sol"]}
    crit = detect_selection_criteria(tmp_path, scope)
    assert crit.zkOrMathHeavy is True


def test_detect_protocol_type_target_null(tmp_path: Path) -> None:
    """Medium: ``{"target": null}`` must not AttributeError."""
    _write(tmp_path / "src" / "Vault.sol", """
        function convertToShares(uint256 x) external view returns (uint256) {}
        function totalAssets() external view returns (uint256) {}
    """)
    scope = {"target": None, "inScope": ["src/Vault.sol"]}
    assert detect_protocol_type(tmp_path, scope) == "vault"


def test_detect_selection_target_null(tmp_path: Path) -> None:
    """Medium: null ``target`` must not crash selection detection either."""
    crit = detect_selection_criteria(tmp_path, {"target": None})
    assert isinstance(crit, SelectionCriteria)


def test_detect_scope_none_no_crash(tmp_path: Path) -> None:
    """A non-dict scope degrades to empty results rather than crashing."""
    assert detect_protocol_type(tmp_path, None) == ""  # type: ignore[arg-type]
    crit = detect_selection_criteria(tmp_path, None)  # type: ignore[arg-type]
    assert crit.zkOrMathHeavy is False
    assert crit.previousAuditsAvailable is False


def test_criteria_previous_audits_null(tmp_path: Path) -> None:
    """Medium: ``{"previousAudits": null}`` must not TypeError on len(None)."""
    crit = detect_selection_criteria(tmp_path, {"previousAudits": None})
    assert crit.previousAuditsAvailable is False


def test_criteria_previous_audits_non_list_scalar(tmp_path: Path) -> None:
    """A scalar ``previousAudits`` is not mistaken for a non-empty list."""
    crit = detect_selection_criteria(tmp_path, {"previousAudits": "yes"})
    assert crit.previousAuditsAvailable is False


def test_detect_in_scope_absolute_path_skipped(tmp_path: Path) -> None:
    """Low: an absolute inScope path (repo / '/x' == '/x') is not read."""
    repo = tmp_path / "repo"
    _write(repo / "src" / "Simple.sol", "function transfer() external {}")
    outside = tmp_path / "outside.sol"
    _write(outside, """
        function convertToShares(uint256 x) external view returns (uint256) {}
        function totalAssets() external view returns (uint256) {}
    """)
    scope = {"target": {"framework": "foundry"}, "inScope": [str(outside)]}
    assert detect_protocol_type(repo, scope) == ""


def test_detect_in_scope_traversal_skipped(tmp_path: Path) -> None:
    """Low: a ``..`` traversal out of the repo is skipped, not read."""
    repo = tmp_path / "repo"
    _write(repo / "src" / "Simple.sol", "function transfer() external {}")
    _write(tmp_path / "secret" / "Vault.sol", """
        function convertToShares(uint256 x) external view returns (uint256) {}
        function totalAssets() external view returns (uint256) {}
    """)
    scope = {"target": {"framework": "foundry"},
             "inScope": ["../secret/Vault.sol"]}
    assert detect_protocol_type(repo, scope) == ""


def test_detect_in_scope_non_string_item(tmp_path: Path) -> None:
    """Low: a non-string inScope item is dropped, not ``repo / 123`` crashed."""
    _write(tmp_path / "src" / "Vault.sol", """
        function convertToShares(uint256 x) external view returns (uint256) {}
        function totalAssets() external view returns (uint256) {}
    """)
    scope = {"target": {"framework": "foundry"},
             "inScope": [123, "src/Vault.sol"]}
    assert detect_protocol_type(tmp_path, scope) == "vault"


def test_detect_in_scope_directory_entry(tmp_path: Path) -> None:
    """Low: a directory inScope entry is expanded, not dropped by is_file()."""
    _write(tmp_path / "src" / "Vault.sol", """
        function convertToShares(uint256 x) external view returns (uint256) {}
        function totalAssets() external view returns (uint256) {}
    """)
    scope = {"target": {"framework": "foundry"}, "inScope": ["src"]}
    assert detect_protocol_type(tmp_path, scope) == "vault"


def test_detect_rust_framework_fallback(tmp_path: Path) -> None:
    """Low: a non-soroban Rust framework globs ``*.rs`` in the fallback."""
    _write(tmp_path / "src" / "lib.rs", "pub fn verify_proof() -> bool { true }")
    scope: dict = {"target": {"framework": "anchor"}, "inScope": []}
    assert detect_protocol_type(tmp_path, scope) == "zk"


def test_read_capped_bounds(tmp_path: Path, monkeypatch) -> None:
    """Low: reads are bounded by ``_MAX_READ_BYTES`` (no unbounded read)."""
    monkeypatch.setattr(tp_mod, "_MAX_READ_BYTES", 10)
    f = tmp_path / "big.sol"
    _write(f, "x" * 5000)
    text = tp_mod._read_capped(f)
    assert text is not None
    assert len(text) == 10


def test_read_capped_missing_file(tmp_path: Path) -> None:
    """A missing / unreadable file degrades to ``None``."""
    assert tp_mod._read_capped(tmp_path / "does_not_exist.sol") is None


def test_map_objectives_new_deployment() -> None:
    """The override-only ``new-deployment`` mapping is preserved."""
    assert map_priority_objectives("new-deployment") == [8, 10, 12]


def test_run_target_profile_leaves_manual_fields_empty(tmp_path: Path) -> None:
    """competitiveEdge / notes stay empty (filled manually later, not derived)."""
    profile = run_target_profile(tmp_path, {}, protocol_type="vault")
    assert profile.competitiveEdge == []
    assert profile.notes == ""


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


# ── regression: short unit-name regexes must not substring-match (phase-0 review) ──


def test_zk_math_heavy_not_triggered_by_array(tmp_path: Path) -> None:
    # The ``RAY`` fixed-point unit is anchored on word boundaries, so the ``ray``
    # inside the ubiquitous word ``array`` must NOT force a false zkOrMathHeavy
    # (which doubles the effort estimate downstream).
    _write(tmp_path / "src" / "Plain.sol",
           "contract C { uint256[] memory array; function f() public {} }")
    crit = detect_selection_criteria(tmp_path, {"inScope": ["src/Plain.sol"]})
    assert crit.zkOrMathHeavy is False


def test_zk_math_heavy_still_detects_ray_constant(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Math.sol",
           "contract C { uint256 constant RAY = 1e27; }")
    crit = detect_selection_criteria(tmp_path, {"inScope": ["src/Math.sol"]})
    assert crit.zkOrMathHeavy is True


def test_pool_manager_not_classified_as_lending(tmp_path: Path) -> None:
    # Uniswap-v4 ``IPoolManager`` is an AMM, not lending — the ``IPool`` lending
    # signal must not substring-match it.
    _write(tmp_path / "src" / "Hook.sol",
           "import {IPoolManager} from 'v4-core/IPoolManager.sol';\n"
           "contract H { IPoolManager pm; function beforeSwap() external {} }")
    assert detect_protocol_type(tmp_path, {"inScope": ["src/Hook.sol"]}) == "amm"


def test_aave_ipool_still_classified_as_lending(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Lend.sol",
           "import {IPool} from 'aave/IPool.sol';\n"
           "contract L { IPool pool; function borrow() external {} }")
    assert detect_protocol_type(tmp_path, {"inScope": ["src/Lend.sol"]}) == "lending"


# ── #2877: a Merkle inclusion proof is not a ZK proof ───────────────────────

_MERKLE_DISTRIBUTOR = """
    import {MerkleProof} from
        "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
    contract MerkleDistributor {
        bytes32 public merkleRoot;
        function claim(address account, uint256 amount, bytes32[] calldata merkleProof)
            external
        {
            bytes32 node = keccak256(abi.encodePacked(account, amount));
            require(MerkleProof.verify(merkleProof, merkleRoot, node), "bad proof");
        }
    }
"""


def test_merkle_airdrop_not_classified_as_zk(tmp_path: Path) -> None:
    # A stock OpenZeppelin MerkleProof airdrop/allowlist contains no proof system
    # at all, but ``merkle_?proof`` sat in the zk alternation and was the only
    # pattern that hit, so it classified as 'zk'. (#2877)
    #
    # It classified as "" for the two years after that, because the taxonomy had
    # no word for a distributor — the assertion below used to be `== ""`. That
    # was the #2877 fix landing on a vocabulary gap, not the intended answer:
    # `airdrop-distribution` is now a first-class type, so the contract is
    # classified as what it is. What #2877 pinned — a Merkle proof is not a ZK
    # proof — is asserted directly. (#3407)
    _write(tmp_path / "src" / "MerkleDistributor.sol", _MERKLE_DISTRIBUTOR)
    scope = {"target": {"framework": "foundry"},
             "inScope": ["src/MerkleDistributor.sol"]}
    assert detect_protocol_type(tmp_path, scope) == "airdrop-distribution"


def test_merkle_airdrop_gets_no_zk_objectives(tmp_path: Path) -> None:
    # The mis-classification propagated: run_target_profile emitted the ZK/circuit
    # attacker objectives ['1','5','9','11'], steering later-phase review lanes at
    # proof-system soundness for a plain Merkle airdrop. (#2877)
    _write(tmp_path / "src" / "MerkleDistributor.sol", _MERKLE_DISTRIBUTOR)
    scope = {"target": {"framework": "foundry"},
             "inScope": ["src/MerkleDistributor.sol"]}
    profile = run_target_profile(tmp_path, scope)
    assert profile.protocolType != "zk"
    assert profile.priorityObjectives != ["1", "5", "9", "11"]
    # …and it is no longer objective-less either: a distributor's own objectives
    # (double-claim, proof forgery, claim ordering) now reach the review lanes.
    assert profile.priorityObjectives == ["1", "4", "5", "7"]
    assert profile.coverageLimitation == ""


def test_merkle_mentions_do_not_outvote_real_classification(tmp_path: Path) -> None:
    # Merkle-proof hits used to accrue to 'zk' and could outvote the protocol the
    # contract actually is — here a vault whose allowlist mentions merkleProof
    # more often than it mentions its ERC-4626 surface. (#2877)
    _write(tmp_path / "src" / "Vault.sol", """
        contract Vault {
            function totalAssets() external view returns (uint256) {}
            function claimA(bytes32[] calldata merkleProof) external {}
            function claimB(bytes32[] calldata merkleProof) external {}
            function claimC(bytes32[] calldata merkleProof) external {}
        }
    """)
    scope = {"target": {"framework": "foundry"}, "inScope": ["src/Vault.sol"]}
    assert detect_protocol_type(tmp_path, scope) == "vault"


def test_zk_verifier_with_merkle_proof_still_zk(tmp_path: Path) -> None:
    """Positive: merkle proofs still corroborate a genuine proof system."""
    _write(tmp_path / "src" / "Verifier.sol", """
        contract Groth16Verifier {
            function verifyProof(bytes calldata proof, bytes32[] calldata merkleProof)
                external returns (bool) {}
        }
    """)
    scope = {"target": {"framework": "foundry"}, "inScope": ["src/Verifier.sol"]}
    assert detect_protocol_type(tmp_path, scope) == "zk"


# ── #2872: blank previousAudits placeholders are not audits ─────────────────


def test_criteria_blank_previous_audits_placeholder(tmp_path: Path) -> None:
    # ``previousAuditsAvailable`` was set from list length alone, so the single
    # all-blank placeholder that ``audit-core init`` copies from the scope.json
    # template flipped it True with zero audits behind it — earning the 0.8x
    # 'well-documented-prior-audits' factor and a 20% effort under-estimate. (#2872)
    scope = {"previousAudits": [
        {"auditor": "", "date": "", "url": "", "reportPath": ""},
    ]}
    crit = detect_selection_criteria(tmp_path, scope)
    assert crit.previousAuditsAvailable is False


def test_criteria_shipped_scope_template_has_no_prior_audits(tmp_path: Path) -> None:
    # End-to-end shape of #2872: the shipped template is copied verbatim by
    # ``audit-core init``, so profiling a freshly-initialised engagement must not
    # report prior audits. Guards the template placeholder itself. (#2872)
    import json

    tmpl = (Path(__file__).resolve().parent.parent
            / "src" / "audit_core" / "json" / "p0_scoping" / "scope.json")
    scope = json.loads(tmpl.read_text())
    profile = run_target_profile(tmp_path, scope)
    assert profile.selection.previousAuditsAvailable is False


def test_criteria_blank_string_previous_audit_entry(tmp_path: Path) -> None:
    """A whitespace-only entry carries no audit either (#2872)."""
    crit = detect_selection_criteria(tmp_path, {"previousAudits": ["", "   ", None]})
    assert crit.previousAuditsAvailable is False


def test_criteria_partially_filled_previous_audit_counts(tmp_path: Path) -> None:
    """Positive: one filled field in a mostly-blank entry still counts (#2872)."""
    scope = {"previousAudits": [
        {"auditor": "", "date": "", "url": "", "reportPath": ""},
        {"auditor": "Spearbit", "date": "", "url": "", "reportPath": ""},
    ]}
    crit = detect_selection_criteria(tmp_path, scope)
    assert crit.previousAuditsAvailable is True


def test_criteria_previous_audit_string_entry_counts(tmp_path: Path) -> None:
    """Positive: a bare URL string entry is a real audit reference (#2872)."""
    crit = detect_selection_criteria(
        tmp_path, {"previousAudits": ["https://example.com/report.pdf"]})
    assert crit.previousAuditsAvailable is True


# ── #3089: the protocol-type tie-break must not follow inScope ordering ─────


def _tie_repo(tmp_path: Path) -> None:
    """Two files with an exact 2-vs-2 tie between amm and aggregator-router."""
    _write(tmp_path / "src" / "Pool.sol",
           "function getAmountOut(uint x) external {} "
           "function addLiquidity() external {}")
    _write(tmp_path / "src" / "Router.sol",
           "contract AggregationRouter { struct SwapDescription { uint a; } }")


def test_protocol_tie_break_independent_of_inscope_order(tmp_path: Path) -> None:
    # ``max(hits, key=hits.get)`` kept the first key it saw, so a tie was
    # decided by ``hits`` insertion order — the order files were iterated. The
    # same repo classified as "amm" or "aggregator-router" purely from how
    # ``inScope`` happened to be listed, contradicting the pattern table's
    # documented "aggregator-router placed before amm wins the tie". (#3089)
    _tie_repo(tmp_path)
    pool_first = detect_protocol_type(
        tmp_path, {"inScope": ["src/Pool.sol", "src/Router.sol"]})
    router_first = detect_protocol_type(
        tmp_path, {"inScope": ["src/Router.sol", "src/Pool.sol"]})
    assert pool_first == router_first == "aggregator-router"


def test_protocol_tie_break_keeps_priority_objectives_stable(tmp_path: Path) -> None:
    # The auditor-visible cost of #3089: a flipped tie-break swaps
    # priorityObjectives ([1,4,7,9] vs [1,3,7,9]), silently dropping objective 4
    # from the review plan for the very same repo and scope contents. (#3089)
    _tie_repo(tmp_path)
    both = [
        run_target_profile(
            tmp_path, {"inScope": order}).priorityObjectives
        for order in (["src/Pool.sol", "src/Router.sol"],
                      ["src/Router.sol", "src/Pool.sol"])
    ]
    assert both[0] == both[1] == ["1", "4", "7", "9"]


def test_protocol_clear_winner_still_wins_over_table_order(tmp_path: Path) -> None:
    """Positive: the tie-break only applies on a tie, never overrides counts."""
    _write(tmp_path / "src" / "Pool.sol", """
        function getAmountOut(uint x) external {}
        function addLiquidity() external {}
        function removeLiquidity() external {}
        contract UniswapV2Pair { function swap(uint a) external {} }
    """)
    _write(tmp_path / "src" / "Router.sol", "contract AggregationRouter {}")
    assert detect_protocol_type(
        tmp_path, {"inScope": ["src/Router.sol", "src/Pool.sol"]}) == "amm"


# ── #3095: durationDays / forkedFromKnown had no producer ───────────────────


def test_criteria_duration_days_from_engagement_window(tmp_path: Path) -> None:
    # ``durationDays`` was written by no producer in the tree, so every
    # target-profile.json reported 0 days even when scope.json declared a full
    # engagement window. Inclusive, matching effort_estimation's window. (#3095)
    scope = {"engagement": {"startDate": "2026-03-02", "endDate": "2026-03-16"}}
    crit = detect_selection_criteria(tmp_path, scope)
    assert crit.durationDays == 15


def test_criteria_duration_days_unknown_window_stays_zero(tmp_path: Path) -> None:
    """A missing / malformed / inverted window degrades to 0, never raises."""
    for eng in (
        {},
        {"startDate": "", "endDate": ""},
        {"startDate": "2026-03-02"},
        {"startDate": None, "endDate": 7},
        {"startDate": "not-a-date", "endDate": "2026-03-16"},
        {"startDate": "2026-03-16", "endDate": "2026-03-02"},
    ):
        crit = detect_selection_criteria(tmp_path, {"engagement": eng})
        assert crit.durationDays == 0, eng


def test_criteria_shipped_scope_template_has_no_duration(tmp_path: Path) -> None:
    """The blank shipped template must not fabricate an engagement window."""
    import json

    tmpl = (Path(__file__).resolve().parent.parent
            / "src" / "audit_core" / "json" / "p0_scoping" / "scope.json")
    profile = run_target_profile(tmp_path, json.loads(tmpl.read_text()))
    assert profile.selection.durationDays == 0
    assert profile.selection.forkedFromKnown == ""


def test_criteria_forked_from_known_from_fork_delta(tmp_path: Path) -> None:
    # ``forkedFromKnown`` had no producer anywhere, so effort_estimation's
    # 0.6x "forked-from-audited" branch was unreachable: a Compound/Aave fork
    # that fork_delta had already identified was still estimated as novel code,
    # ~67% over the model's number. (#3095)
    fd = {"forks": [
        {"file": "src/Pool.sol", "forkBase": "uniswap-v2-core",
         "version": "1.0.0", "confidence": 0.91},
    ]}
    crit = detect_selection_criteria(tmp_path, {}, fork_delta=fd)
    assert crit.forkedFromKnown == "uniswap-v2-core@1.0.0"


def test_criteria_forked_from_known_picks_highest_confidence(tmp_path: Path) -> None:
    """The dominant base wins, and the answer ignores ``forks[]`` order."""
    entries = [
        {"forkBase": "solmate", "version": "", "confidence": 0.4},
        {"forkBase": "compound-v2", "version": "2.8.1", "confidence": 0.95},
    ]
    a = detect_selection_criteria(tmp_path, {}, fork_delta={"forks": entries})
    b = detect_selection_criteria(
        tmp_path, {}, fork_delta={"forks": list(reversed(entries))})
    assert a.forkedFromKnown == b.forkedFromKnown == "compound-v2@2.8.1"


def test_criteria_forked_from_known_withheld_when_unestablished(
    tmp_path: Path,
) -> None:
    """No fork-delta, a degraded one, or junk shapes yield "" — never a guess."""
    for fd in (
        None,
        {},
        {"forks": None},
        {"forks": []},
        {"forks": "uniswap"},
        {"forks": [None, 3, {"file": "src/A.sol"}, {"forkBase": "  "}]},
    ):
        crit = detect_selection_criteria(tmp_path, {}, fork_delta=fd)
        assert crit.forkedFromKnown == "", fd


def test_run_target_profile_threads_fork_delta(tmp_path: Path) -> None:
    """The orchestrator passes fork-delta through to the selection criteria."""
    fd = {"forks": [{"forkBase": "aave-v3-core", "confidence": 0.88}]}
    profile = run_target_profile(tmp_path, {}, fork_delta=fd)
    assert profile.selection.forkedFromKnown == "aave-v3-core"


# ── #3097: output_dir is signature parity only ─────────────────────────────


def test_run_target_profile_output_dir_documented_as_write_nothing(
    tmp_path: Path,
) -> None:
    # The docstring advertised output_dir as a "phase working directory for raw
    # output", but no line of the body ever read it — a maintainer would
    # reasonably assume raw-output persistence already worked. Mirror
    # engagement_source's parity wording instead. (#3097)
    doc = run_target_profile.__doc__ or ""
    assert "signature parity" in doc
    assert "writes nothing" in doc


def test_run_target_profile_writes_nothing_to_output_dir(tmp_path: Path) -> None:
    """Behavioural half of #3097: the documented contract is 'writes nothing'."""
    out = tmp_path / "audit-output" / "p0_scoping"
    out.mkdir(parents=True)
    _write(tmp_path / "src" / "Vault.sol", "function totalAssets() external {}")
    profile = run_target_profile(
        tmp_path, {"inScope": ["src/Vault.sol"]}, output_dir=out)
    assert profile.protocolType == "vault"
    assert list(out.iterdir()) == []


# ── #3407: the taxonomy covers the protocol space, and a miss is loud ───────


def test_the_kuiper_repro_resolves(tmp_path: Path) -> None:
    # The reported repro verbatim: an index/basket protocol described the way a
    # human describes it used to yield priorityObjectives: [] in silence, and the
    # operator's only workaround was to mislabel it `vault`.
    profile = run_target_profile(
        tmp_path, {}, protocol_type="asset management / index")
    assert profile.protocolType == "asset-management"
    assert profile.priorityObjectives == ["1", "3", "5", "6"]
    assert profile.coverageLimitation == ""


def test_free_text_synonyms_resolve_to_the_taxonomy() -> None:
    from audit_core.phases.p0_scoping.target_profile import (
        normalise_protocol_type,
    )

    assert normalise_protocol_type("DEX") == "amm"
    assert normalise_protocol_type("Perp DEX") == "perpetuals"
    assert normalise_protocol_type("money market") == "lending"
    assert normalise_protocol_type("ERC-4626 vault") == "vault"
    assert normalise_protocol_type("liquid staking (LST)") == "liquid-staking"
    assert normalise_protocol_type("ERC-4337 smart accounts") == (
        "account-abstraction")
    assert normalise_protocol_type("index fund") == "asset-management"


def test_the_longest_alias_wins_a_compound_phrase() -> None:
    # "asset-management-index" contains both `asset-management` and `index`;
    # resolving to the shorter one would be an accident of iteration order.
    from audit_core.phases.p0_scoping.target_profile import (
        normalise_protocol_type,
    )

    assert normalise_protocol_type("asset management / index") == (
        "asset-management")


def test_an_unrecognised_override_names_the_vocabulary(tmp_path: Path) -> None:
    profile = run_target_profile(tmp_path, {}, protocol_type="quantum widgets")
    assert profile.priorityObjectives == []
    # The caller's own words survive — the tool does not quietly rewrite them.
    assert profile.protocolType == "quantum widgets"
    assert "not in the taxonomy" in profile.coverageLimitation
    assert "asset-management" in profile.coverageLimitation


def test_a_failed_auto_detection_is_recorded_as_a_gap(tmp_path: Path) -> None:
    # The composed failure from the report: detection finds nothing AND the
    # caller passes nothing, so the profile is empty but still reports success.
    profile = run_target_profile(tmp_path, {})
    assert profile.protocolType == ""
    assert profile.priorityObjectives == []
    assert "could not be detected" in profile.coverageLimitation
    assert "not a property of the target" in profile.coverageLimitation


def test_every_taxonomy_key_maps_to_real_attacker_objectives() -> None:
    # The objective IDs are the 1..12 attack checklist p4 runs
    # (`semi_automated_review._OBJECTIVES`); a key mapping to an ID outside it,
    # or to nothing, would route a whole protocol class at a lane that does not
    # exist.
    from audit_core.phases.p0_scoping.target_profile import (
        PROTOCOL_TYPES,
        map_priority_objectives,
    )
    from audit_core.phases.p4_manual_review.semi_automated_review import (
        _OBJECTIVES,
    )

    valid = {n for n, _ in _OBJECTIVES}
    for key in PROTOCOL_TYPES:
        objectives = map_priority_objectives(key)
        assert objectives, f"{key} maps to no attacker objectives"
        assert set(objectives) <= valid, f"{key} maps outside the checklist"


def test_every_detection_pattern_has_a_taxonomy_entry() -> None:
    # A pattern that classifies a target into a key with no objective mapping
    # would reintroduce the silent-empty by another door.
    from audit_core.phases.p0_scoping.target_profile import (
        _OBJECTIVE_MAP,
        _PROTOCOL_PATTERNS,
    )

    assert {name for name, _ in _PROTOCOL_PATTERNS} <= set(_OBJECTIVE_MAP)


def test_every_alias_resolves_to_a_taxonomy_key() -> None:
    from audit_core.phases.p0_scoping.target_profile import (
        _OBJECTIVE_MAP,
        _PROTOCOL_ALIASES,
    )

    assert set(_PROTOCOL_ALIASES.values()) <= set(_OBJECTIVE_MAP)


def test_the_new_classes_are_detected_from_source(tmp_path: Path) -> None:
    cases = {
        "asset-management": "contract C { function publishNewIndex() external {}"
                            " uint256 ibRatio; address[] basketTokens; }",
        "restaking": "import {IDelegationManager} from 'e/IDelegationManager.sol';"
                     " contract C { function registerOperatorToAVS() external {} }",
        "perpetuals": "contract C { uint256 fundingRate;"
                      " function openPosition() external {}"
                      " function closePosition() external {} }",
        "account-abstraction": "contract C { function validateUserOp() external {}"
                               " function executeUserOp() external {} }",
        "nft": "import {ERC721} from 'oz/ERC721.sol';"
               " contract C is ERC721 { function tokenURI() public {}"
               " function _safeMint() internal {} }",
        "payments-streaming": "contract C { function createStream() external {}"
                              " function cancelStream() external {}"
                              " uint256 ratePerSecond; }",
        "wallet-multisig": "contract C { function execTransaction() external {}"
                           " function confirmTransaction() external {}"
                           " function checkNSignatures() internal {} }",
        "rwa": "import {ICompliance} from 'erc3643/ICompliance.sol';"
               " contract C { function forcedTransfer() external {} }",
    }
    for expected, source in cases.items():
        repo = tmp_path / expected
        _write(repo / "src" / "C.sol", source)
        assert detect_protocol_type(repo, {"inScope": ["src/C.sol"]}) == expected


def test_a_price_feed_read_does_not_outrank_the_real_protocol(
    tmp_path: Path,
) -> None:
    # `oracle` sits last in the specificity ranking because nearly every DeFi
    # protocol reads a feed; the tokens are evidence of an oracle only when
    # nothing more specific outscores them.
    _write(tmp_path / "src" / "Lend.sol", """
        import {AggregatorV3Interface} from 'chainlink/AggregatorV3Interface.sol';
        contract L {
            function borrow() external {}
            function repay() external {}
            function liquidate() external {}
            uint256 healthFactor;
            function price() internal { feed.latestRoundData(); }
        }
    """)
    assert detect_protocol_type(
        tmp_path, {"inScope": ["src/Lend.sol"]}) == "lending"
