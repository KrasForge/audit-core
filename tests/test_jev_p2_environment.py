"""Phase-2 Jev consumers in the environment audit: 2.4, 2.5, 2.6 (#3714)."""

from __future__ import annotations

import json
from pathlib import Path

from audit_core import jev
from audit_core.jev import StubTransport
from tests.test_jev_p2 import _decisions, _no_jev_keys, _p2, _validate_clean

_SIG = """pragma solidity ^0.8.0;
contract Sig {
    mapping(address => uint256) public nonces;
    function permit(address o, uint8 v, bytes32 r, bytes32 s) external {
        address signer = ecrecover(keccak256(abi.encode(o)), v, r, s);
        require(signer == o);
    }
}
"""

_ORACLE = """pragma solidity ^0.8.0;
contract Lens {
    IFeed feed;
    function price() external view returns (uint256) {
        uint256 b = block.number;
        (, int256 a, , , ) = feed.latestRoundData();
        return uint256(a) + b * 0;
    }
}
"""

_VAULT = """pragma solidity ^0.8.0;
contract Vault {
    using SafeERC20 for IERC20;
    mapping(address => bool) public whitelisted;
    function deposit(IERC20 t, uint256 a) external {
        require(whitelisted[address(t)]);
        t.safeTransferFrom(msg.sender, address(this), a);
    }
}
"""


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Sig.sol").write_text(_SIG)
    (repo / "src" / "Lens.sol").write_text(_ORACLE)
    (repo / "src" / "Vault.sol").write_text(_VAULT)
    return repo


_FP = {"ercsDetected": ["ERC-20"]}
_VF = {"tokenCompatibilityMatrix": [{"function": "deposit", "file": "src/Vault.sol"}]}
_ACTORS = {"actors": [], "authModel": "signature (permit)"}


def _run(tmp_path, repo):
    from audit_core.phases.p2_threat_modeling.environment_audit import run_environment_audit

    return run_environment_audit(repo, _FP, {}, _VF, _ACTORS, {}, {},
                                 output_dir=_p2(tmp_path), skip_tools=True).to_dict()


def _answer(p_enforce):
    def fn(name, q, state):
        if name.startswith("c"):
            return p_enforce
        if name == "site":
            return "none"
        if name == "fee-on-transfer":
            return 0.8
        if name in ("validated",):
            return 0.1
        if name == "readType":
            return "price-feed"
        if name == "temporalWindow":
            return "in-tx"
        if name == "risk":
            return 3
        return 0.1  # the other eleven weird-ERC20 behaviours
    return fn


def test_environment_audit_no_key_is_the_heuristic_run(tmp_path):
    out = _run(tmp_path, _repo(tmp_path))
    _no_jev_keys(out)
    texts = [a["assumption"] for a in out["environmentAssumptions"]]
    assert sum("ERC-20" in t for t in texts) >= 12
    sig = next(a for a in out["environmentAssumptions"] if "domain separator" in a["assumption"])
    assert sig["enforcedInCode"] is False


def test_nonces_only_contract_is_unknown_not_enforced(tmp_path):
    with jev.override_transport(StubTransport(_answer(0.35))):
        out = _run(tmp_path, _repo(tmp_path))
    sig = next(a for a in out["environmentAssumptions"] if "domain separator" in a["assumption"])
    assert sig["enforcedInCode"] == "unknown"
    assert sig["jev"]["enforcedInCode"]["heuristicValue"] is False
    assert sig["jev"]["enforcedInCode"]["jevDecisionId"] in _decisions(tmp_path)
    # An assumption with no candidate was not asked and keeps its value.
    untouched = [a for a in out["environmentAssumptions"] if "jev" not in a]
    assert all(a["enforcedInCode"] is False for a in untouched)
    _validate_clean(tmp_path, out)


def test_confident_negative_is_false(tmp_path):
    with jev.override_transport(StubTransport(_answer(0.05))):
        out = _run(tmp_path, _repo(tmp_path))
    sig = next(a for a in out["environmentAssumptions"] if "domain separator" in a["assumption"])
    assert sig["enforcedInCode"] is False and "jev" in sig


def test_external_read_not_validated_by_a_nearby_block_number(tmp_path):
    with jev.override_transport(StubTransport(_answer(0.05))):
        out = _run(tmp_path, _repo(tmp_path))
    dep = next(d for d in out["externalStateDependencies"] if d["function"] == "price")
    assert dep["validationFound"] is False
    assert dep["risk"] == "critical" and dep["temporalWindow"] == "in-tx"
    ids = _decisions(tmp_path)
    for field in ("validationFound", "risk", "temporalWindow", "dependencyType"):
        assert dep["jev"][field]["jevDecisionId"] in ids
    assert dep["jev"]["risk"]["heuristicValue"] == "critical"


def test_weird_erc20_only_the_dependent_behaviours_are_emitted(tmp_path):
    stub = StubTransport(_answer(0.05))
    with jev.override_transport(stub):
        out = _run(tmp_path, _repo(tmp_path))
    weird = [a for a in out["environmentAssumptions"] if "applies" in a.get("jev", {})]
    assert [a["assumption"] for a in weird] == ["ERC-20 tokens do not charge fee on transfer"]
    sup = out["jevSuppressed"]["suppressedAssumptions"]
    assert len(sup) == 11
    ids = _decisions(tmp_path)
    assert all(s["jevDecisionId"] in ids and s["heuristicValue"] is True for s in sup)
    state = next(c["state"] for c in stub.calls if "tokenCompatibility" in c["state"])
    assert "safeTransferFrom" in json.dumps(state["valueMovingFunctions"])
