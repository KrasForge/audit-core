"""Phase 1 typed-model (Jev) consumers, rows 1.1 to 1.16. (#3713)

Every test pins the two halves of the contract: without ``TYPESAFE_API_KEY``
(the test default) the artefact is exactly what the heuristic produced, and
with a stubbed model the answer fills the field, carries its decision id and
keeps the heuristic beside it.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core import jev
from audit_core.jev import StubTransport


def _stub(fn):
    return jev.override_transport(StubTransport(fn))


def _write(root: Path, rel: str, text: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def _decision_ids(root: Path) -> set[str]:
    return {d["id"] for d in jev.load_decisions(root)}


def _walk_ids(obj) -> list[str]:
    out: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("jevDecisionId",) and isinstance(v, str):
                out.append(v)
            elif k == "jevDecisionIds" and isinstance(v, list):
                out.extend(v)
            else:
                out.extend(_walk_ids(v))
    elif isinstance(obj, list):
        for v in obj:
            out.extend(_walk_ids(v))
    return out


# ── 1.1 to 1.5: surface scan ────────────────────────────────────────────────

_VAULT = """// SPDX
pragma solidity ^0.8.0;
contract Vault {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    function deposit(uint256 a) external { balanceOf[msg.sender] += a; totalSupply += a; }
    function withdraw(uint256 a) external { balanceOf[msg.sender] -= a; totalSupply -= a; }
}
"""
_INIT_ONLY = """pragma solidity ^0.8.0;
import "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
contract Plain is Initializable {
    uint256 x;
    function initialize() external initializer { x = 1; }
}
"""


def _swivel(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    _write(repo, "test/Vault.sol", _VAULT)
    _write(repo, "test/Vault.t.sol", "contract VaultTest { function testX() public {} }")
    _write(repo, "lib/forge-std/src/Test.sol", "contract Test {}")
    return repo


def _scan(repo: Path, out: Path | None):
    from audit_core.phases.p1_fingerprinting.surface_scan import run_surface_scan

    return run_surface_scan(repo, {}, {}, output_dir=out, skip_tools=True)


def test_surface_no_key_is_unchanged(tmp_path):
    repo = _swivel(tmp_path)
    out = tmp_path / "audit-output" / "p1_fingerprinting"
    d = _scan(repo, out).to_dict()
    assert "jev" not in d
    assert d["scope"]["sourceContracts"] == 0
    assert d["upgradeSurface"] == "unknown"
    assert not (tmp_path / "audit-output" / jev.DECISIONS_FILE).exists()


def test_scope_promotes_test_dir_contract_and_shares_p0_decision(tmp_path):
    """#3499: the audited contract under test/ is promoted; p0 and p1 share the id."""
    from audit_core import jev_questions as jq

    repo = _swivel(tmp_path)
    root = tmp_path / "audit-output"

    def ans(name, q, state):
        if name == "inScope":
            return 0.9 if state.get("path") == "test/Vault.sol" else 0.05
        return 0.1 if q["type"] == "noul" else None

    with _stub(ans):
        with jev.session(root, phase="p0") as s0:
            st, qs = jq.in_scope_file_request(repo, "test/Vault.sol")
            p0_id = s0.ask(st, qs, consumer="p0_scoping/scope.json#inScope").answers[
                "inScope"].decisionId
        fp = _scan(repo, root / "p1_fingerprinting")
    d = fp.to_dict()
    assert d["scope"]["contracts"] == ["test/Vault.sol"]
    row = d["jev"]["scope"]["files"]["test/Vault.sol"]
    assert row["value"] == "source" and row["heuristicValue"] == "test"
    assert row["jevDecisionId"] == p0_id
    (rec,) = [r for r in jev.load_decisions(root) if r["id"] == p0_id]
    assert len(rec["consumers"]) == 2
    # the vendored forge-std file is never asked about
    assert "lib/forge-std/src/Test.sol" not in d["jev"]["scope"]["files"]


def test_scope_unsure_answer_is_a_coverage_limitation(tmp_path):
    repo = _swivel(tmp_path)
    with _stub(lambda n, q, s: 0.5 if n == "inScope" else 0.1):
        d = _scan(repo, tmp_path / "audit-output" / "p1_fingerprinting").to_dict()
    assert d["scope"]["sourceContracts"] == 0
    assert "Jev could not decide" in d["coverageLimitation"]
    assert "test/Vault.sol" in d["coverageLimitation"]


def test_explicit_scope_is_never_second_guessed(tmp_path):
    from audit_core.phases.p1_fingerprinting.surface_scan import run_surface_scan

    repo = _swivel(tmp_path)
    stub = StubTransport(lambda n, q, s: 0.99)
    with jev.override_transport(stub):
        fp = run_surface_scan(repo, {"inScope": ["test/Vault.t.sol"]}, {},
                              output_dir=tmp_path / "o" / "p1_fingerprinting", skip_tools=True)
    assert "scope" not in fp.jev
    assert fp.scope.contracts == ["test/Vault.t.sol"]


def _src_repo(tmp_path: Path, text: str = _VAULT, name: str = "Vault.sol") -> Path:
    repo = tmp_path / "repo"
    _write(repo, f"src/{name}", text)
    return repo


def test_categories_ercs_upgrade_composition_filled_with_heuristic_kept(tmp_path):
    repo = _src_repo(tmp_path)
    root = tmp_path / "audit-output"

    def ans(name, q, state):
        if name == "vault-erc4626":
            return 0.9
        if name == "ERC-20":
            return 0.95
        if name == "primary":
            return {"type": "choice", "choice": "ERC-4626 vault", "confidence": 0.9,
                    "probabilities": {"ERC-4626 vault": 0.9}}
        return 0.05 if q["type"] == "noul" else None

    with _stub(ans):
        d = _scan(repo, root / "p1_fingerprinting").to_dict()
    assert "vault-erc4626" in d["category"].split(", ")
    assert "heuristicValue" in d["jev"]["category"]
    assert d["ercsDetected"] == ["ERC-20"]
    assert d["jev"]["ercsDetected"]["heuristicValue"] == ["ERC-20"]
    assert d["upgradeModel"] == "" and d["upgradeSurface"] == "none-found"
    assert d["compositionModel"] == "ERC-4626 vault"
    assert d["jev"]["compositionModel"]["heuristicValue"] == ""
    ids = set(_walk_ids(d["jev"]))
    assert ids and ids <= _decision_ids(root)


def test_erc_regex_false_positive_is_withdrawn_with_a_decision_id(tmp_path):
    """#2920 shape: the model, sure a regex hit is not implemented, withdraws it."""
    text = _VAULT.replace("contract Vault {", "contract Vault {\n    // tokenURI ownerOf\n"
                          "    function ownerOf(uint256) external pure returns (address) "
                          "{ return address(0); }")
    repo = _src_repo(tmp_path, text)
    with _stub(lambda n, q, s: 0.9 if n == "ERC-20" else 0.02 if q["type"] == "noul" else None):
        d = _scan(repo, tmp_path / "audit-output" / "p1_fingerprinting").to_dict()
    assert "ERC-721" in d["jev"]["ercsDetected"]["heuristicValue"]
    assert "ERC-721" not in d["ercsDetected"]
    changed = d["jev"]["ercsDetected"]["changed"]["ERC-721"]
    assert changed["value"] == "withdrawn" and changed["jevDecisionIds"]


def test_erc_unsure_keeps_regex_and_notes_the_contract(tmp_path):
    repo = _src_repo(tmp_path)
    with _stub(lambda n, q, s: 0.5 if q["type"] == "noul" else None):
        d = _scan(repo, tmp_path / "audit-output" / "p1_fingerprinting").to_dict()
    assert d["ercsDetected"] == d["jev"]["ercsDetected"]["heuristicValue"]
    assert "src/Vault.sol" in d["coverageLimitation"]


def test_bare_initializable_reports_no_upgrade_model(tmp_path):
    repo = _src_repo(tmp_path, _INIT_ONLY, "Plain.sol")
    d0 = _scan(repo, tmp_path / "a" / "p1_fingerprinting").to_dict()
    # keyless: the regex token list is unchanged, and the claim says none-found
    assert "Initializable" in d0["upgradeModel"] and d0["upgradeSurface"] == "none-found"
    with _stub(lambda n, q, s: 0.03 if q["type"] == "noul" else None):
        d = _scan(repo, tmp_path / "b" / "p1_fingerprinting").to_dict()
    assert d["upgradeModel"] == "" and d["upgradeSurface"] == "none-found"
    assert d["jev"]["upgradeModel"]["heuristicValue"] == d0["upgradeModel"]


def test_upgrade_family_is_one_decision_with_p0(tmp_path):
    from audit_core import jev_questions as jq

    repo = _src_repo(tmp_path, _INIT_ONLY.replace("contract Plain is Initializable",
                                                  "contract Plain is Initializable, UUPSUpgradeable"),
                     "Plain.sol")
    root = tmp_path / "audit-output"
    with _stub(lambda n, q, s: 0.95 if n == "UUPS" else 0.03 if q["type"] == "noul" else None):
        with jev.session(root, phase="p0") as s0:
            st, qs = jq.upgrade_family_request(repo, "src/Plain.sol")
            p0_id = s0.ask(st, qs, consumer="p0_scoping/scope.json#upgradeModel").answers[
                "UUPS"].decisionId
        d = _scan(repo, root / "p1_fingerprinting").to_dict()
    assert d["upgradeModel"] == "UUPS, InitializerBased"
    assert d["upgradeSurface"] == "detected"
    assert p0_id in d["jev"]["upgradeModel"]["families"]["UUPS"]["jevDecisionIds"]


def test_upgrade_unsure_is_unknown(tmp_path):
    repo = _src_repo(tmp_path, _INIT_ONLY, "Plain.sol")
    with _stub(lambda n, q, s: 0.5 if q["type"] == "noul" else None):
        d = _scan(repo, tmp_path / "a" / "p1_fingerprinting").to_dict()
    assert d["upgradeSurface"] == "unknown"


def test_composition_low_confidence_keeps_keyword_primary():
    from audit_core.jev import JevAnswer
    from audit_core.phases.p1_fingerprinting.surface_scan_jev import apply_composition

    low = JevAnswer("primary", "choice", "ERC-4626 vault", 0.4, {}, 0.4, "m", "d",
                    "JEV-000000000001")
    secp = JevAnswer("WebAuthn/passkey", "noul", 0.02, 0.02, {}, None, "m", "d",
                     "JEV-000000000002")
    value, ann = apply_composition({"validateUserOp", "P256.verify"},
                                   {"primary": low, "WebAuthn/passkey": secp})
    assert value == "ERC-4337 smart-account wallet"
    assert ann["primary"]["value"] == "unknown"
    assert ann["heuristicValue"] == "ERC-4337 smart-account wallet (WebAuthn/passkey)"


def test_category_disagreement_resolution_rules():
    from audit_core.jev import JevAnswer
    from audit_core.phases.p1_fingerprinting.surface_scan_jev import (
        resolve_category_disagreement,
    )

    def a(p, i):
        return JevAnswer("b", "noul", p, p, {}, None, "m", "d", f"JEV-00000000000{i}")

    dis = "Phase 0 recorded protocolType 'bridge' ..."
    kept, ann = resolve_category_disagreement(
        dis, dis, "bridge", "bridge-messaging", "governance-timelock",
        {"bridge-messaging": a(0.6, 1), "governance-timelock": a(0.3, 2)})
    assert kept == dis and ann["resolved"] is False and ann["winningBucket"] == "bridge-messaging"
    settled, ann2 = resolve_category_disagreement(
        dis, dis, "bridge", "bridge-messaging", "bridge-messaging",
        {"bridge-messaging": a(0.92, 3), "governance-timelock": a(0.1, 4)})
    assert settled == "" and ann2["resolved"] is True
    assert ann2["jevDecisionId"] == "JEV-000000000003"
    assert ann2["heuristicValue"] == dis


def test_cosmos_bridge_disagreement_settled_end_to_end(tmp_path):
    """#3311 shape: comment words read a bridge as governance; the model settles it."""
    text = """pragma solidity ^0.8.0;
contract Gravity {
    // once a quorum of signatures ... how much voting power
    uint256 public quorum; uint256 votes;
    function castVote(uint256 x) external { votes += x; }
    function queueTransaction(uint256 x) external { votes -= x; }
}
"""
    repo = _src_repo(tmp_path, text, "Gravity.sol")
    root = tmp_path / "audit-output"
    (root / "p0_scoping").mkdir(parents=True)
    (root / "p0_scoping" / "target-profile.json").write_text(json.dumps({"protocolType": "bridge"}))
    d0 = _scan(repo, root / "p1_fingerprinting").to_dict()
    assert d0["categoryDisagreement"]
    with _stub(lambda n, q, s: {"bridge-messaging": 0.93, "governance-timelock": 0.04}.get(
            n, 0.05) if q["type"] == "noul" else None):
        d = _scan(repo, root / "p1_fingerprinting").to_dict()
    assert "governance-timelock" not in d["category"]
    assert "bridge-messaging" in d["category"]
    assert d["categoryDisagreement"] == ""
    assert d["jev"]["categoryDisagreement"]["resolved"] is True
