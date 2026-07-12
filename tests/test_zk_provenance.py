"""Tests for Phase 1.9 — ZK verifier-key / ceremony provenance harness (#1621).

The circom/snarkjs toolchain is absent in the sandbox, so these tests exercise:
 - the degraded path (no toolchain / no circuit sources → "unknown", not clean),
 - the pure VK-constant extraction + match/mismatch logic over a fixture verifier,
 - a toolchain-present orchestration with regeneration monkeypatched to a baked
   VK hash (match and injected mismatch), never actually running circom.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.models import ZkProvenance
from audit_core.phases.p1_fingerprinting import zk_provenance as zkp
from audit_core.phases.p1_fingerprinting.zk_provenance import (
    compare_vk,
    deployed_vk_hash,
    extract_vk_constants,
    run_zk_provenance,
    vk_json_hash,
)

# A minimal snarkjs-style Groth16 verifier fixture with VK constants embedded as
# uint256(...) literals. Two encodings (hex + decimal) of the same value must
# normalise identically.
_VERIFIER_SOL = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
contract Verifier {
    function verifyingKey() internal pure returns (VK memory vk) {
        vk.alpha1 = Pairing.G1Point(
            uint256(0x2d4d9aa7e302d9df41749d5507949d05dbea33fbb16c643b22f599a2be6df2e2),
            uint256(14103972314046420219948605389944616497191741556147615435895669670093299166)
        );
        vk.beta2 = Pairing.G2Point(uint256(0x1a), uint256(255));
    }
}
"""

_ANOTHER_VERIFIER = _VERIFIER_SOL.replace("uint256(0x1a)", "uint256(0x1b)")


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


# ── model ────────────────────────────────────────────────────────────────────


def test_zkprovenance_defaults_are_unknown_and_degraded() -> None:
    p = ZkProvenance()
    assert p.circuitHash == "unknown"
    assert p.regeneratedVkHash == "unknown"
    assert p.deployedVkHash == "unknown"
    assert p.vkMatch == "unknown"
    assert p.ceremonyVerified == "unknown"
    assert p.degraded is True
    assert p.notes == ""


def test_zkprovenance_to_dict_keys() -> None:
    d = ZkProvenance().to_dict()
    assert set(d) == {
        "circuitHash", "regeneratedVkHash", "deployedVkHash",
        "vkMatch", "ceremonyVerified", "degraded", "notes",
    }


# ── VK constant extraction / hashing ─────────────────────────────────────────


def test_extract_vk_constants_normalises_hex_and_decimal() -> None:
    consts = extract_vk_constants(_VERIFIER_SOL)
    # 0x1a and 255 normalise to lowercase hex without leading zeros.
    assert "1a" in consts
    assert "ff" in consts
    assert len(consts) == 4


def test_deployed_vk_hash_is_deterministic_and_content_sensitive() -> None:
    h1 = deployed_vk_hash(_VERIFIER_SOL)
    h2 = deployed_vk_hash(_VERIFIER_SOL)
    assert h1 == h2 and h1 != "unknown" and len(h1) == 64
    # A one-constant change (0x1a → 0x1b) must change the hash.
    assert deployed_vk_hash(_ANOTHER_VERIFIER) != h1


def test_deployed_vk_hash_unknown_when_no_constants() -> None:
    assert deployed_vk_hash("contract Empty {}") == "unknown"


def test_vk_json_hash_order_independent() -> None:
    assert vk_json_hash({"a": 1, "b": 2}) == vk_json_hash({"b": 2, "a": 1})


# ── pure match/mismatch logic ────────────────────────────────────────────────


def test_compare_vk_match() -> None:
    assert compare_vk("deadbeef", "deadbeef") is True


def test_compare_vk_mismatch() -> None:
    assert compare_vk("deadbeef", "feedface") is False


def test_compare_vk_unknown_when_either_side_missing() -> None:
    assert compare_vk("unknown", "deadbeef") == "unknown"
    assert compare_vk("deadbeef", "unknown") == "unknown"
    assert compare_vk("", "deadbeef") == "unknown"


# ── degraded path (no toolchain in sandbox) ──────────────────────────────────


def test_run_degrades_without_toolchain(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(zkp, "toolchain_available", lambda **_: False)
    _write(tmp_path / "circuits" / "main.circom", "template Main() {}")
    _write(tmp_path / "src" / "Verifier.sol", _VERIFIER_SOL)

    prov = run_zk_provenance(tmp_path, skip_tools=False)

    assert prov.degraded is True
    assert prov.vkMatch == "unknown"
    assert prov.ceremonyVerified == "unknown"
    assert prov.regeneratedVkHash == "unknown"
    # Source-only fields are still populated (no toolchain needed).
    assert prov.deployedVkHash != "unknown"
    assert prov.circuitHash != "unknown"
    assert "unknown" in prov.notes.lower()


def test_run_degrades_when_circuit_absent(tmp_path: Path, monkeypatch) -> None:
    # Even with a toolchain, missing circuit sources force the degraded path.
    monkeypatch.setattr(zkp, "toolchain_available", lambda **_: True)
    _write(tmp_path / "src" / "Verifier.sol", _VERIFIER_SOL)

    prov = run_zk_provenance(tmp_path)

    assert prov.degraded is True
    assert prov.vkMatch == "unknown"
    assert "circuit sources absent" in prov.notes


def test_skip_tools_forces_degraded(tmp_path: Path) -> None:
    _write(tmp_path / "main.circom", "template Main() {}")
    _write(tmp_path / "Verifier.sol", _VERIFIER_SOL)
    prov = run_zk_provenance(tmp_path, skip_tools=True)
    assert prov.degraded is True
    assert prov.vkMatch == "unknown"


# ── non-degraded orchestration with baked VK hashes (no circom) ──────────────


def _setup_fixture(tmp_path: Path) -> Path:
    _write(tmp_path / "circuits" / "main.circom", "template Main() {}")
    _write(tmp_path / "src" / "Verifier.sol", _VERIFIER_SOL)
    return tmp_path


def test_run_match_with_baked_regeneration(tmp_path: Path, monkeypatch) -> None:
    _setup_fixture(tmp_path)
    monkeypatch.setattr(zkp, "toolchain_available", lambda **_: True)
    # Regeneration yields exactly the deployed verifier's VK hash → match.
    deployed = deployed_vk_hash(_VERIFIER_SOL)
    monkeypatch.setattr(zkp, "_regenerate_vk", lambda *a, **k: deployed)
    monkeypatch.setattr(zkp, "_verify_ceremony", lambda *a, **k: True)
    monkeypatch.setattr(zkp, "_find_zkey", lambda *a, **k: tmp_path / "final.zkey")

    prov = run_zk_provenance(tmp_path)

    assert prov.degraded is False
    assert prov.regeneratedVkHash == deployed
    assert prov.deployedVkHash == deployed
    assert prov.vkMatch is True
    assert prov.ceremonyVerified is True


def test_run_injected_mismatch(tmp_path: Path, monkeypatch) -> None:
    _setup_fixture(tmp_path)
    monkeypatch.setattr(zkp, "toolchain_available", lambda **_: True)
    # Regeneration yields a DIFFERENT key than the deployed verifier → mismatch.
    monkeypatch.setattr(zkp, "_regenerate_vk", lambda *a, **k: "0" * 64)
    monkeypatch.setattr(zkp, "_verify_ceremony", lambda *a, **k: True)
    monkeypatch.setattr(zkp, "_find_zkey", lambda *a, **k: tmp_path / "final.zkey")

    prov = run_zk_provenance(tmp_path)

    assert prov.degraded is False
    assert prov.vkMatch is False
    assert prov.regeneratedVkHash != prov.deployedVkHash


def test_run_regeneration_failure_is_unknown_not_clean(
    tmp_path: Path, monkeypatch,
) -> None:
    _setup_fixture(tmp_path)
    monkeypatch.setattr(zkp, "toolchain_available", lambda **_: True)
    # Toolchain present but regeneration fails → degraded/unknown, never clean.
    monkeypatch.setattr(zkp, "_regenerate_vk", lambda *a, **k: None)

    prov = run_zk_provenance(tmp_path)

    assert prov.degraded is True
    assert prov.vkMatch == "unknown"
    assert prov.regeneratedVkHash == "unknown"
