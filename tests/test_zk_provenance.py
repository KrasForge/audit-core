"""Tests for Phase 1.9 — ZK verifier-key / ceremony provenance harness (#1621).

The circom/snarkjs toolchain is absent in the sandbox, so these tests exercise:
 - the degraded path (no toolchain / no circuit sources → "unknown", not clean),
 - the pure VK-constant extraction + match/mismatch logic over a fixture verifier,
 - a toolchain-present orchestration with regeneration monkeypatched to a baked
   VK hash (match and injected mismatch), never actually running circom.
"""

from __future__ import annotations

import json
import subprocess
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


def test_run_records_both_fingerprints_no_false_match(tmp_path: Path, monkeypatch) -> None:
    # regeneratedVkHash (VK JSON canonical hash) and deployedVkHash (verifier
    # constants hash) are different domains and can never be byte-equal even for a
    # genuine match, so the offline path records both as independent fingerprints
    # and reports vkMatch as "unknown" rather than a spurious verdict. (#1835 re-review)
    _setup_fixture(tmp_path)
    monkeypatch.setattr(zkp, "toolchain_available", lambda **_: True)
    monkeypatch.setattr(zkp, "_regenerate_vk", lambda *a, **k: "a" * 64)
    monkeypatch.setattr(zkp, "_verify_ceremony", lambda *a, **k: True)
    monkeypatch.setattr(zkp, "_find_zkey", lambda *a, **k: tmp_path / "final.zkey")

    prov = run_zk_provenance(tmp_path)

    assert prov.degraded is False
    assert prov.regeneratedVkHash == "a" * 64
    assert prov.deployedVkHash != "unknown"
    assert prov.vkMatch == "unknown"      # not a false mismatch, not a false match
    assert prov.ceremonyVerified is True


def test_run_reproduced_vk_does_not_emit_false_mismatch(tmp_path: Path, monkeypatch) -> None:
    # Even when the regenerated hash differs from the deployed one, the cross-domain
    # comparison must not be reported as a MISMATCH (the pre-fix false negative).
    _setup_fixture(tmp_path)
    monkeypatch.setattr(zkp, "toolchain_available", lambda **_: True)
    monkeypatch.setattr(zkp, "_regenerate_vk", lambda *a, **k: "0" * 64)
    monkeypatch.setattr(zkp, "_verify_ceremony", lambda *a, **k: True)
    monkeypatch.setattr(zkp, "_find_zkey", lambda *a, **k: tmp_path / "final.zkey")

    prov = run_zk_provenance(tmp_path)

    assert prov.degraded is False
    assert prov.vkMatch == "unknown"      # was a false `False` before the fix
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


# ── _regenerate_vk: final.zkey must exist before the VK export (MEDIUM #1835) ─
#
# The fake ``run`` below stands in for circom/snarkjs: circom writes an r1cs,
# groth16 setup writes final.zkey, and the VK export only succeeds when its zkey
# argument is a real file — so the tests fail against the old code, which
# exported from a ``final.zkey`` that no step ever created.


def _fake_toolchain(monkeypatch, on_setup=None):
    """Install a fake ``run`` emulating the circom/snarkjs toolchain on disk.

    ``on_setup`` (when given) is called with the groth16-setup argv so a test can
    assert whether the setup fallback ran.
    """

    def fake_run(cmd, cwd, timeout=600, env=None):
        if cmd[0] == "circom":
            out = Path(cmd[cmd.index("-o") + 1])
            out.mkdir(parents=True, exist_ok=True)
            (out / "main.r1cs").write_bytes(b"R1CS")
            return subprocess.CompletedProcess(cmd, 0, "compiled", "")
        if cmd[:3] == ["snarkjs", "groth16", "setup"]:
            if on_setup is not None:
                on_setup(cmd)
            Path(cmd[5]).write_bytes(b"ZKEY-FROM-SETUP")
            return subprocess.CompletedProcess(cmd, 0, "setup ok", "")
        if cmd[:4] == ["snarkjs", "zkey", "export", "verificationkey"]:
            zkey_arg, vk_arg = Path(cmd[4]), Path(cmd[5])
            if not zkey_arg.is_file():
                # This is exactly the old-code failure: export from a zkey that
                # was never produced.
                return subprocess.CompletedProcess(cmd, 1, "", "zkey not found")
            vk_arg.write_text(json.dumps({"protocol": "groth16", "IC": ["1", "2"]}))
            return subprocess.CompletedProcess(cmd, 0, "exported", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(zkp, "run", fake_run)


def test_regenerate_vk_exports_from_supplied_zkey(tmp_path: Path, monkeypatch) -> None:
    circuit = tmp_path / "circuits" / "main.circom"
    _write(circuit, "template Main() {}")
    zkey = tmp_path / "build" / "final.zkey"
    _write(zkey, "CEREMONY-ZKEY")

    exported_from: dict[str, Path] = {}

    def fake_run(cmd, cwd, timeout=600, env=None):
        if cmd[0] == "circom":
            out = Path(cmd[cmd.index("-o") + 1])
            out.mkdir(parents=True, exist_ok=True)
            (out / "main.r1cs").write_bytes(b"R1CS")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[:4] == ["snarkjs", "zkey", "export", "verificationkey"]:
            zkey_arg, vk_arg = Path(cmd[4]), Path(cmd[5])
            exported_from["zkey"] = zkey_arg
            if not zkey_arg.is_file():
                return subprocess.CompletedProcess(cmd, 1, "", "missing")
            vk_arg.write_text(json.dumps({"protocol": "groth16"}))
            return subprocess.CompletedProcess(cmd, 0, "", "")
        raise AssertionError(f"unexpected command {cmd!r}")

    monkeypatch.setattr(zkp, "run", fake_run)

    h = zkp._regenerate_vk(tmp_path, circuit, None, zkey)

    assert h is not None and len(h) == 64
    # It exports from the supplied ceremony zkey, not a never-created final.zkey.
    assert exported_from["zkey"] == zkey


def test_regenerate_vk_runs_groth16_setup_from_ptau(tmp_path: Path, monkeypatch) -> None:
    circuit = tmp_path / "circuits" / "main.circom"
    _write(circuit, "template Main() {}")
    _write(tmp_path / "pot12_final.ptau", "PTAU")  # no zkey → must run setup

    setup_calls: list[list[str]] = []
    _fake_toolchain(monkeypatch, on_setup=setup_calls.append)

    h = zkp._regenerate_vk(tmp_path, circuit, None, None)

    assert h is not None and len(h) == 64
    assert len(setup_calls) == 1  # groth16 setup materialised final.zkey


def test_regenerate_vk_degrades_without_zkey_or_ptau(tmp_path: Path, monkeypatch) -> None:
    circuit = tmp_path / "circuits" / "main.circom"
    _write(circuit, "template Main() {}")
    # Neither a zkey nor a ptau exists → no final.zkey can be produced.
    _fake_toolchain(monkeypatch)

    assert zkp._regenerate_vk(tmp_path, circuit, None, None) is None


def test_run_uses_toolchain_to_reproduce_vk_end_to_end(tmp_path: Path, monkeypatch) -> None:
    # Full orchestration with the toolchain present (faked): the VK is exported
    # from a real final.zkey, so regeneration no longer degrades to "unknown".
    _write(tmp_path / "circuits" / "main.circom", "template Main() {}")
    _write(tmp_path / "src" / "Verifier.sol", _VERIFIER_SOL)
    _write(tmp_path / "build" / "final.zkey", "CEREMONY-ZKEY")
    monkeypatch.setattr(zkp, "toolchain_available", lambda **_: True)
    _fake_toolchain(monkeypatch)

    prov = run_zk_provenance(tmp_path)

    assert prov.degraded is False
    assert prov.regeneratedVkHash != "unknown"
    # both fingerprints are recorded; the cross-domain comparison is reported as
    # "unknown" (not a spurious mismatch). (#1835 re-review)
    assert prov.vkMatch == "unknown"


# ── _verify_ceremony: "ZKey Ok" marker is load-bearing (LOW-MED #1835) ───────


def _ceremony_fixture(tmp_path: Path) -> Path:
    _write(tmp_path / "circuit.r1cs", "R1CS")
    _write(tmp_path / "pot.ptau", "PTAU")
    zkey = tmp_path / "final.zkey"
    _write(zkey, "ZKEY")
    return zkey


def test_verify_ceremony_false_when_ok_marker_absent(tmp_path: Path, monkeypatch) -> None:
    zkey = _ceremony_fixture(tmp_path)
    # snarkjs exits 0 but does NOT print "ZKey Ok" → must be False, not True.
    monkeypatch.setattr(
        zkp, "run",
        lambda *a, **k: subprocess.CompletedProcess(a[0], 0, "[WARN] mismatch", ""),
    )
    assert zkp._verify_ceremony(tmp_path, zkey, None) is False


def test_verify_ceremony_true_on_ok_marker(tmp_path: Path, monkeypatch) -> None:
    zkey = _ceremony_fixture(tmp_path)
    monkeypatch.setattr(
        zkp, "run",
        lambda *a, **k: subprocess.CompletedProcess(a[0], 0, "snarkJS: ZKey Ok!", ""),
    )
    assert zkp._verify_ceremony(tmp_path, zkey, None) is True


def test_verify_ceremony_false_on_nonzero_exit(tmp_path: Path, monkeypatch) -> None:
    zkey = _ceremony_fixture(tmp_path)
    # Non-zero exit is False even if stdout happens to contain the marker.
    monkeypatch.setattr(
        zkp, "run",
        lambda *a, **k: subprocess.CompletedProcess(a[0], 1, "ZKey Ok", "boom"),
    )
    assert zkp._verify_ceremony(tmp_path, zkey, None) is False


def test_verify_ceremony_unknown_when_transcript_incomplete(tmp_path: Path) -> None:
    # No r1cs/ptau → cannot verify → "unknown" (never False/clean).
    zkey = tmp_path / "final.zkey"
    _write(zkey, "ZKEY")
    assert zkp._verify_ceremony(tmp_path, zkey, None) == "unknown"
