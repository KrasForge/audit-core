"""Tests for Phase 1.9 — ZK verifier-key / ceremony provenance harness (#1621).

The circom/snarkjs toolchain is absent in the sandbox, so these tests exercise:
 - the degraded path (no toolchain / no circuit sources → "unknown", not clean),
 - the pure VK-constant extraction + match/mismatch logic over a fixture verifier,
 - a toolchain-present orchestration with regeneration monkeypatched to a baked
   verification_key.json (match, substitution and partial disagreement), never
   actually running circom.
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

# The differing verifier now flips a digit of a real field element rather than of
# the `uint256(0x1a)` sentinel: sentinel-width constants are no longer key
# material and are excluded from the fingerprint. (#2935)
_ANOTHER_VERIFIER = _VERIFIER_SOL.replace("be6df2e2", "be6df2e3")


# ── a matched VK-JSON / Solidity-verifier pair for the domain-aligned diff ────
#
# 18 distinct 254-bit-shaped field elements, laid out once as a snarkjs
# `verification_key.json` and once as the `Groth16Verifier.sol` snarkjs emits
# from it. The two encodings share nothing byte-wise — that is the whole reason
# the hash-vs-hash comparison could never work. (#3219)

_BASE = 0x2D4D9AA7E302D9DF41749D5507949D05DBEA33FBB16C643B22F599A2BE6DF200
_E = [_BASE + i for i in range(18)]
# The GT element of vk_alphabeta_12: present in the JSON, never in the contract.
_GT = [str(_BASE + 100 + i) for i in range(12)]

#: The snarkjs Groth16 Solidity template's constant names, in the order the VK
#: JSON walk yields them.
_VK_CONST_NAMES = [
    "alphax", "alphay",
    "betax1", "betax2", "betay1", "betay2",
    "gammax1", "gammax2", "gammay1", "gammay2",
    "deltax1", "deltax2", "deltay1", "deltay2",
    "IC0x", "IC0y", "IC1x", "IC1y",
]


def _vk_json(elements: list[int]) -> dict:
    """A snarkjs-shaped verification_key.json over *elements*."""
    def g2(a: int, b: int, c: int, d: int) -> list[list[str]]:
        return [[str(a), str(b)], [str(c), str(d)], ["1", "0"]]

    e = elements
    return {
        "protocol": "groth16",
        "curve": "bn128",
        "nPublic": 1,
        "vk_alpha_1": [str(e[0]), str(e[1]), "1"],
        "vk_beta_2": g2(e[2], e[3], e[4], e[5]),
        "vk_gamma_2": g2(e[6], e[7], e[8], e[9]),
        "vk_delta_2": g2(e[10], e[11], e[12], e[13]),
        # Never embedded in the Solidity verifier — demanding it would turn every
        # genuine match into a mismatch.
        "vk_alphabeta_12": [[_GT[0:2], _GT[2:4], _GT[4:6]],
                            [_GT[6:8], _GT[8:10], _GT[10:12]]],
        "IC": [[str(e[14]), str(e[15]), "1"], [str(e[16]), str(e[17]), "1"]],
    }


def _snarkjs_verifier_sol(elements: list[int]) -> str:
    """The `Groth16Verifier.sol` snarkjs emits for a VK over *elements*."""
    consts = "\n".join(
        f"    uint256 constant {name} = {value};"
        for name, value in zip(_VK_CONST_NAMES, elements, strict=True)
    )
    # The field moduli snarkjs always emits: extra deployed constants that are
    # not key material and must not break the containment check.
    moduli = "\n".join(
        f"    uint256 constant {name} = {value};"
        for name, value in (
            ("r", "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001"),
            ("q", "0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47"),
        )
    )
    return f"contract Groth16Verifier {{\n{moduli}\n{consts}\n}}\n"


_MATCHING_VK = _vk_json(_E)
_MATCHING_VERIFIER_SOL = _snarkjs_verifier_sol(_E)
# A wholly different key: exactly the taxonomy-16.6 substitution.
_SUBSTITUTED_VERIFIER_SOL = _snarkjs_verifier_sol([v + 0x1000 for v in _E])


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
        "vkMatch", "ceremonyVerified",
        # The public-signal arity, which `vkMatch` cannot see: a verifier
        # reading the wrong number of them embeds the audited key and passes
        # the key diff clean. (#3707)
        "circuitPublicInputs", "verifierPublicInputs", "publicInputMatch",
        "degraded", "notes",
    }


def test_zkprovenance_arity_defaults_are_undetermined() -> None:
    # None, never 0: "we could not read it" is not "it has none".
    p = ZkProvenance()
    assert p.circuitPublicInputs is None
    assert p.verifierPublicInputs is None
    assert p.publicInputMatch == "unknown"


# ── VK constant extraction / hashing ─────────────────────────────────────────


def test_extract_vk_constants_normalises_hex_and_decimal() -> None:
    # Rewritten for #2935: this used to assert that the `uint256(0x1a)` /
    # `uint256(255)` sentinels were part of the fingerprint. They are not key
    # material, and admitting them is what let one incidental cast *become* the
    # whole fingerprint — so only field-element-width constants survive, still
    # normalised so a hex and a decimal encoding of the same value agree.
    consts = extract_vk_constants(_VERIFIER_SOL)
    assert consts == [
        "2d4d9aa7e302d9df41749d5507949d05dbea33fbb16c643b22f599a2be6df2e2",
        format(
            14103972314046420219948605389944616497191741556147615435895669670093299166,
            "x",
        ),
    ]
    assert "1a" not in consts
    assert "ff" not in consts


def test_deployed_vk_hash_is_deterministic_and_content_sensitive() -> None:
    h1 = deployed_vk_hash(_VERIFIER_SOL)
    h2 = deployed_vk_hash(_VERIFIER_SOL)
    assert h1 == h2 and h1 != "unknown" and len(h1) == 64
    # A one-digit change in a verifying-key field element must change the hash.
    assert deployed_vk_hash(_ANOTHER_VERIFIER) != h1


def test_deployed_vk_hash_unknown_when_no_constants() -> None:
    assert deployed_vk_hash("contract Empty {}") == "unknown"


def test_vk_json_hash_order_independent() -> None:
    assert vk_json_hash({"a": 1, "b": 2}) == vk_json_hash({"b": 2, "a": 1})


# ── pure match/mismatch logic ────────────────────────────────────────────────


# These three used to compare two *hashes* — `compare_vk("deadbeef", "deadbeef")`
# — which is a cross-domain compare that no genuine match could ever satisfy.
# That is why the function was never called from `run_zk_provenance` at all.
# They are rewritten against the domain-aligned comparator. (#3219)


def test_compare_vk_proves_a_match_across_domains() -> None:
    # The regenerated VK JSON and the deployed verifier share no bytes, yet every
    # one of the key's field elements is embedded in the contract — the proof
    # that the on-chain verifying key is the audited circuit's. (#3219)
    verdict, note = compare_vk(_MATCHING_VK, _MATCHING_VERIFIER_SOL)
    assert verdict is True
    assert "18" in note
    # The two digests are still different domains — a hash compare says nothing.
    assert vk_json_hash(_MATCHING_VK) != deployed_vk_hash(_MATCHING_VERIFIER_SOL)


def test_compare_vk_detects_a_substituted_verifying_key() -> None:
    # Taxonomy 16.6: the deployed verifier embeds a complete, well-formed snarkjs
    # key that is simply not this circuit's. This is the bug the Phase-1.9
    # harness exists for, and it used to come back "unknown". (#3219)
    verdict, note = compare_vk(_MATCHING_VK, _SUBSTITUTED_VERIFIER_SOL)
    assert verdict is False
    assert "MISMATCH" in note


def test_compare_vk_unknown_when_either_side_has_no_field_elements() -> None:
    # Nothing to diff on one side is not evidence either way — "unknown", never
    # a match and never a mismatch. (#3219)
    assert compare_vk({}, _MATCHING_VERIFIER_SOL)[0] == "unknown"
    assert compare_vk({"protocol": "groth16", "nPublic": 1}, "")[0] == "unknown"
    assert compare_vk(_MATCHING_VK, "contract Empty {}")[0] == "unknown"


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


def test_run_reports_a_proven_vk_match(tmp_path: Path, monkeypatch) -> None:
    # This used to bake `_regenerate_vk` to a hash and assert vkMatch stayed
    # "unknown" — the interface promised a diff that no branch ever performed.
    # With a regenerated key whose field elements are all embedded in the
    # deployed verifier, the harness must now say so. (#3219)
    _write(tmp_path / "circuits" / "main.circom", "template Main() {}")
    _write(tmp_path / "src" / "Groth16Verifier.sol", _MATCHING_VERIFIER_SOL)
    monkeypatch.setattr(zkp, "toolchain_available", lambda **_: True)
    monkeypatch.setattr(zkp, "_regenerate_vk", lambda *a, **k: _MATCHING_VK)
    monkeypatch.setattr(zkp, "_verify_ceremony", lambda *a, **k: True)
    monkeypatch.setattr(zkp, "_find_zkey", lambda *a, **k: tmp_path / "final.zkey")

    prov = run_zk_provenance(tmp_path)

    assert prov.degraded is False
    assert prov.regeneratedVkHash == vk_json_hash(_MATCHING_VK)
    assert prov.deployedVkHash != "unknown"
    assert prov.vkMatch is True
    assert prov.ceremonyVerified is True


def test_run_reports_a_substituted_on_chain_vk_as_a_mismatch(
    tmp_path: Path, monkeypatch,
) -> None:
    # The failure this harness exists for (taxonomy 16.6): the deployed verifier
    # embeds a complete snarkjs key that is not the audited circuit's. vkMatch was
    # hard-wired to "unknown" on every branch, so the substitution was invisible
    # and an operator had to read the notes to learn nothing was compared. (#3219)
    _write(tmp_path / "circuits" / "main.circom", "template Main() {}")
    _write(tmp_path / "src" / "Groth16Verifier.sol", _SUBSTITUTED_VERIFIER_SOL)
    monkeypatch.setattr(zkp, "toolchain_available", lambda **_: True)
    monkeypatch.setattr(zkp, "_regenerate_vk", lambda *a, **k: _MATCHING_VK)
    monkeypatch.setattr(zkp, "_verify_ceremony", lambda *a, **k: True)
    monkeypatch.setattr(zkp, "_find_zkey", lambda *a, **k: tmp_path / "final.zkey")

    prov = run_zk_provenance(tmp_path)

    assert prov.degraded is False
    assert prov.vkMatch is False
    assert "MISMATCH" in prov.notes


def test_run_withholds_the_verdict_on_a_partial_disagreement(
    tmp_path: Path, monkeypatch,
) -> None:
    # A couple of elements missing is far more often a different verifier
    # encoding than a substituted key, and a fabricated "the on-chain VK is not
    # the audited circuit's" costs an auditor as much as a miss — so the verdict
    # is withheld, with the exact count in the notes. (#3219)
    partial = _snarkjs_verifier_sol([_E[0] + 0x1000, *_E[1:]])
    _write(tmp_path / "circuits" / "main.circom", "template Main() {}")
    _write(tmp_path / "src" / "Groth16Verifier.sol", partial)
    monkeypatch.setattr(zkp, "toolchain_available", lambda **_: True)
    monkeypatch.setattr(zkp, "_regenerate_vk", lambda *a, **k: _MATCHING_VK)
    monkeypatch.setattr(zkp, "_verify_ceremony", lambda *a, **k: True)
    monkeypatch.setattr(zkp, "_find_zkey", lambda *a, **k: tmp_path / "final.zkey")

    prov = run_zk_provenance(tmp_path)

    assert prov.vkMatch == "unknown"
    assert "1 of 18" in prov.notes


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

    # `_regenerate_vk` now returns the parsed verification_key.json rather than
    # its digest: the deployed-VK diff needs the individual field elements. (#3219)
    vk = zkp._regenerate_vk(tmp_path, circuit, None, zkey)

    assert vk == {"protocol": "groth16"}
    # It exports from the supplied ceremony zkey, not a never-created final.zkey.
    assert exported_from["zkey"] == zkey


def test_regenerate_vk_runs_groth16_setup_from_ptau(tmp_path: Path, monkeypatch) -> None:
    circuit = tmp_path / "circuits" / "main.circom"
    _write(circuit, "template Main() {}")
    _write(tmp_path / "pot12_final.ptau", "PTAU")  # no zkey → must run setup

    setup_calls: list[list[str]] = []
    _fake_toolchain(monkeypatch, on_setup=setup_calls.append)

    vk = zkp._regenerate_vk(tmp_path, circuit, None, None)

    assert vk is not None and vk["protocol"] == "groth16"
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
    # The faked export yields a stub VK with no field-element-width constants, so
    # there is nothing to diff and the verdict is withheld rather than guessed.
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


# ── #2935: one incidental uint256() cast must not collapse the fingerprint ───

# The snarkjs-emitted form of a verifying key: a bare decimal field element,
# alongside an unrelated `bytes32(uint256(1))` cast.
_BARE_VK_SOL = """
contract Groth16Verifier {
    uint256 constant alphax =
        20491192805390485299153009773594534940189261866228447918068658471970481763042;
    uint256 constant alphay =
        9383485363053290200918347156157836566562967994039712273449902621266178545958;
    bytes32 constant SALT = bytes32(uint256(1));
}
"""
_BARE_VK_SOL_OTHER = _BARE_VK_SOL.replace("481763042", "481763043")


def test_incidental_cast_does_not_suppress_the_real_vk_constants() -> None:
    # A single `bytes32(uint256(1))` used to win the all-or-nothing fallback, so
    # every real verifying-key constant was dropped and deployedVkHash became
    # sha256("1\n") — byte-identical for EVERY such verifier, unable to tell the
    # audited circuit's verifier from a substituted one. (#2935)
    consts = extract_vk_constants(_BARE_VK_SOL)
    assert len(consts) == 2
    assert "1" not in consts
    h1 = deployed_vk_hash(_BARE_VK_SOL)
    h2 = deployed_vk_hash(_BARE_VK_SOL_OTHER)
    assert h1 != "unknown"
    # The pre-fix digest: sha256(b"1\n").
    assert h1 != "4355a46b19d348dc2f57c046f8ef63d4538ebb936000f3c9ee954a27460dd865"
    assert h1 != h2  # a different field element ⇒ a different fingerprint


def test_verifier_with_only_sentinel_constants_is_unknown_not_hashed() -> None:
    # Nothing of field-element width means no verifying key could be located, so
    # the fingerprint must be withheld rather than made up out of a `uint256(0)`
    # sentinel a reader would take for key material. (#2935)
    assert deployed_vk_hash("contract X { bytes32 S = bytes32(uint256(0)); }") == "unknown"


# ── #2938: a mock verifier must not supply the artifact's VK fingerprint ─────


def test_find_verifier_prefers_the_real_verifier_over_a_mock(tmp_path: Path) -> None:
    # `src/mocks/MockVerifier.sol` (a stub whose verifyProof returns true) sorts
    # ahead of `src/verifiers/Groth16Verifier.sol`, and the old filter dropped
    # only node_modules — so deployedVkHash fingerprinted a contract that is
    # never deployed and any manual cross-check hit the wrong file. (#2938)
    _write(tmp_path / "src" / "mocks" / "MockVerifier.sol",
           "contract MockVerifier { function verifyProof() pure {} }")
    _write(tmp_path / "src" / "verifiers" / "Groth16Verifier.sol", _VERIFIER_SOL)

    chosen, note = zkp._find_verifier(tmp_path, None)

    assert chosen is not None and chosen.name == "Groth16Verifier.sol"
    assert "src/verifiers/Groth16Verifier.sol" in note


def test_find_verifier_ranks_the_generated_verifier_above_an_interface(
    tmp_path: Path,
) -> None:
    # An `IVerifier.sol` interface carries no VK constants at all, so choosing it
    # yields a "unknown" fingerprint for a repo that does have a real one. (#2938)
    _write(tmp_path / "src" / "IVerifier.sol", "interface IVerifier {}")
    _write(tmp_path / "src" / "PlonkVerifier.sol", _VERIFIER_SOL)

    chosen, _ = zkp._find_verifier(tmp_path, None)

    assert chosen is not None and chosen.name == "PlonkVerifier.sol"


def test_run_records_which_verifier_was_fingerprinted(tmp_path: Path) -> None:
    # The chosen file travels in the notes: an auditor reading deployedVkHash
    # otherwise cannot tell which *erifier*.sol produced it. (#2938)
    _write(tmp_path / "src" / "mocks" / "MockVerifier.sol", "contract MockVerifier {}")
    _write(tmp_path / "src" / "Groth16Verifier.sol", _VERIFIER_SOL)

    prov = run_zk_provenance(tmp_path, skip_tools=True)

    assert prov.deployedVkHash == deployed_vk_hash(_VERIFIER_SOL)
    assert "src/Groth16Verifier.sol" in prov.notes
    assert "MockVerifier" not in prov.notes


# ── #2940: the ceremony transcript must not be picked from node_modules ──────


def _capturing_run(monkeypatch, rc: int = 0, stdout: str = "snarkJS: ZKey Ok!"):
    """Record every argv the harness runs and answer with a fixed envelope."""
    calls: list[list[str]] = []

    def fake_run(cmd, cwd, timeout=600, env=None):
        calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, rc, stdout, "")

    monkeypatch.setattr(zkp, "run", fake_run)
    return calls


def test_verify_ceremony_ignores_a_vendored_r1cs_and_ptau(
    tmp_path: Path, monkeypatch,
) -> None:
    # `node_modules/circomlib/test/smt.r1cs` and a bundled `tiny.ptau` sort
    # before `zk/build/`, so snarkjs was handed a foreign circuit's transcript,
    # exited non-zero, and the artifact recorded ceremonyVerified=false — a false
    # alarm on a perfectly valid ceremony. (#2940)
    _write(tmp_path / "node_modules" / "circomlib" / "test" / "smt.r1cs", "VENDORED")
    _write(tmp_path / "node_modules" / "snarkjs" / "tiny.ptau", "VENDORED")
    _write(tmp_path / "zk" / "build" / "main.r1cs", "R1CS")
    _write(tmp_path / "zk" / "build" / "pot16.ptau", "PTAU")
    zkey = tmp_path / "zk" / "build" / "final.zkey"
    _write(zkey, "ZKEY")
    calls = _capturing_run(monkeypatch)

    assert zkp._verify_ceremony(tmp_path, zkey, None) is True
    assert len(calls) == 1
    assert "node_modules" not in " ".join(calls[0])
    assert calls[0][3].endswith("zk/build/main.r1cs")
    assert calls[0][4].endswith("zk/build/pot16.ptau")


def test_verify_ceremony_unknown_when_the_transcript_is_ambiguous(
    tmp_path: Path, monkeypatch,
) -> None:
    # Two unrelated r1cs files and no way to tell which belongs to the zkey:
    # guessing one produces a fabricated ceremonyVerified verdict, so the harness
    # withholds it and never invokes snarkjs. (#2940)
    _write(tmp_path / "a" / "one.r1cs", "R1CS-A")
    _write(tmp_path / "b" / "two.r1cs", "R1CS-B")
    _write(tmp_path / "a" / "pot.ptau", "PTAU")
    zkey = tmp_path / "keys" / "final.zkey"
    _write(zkey, "ZKEY")
    calls = _capturing_run(monkeypatch)

    assert zkp._verify_ceremony(tmp_path, zkey, None) == "unknown"
    assert calls == []


def test_verify_ceremony_prefers_the_transcript_beside_the_zkey(
    tmp_path: Path, monkeypatch,
) -> None:
    # With rival candidates, the one sitting next to the resolved zkey is the
    # circuit's own transcript — not whichever path happens to sort first. (#2940)
    _write(tmp_path / "aaa" / "stale.r1cs", "OLD")
    _write(tmp_path / "aaa" / "stale.ptau", "OLD")
    _write(tmp_path / "zk" / "main.r1cs", "R1CS")
    _write(tmp_path / "zk" / "pot.ptau", "PTAU")
    zkey = tmp_path / "zk" / "final.zkey"
    _write(zkey, "ZKEY")
    calls = _capturing_run(monkeypatch)

    assert zkp._verify_ceremony(tmp_path, zkey, None) is True
    assert calls[0][3].endswith("zk/main.r1cs")
    assert calls[0][4].endswith("zk/pot.ptau")


def test_regenerate_vk_does_not_seed_groth16_setup_from_a_vendored_ptau(
    tmp_path: Path, monkeypatch,
) -> None:
    # `_resolve_final_zkey` had the same unfiltered ptau glob, so a vendored
    # `tiny.ptau` seeded a fresh setup and produced a meaningless final.zkey —
    # and therefore a meaningless regeneratedVkHash. (#2940)
    circuit = tmp_path / "circuits" / "main.circom"
    _write(circuit, "template Main() {}")
    _write(tmp_path / "node_modules" / "snarkjs" / "tiny.ptau", "VENDORED")
    _write(tmp_path / "zk" / "pot16.ptau", "PTAU")

    setup_calls: list[list[str]] = []
    _fake_toolchain(monkeypatch, on_setup=setup_calls.append)

    vk = zkp._regenerate_vk(tmp_path, circuit, None, None)

    assert vk is not None and vk["protocol"] == "groth16"
    assert len(setup_calls) == 1
    assert setup_calls[0][4].endswith("zk/pot16.ptau")


# ── #2944: an unfinished run is "unknown", never "the ceremony failed" ───────


def test_verify_ceremony_unknown_on_timeout(tmp_path: Path, monkeypatch) -> None:
    # `runner.run` returns rc=124 when it kills a child that outran the 600 s
    # timeout — routine for a multi-million-constraint circuit. Mapping that to
    # False recorded "the trusted setup did NOT verify", one of the most severe
    # ZK findings, about a ceremony that was never checked. (#2944)
    zkey = _ceremony_fixture(tmp_path)
    monkeypatch.setattr(
        zkp, "run",
        lambda *a, **k: subprocess.CompletedProcess(
            a[0], 124, "", "[runner] `snarkjs` timed out after 600s"
        ),
    )
    assert zkp._verify_ceremony(tmp_path, zkey, None) == "unknown"


def test_verify_ceremony_unknown_when_binary_cannot_be_executed(
    tmp_path: Path, monkeypatch,
) -> None:
    # rc=127 means snarkjs disappeared between the toolchain_available check and
    # the call — an infrastructure failure, not a verification failure. (#2944)
    zkey = _ceremony_fixture(tmp_path)
    monkeypatch.setattr(
        zkp, "run",
        lambda *a, **k: subprocess.CompletedProcess(
            a[0], 127, "", "[runner] `snarkjs` could not be executed"
        ),
    )
    assert zkp._verify_ceremony(tmp_path, zkey, None) == "unknown"


def test_verify_ceremony_unknown_when_run_was_refused_unsandboxed(
    tmp_path: Path, monkeypatch,
) -> None:
    # A run refused under AUDIT_CORE_SANDBOX=require carries a stamped
    # skipped_reason (rc 126); it produced no verdict either. (#2944)
    zkey = _ceremony_fixture(tmp_path)

    def refused(*a, **k):
        proc = subprocess.CompletedProcess(a[0], 126, "", "")
        proc.skipped_reason = "refused to run unsandboxed"
        return proc

    monkeypatch.setattr(zkp, "run", refused)
    assert zkp._verify_ceremony(tmp_path, zkey, None) == "unknown"


def test_verify_ceremony_still_false_on_a_real_verification_failure(
    tmp_path: Path, monkeypatch,
) -> None:
    # The degrade-to-unknown carve-out is narrow: a genuine snarkjs failure
    # (rc=1) is still an affirmative "this ceremony did not verify". (#2944)
    zkey = _ceremony_fixture(tmp_path)
    monkeypatch.setattr(
        zkp, "run",
        lambda *a, **k: subprocess.CompletedProcess(a[0], 1, "", "invalid zkey"),
    )
    assert zkp._verify_ceremony(tmp_path, zkey, None) is False


# ── #3217: the harness must not build inside the code under audit ────────────


def test_regenerate_vk_keeps_build_output_out_of_the_audited_repo(
    tmp_path: Path, monkeypatch,
) -> None:
    # `work = (output_dir or repo) / "raw" / "zk-vk"` fell back to the target
    # repo, so a caller with no output_dir had circom and `groth16 setup` write
    # the r1cs, the wasm witness generator, final.zkey and verification_key.json
    # into the checkout — dirtying the working tree and seeding this module's own
    # *.r1cs/*.ptau globs with files the harness produced. (#3217)
    circuit = tmp_path / "circuits" / "main.circom"
    _write(circuit, "template Main() {}")
    _write(tmp_path / "pot12_final.ptau", "PTAU")

    setup_calls: list[list[str]] = []
    _fake_toolchain(monkeypatch, on_setup=setup_calls.append)

    vk = zkp._regenerate_vk(tmp_path, circuit, None, None)

    assert vk is not None
    work = Path(setup_calls[0][5]).parent
    assert tmp_path not in work.parents and work != tmp_path
    assert not (tmp_path / "raw").exists()
    # The compiled r1cs must not become a candidate ceremony transcript.
    assert list(tmp_path.rglob("*.r1cs")) == []
    # And the scratch directory is cleaned up once the VK has been read.
    assert not work.exists()


def test_regenerate_vk_still_builds_under_an_explicit_output_dir(
    tmp_path: Path, monkeypatch,
) -> None:
    # The fallback is what was wrong, not the artefact layout: with an output
    # directory the build still lands beside the raw tool logs. (#3217)
    repo = tmp_path / "repo"
    out = tmp_path / "audit-output" / "p1_fingerprinting"
    circuit = repo / "circuits" / "main.circom"
    _write(circuit, "template Main() {}")
    _write(repo / "pot12_final.ptau", "PTAU")

    setup_calls: list[list[str]] = []
    _fake_toolchain(monkeypatch, on_setup=setup_calls.append)

    assert zkp._regenerate_vk(repo, circuit, out, None) is not None
    assert Path(setup_calls[0][5]).parent == out / "raw" / "zk-vk"
    assert not (repo / "raw").exists()


# ── #3219: the promised VK diff, performed on a shared domain ────────────────


def test_vk_field_elements_skips_the_alphabeta_pairing_result() -> None:
    # vk_alphabeta_12 is the precomputed e(alpha, beta) GT element, which the
    # snarkjs Solidity template never embeds — counting it would leave 12
    # elements permanently "missing" and turn every genuine match into a
    # mismatch. (#3219)
    elements = zkp.vk_field_elements(_MATCHING_VK)

    assert len(elements) == 18                       # 2 + 4 + 4 + 4 + 4
    assert all(format(v, "x") in elements for v in _E)
    assert not any(format(int(g), "x") in elements for g in _GT)
    # The projective normalisers and nPublic are not key material either.
    assert "1" not in elements and "0" not in elements


def test_compare_vk_withholds_mismatch_for_a_non_snarkjs_verifier() -> None:
    # A hand-written verifier may store negated or re-encoded points, so "the
    # element is not in the source" is not proof of a substituted key unless the
    # contract is recognisably snarkjs-generated. Withhold rather than guess.
    # (#3219)
    hand_written = "\n".join(
        f"    uint256 private constant _K{i} = {v + 0x1000};"
        for i, v in enumerate(_E)
    )
    verdict, _ = compare_vk(_MATCHING_VK, f"contract Verify {{\n{hand_written}\n}}")
    assert verdict == "unknown"


def test_run_degraded_path_still_reports_unknown_not_a_match(
    tmp_path: Path, monkeypatch,
) -> None:
    # The new verdict must not leak into the degraded branch: with no toolchain
    # nothing was regenerated, so there is nothing to diff. "Empty ≠ clean".
    # (#3219)
    monkeypatch.setattr(zkp, "toolchain_available", lambda **_: False)
    _write(tmp_path / "circuits" / "main.circom", "template Main() {}")
    _write(tmp_path / "src" / "Groth16Verifier.sol", _MATCHING_VERIFIER_SOL)

    prov = run_zk_provenance(tmp_path)

    assert prov.degraded is True
    assert prov.vkMatch == "unknown"


# ── #3215: the directory skip compares path components, not substrings ───────


def test_find_circuit_does_not_read_latest_or_contest_as_test_dirs(
    tmp_path: Path,
) -> None:
    # A substring skip over `test/` also swallows `latest/`, `contest/` and
    # `pretest/`, degrading a perfectly reviewable target to "circuit sources
    # absent". `_is_excluded` compares path components, so these survive while a
    # real `test/` directory is still skipped. (#3215)
    for rel in ("circuits/latest/main.circom", "contest/circuits/main.circom"):
        repo = tmp_path / rel.replace("/", "_")
        _write(repo / rel, "template Main() {}")
        assert zkp._find_circuit(repo, None) == repo / rel

    skipped = tmp_path / "skipped"
    _write(skipped / "test" / "circuits" / "main.circom", "template Main() {}")
    assert zkp._find_circuit(skipped, None) is None
