"""Unit & sabotage tests for basanos.reproduction-receipt-v1, native adapters, and OIKOS-205 key ring."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from audit_core.native_adapters import (
    build_evm_foundry_receipt,
    build_laplace_bundle_receipt,
    build_package_detonation_receipt,
    inspect_laplace_bundle_manifest,
    native_adapter_status,
    parse_chora_econ_finding,
    run_chora_econ_adapter,
    run_deaddrop_scan,
    run_joern_cpg_slice,
    run_pyghidra_slice,
    verify_laplace_bundle_cli,
)
from audit_core.reproduction_receipt import (
    RECEIPT_SCHEMA,
    TRUSTED_KEYS_SCHEMA,
    KeyRingError,
    KeyRingStore,
    TrustedKeyRing,
    load_receipt_schema,
    make_trusted_key_entry,
    sign_receipt,
    validate_receipt_schema,
    verify_receipt,
)

DIGEST_A = "a" * 64
DIGEST_B = "b" * 64
DIGEST_C = "c" * 64
DIGEST_D = "d" * 64

ACTIVE_KEY = Ed25519PrivateKey.from_private_bytes(b"\x11" * 32)
RETIRED_KEY = Ed25519PrivateKey.from_private_bytes(b"\x22" * 32)
REVOKED_KEY = Ed25519PrivateKey.from_private_bytes(b"\x33" * 32)
ROGUE_KEY = Ed25519PrivateKey.from_private_bytes(b"\x44" * 32)


def _key_ring_dict() -> dict:
    return {
        "schema": TRUSTED_KEYS_SCHEMA,
        "keys": [
            make_trusted_key_entry(
                ACTIVE_KEY.public_key(),
                key_id="basanos-2026-q4",
                status="active",
                not_before="2026-06-01T00:00:00Z",
            ),
            make_trusted_key_entry(
                RETIRED_KEY.public_key(),
                key_id="basanos-2026-q1",
                status="retired",
                not_before="2026-01-01T00:00:00Z",
                retired_valid_until="2026-06-30T23:59:59Z",
            ),
            make_trusted_key_entry(
                REVOKED_KEY.public_key(),
                key_id="basanos-2025-compromised",
                status="revoked",
                not_before="2025-01-01T00:00:00Z",
                retired_valid_until="2026-01-01T00:00:00Z",
            ),
        ],
    }


def _ring() -> TrustedKeyRing:
    return TrustedKeyRing.from_dict(_key_ring_dict())


def _evm_receipt(tmp_path: Path, *, issued_at: str = "2026-12-24T12:00:00Z") -> dict:
    poc = tmp_path / "Exploit.t.sol"
    poc.write_text("contract ExploitTest { function testExploit() public {} }\n", encoding="utf-8")
    chora_finding = tmp_path / "chora-econ-finding.json"
    chora_finding.write_text(
        json.dumps(
            {
                "schema": "chora.econ-finding-v1",
                "seed": 1337,
                "block": 61,
                "bad_debt": 103.3,
            }
        ),
        encoding="utf-8",
    )
    return build_evm_foundry_receipt(
        receipt_id="rcpt-evm-001",
        finding_id="F-001",
        engagement="vault-v2",
        target_digest=DIGEST_A,
        poc_path=poc,
        cheatcode_lint_passed=True,
        counterfactual_passed=True,
        counterfactual_attack_elided_failed=True,
        counterfactual_stdout=b"FAIL: invariant_held",
        fork_passed=True,
        fork_block_number=21_000_000,
        fork_chain_id=1,
        fork_stdout=b"PASS: testExploit",
        chora_econ_finding=chora_finding,
        issued_at=issued_at,
    )


def _laplace_receipt(tmp_path: Path, *, issued_at: str = "2026-12-24T12:00:00Z") -> dict:
    bundle = tmp_path / "crash-01.laplace"
    bundle.write_bytes(b"LAPLACE_BUNDLE_BYTES")
    seed_rcpt = tmp_path / "fuzz-receipt.json"
    seed_rcpt.write_text(json.dumps({"schema": "laplace.fuzz-receipt-v1", "seed": 42}), encoding="utf-8")
    return build_laplace_bundle_receipt(
        receipt_id="rcpt-laplace-001",
        finding_id="N-001",
        engagement="kernel-v1",
        target_digest=DIGEST_B,
        bundle_path=bundle,
        accel="tcg",
        epochs=14,
        watch_last_write_address="0xffff800000102040",
        watch_last_write_rip="0xffffffff810042a0",
        watch_last_write_symbol="ab_superblock_commit+0x20",
        watch_last_write_epoch=12,
        watch_last_write_step=88412,
        seed=42,
        seed_receipt_path=seed_rcpt,
        issued_at=issued_at,
    )


def _package_receipt(tmp_path: Path, *, issued_at: str = "2026-12-24T12:00:00Z") -> dict:
    pkg = tmp_path / "evil-pkg-1.0.0.tgz"
    pkg.write_bytes(b"FAKE_TARBALL")
    dd = tmp_path / "deaddrop.json"
    dd.write_text(json.dumps({"yaraMatches": ["YARA_CRED_EXFIL"], "astMatches": ["eval_base64"]}), encoding="utf-8")
    return build_package_detonation_receipt(
        receipt_id="rcpt-pkg-001",
        finding_id="P-001",
        engagement="supply-chain",
        target_digest=DIGEST_C,
        package_name="evil-pkg",
        package_version="1.0.0",
        package_path=pkg,
        deaddrop_report_path=dd,
        yara_matches=["YARA_CRED_EXFIL"],
        ast_matches=["eval_base64"],
        laplace_bundle_sha256=DIGEST_A,
        syscall_log_sha256=DIGEST_B,
        memory_dump_sha256=DIGEST_D,
        suspicious_syscalls=["connect(198.51.100.1:443)", "openat(/etc/shadow)"],
        issued_at=issued_at,
    )


class TestSchemaAndSubstrates:
    def test_draft_2020_12_schema_is_valid_meta(self) -> None:
        from jsonschema import Draft202012Validator

        schema = load_receipt_schema()
        Draft202012Validator.check_schema(schema)
        assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        assert schema["title"] == RECEIPT_SCHEMA

    def test_all_three_substrates_sign_and_verify(self, tmp_path: Path) -> None:
        ring = _ring()
        for receipt in (_evm_receipt(tmp_path), _laplace_receipt(tmp_path), _package_receipt(tmp_path)):
            assert validate_receipt_schema(receipt) == []
            signed = sign_receipt(
                receipt,
                ACTIVE_KEY,
                key_id="basanos-2026-q4",
                signed_at="2026-12-24T12:00:05Z",
            )
            assert validate_receipt_schema(signed) == []
            result = verify_receipt(signed, ring)
            assert result.ok is True, result
            assert result.code == "ok"
            assert result.key_id == "basanos-2026-q4"

    def test_mismatched_substrate_and_artifact_rejected_by_schema(self, tmp_path: Path) -> None:
        bad = _evm_receipt(tmp_path)
        bad["substrate"] = "laplace_bundle"
        errors = validate_receipt_schema(bad)
        assert errors

    def test_extra_top_level_property_rejected_by_schema(self, tmp_path: Path) -> None:
        bad = _evm_receipt(tmp_path)
        bad["injected"] = True
        errors = validate_receipt_schema(bad)
        assert errors

    def test_laplace_epochs_diverged_nonzero_rejected_by_schema(self, tmp_path: Path) -> None:
        bad = _laplace_receipt(tmp_path)
        bad["artifact"]["replay"]["epochsDiverged"] = 1
        assert validate_receipt_schema(bad)


class TestKeyRotationAndSabotage:
    def test_pre_rotation_receipt_from_retired_key_verifies(self, tmp_path: Path) -> None:
        """OIKOS-205: historical receipt signed before retired_valid_until still verifies."""
        ring = _ring()
        receipt = _evm_receipt(tmp_path, issued_at="2026-06-15T10:00:00Z")
        signed = sign_receipt(
            receipt,
            RETIRED_KEY,
            key_id="basanos-2026-q1",
            signed_at="2026-06-15T10:00:05Z",
        )
        res = verify_receipt(signed, ring)
        assert res.ok is True, res
        assert res.key_id == "basanos-2026-q1"

    def test_post_retirement_signature_from_retired_key_fails_closed(self, tmp_path: Path) -> None:
        """OIKOS-205 sabotage: retired key signing AFTER retired_valid_until MUST fail closed."""
        ring = _ring()
        receipt = _evm_receipt(tmp_path, issued_at="2026-07-01T00:00:00Z")
        signed = sign_receipt(
            receipt,
            RETIRED_KEY,
            key_id="basanos-2026-q1",
            signed_at="2026-07-01T00:00:01Z",
        )
        res = verify_receipt(signed, ring)
        assert res.ok is False
        assert res.code == "key_retired"

    def test_retired_key_post_cutoff_signed_at_with_pre_cutoff_issued_at_fails_closed(
        self, tmp_path: Path
    ) -> None:
        ring = _ring()
        receipt = _evm_receipt(tmp_path, issued_at="2026-06-15T10:00:00Z")
        signed = sign_receipt(
            receipt,
            RETIRED_KEY,
            key_id="basanos-2026-q1",
            signed_at="2026-07-01T00:00:01Z",
        )
        res = verify_receipt(signed, ring)
        assert res.ok is False
        assert res.code == "key_retired"

    def test_sabotage_backdating_signed_at_after_signing_breaks_signature(
        self, tmp_path: Path
    ) -> None:
        """Editing signature.signedAt to bypass retired_valid_until fails Ed25519 verification."""
        ring = _ring()
        receipt = _evm_receipt(tmp_path, issued_at="2026-06-15T10:00:00Z")
        signed = sign_receipt(
            receipt,
            RETIRED_KEY,
            key_id="basanos-2026-q1",
            signed_at="2026-07-01T00:00:01Z",
        )
        tampered = copy.deepcopy(signed)
        tampered["signature"]["signedAt"] = "2026-06-15T10:00:05Z"
        res = verify_receipt(tampered, ring)
        assert res.ok is False
        assert res.code == "invalid_signature"

    def test_revoked_key_always_fails_closed_even_pre_cutoff(self, tmp_path: Path) -> None:
        ring = _ring()
        receipt = _evm_receipt(tmp_path, issued_at="2025-06-01T00:00:00Z")
        signed = sign_receipt(
            receipt,
            REVOKED_KEY,
            key_id="basanos-2025-compromised",
            signed_at="2025-06-01T00:00:05Z",
        )
        res = verify_receipt(signed, ring)
        assert res.ok is False
        assert res.code == "key_revoked"

    def test_key_not_yet_valid_fails_closed(self, tmp_path: Path) -> None:
        ring = _ring()
        receipt = _evm_receipt(tmp_path, issued_at="2026-05-01T00:00:00Z")
        signed = sign_receipt(
            receipt,
            ACTIVE_KEY,
            key_id="basanos-2026-q4",
            signed_at="2026-05-01T00:00:05Z",
        )
        res = verify_receipt(signed, ring)
        assert res.ok is False
        assert res.code == "key_not_yet_valid"

    def test_rogue_key_fails_closed(self, tmp_path: Path) -> None:
        ring = _ring()
        receipt = _evm_receipt(tmp_path)
        signed = sign_receipt(
            receipt,
            ROGUE_KEY,
            key_id="rogue-key",
            signed_at="2026-12-24T12:00:05Z",
        )
        res = verify_receipt(signed, ring)
        assert res.ok is False
        assert res.code == "untrusted_key"

    def test_tampered_artifact_digest_fails_closed(self, tmp_path: Path) -> None:
        ring = _ring()
        signed = sign_receipt(
            _laplace_receipt(tmp_path),
            ACTIVE_KEY,
            key_id="basanos-2026-q4",
            signed_at="2026-12-24T12:00:05Z",
        )
        tampered = copy.deepcopy(signed)
        tampered["artifact"]["bundleSha256"] = DIGEST_D
        res = verify_receipt(tampered, ring)
        assert res.ok is False
        assert res.code == "payload_digest_mismatch"

    def test_unsigned_receipt_fails_closed(self, tmp_path: Path) -> None:
        res = verify_receipt(_evm_receipt(tmp_path), _ring())
        assert res.ok is False
        assert res.code == "unsigned_receipt"

    def test_signed_not_reproduced_verdict_fails_closed(self, tmp_path: Path) -> None:
        poc = tmp_path / "Fail.t.sol"
        poc.write_text("contract Fail {}\n", encoding="utf-8")
        receipt = build_evm_foundry_receipt(
            receipt_id="rcpt-fail-1",
            finding_id="F-999",
            engagement="vault-v2",
            target_digest=DIGEST_A,
            poc_path=poc,
            cheatcode_lint_passed=False,
            cheatcode_violations=["vm.deal used to forge attacker balance"],
            counterfactual_passed=True,
            counterfactual_attack_elided_failed=True,
            fork_passed=True,
            issued_at="2026-12-24T12:00:00Z",
        )
        assert receipt["verdict"] == "not_reproduced"
        signed = sign_receipt(
            receipt,
            ACTIVE_KEY,
            key_id="basanos-2026-q4",
            signed_at="2026-12-24T12:00:05Z",
        )
        res = verify_receipt(signed, _ring(), require_reproduced=True)
        assert res.ok is False
        assert res.code == "verdict_not_reproduced"

    def test_signed_reproduced_with_failed_counterfactual_fails_gate(self, tmp_path: Path) -> None:
        """Even a legitimately signed receipt fails closed if counterfactual did not pass."""
        receipt = _evm_receipt(tmp_path)
        receipt["artifact"]["counterfactual"]["attackElidedFailed"] = False
        signed = sign_receipt(
            receipt,
            ACTIVE_KEY,
            key_id="basanos-2026-q4",
            signed_at="2026-12-24T12:00:05Z",
        )
        res = verify_receipt(signed, _ring())
        assert res.ok is False
        assert res.code == "artifact_gate_failed"

    def test_signed_package_detonation_without_matches_fails_gate(self, tmp_path: Path) -> None:
        receipt = _package_receipt(tmp_path)
        receipt["artifact"]["deadDropReport"]["yaraMatches"] = []
        receipt["artifact"]["deadDropReport"]["astMatches"] = []
        signed = sign_receipt(
            receipt,
            ACTIVE_KEY,
            key_id="basanos-2026-q4",
            signed_at="2026-12-24T12:00:05Z",
        )
        res = verify_receipt(signed, _ring())
        assert res.ok is False
        assert res.code == "artifact_gate_failed"

    def test_keyring_hot_reload_and_fail_closed(self, tmp_path: Path) -> None:
        path = tmp_path / "trusted_keys.json"
        path.write_text(json.dumps(_key_ring_dict()), encoding="utf-8")
        store = KeyRingStore(path)
        ring1 = store.load()
        assert ring1 is not None and "basanos-2026-q4" in ring1.key_ids

        # Corrupt file -> fails closed (returns None)
        path.write_text("{not-json", encoding="utf-8")
        assert store.load() is None

        # Duplicate key_id -> raises KeyRingError
        dup = _key_ring_dict()
        dup["keys"].append(dup["keys"][0])
        with pytest.raises(KeyRingError, match="duplicate"):
            TrustedKeyRing.from_dict(dup)

        # Empty keys -> raises KeyRingError
        with pytest.raises(KeyRingError, match="non-empty"):
            TrustedKeyRing.from_dict({"schema": TRUSTED_KEYS_SCHEMA, "keys": []})


class TestNativeAdapters:
    def test_optional_binaries_degrade_gracefully_with_skipped_reason(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("PATH", "/nonexistent")
        target = tmp_path / "sample.bin"
        target.write_bytes(b"\x7fELF")
        market = tmp_path / "market.json"
        market.write_text("{}", encoding="utf-8")

        chora = run_chora_econ_adapter(market, tmp_path / "out")
        assert chora["ran"] is False and chora["skippedReason"]

        lap = verify_laplace_bundle_cli(target)
        assert lap["ran"] is False and lap["skippedReason"]

        dd = run_deaddrop_scan(target, tmp_path / "out")
        assert dd["ran"] is False and dd["skippedReason"]

        joern = run_joern_cpg_slice(target, tmp_path / "out")
        assert joern["ran"] is False and joern["skippedReason"]

        ghidra = run_pyghidra_slice(target, tmp_path / "out")
        assert ghidra["ran"] is False and ghidra["skippedReason"]

        inv = native_adapter_status()
        assert set(inv) == {"laplace-bundle", "chora", "unk-deaddrop", "joern", "pyghidra"}
        assert all(entry["skippedReason"] for entry in inv.values())

    def test_inspect_laplace_manifests_and_reject_diverged(self, tmp_path: Path) -> None:
        good_bundle = tmp_path / "manifest.json"
        good_bundle.write_text(
            json.dumps(
                {
                    "schema": "laplace.bundle-v1",
                    "verify": {"accel": "tcg", "epochs": 8, "epochs_diverged": 0},
                }
            ),
            encoding="utf-8",
        )
        parsed = inspect_laplace_bundle_manifest(good_bundle)
        assert parsed["coldBoot"] is True and parsed["epochs"] == 8

        bad_bundle = tmp_path / "diverged.json"
        bad_bundle.write_text(
            json.dumps(
                {
                    "schema": "laplace.bundle-v1",
                    "verify": {"accel": "tcg", "epochs": 8, "epochs_diverged": 2},
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="diverged"):
            inspect_laplace_bundle_manifest(bad_bundle)

    def test_parse_chora_econ_finding_rejects_wrong_schema(self) -> None:
        with pytest.raises(ValueError, match="chora.econ-finding-v1"):
            parse_chora_econ_finding({"schema": "other", "seed": 1, "block": 2, "bad_debt": 3.0})
